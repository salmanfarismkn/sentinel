import hashlib
import json
import logging
import os
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit


LOGGER = logging.getLogger("sentinel.backup")
STAGING_DIRECTORY = Path("/tmp/sentinel-backup-staging")
REMOTE_REPOSITORY_PREFIXES = ("s3:", "sftp:", "rest:", "rclone:", "azure:", "gs:", "b2:")


class BackupError(Exception):
    def __init__(self, operation: str, reason: str) -> None:
        super().__init__(reason)
        self.operation = operation


@dataclass(frozen=True)
class BackupConfig:
    repository: str
    restic_password_file: Path
    database_url: str
    pgpass_file: Path
    artifact_directory: Path
    keep_daily: int = 7
    keep_weekly: int = 4
    keep_monthly: int = 12
    integrity_check_percent: int = 10
    interval_seconds: int = 86400
    command_timeout_seconds: int = 14400
    retry_attempts: int = 3
    allow_local_repository: bool = False

    @classmethod
    def from_env(cls) -> "BackupConfig":
        def required(name: str) -> str:
            value = os.environ.get(name, "").strip()
            if not value:
                raise BackupError("configuration", f"Missing required setting {name}")
            return value

        config = cls(
            repository=required("RESTIC_REPOSITORY"),
            restic_password_file=Path(required("RESTIC_PASSWORD_FILE")),
            database_url=required("BACKUP_DATABASE_URL"),
            pgpass_file=Path(required("PGPASSFILE")),
            artifact_directory=Path(required("BACKUP_ARTIFACT_DIR")),
            keep_daily=int(os.environ.get("BACKUP_KEEP_DAILY", "7")),
            keep_weekly=int(os.environ.get("BACKUP_KEEP_WEEKLY", "4")),
            keep_monthly=int(os.environ.get("BACKUP_KEEP_MONTHLY", "12")),
            integrity_check_percent=int(os.environ.get("BACKUP_INTEGRITY_CHECK_PERCENT", "10")),
            interval_seconds=int(os.environ.get("BACKUP_INTERVAL_SECONDS", "86400")),
            command_timeout_seconds=int(
                os.environ.get("BACKUP_COMMAND_TIMEOUT_SECONDS", "14400")
            ),
            retry_attempts=int(os.environ.get("BACKUP_RETRY_ATTEMPTS", "3")),
        )
        config.validate()
        return config

    def validate(self) -> None:
        if not self.allow_local_repository and not self.repository.startswith(
            REMOTE_REPOSITORY_PREFIXES
        ):
            raise BackupError("configuration", "RESTIC_REPOSITORY must use a remote backend")
        parsed_database_url = urlsplit(self.database_url)
        if (
            parsed_database_url.scheme not in {"postgres", "postgresql", "postgresql+psycopg"}
            or not parsed_database_url.hostname
            or parsed_database_url.password is not None
        ):
            raise BackupError(
                "configuration",
                "BACKUP_DATABASE_URL must be a PostgreSQL URL without an embedded password",
            )
        for name, value in (
            ("BACKUP_KEEP_DAILY", self.keep_daily),
            ("BACKUP_KEEP_WEEKLY", self.keep_weekly),
            ("BACKUP_KEEP_MONTHLY", self.keep_monthly),
            ("BACKUP_INTERVAL_SECONDS", self.interval_seconds),
            ("BACKUP_COMMAND_TIMEOUT_SECONDS", self.command_timeout_seconds),
            ("BACKUP_RETRY_ATTEMPTS", self.retry_attempts),
        ):
            if value < 1:
                raise BackupError("configuration", f"{name} must be a positive integer")
        if not 1 <= self.integrity_check_percent <= 100:
            raise BackupError(
                "configuration", "BACKUP_INTEGRITY_CHECK_PERCENT must be between 1 and 100"
            )
        if not self.restic_password_file.is_file() or not self.pgpass_file.is_file():
            raise BackupError("configuration", "Backup credential file is unavailable")
        if not self.restic_password_file.stat().st_size or not self.pgpass_file.stat().st_size:
            raise BackupError("configuration", "Backup credential file is empty")
        if not self.artifact_directory.is_dir() or self.artifact_directory.is_symlink():
            raise BackupError("configuration", "SBOM artifact directory is unavailable")

    def restic_environment(self) -> dict[str, str]:
        env = {
            "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
            "HOME": os.environ.get("HOME", "/tmp"),
            "RESTIC_REPOSITORY": self.repository,
            "RESTIC_PASSWORD_FILE": str(self.restic_password_file),
        }
        credentials_file = os.environ.get("AWS_SHARED_CREDENTIALS_FILE")
        if credentials_file:
            env["AWS_SHARED_CREDENTIALS_FILE"] = credentials_file
        for name in ("AWS_REGION", "AWS_DEFAULT_REGION"):
            if os.environ.get(name):
                env[name] = os.environ[name]
        return env

    def postgres_environment(self) -> dict[str, str]:
        return {
            "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
            "PGPASSFILE": str(self.pgpass_file),
            "PGCONNECT_TIMEOUT": "15",
        }


def _run(
    command: list[str],
    *,
    env: dict[str, str],
    operation: str,
    timeout_seconds: int,
) -> str:
    try:
        result = subprocess.run(
            command,
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
            timeout=timeout_seconds,
        )
    except FileNotFoundError as error:
        raise BackupError(operation, f"Required executable is unavailable: {command[0]}") from error
    except subprocess.TimeoutExpired as error:
        LOGGER.error("backup_operation_timed_out", extra={"operation": operation})
        raise BackupError(operation, f"Backup operation timed out: {operation}") from error
    if result.returncode:
        LOGGER.error(
            "backup_operation_failed",
            extra={"operation": operation, "exit_code": result.returncode},
        )
        raise BackupError(operation, f"Backup operation failed: {operation}")
    return result.stdout


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as artifact:
        for chunk in iter(lambda: artifact.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _artifact_inventory(root: Path) -> list[dict[str, object]]:
    entries: list[dict[str, object]] = []
    for current, directories, filenames in os.walk(root, followlinks=False):
        current_path = Path(current)
        if any((current_path / name).is_symlink() for name in directories):
            raise BackupError("artifact_inventory", "Symlink found in SBOM artifact storage")
        for filename in filenames:
            path = current_path / filename
            if path.is_symlink() or not path.is_file():
                raise BackupError("artifact_inventory", "Non-regular file in artifact storage")
            entries.append(
                {
                    "path": path.relative_to(root).as_posix(),
                    "size": path.stat().st_size,
                    "sha256": _sha256_file(path),
                }
            )
    return sorted(entries, key=lambda entry: str(entry["path"]))


def backup(config: BackupConfig) -> dict[str, object]:
    config.validate()
    backup_id = uuid.uuid4().hex
    created_at = datetime.now(timezone.utc).isoformat()
    try:
        if STAGING_DIRECTORY.is_symlink():
            raise BackupError("staging", "Backup staging path cannot be a symlink")
        STAGING_DIRECTORY.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(STAGING_DIRECTORY, 0o700)
    except OSError as error:
        raise BackupError("staging", "Unable to prepare private backup staging") from error

    database_dump = STAGING_DIRECTORY / "database.dump"
    manifest_path = STAGING_DIRECTORY / "manifest.json"
    try:
        _run(
            [
                "pg_dump",
                "--format=custom",
                "--no-owner",
                "--no-acl",
                "--file",
                str(database_dump),
                "--dbname",
                config.database_url,
            ],
            env=config.postgres_environment(),
            operation="pg_dump",
            timeout_seconds=config.command_timeout_seconds,
        )
        if not database_dump.is_file():
            raise BackupError("pg_dump", "Database dump was not created")
        manifest = {
            "format_version": 1,
            "backup_id": backup_id,
            "created_at": created_at,
            "database_dump": {
                "path": "database.dump",
                "size": database_dump.stat().st_size,
                "sha256": _sha256_file(database_dump),
            },
            "artifacts": _artifact_inventory(config.artifact_directory),
        }
        manifest_path.write_text(json.dumps(manifest, sort_keys=True), encoding="utf-8")
        os.chmod(manifest_path, 0o600)
        restic_env = config.restic_environment()
        _run(
            [
                "restic",
                "backup",
                "--quiet",
                "--tag",
                "sentinel",
                "--tag",
                backup_id,
                str(STAGING_DIRECTORY),
                str(config.artifact_directory),
            ],
            env=restic_env,
            operation="restic_backup",
            timeout_seconds=config.command_timeout_seconds,
        )
        if _artifact_inventory(config.artifact_directory) != manifest["artifacts"]:
            raise BackupError(
                "artifact_consistency",
                "SBOM artifacts changed while the backup snapshot was created",
            )
        check_option = (
            "--read-data"
            if config.integrity_check_percent == 100
            else f"--read-data-subset={config.integrity_check_percent}%"
        )
        _run(
            ["restic", "check", check_option],
            env=restic_env,
            operation="restic_integrity_check",
            timeout_seconds=config.command_timeout_seconds,
        )
        _run(
            [
                "restic",
                "forget",
                "--tag",
                "sentinel",
                "--keep-daily",
                str(config.keep_daily),
                "--keep-weekly",
                str(config.keep_weekly),
                "--keep-monthly",
                str(config.keep_monthly),
                "--prune",
            ],
            env=restic_env,
            operation="restic_retention",
            timeout_seconds=config.command_timeout_seconds,
        )
    finally:
        for path in (database_dump, manifest_path):
            try:
                path.unlink(missing_ok=True)
            except OSError:
                LOGGER.error("backup_staging_cleanup_failed", extra={"path_name": path.name})
    summary = {
        "backup_id": backup_id,
        "created_at": created_at,
        "artifact_count": len(manifest["artifacts"]),
        "database_size_bytes": manifest["database_dump"]["size"],
    }
    LOGGER.info("backup_completed", extra=summary)
    return summary


def _manifest_path(target: Path) -> Path:
    return target / STAGING_DIRECTORY.relative_to("/") / "manifest.json"


def _verify_restored_files(target: Path, manifest: dict[str, object]) -> None:
    staged = _manifest_path(target).parent
    database_info = manifest.get("database_dump")
    if not isinstance(database_info, dict):
        raise BackupError("restore_validation", "Database dump metadata is missing")
    database_dump = staged / str(database_info.get("path", ""))
    if (
        not database_dump.is_file()
        or database_dump.stat().st_size != database_info.get("size")
        or _sha256_file(database_dump) != database_info.get("sha256")
    ):
        raise BackupError("restore_validation", "Restored database dump failed integrity check")

    expected_artifacts = manifest.get("artifacts")
    if not isinstance(expected_artifacts, list):
        raise BackupError("restore_validation", "Artifact inventory is malformed")
    artifact_root = target / config_artifact_relative_path()
    actual: dict[str, tuple[int, str]] = {}
    if artifact_root.exists():
        for entry in _artifact_inventory(artifact_root):
            actual[str(entry["path"])] = (int(entry["size"]), str(entry["sha256"]))
    if any(not isinstance(entry, dict) for entry in expected_artifacts):
        raise BackupError("restore_validation", "Artifact inventory is malformed")
    expected: dict[str, tuple[int, str]] = {}
    for entry in expected_artifacts:
        path = str(entry.get("path", ""))
        size = entry.get("size")
        digest = str(entry.get("sha256", ""))
        if (
            not path
            or Path(path).is_absolute()
            or ".." in Path(path).parts
            or not isinstance(size, int)
            or size < 0
            or len(digest) != 64
            or any(character not in "0123456789abcdef" for character in digest)
        ):
            raise BackupError("restore_validation", "Artifact inventory is malformed")
        expected[path] = (size, digest)
    if actual != expected:
        raise BackupError("restore_validation", "Restored SBOM artifacts failed integrity check")


def config_artifact_relative_path() -> Path:
    return Path("var/lib/sentinel/artifacts")


def restore(config: BackupConfig, *, snapshot: str, target: Path) -> dict[str, object]:
    config.validate()
    if not snapshot or any(char not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_" for char in snapshot):
        raise BackupError("restore", "Snapshot identifier is invalid")
    if target.is_symlink() or (target.exists() and not target.is_dir()):
        raise BackupError("restore", "Restore target must be a regular directory")
    if target.exists() and any(target.iterdir()):
        raise BackupError("restore", "Restore target must be an empty directory")
    target.mkdir(mode=0o700, parents=True, exist_ok=True)
    _run(
        ["restic", "check", "--read-data"],
        env=config.restic_environment(),
        operation="restic_integrity_check",
        timeout_seconds=config.command_timeout_seconds,
    )
    _run(
        ["restic", "restore", snapshot, "--target", str(target)],
        env=config.restic_environment(),
        operation="restic_restore",
        timeout_seconds=config.command_timeout_seconds,
    )
    try:
        manifest = json.loads(_manifest_path(target).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise BackupError("restore_validation", "Backup manifest is unavailable or malformed") from error
    _verify_restored_files(target, manifest)
    result = {
        "backup_id": manifest["backup_id"],
        "created_at": manifest["created_at"],
        "artifact_count": len(manifest["artifacts"]),
        "database_dump": str(_manifest_path(target).parent / "database.dump"),
    }
    LOGGER.info("restore_completed", extra={"backup_id": result["backup_id"]})
    return result


def run_scheduled_backup(config: BackupConfig) -> dict[str, object]:
    for attempt in range(1, config.retry_attempts + 1):
        try:
            return backup(config)
        except BackupError as error:
            LOGGER.error(
                "scheduled_backup_attempt_failed",
                extra={
                    "operation": error.operation,
                    "reason": str(error),
                    "attempt": attempt,
                    "max_attempts": config.retry_attempts,
                },
            )
            if attempt == config.retry_attempts:
                raise
            time.sleep(min(60 * 2 ** (attempt - 1), 900))
    raise BackupError("schedule", "Backup retry loop ended unexpectedly")


def run_forever(config: BackupConfig) -> None:
    while True:
        try:
            run_scheduled_backup(config)
        except BackupError as error:
            LOGGER.error(
                "scheduled_backup_failed",
                extra={"operation": error.operation, "reason": str(error)},
            )
        time.sleep(config.interval_seconds)


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(
        level=os.environ.get("BACKUP_LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    arguments = argv if argv is not None else sys.argv[1:]
    try:
        config = BackupConfig.from_env()
        if arguments == ["backup"]:
            backup(config)
        elif arguments == ["schedule"]:
            run_forever(config)
        elif len(arguments) == 3 and arguments[0] == "restore":
            restore(config, snapshot=arguments[1], target=Path(arguments[2]))
        elif arguments == ["verify"]:
            _run(
                ["restic", "check", "--read-data"],
                env=config.restic_environment(),
                operation="restic_integrity_check",
                timeout_seconds=config.command_timeout_seconds,
            )
            LOGGER.info("backup_integrity_verified")
        elif arguments == ["init"]:
            _run(
                ["restic", "init"],
                env=config.restic_environment(),
                operation="restic_init",
                timeout_seconds=config.command_timeout_seconds,
            )
            LOGGER.info("backup_repository_initialized")
        else:
            LOGGER.error("backup_command_invalid")
            return 2
    except BackupError as error:
        LOGGER.error(
            "backup_failed",
            extra={"operation": error.operation, "reason": str(error)},
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
