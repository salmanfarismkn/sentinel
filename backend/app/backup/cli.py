import hashlib
import json
import logging
import os
import re
import shutil
import stat
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from urllib.parse import urlsplit

from app.backup.egress_proxy import validate_b2_repository_host


LOGGER = logging.getLogger("sentinel.backup")
STAGING_DIRECTORY = Path("/tmp/sentinel-backup-staging")
DEFAULT_STATUS_FILE = Path("/var/lib/sentinel/backup-state/status.json")
REMOTE_REPOSITORY_PREFIXES = ("s3:", "sftp:", "rest:", "rclone:", "azure:", "gs:", "b2:")
_SNAPSHOT_ID = re.compile(r"^[0-9a-f]{64}$")
_BACKUP_ID = re.compile(r"^[0-9a-f]{32}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


class BackupError(Exception):
    def __init__(self, operation: str, reason: str, *, category: str = "execution") -> None:
        super().__init__(reason)
        self.operation = operation
        self.category = category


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
    health_grace_seconds: int = 3600
    command_timeout_seconds: int = 14400
    retry_attempts: int = 3
    retention_enabled: bool = True
    isolated_test_mode: bool = False
    allow_local_repository: bool = False
    status_file: Path = DEFAULT_STATUS_FILE

    @classmethod
    def from_env(cls, *, validate: bool = True) -> "BackupConfig":
        def required(name: str) -> str:
            value = os.environ.get(name, "").strip()
            if not value:
                raise BackupError(
                    "configuration",
                    f"Missing required setting {name}",
                    category="configuration",
                )
            return value

        def integer(name: str, default: str) -> int:
            try:
                return int(os.environ.get(name, default))
            except ValueError as error:
                raise BackupError(
                    "configuration",
                    f"{name} must be an integer",
                    category="configuration",
                ) from error

        def boolean(name: str, default: bool) -> bool:
            value = os.environ.get(name)
            if value is None:
                return default
            normalized = value.strip().lower()
            if normalized == "true":
                return True
            if normalized == "false":
                return False
            raise BackupError(
                "configuration",
                f"{name} must be 'true' or 'false'",
                category="configuration",
            )

        config = cls(
            repository=required("RESTIC_REPOSITORY"),
            restic_password_file=Path(required("RESTIC_PASSWORD_FILE")),
            database_url=required("BACKUP_DATABASE_URL"),
            pgpass_file=Path(required("PGPASSFILE")),
            artifact_directory=Path(required("BACKUP_ARTIFACT_DIR")),
            keep_daily=integer("BACKUP_KEEP_DAILY", "7"),
            keep_weekly=integer("BACKUP_KEEP_WEEKLY", "4"),
            keep_monthly=integer("BACKUP_KEEP_MONTHLY", "12"),
            integrity_check_percent=integer("BACKUP_INTEGRITY_CHECK_PERCENT", "10"),
            interval_seconds=integer("BACKUP_INTERVAL_SECONDS", "86400"),
            health_grace_seconds=integer("BACKUP_HEALTH_GRACE_SECONDS", "3600"),
            command_timeout_seconds=integer("BACKUP_COMMAND_TIMEOUT_SECONDS", "14400"),
            retry_attempts=integer("BACKUP_RETRY_ATTEMPTS", "3"),
            retention_enabled=boolean("BACKUP_RETENTION_ENABLED", True),
            isolated_test_mode=boolean("BACKUP_ISOLATED_TEST_MODE", False),
            status_file=Path(
                os.environ.get("BACKUP_STATUS_FILE", str(DEFAULT_STATUS_FILE))
            ),
        )
        if validate:
            config.validate()
        return config

    def validate(self) -> None:
        if not self.allow_local_repository and not self.repository.startswith(
            REMOTE_REPOSITORY_PREFIXES
        ):
            raise BackupError(
                "configuration",
                "RESTIC_REPOSITORY must use a remote backend",
                category="configuration",
            )
        if (
            not self.repository.partition(":")[2].strip()
            or any(character.isspace() for character in self.repository)
        ):
            raise BackupError(
                "configuration",
                "RESTIC_REPOSITORY is not a valid remote repository location",
                category="configuration",
            )
        allowed_host = os.environ.get("BACKUP_EGRESS_ALLOWED_HOST", "").strip()
        if allowed_host:
            try:
                validate_b2_repository_host(self.repository, allowed_host)
            except ValueError as error:
                raise BackupError(
                    "configuration",
                    "RESTIC_REPOSITORY does not match the allowlisted B2 endpoint",
                    category="configuration",
                ) from error
            if os.environ.get("HTTPS_PROXY") != (
                "http://backup-egress-proxy:3128"
            ):
                raise BackupError(
                    "configuration",
                    "HTTPS_PROXY must use the dedicated backup egress proxy",
                    category="configuration",
                )
        parsed_database_url = urlsplit(self.database_url)
        if (
            parsed_database_url.scheme not in {"postgres", "postgresql", "postgresql+psycopg"}
            or not parsed_database_url.hostname
            or parsed_database_url.password is not None
        ):
            raise BackupError(
                "configuration",
                "BACKUP_DATABASE_URL must be a PostgreSQL URL without an embedded password",
                category="configuration",
            )
        if self.isolated_test_mode:
            if not allowed_host:
                raise BackupError(
                    "configuration",
                    "BACKUP_EGRESS_ALLOWED_HOST is required in isolated test mode",
                    category="configuration",
                )
            try:
                test_database_port = parsed_database_url.port
            except ValueError:
                test_database_port = None
            if (
                parsed_database_url.hostname != "postgres-test"
                or parsed_database_url.username != "sentinel_backup_test"
                or parsed_database_url.path != "/sentinel_backup_test"
                or test_database_port != 5432
            ):
                raise BackupError(
                    "configuration",
                    "Isolated backup test database URL must target the disposable postgres-test database",
                    category="configuration",
                )
            allowed_repository = os.environ.get(
                "BACKUP_ISOLATED_TEST_REPOSITORY",
                "",
            ).strip()
            if not allowed_repository:
                raise BackupError(
                    "configuration",
                    "BACKUP_ISOLATED_TEST_REPOSITORY is required in isolated test mode",
                    category="configuration",
                )
            if self.repository != allowed_repository:
                raise BackupError(
                    "configuration",
                    "RESTIC_REPOSITORY does not match the isolated test repository allowlist",
                    category="configuration",
                )
        for name, value in (
            ("BACKUP_KEEP_DAILY", self.keep_daily),
            ("BACKUP_KEEP_WEEKLY", self.keep_weekly),
            ("BACKUP_KEEP_MONTHLY", self.keep_monthly),
            ("BACKUP_INTERVAL_SECONDS", self.interval_seconds),
            ("BACKUP_HEALTH_GRACE_SECONDS", self.health_grace_seconds),
            ("BACKUP_COMMAND_TIMEOUT_SECONDS", self.command_timeout_seconds),
            ("BACKUP_RETRY_ATTEMPTS", self.retry_attempts),
        ):
            if value < 1:
                raise BackupError(
                    "configuration",
                    f"{name} must be a positive integer",
                    category="configuration",
                )
        if not 1 <= self.integrity_check_percent <= 100:
            raise BackupError(
                "configuration",
                "BACKUP_INTEGRITY_CHECK_PERCENT must be between 1 and 100",
                category="configuration",
            )
        _validate_secret_file("RESTIC_PASSWORD_FILE", self.restic_password_file)
        _validate_secret_file("PGPASSFILE", self.pgpass_file)
        backend_credentials = os.environ.get("AWS_SHARED_CREDENTIALS_FILE")
        if backend_credentials:
            _validate_secret_file("AWS_SHARED_CREDENTIALS_FILE", Path(backend_credentials))
        if not self.artifact_directory.is_dir() or self.artifact_directory.is_symlink():
            raise BackupError(
                "configuration",
                "BACKUP_ARTIFACT_DIR is unavailable",
                category="configuration",
            )
        try:
            with os.scandir(self.artifact_directory):
                pass
        except OSError as error:
            raise BackupError(
                "configuration",
                "BACKUP_ARTIFACT_DIR is not readable",
                category="configuration",
            ) from error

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
        if os.environ.get("BACKUP_EGRESS_ALLOWED_HOST"):
            https_proxy = os.environ.get("HTTPS_PROXY")
            if https_proxy != "http://backup-egress-proxy:3128":
                raise BackupError(
                    "restic_proxy_preflight",
                    "HTTPS_PROXY must use the dedicated backup egress proxy",
                    category="configuration",
                )
            env["HTTPS_PROXY"] = https_proxy
        cache_directory = os.environ.get("RESTIC_CACHE_DIR")
        if cache_directory is not None:
            if not cache_directory.strip():
                raise BackupError(
                    "restic_cache_preflight",
                    "RESTIC_CACHE_DIR must not be empty",
                    category="configuration",
                )
            cache_path = Path(cache_directory)
            _ensure_writable_directory(
                cache_path,
                operation="restic_cache_preflight",
            )
            env["RESTIC_CACHE_DIR"] = str(cache_path)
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


def _validate_secret_file(name: str, path: Path) -> None:
    try:
        info = path.lstat()
    except OSError as error:
        raise BackupError(
            "credentials",
            f"Required secret {name} is unavailable to UID {getattr(os, 'geteuid', lambda: 'unknown')()}",
            category="configuration",
        ) from error
    if not stat.S_ISREG(info.st_mode) or info.st_size == 0:
        raise BackupError(
            "credentials",
            f"Required secret {name} must be a non-empty regular file",
            category="configuration",
        )
    if os.name == "posix":
        uid = os.geteuid()
        if info.st_uid != uid or stat.S_IMODE(info.st_mode) & 0o077:
            raise BackupError(
                "credentials",
                f"Required secret {name} must be owned by UID {uid} and have no group or world permissions",
                category="configuration",
            )
    try:
        with path.open("rb"):
            pass
    except OSError as error:
        uid = os.geteuid() if hasattr(os, "geteuid") else "current user"
        raise BackupError(
            "credentials",
            f"Required secret {name} is unreadable by UID {uid}",
            category="configuration",
        ) from error


def _error_category(operation: str, output: str) -> str:
    message = output.lower()
    if any(
        marker in message
        for marker in (
            "wrong password",
            "password is incorrect",
            "authentication failed",
            "unauthorized",
            "invalid access key",
            "invalidaccesskeyid",
            "signaturedoesnotmatch",
            "http status code 401",
            "status code: 401",
        )
    ):
        return "authentication"
    if any(
        marker in message
        for marker in (
            "access denied",
            "accessdenied",
            "forbidden",
            "http status code 403",
            "status code: 403",
        )
    ):
        return "authorization"
    if any(
        marker in message
        for marker in (
            "repository does not exist",
            "config file does not exist",
            "unable to open config file",
            "not a restic repository",
            "invalid repository",
            "repository not found",
            "specified key does not exist",
            "no such file or directory",
        )
    ):
        return "repository"
    if operation.endswith("_preflight") or any(
        marker in message
        for marker in (
            "connection refused",
            "could not resolve",
            "no such host",
            "network is unreachable",
            "no route to host",
            "i/o timeout",
            "context deadline exceeded",
            "could not connect",
            "connection timed out",
        )
    ):
        return "connectivity"
    return "execution"


def _sanitize_restic_diagnostic(output: str | bytes | None) -> str:
    if output is None:
        return ""
    if isinstance(output, bytes):
        output = output.decode("utf-8", errors="replace")
    sanitized = re.sub(
        r"(?i)(authorization\s*:\s*)[^\r\n]*",
        r"\1[REDACTED]",
        output,
    )
    sanitized = re.sub(
        r"(?i)([?&](?:x-amz-credential|x-amz-signature|x-amz-security-token|"
        r"awsaccesskeyid|signature|token|password|secret|credential)=)[^&\s]+",
        r"\1[REDACTED]",
        sanitized,
    )
    sanitized = re.sub(
        r"(?i)\b((?:aws[_ -]?)?secret[_ -]?access[_ -]?key|"
        r"access[_ -]?key(?:[_ -]?id)?|x-amz-security-token|"
        r"x-amz-credential|x-amz-signature|password|token|secret|credential)"
        r"(\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;]+)",
        r"\1\2[REDACTED]",
        sanitized,
    )
    sanitized = re.sub(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b", "[REDACTED]", sanitized)
    sanitized = re.sub(r"(?i)\bBearer\s+\S+", "Bearer [REDACTED]", sanitized)
    sanitized = re.sub(
        r"(?i)(https?://)[^\s/@:]+:[^\s/@]+@",
        r"\1[REDACTED]@",
        sanitized,
    )
    return " ".join(sanitized.split())[:500]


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
        raise BackupError(
            operation,
            f"Required executable is unavailable: {command[0]}",
            category="configuration",
        ) from error
    except subprocess.TimeoutExpired as error:
        category = "timeout"
        diagnostic = _sanitize_restic_diagnostic(error.stderr or error.output)
        reason = f"Backup operation timed out: {operation}"
        if diagnostic:
            reason = f"{reason}: {diagnostic}"
        LOGGER.error(
            "backup_operation_timed_out operation=%s category=%s timeout_seconds=%s detail=%s",
            operation,
            category,
            timeout_seconds,
            diagnostic or "no safe diagnostic details",
        )
        raise BackupError(
            operation,
            reason,
            category=category,
        ) from error
    if result.returncode:
        category = _error_category(operation, f"{result.stdout}\n{result.stderr}")
        diagnostic = _sanitize_restic_diagnostic(result.stderr or result.stdout)
        reason = (
            f"Backup operation failed: {operation} "
            f"(exit code {result.returncode})"
        )
        if diagnostic:
            reason = f"{reason}: {diagnostic}"
        LOGGER.error(
            "backup_operation_failed operation=%s exit_code=%s category=%s detail=%s",
            operation,
            result.returncode,
            category,
            diagnostic or "no safe diagnostic details",
        )
        raise BackupError(
            operation,
            reason,
            category=category,
        )
    return result.stdout


def _ensure_writable_directory(path: Path, *, operation: str) -> None:
    try:
        if path.is_symlink():
            raise OSError("symlink")
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
        probe = path / f".sentinel-write-test-{uuid.uuid4().hex}"
        descriptor = os.open(probe, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(descriptor)
        probe.unlink()
    except OSError as error:
        raise BackupError(
            operation,
            f"Required directory is not writable: {operation}",
            category="configuration",
        ) from error


def preflight(config: BackupConfig) -> dict[str, str]:
    config.validate()
    restic_path = shutil.which(
        "restic",
        path=os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
    )
    if restic_path is None:
        raise BackupError(
            "restic_preflight",
            "Restic executable is unavailable",
            category="configuration",
        )
    _ensure_writable_directory(STAGING_DIRECTORY, operation="staging_preflight")
    _ensure_writable_directory(config.status_file.parent, operation="status_preflight")
    _run(
        ["restic", "snapshots", "--json"],
        env=config.restic_environment(),
        operation="restic_preflight",
        timeout_seconds=config.command_timeout_seconds,
    )
    database_response = _run(
        [
            "psql",
            "--no-psqlrc",
            "--tuples-only",
            "--no-align",
            "--command",
            "SELECT 1",
            "--dbname",
            config.database_url,
        ],
        env=config.postgres_environment(),
        operation="postgres_preflight",
        timeout_seconds=min(config.command_timeout_seconds, 30),
    )
    if database_response.strip() != "1":
        raise BackupError(
            "postgres_preflight",
            "Database preflight did not return the expected result",
            category="connectivity",
        )
    return {
        "configuration": "ok",
        "credentials": "ok",
        "restic": "ok",
        "repository": "ok",
        "postgres": "ok",
        "staging": "ok",
        "status_directory": "ok",
    }


def _parse_snapshot_id(output: str) -> str:
    for line in output.splitlines():
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            continue
        if (
            isinstance(message, dict)
            and message.get("message_type") == "summary"
            and isinstance(message.get("snapshot_id"), str)
            and _SNAPSHOT_ID.fullmatch(message["snapshot_id"])
        ):
            return message["snapshot_id"]
    raise BackupError(
        "restic_backup",
        "Restic backup completed without reporting a valid snapshot ID",
        category="execution",
    )


def _read_status(config: BackupConfig) -> dict[str, object]:
    if not config.status_file.exists():
        return {
            "schema_version": 1,
            "last_attempt_state": "never",
            "last_attempt_started_at": None,
            "last_attempt_finished_at": None,
            "last_attempt_backup_id": None,
            "last_attempt_restic_snapshot_id": None,
            "last_attempt_retention_executed": None,
            "scheduled_run_id": None,
            "last_success_at": None,
            "last_backup_id": None,
            "last_restic_snapshot_id": None,
            "last_retention_executed": None,
            "consecutive_failures": 0,
            "last_failure": None,
        }
    if config.status_file.is_symlink() or not config.status_file.is_file():
        raise BackupError("status", "Backup status path is not a regular file", category="configuration")
    try:
        status_data = json.loads(config.status_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise BackupError("status", "Backup status file is unavailable or malformed", category="configuration") from error
    if not isinstance(status_data, dict) or status_data.get("schema_version") != 1:
        raise BackupError("status", "Backup status file has an unsupported format", category="configuration")
    return status_data


def _write_status(config: BackupConfig, status_data: dict[str, object]) -> None:
    _ensure_writable_directory(config.status_file.parent, operation="status_persist")
    if config.status_file.is_symlink():
        raise BackupError("status_persist", "Backup status path cannot be a symlink", category="configuration")
    temporary_path = config.status_file.with_name(
        f".{config.status_file.name}.{uuid.uuid4().hex}.tmp"
    )
    try:
        descriptor = os.open(
            temporary_path,
            os.O_CREAT | os.O_EXCL | os.O_WRONLY,
            0o600,
        )
        with os.fdopen(descriptor, "w", encoding="utf-8") as output:
            output.write(json.dumps(status_data, sort_keys=True))
            output.flush()
            os.fsync(output.fileno())
        if os.name == "posix":
            os.chmod(temporary_path, 0o600)
        os.replace(temporary_path, config.status_file)
    except OSError as error:
        try:
            temporary_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise BackupError(
            "status_persist",
            "Unable to persist backup operational status",
            category="configuration",
        ) from error


def _record_attempt_started(
    config: BackupConfig,
    *,
    backup_id: str,
    scheduled: bool,
) -> None:
    status_data = _read_status(config)
    status_data["last_attempt_state"] = "running"
    status_data["last_attempt_started_at"] = datetime.now(timezone.utc).isoformat()
    status_data["last_attempt_backup_id"] = backup_id
    status_data["last_attempt_restic_snapshot_id"] = None
    status_data["last_attempt_retention_executed"] = None
    if scheduled:
        status_data["scheduled_run_id"] = backup_id
    _write_status(config, status_data)


def _record_snapshot_created(
    config: BackupConfig,
    *,
    backup_id: str,
    restic_snapshot_id: str,
) -> None:
    status_data = _read_status(config)
    status_data["last_attempt_backup_id"] = backup_id
    status_data["last_attempt_restic_snapshot_id"] = restic_snapshot_id
    _write_status(config, status_data)


def _record_failure(config: BackupConfig, error: BackupError) -> None:
    status_data = _read_status(config)
    status_data["last_attempt_state"] = "failed"
    status_data["last_attempt_finished_at"] = datetime.now(timezone.utc).isoformat()
    status_data["consecutive_failures"] = _failure_count(status_data) + 1
    status_data["last_failure"] = {
        "operation": error.operation,
        "category": error.category,
        "reason": str(error),
    }
    status_data["last_attempt_retention_executed"] = (
        error.operation == "restic_retention"
    )
    _write_status(config, status_data)


def _record_success(
    config: BackupConfig,
    summary: dict[str, object],
    *,
    scheduled: bool,
) -> None:
    status_data = _read_status(config)
    completed_at = datetime.now(timezone.utc).isoformat()
    status_data.update(
        {
            "last_attempt_state": "succeeded",
            "last_attempt_finished_at": completed_at,
            "last_attempt_backup_id": summary["backup_id"],
            "last_attempt_restic_snapshot_id": summary["restic_snapshot_id"],
            "last_success_at": completed_at,
            "last_backup_id": summary["backup_id"],
            "last_restic_snapshot_id": summary["restic_snapshot_id"],
            "last_retention_executed": summary["retention_executed"],
            "last_attempt_retention_executed": summary["retention_executed"],
            "consecutive_failures": 0,
            "last_failure": None,
        }
    )
    if scheduled:
        status_data["scheduled_run_id"] = None
    _write_status(config, status_data)


def backup_status(
    config: BackupConfig,
    *,
    now: datetime | None = None,
) -> dict[str, object]:
    current_time = now or datetime.now(timezone.utc)
    data = _read_status(config)
    last_success_text = data.get("last_success_at")
    last_success_at = _parse_status_timestamp(last_success_text, "last_success_at")
    success_age_seconds = (
        max(0, int((current_time - last_success_at).total_seconds()))
        if last_success_at is not None
        else None
    )
    attempt_started_text = data.get("last_attempt_started_at")
    attempt_started_at = _parse_status_timestamp(
        attempt_started_text,
        "last_attempt_started_at",
    )
    attempt_age_seconds = (
        (current_time - attempt_started_at).total_seconds()
        if attempt_started_at is not None
        else None
    )
    attempt_timed_out = (
        data.get("last_attempt_state") == "running"
        and attempt_age_seconds is not None
        and attempt_age_seconds > config.command_timeout_seconds
    )
    attempt_is_active = (
        data.get("last_attempt_state") == "running"
        and attempt_age_seconds is not None
        and not attempt_timed_out
    )
    missed_schedule = (
        success_age_seconds is not None
        and success_age_seconds > config.interval_seconds + config.health_grace_seconds
    )
    has_success = last_success_at is not None
    healthy = (
        has_success
        and _failure_count(data) == 0
        and not missed_schedule
        and not attempt_timed_out
        and (
            data.get("last_attempt_state") == "succeeded"
            or attempt_is_active
        )
    )
    return {
        "status": "ok" if healthy else "not_ready",
        "healthy": healthy,
        "missed_schedule": missed_schedule,
        "attempt_timed_out": attempt_timed_out,
        "success_age_seconds": success_age_seconds,
        **data,
    }


def _parse_status_timestamp(value: object, field: str) -> datetime | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise BackupError("status", f"Backup status field {field} is malformed", category="configuration")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as error:
        raise BackupError(
            "status",
            f"Backup status field {field} is malformed",
            category="configuration",
        ) from error
    if parsed.tzinfo is None:
        raise BackupError("status", f"Backup status field {field} has no timezone", category="configuration")
    return parsed


def _failure_count(data: dict[str, object]) -> int:
    value = data.get("consecutive_failures", 0)
    if not isinstance(value, int) or value < 0:
        raise BackupError(
            "status",
            "Backup status failure count is malformed",
            category="configuration",
        )
    return value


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


def _restic_json_records(output: str, *, operation: str) -> list[dict[str, object]]:
    if not output.strip():
        raise BackupError(
            operation,
            "Restic returned empty snapshot contents",
            category="execution",
        )
    try:
        parsed = json.loads(output)
    except json.JSONDecodeError:
        records: list[dict[str, object]] = []
        try:
            for line in output.splitlines():
                if line.strip():
                    record = json.loads(line)
                    if not isinstance(record, dict):
                        raise ValueError
                    records.append(record)
        except (json.JSONDecodeError, ValueError) as error:
            raise BackupError(
                operation,
                "Restic returned malformed snapshot contents",
                category="execution",
            ) from error
        return records
    if isinstance(parsed, list) and all(isinstance(item, dict) for item in parsed):
        return parsed
    if isinstance(parsed, dict):
        return [parsed]
    raise BackupError(
        operation,
        "Restic returned malformed snapshot contents",
        category="execution",
    )


def _manifest_file_inventory(
    manifest: object,
    *,
    manifest_size: int,
    backup_id: str,
) -> dict[str, int]:
    if (
        not isinstance(manifest, dict)
        or type(manifest.get("format_version")) is not int
        or manifest.get("format_version") != 1
        or manifest.get("backup_id") != backup_id
        or not isinstance(manifest.get("created_at"), str)
    ):
        raise BackupError(
            "restic_retry_verify",
            "Existing snapshot manifest does not match the backup run",
            category="execution",
        )
    try:
        created_at = datetime.fromisoformat(manifest["created_at"])
    except ValueError as error:
        raise BackupError(
            "restic_retry_verify",
            "Existing snapshot manifest timestamp is malformed",
            category="execution",
        ) from error
    if created_at.tzinfo is None:
        raise BackupError(
            "restic_retry_verify",
            "Existing snapshot manifest timestamp is malformed",
            category="execution",
        )
    database = manifest.get("database_dump")
    artifacts = manifest.get("artifacts")
    if (
        not isinstance(database, dict)
        or database.get("path") != "database.dump"
        or type(database.get("size")) is not int
        or database["size"] < 0
        or not isinstance(database.get("sha256"), str)
        or not _SHA256.fullmatch(database["sha256"])
        or not isinstance(artifacts, list)
    ):
        raise BackupError(
            "restic_retry_verify",
            "Existing snapshot manifest inventory is malformed",
            category="execution",
        )

    files = {
        "tmp/sentinel-backup-staging/database.dump": database["size"],
        "tmp/sentinel-backup-staging/manifest.json": manifest_size,
    }
    for artifact in artifacts:
        if not isinstance(artifact, dict):
            raise BackupError(
                "restic_retry_verify",
                "Existing snapshot manifest inventory is malformed",
                category="execution",
            )
        path = artifact.get("path")
        size = artifact.get("size")
        digest = artifact.get("sha256")
        artifact_path = PurePosixPath(path) if isinstance(path, str) else None
        if (
            not isinstance(path, str)
            or not path
            or "\\" in path
            or artifact_path is None
            or artifact_path.is_absolute()
            or artifact_path.as_posix() != path
            or any(part in {"", ".", ".."} for part in artifact_path.parts)
            or type(size) is not int
            or size < 0
            or not isinstance(digest, str)
            or not _SHA256.fullmatch(digest)
        ):
            raise BackupError(
                "restic_retry_verify",
                "Existing snapshot manifest inventory is malformed",
                category="execution",
            )
        snapshot_path = f"var/lib/sentinel/artifacts/{path}"
        if snapshot_path in files:
            raise BackupError(
                "restic_retry_verify",
                "Existing snapshot manifest contains duplicate file paths",
                category="execution",
            )
        files[snapshot_path] = size
    return files


def _find_completed_run(
    config: BackupConfig,
    backup_id: str,
    restic_env: dict[str, str],
) -> dict[str, object] | None:
    run_tag = f"sentinel-backup-id:{backup_id}"
    output = _run(
        ["restic", "snapshots", "--json", "--tag", run_tag],
        env=restic_env,
        operation="restic_retry_snapshots",
        timeout_seconds=config.command_timeout_seconds,
    )
    snapshots = _restic_json_records(output, operation="restic_retry_verify")
    if not snapshots:
        return None
    candidates: list[dict[str, object]] = []
    for snapshot in snapshots:
        tags = snapshot.get("tags")
        if not isinstance(tags, list) or not all(
            isinstance(tag, str) for tag in tags
        ):
            raise BackupError(
                "restic_retry_verify",
                "Restic returned a snapshot with malformed tags",
                category="execution",
            )
        if run_tag in tags:
            candidates.append(snapshot)
    if len(candidates) != 1:
        raise BackupError(
            "restic_retry_verify",
            "Backup run tag did not identify exactly one snapshot",
            category="execution",
        )

    snapshot = candidates[0]
    snapshot_id = snapshot.get("id")
    tags = snapshot["tags"]
    if (
        not isinstance(snapshot_id, str)
        or not _SNAPSHOT_ID.fullmatch(snapshot_id)
        or not {"sentinel", backup_id, run_tag}.issubset(set(tags))
    ):
        raise BackupError(
            "restic_retry_verify",
            "Existing snapshot tags do not match the backup run",
            category="execution",
        )

    listing = _run(
        ["restic", "ls", "--json", snapshot_id],
        env=restic_env,
        operation="restic_retry_list",
        timeout_seconds=config.command_timeout_seconds,
    )
    listed_files: dict[str, int] = {}
    for record in _restic_json_records(listing, operation="restic_retry_verify"):
        if record.get("struct_type") == "snapshot" or record.get("type") == "dir":
            continue
        if record.get("type") != "file":
            raise BackupError(
                "restic_retry_verify",
                "Existing snapshot contains an unsupported file type",
                category="execution",
            )
        path = record.get("path")
        size = record.get("size")
        if (
            not isinstance(path, str)
            or type(size) is not int
            or size < 0
        ):
            raise BackupError(
                "restic_retry_verify",
                "Restic returned a malformed snapshot file listing",
                category="execution",
            )
        normalized_path = path.lstrip("/")
        if (
            not normalized_path
            or any(part in {"", ".", ".."} for part in PurePosixPath(normalized_path).parts)
            or normalized_path in listed_files
        ):
            raise BackupError(
                "restic_retry_verify",
                "Restic returned an unsafe or duplicate snapshot path",
                category="execution",
            )
        listed_files[normalized_path] = size

    manifest_output = _run(
        [
            "restic",
            "dump",
            snapshot_id,
            "/tmp/sentinel-backup-staging/manifest.json",
        ],
        env=restic_env,
        operation="restic_retry_manifest",
        timeout_seconds=config.command_timeout_seconds,
    )
    try:
        manifest = json.loads(manifest_output)
    except json.JSONDecodeError as error:
        raise BackupError(
            "restic_retry_verify",
            "Existing snapshot manifest is malformed",
            category="execution",
        ) from error
    expected_files = _manifest_file_inventory(
        manifest,
        manifest_size=len(manifest_output.encode("utf-8")),
        backup_id=backup_id,
    )
    if listed_files != expected_files:
        raise BackupError(
            "restic_retry_verify",
            "Existing snapshot files do not match its manifest",
            category="execution",
        )
    return {"snapshot_id": snapshot_id, "manifest": manifest}


def backup(
    config: BackupConfig,
    *,
    backup_id: str | None = None,
    scheduled: bool = False,
) -> dict[str, object]:
    run_id = backup_id or uuid.uuid4().hex
    if not _BACKUP_ID.fullmatch(run_id):
        raise BackupError(
            "backup_run",
            "Backup run identifier is invalid",
            category="configuration",
        )
    _record_attempt_started(config, backup_id=run_id, scheduled=scheduled)
    try:
        summary = _create_backup(config, backup_id=run_id)
        _record_success(config, summary, scheduled=scheduled)
    except BackupError as error:
        try:
            _record_failure(config, error)
        except BackupError as status_error:
            LOGGER.error(
                "backup_status_persist_failed",
                extra={
                    "operation": status_error.operation,
                    "category": status_error.category,
                },
            )
        raise
    LOGGER.info(
        "backup_completed retention_executed=%s",
        summary["retention_executed"],
        extra=summary,
    )
    return summary


def _create_backup(config: BackupConfig, *, backup_id: str) -> dict[str, object]:
    preflight(config)
    restic_env = config.restic_environment()
    existing = _find_completed_run(config, backup_id, restic_env)
    if existing is None:
        created_at = datetime.now(timezone.utc).isoformat()
        try:
            if STAGING_DIRECTORY.is_symlink():
                raise BackupError(
                    "staging",
                    "Backup staging path cannot be a symlink",
                    category="configuration",
                )
            STAGING_DIRECTORY.mkdir(mode=0o700, parents=True, exist_ok=True)
            os.chmod(STAGING_DIRECTORY, 0o700)
        except OSError as error:
            raise BackupError(
                "staging",
                "Unable to prepare private backup staging",
                category="configuration",
            ) from error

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
            manifest_path.write_text(
                json.dumps(manifest, sort_keys=True),
                encoding="utf-8",
            )
            os.chmod(manifest_path, 0o600)
            backup_output = _run(
                [
                    "restic",
                    "backup",
                    "--json",
                    "--tag",
                    "sentinel",
                    "--tag",
                    backup_id,
                    "--tag",
                    f"sentinel-backup-id:{backup_id}",
                    str(STAGING_DIRECTORY),
                    str(config.artifact_directory),
                ],
                env=restic_env,
                operation="restic_backup",
                timeout_seconds=config.command_timeout_seconds,
            )
            restic_snapshot_id = _parse_snapshot_id(backup_output)
            _record_snapshot_created(
                config,
                backup_id=backup_id,
                restic_snapshot_id=restic_snapshot_id,
            )
            if _artifact_inventory(config.artifact_directory) != manifest["artifacts"]:
                raise BackupError(
                    "artifact_consistency",
                    "SBOM artifacts changed while the backup snapshot was created",
                )
        finally:
            for path in (database_dump, manifest_path):
                try:
                    path.unlink(missing_ok=True)
                except OSError:
                    LOGGER.error(
                        "backup_staging_cleanup_failed",
                        extra={"path_name": path.name},
                    )
    else:
        manifest = existing["manifest"]
        restic_snapshot_id = existing["snapshot_id"]
        created_at = manifest["created_at"]
        _record_snapshot_created(
            config,
            backup_id=backup_id,
            restic_snapshot_id=restic_snapshot_id,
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
    if config.retention_enabled:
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
    summary = {
        "backup_id": backup_id,
        "created_at": created_at,
        "artifact_count": len(manifest["artifacts"]),
        "database_size_bytes": manifest["database_dump"]["size"],
        "restic_snapshot_id": restic_snapshot_id,
        "retention_executed": config.retention_enabled,
    }
    return summary


def _manifest_path(target: Path) -> Path:
    return target / STAGING_DIRECTORY.relative_to("/") / "manifest.json"


def _verify_restored_files(target: Path, manifest: dict[str, object]) -> None:
    staged = _manifest_path(target).parent
    database_info = manifest.get("database_dump")
    if (
        not isinstance(database_info, dict)
        or database_info.get("path") != "database.dump"
    ):
        raise BackupError(
            "restore_validation",
            "Database dump metadata is missing or invalid",
        )
    database_dump = staged / "database.dump"
    try:
        target_resolved = target.resolve(strict=True)
        staged_resolved = staged.resolve(strict=True)
        database_dump_resolved = database_dump.resolve(strict=True)
    except OSError as error:
        raise BackupError(
            "restore_validation",
            "Restored database dump failed integrity check",
        ) from error
    if (
        not staged_resolved.is_relative_to(target_resolved)
        or not database_dump_resolved.is_relative_to(staged_resolved)
        or database_dump.is_symlink()
        or not database_dump.is_file()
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
        manifest_path = _manifest_path(target)
        if not manifest_path.resolve(strict=True).is_relative_to(
            target.resolve(strict=True)
        ):
            raise BackupError(
                "restore_validation",
                "Backup manifest is outside the restore target",
            )
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except BackupError:
        raise
    except (OSError, json.JSONDecodeError) as error:
        raise BackupError("restore_validation", "Backup manifest is unavailable or malformed") from error
    _verify_restored_files(target, manifest)
    result = {
        "backup_id": manifest["backup_id"],
        "restic_snapshot_id": snapshot,
        "created_at": manifest["created_at"],
        "artifact_count": len(manifest["artifacts"]),
        "database_dump": str(_manifest_path(target).parent / "database.dump"),
    }
    LOGGER.info("restore_completed", extra={"backup_id": result["backup_id"]})
    return result


def run_scheduled_backup(config: BackupConfig) -> dict[str, object]:
    status_data = _read_status(config)
    persisted_run_id = status_data.get("scheduled_run_id")
    if persisted_run_id is not None and (
        not isinstance(persisted_run_id, str)
        or not _BACKUP_ID.fullmatch(persisted_run_id)
    ):
        raise BackupError(
            "status",
            "Persisted scheduled backup run identifier is malformed",
            category="configuration",
        )
    backup_id = persisted_run_id or uuid.uuid4().hex
    for attempt in range(1, config.retry_attempts + 1):
        try:
            return backup(config, backup_id=backup_id, scheduled=True)
        except BackupError as error:
            LOGGER.error(
                "scheduled_backup_attempt_failed",
                extra={
                    "operation": error.operation,
                    "category": error.category,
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
                extra={
                    "operation": error.operation,
                    "category": error.category,
                    "reason": str(error),
                },
            )
        time.sleep(config.interval_seconds)


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(
        level=os.environ.get("BACKUP_LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    arguments = argv if argv is not None else sys.argv[1:]
    try:
        config = BackupConfig.from_env(validate=False)
        if arguments == ["backup"]:
            print(json.dumps(backup(config), sort_keys=True))
        elif arguments == ["schedule"]:
            run_forever(config)
        elif arguments == ["preflight"]:
            checks = preflight(config)
            print(json.dumps({"status": "ok", "checks": checks}, sort_keys=True))
        elif arguments == ["status"]:
            print(json.dumps(backup_status(config), sort_keys=True))
        elif arguments == ["health"]:
            result = backup_status(config)
            print(json.dumps(result, sort_keys=True))
            if not result["healthy"]:
                return 1
        elif len(arguments) == 3 and arguments[0] == "restore":
            restore(config, snapshot=arguments[1], target=Path(arguments[2]))
        elif arguments == ["verify"]:
            config.validate()
            _run(
                ["restic", "check", "--read-data"],
                env=config.restic_environment(),
                operation="restic_integrity_check",
                timeout_seconds=config.command_timeout_seconds,
            )
            LOGGER.info("backup_integrity_verified")
        elif arguments == ["init"]:
            config.validate()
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
            extra={
                "operation": error.operation,
                "category": error.category,
                "reason": str(error),
            },
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
