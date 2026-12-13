import hashlib
import json
import shutil
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path

import pytest

from app.backup import cli
from app.backup.cli import BackupConfig, BackupError

TEST_REPOSITORY = (
    "s3:https://s3.us-east-005.backblazeb2.com/"
    "my-sentinel-backup-test/sentinel-test-restic"
)


def _config(tmp_path: Path, *, allow_local: bool = True) -> BackupConfig:
    restic_password = tmp_path / "restic-password"
    pgpass = tmp_path / "pgpass"
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir()
    restic_password.write_text("test-restic-password", encoding="utf-8")
    pgpass.write_text("postgres:5432:sentinel:sentinel_backup:test-db-password", encoding="utf-8")
    restic_password.chmod(0o600)
    pgpass.chmod(0o600)
    return BackupConfig(
        repository=str(tmp_path / "restic-repository"),
        restic_password_file=restic_password,
        database_url="postgresql://sentinel_backup@localhost:5432/sentinel",
        pgpass_file=pgpass,
        artifact_directory=artifacts,
        integrity_check_percent=100,
        allow_local_repository=allow_local,
        status_file=tmp_path / "backup-state" / "status.json",
    )


def test_restic_environment_prepares_and_forwards_cache_directory(
    tmp_path: Path,
    monkeypatch,
) -> None:
    config = _config(tmp_path)
    cache_directory = tmp_path / "restic-cache"
    credentials_file = tmp_path / "aws-credentials"
    monkeypatch.setenv("HOME", "/tmp")
    monkeypatch.setenv("RESTIC_CACHE_DIR", str(cache_directory))
    monkeypatch.setenv(
        "HTTPS_PROXY",
        "http://backup-egress-proxy:3128",
    )
    monkeypatch.setenv(
        "BACKUP_EGRESS_ALLOWED_HOST",
        "s3.us-east-005.backblazeb2.com",
    )
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(credentials_file))
    captured_environment: dict[str, str] = {}

    def run(command, **kwargs):
        captured_environment.update(kwargs["env"])
        return cli.subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(cli.subprocess, "run", run)
    cli._run(
        ["restic", "snapshots", "--json"],
        env=config.restic_environment(),
        operation="restic_preflight",
        timeout_seconds=30,
    )

    assert captured_environment["HOME"] == "/tmp"
    assert captured_environment["RESTIC_CACHE_DIR"] == str(cache_directory)
    assert captured_environment["HTTPS_PROXY"] == (
        "http://backup-egress-proxy:3128"
    )
    assert captured_environment["RESTIC_REPOSITORY"] == config.repository
    assert captured_environment["RESTIC_PASSWORD_FILE"] == str(
        config.restic_password_file
    )
    assert captured_environment["AWS_SHARED_CREDENTIALS_FILE"] == str(
        credentials_file
    )
    assert cache_directory.is_dir()
    probe = cache_directory / "write-test"
    probe.write_text("writable", encoding="utf-8")
    probe.unlink()


def test_restic_environment_rejects_empty_configured_cache_directory(
    tmp_path: Path,
    monkeypatch,
) -> None:
    config = _config(tmp_path)
    monkeypatch.setenv("RESTIC_CACHE_DIR", " ")

    with pytest.raises(BackupError, match="RESTIC_CACHE_DIR must not be empty"):
        config.restic_environment()


def test_backup_creates_one_snapshot_with_manifest_and_retention(tmp_path: Path, monkeypatch) -> None:
    config = _config(tmp_path)
    (config.artifact_directory / "test.cdx.json").write_text('{"sbom":true}', encoding="utf-8")
    monkeypatch.setattr(cli, "STAGING_DIRECTORY", tmp_path / "private-staging")
    operations: list[tuple[str, list[str]]] = []

    def run(command, *, env, operation, timeout_seconds):
        del env, timeout_seconds
        operations.append((operation, command))
        if operation == "pg_dump":
            Path(command[command.index("--file") + 1]).write_bytes(b"postgres dump")
        if operation == "restic_preflight":
            return "[]"
        if operation == "postgres_preflight":
            return "1\n"
        if operation == "restic_backup":
            return json.dumps(
                {"message_type": "summary", "snapshot_id": "a" * 64}
            )
        return ""

    monkeypatch.setattr(cli, "_run", run)
    monkeypatch.setattr(cli.shutil, "which", lambda *_args, **_kwargs: "/usr/bin/restic")
    result = cli.backup(config)

    assert result["artifact_count"] == 1
    assert result["restic_snapshot_id"] == "a" * 64
    assert result["retention_executed"] is True
    assert [operation for operation, _ in operations] == [
        "restic_preflight",
        "postgres_preflight",
        "pg_dump",
        "restic_backup",
        "restic_integrity_check",
        "restic_retention",
    ]
    assert "--read-data" in operations[4][1]
    backup_command = operations[3][1]
    assert backup_command[backup_command.index("--tag") + 1] == "sentinel"
    assert any(value.startswith("sentinel-backup-id:") for value in backup_command)
    assert not (tmp_path / "private-staging" / "database.dump").exists()
    status_data = json.loads(config.status_file.read_text(encoding="utf-8"))
    assert status_data["last_attempt_state"] == "succeeded"
    assert status_data["last_restic_snapshot_id"] == "a" * 64
    assert status_data["last_backup_id"] == result["backup_id"]
    assert status_data["last_retention_executed"] is True
    assert status_data["last_attempt_retention_executed"] is True


def test_backup_can_skip_retention_without_invoking_forget_or_prune(
    tmp_path: Path,
    monkeypatch,
) -> None:
    config = replace(_config(tmp_path), retention_enabled=False)
    monkeypatch.setattr(cli, "STAGING_DIRECTORY", tmp_path / "private-staging")
    commands: list[list[str]] = []

    def run(command, *, env, operation, timeout_seconds):
        del env, timeout_seconds
        commands.append(command)
        if operation == "pg_dump":
            Path(command[command.index("--file") + 1]).write_bytes(b"postgres dump")
        if operation == "restic_preflight":
            return "[]"
        if operation == "postgres_preflight":
            return "1\n"
        if operation == "restic_backup":
            return json.dumps(
                {"message_type": "summary", "snapshot_id": "f" * 64}
            )
        return ""

    monkeypatch.setattr(cli, "_run", run)
    monkeypatch.setattr(cli.shutil, "which", lambda *_args, **_kwargs: "/usr/bin/restic")
    result = cli.backup(config)

    assert result["retention_executed"] is False
    assert all(
        command[0:2] != ["restic", "forget"]
        and "prune" not in command
        for command in commands
    )
    status_data = json.loads(config.status_file.read_text(encoding="utf-8"))
    assert status_data["last_retention_executed"] is False
    assert status_data["last_attempt_retention_executed"] is False


def test_retention_configuration_defaults_to_enabled_and_rejects_invalid_values(
    tmp_path: Path,
    monkeypatch,
) -> None:
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir()
    required_settings = {
        "RESTIC_REPOSITORY": "s3:https://example.invalid/bucket/test",
        "RESTIC_PASSWORD_FILE": str(tmp_path / "restic-password"),
        "BACKUP_DATABASE_URL": "postgresql://sentinel_backup@localhost:5432/sentinel",
        "PGPASSFILE": str(tmp_path / "pgpass"),
        "BACKUP_ARTIFACT_DIR": str(artifacts),
    }
    for name, value in required_settings.items():
        monkeypatch.setenv(name, value)
    monkeypatch.delenv("BACKUP_RETENTION_ENABLED", raising=False)

    assert BackupConfig.from_env(validate=False).retention_enabled is True

    monkeypatch.setenv("BACKUP_RETENTION_ENABLED", "sometimes")
    with pytest.raises(BackupError, match="must be 'true' or 'false'"):
        BackupConfig.from_env(validate=False)


def test_backup_cli_reports_retention_execution(tmp_path: Path, monkeypatch, capsys) -> None:
    config = _config(tmp_path)
    monkeypatch.setattr(
        BackupConfig,
        "from_env",
        lambda *, validate: config,
    )
    expected_report = {
        "backup_id": "test-backup",
        "retention_executed": False,
    }
    monkeypatch.setattr(cli, "backup", lambda _config: expected_report)

    assert cli.main(["backup"]) == 0
    assert json.loads(capsys.readouterr().out) == expected_report


def test_isolated_test_mode_rejects_database_urls_outside_fixture_database(
    tmp_path: Path,
    monkeypatch,
) -> None:
    config = replace(
        _config(tmp_path),
        repository=TEST_REPOSITORY,
        allow_local_repository=False,
        isolated_test_mode=True,
        database_url="postgresql://sentinel_backup_test@production-db:5432/sentinel_backup_test",
    )
    monkeypatch.setenv("BACKUP_EGRESS_ALLOWED_HOST", "s3.us-east-005.backblazeb2.com")
    monkeypatch.setenv("HTTPS_PROXY", "http://backup-egress-proxy:3128")
    monkeypatch.setenv("BACKUP_ISOLATED_TEST_REPOSITORY", TEST_REPOSITORY)

    with pytest.raises(BackupError, match="disposable postgres-test database"):
        config.validate()


def test_isolated_test_mode_requires_exact_repository_allowlist(
    tmp_path: Path,
    monkeypatch,
) -> None:
    config = replace(
        _config(tmp_path),
        repository=TEST_REPOSITORY,
        allow_local_repository=False,
        isolated_test_mode=True,
        database_url=(
            "postgresql://sentinel_backup_test@postgres-test:5432/"
            "sentinel_backup_test"
        ),
    )
    monkeypatch.setenv("BACKUP_EGRESS_ALLOWED_HOST", "s3.us-east-005.backblazeb2.com")
    monkeypatch.setenv("HTTPS_PROXY", "http://backup-egress-proxy:3128")
    monkeypatch.setenv(
        "BACKUP_ISOLATED_TEST_REPOSITORY",
        "s3:https://s3.us-east-005.backblazeb2.com/"
        "another-bucket/sentinel-test-restic",
    )

    with pytest.raises(BackupError, match="does not match the isolated test"):
        config.validate()

    monkeypatch.setenv(
        "BACKUP_ISOLATED_TEST_REPOSITORY",
        config.repository,
    )
    config.validate()


def test_egress_allowlist_requires_the_dedicated_proxy(
    tmp_path: Path,
    monkeypatch,
) -> None:
    config = replace(
        _config(tmp_path),
        repository=TEST_REPOSITORY,
        allow_local_repository=False,
    )
    monkeypatch.setenv("BACKUP_EGRESS_ALLOWED_HOST", "s3.us-east-005.backblazeb2.com")
    monkeypatch.delenv("HTTPS_PROXY", raising=False)

    with pytest.raises(BackupError, match="dedicated backup egress proxy"):
        config.validate()


def test_backup_failure_is_reported_and_staging_is_removed(tmp_path: Path, monkeypatch) -> None:
    config = _config(tmp_path)
    monkeypatch.setattr(cli, "STAGING_DIRECTORY", tmp_path / "private-staging")

    def run(command, *, env, operation, timeout_seconds):
        del env, timeout_seconds
        if operation == "pg_dump":
            Path(command[command.index("--file") + 1]).write_bytes(b"dump")
        if operation == "restic_integrity_check":
            raise BackupError(operation, "test failure")
        if operation == "restic_preflight":
            return "[]"
        if operation == "postgres_preflight":
            return "1\n"
        if operation == "restic_backup":
            return json.dumps(
                {"message_type": "summary", "snapshot_id": "b" * 64}
            )
        return ""

    monkeypatch.setattr(cli, "_run", run)
    monkeypatch.setattr(cli.shutil, "which", lambda *_args, **_kwargs: "/usr/bin/restic")
    with pytest.raises(BackupError, match="test failure"):
        cli.backup(config)
    assert not (tmp_path / "private-staging" / "database.dump").exists()
    status_data = json.loads(config.status_file.read_text(encoding="utf-8"))
    assert status_data["last_attempt_state"] == "failed"
    assert status_data["last_success_at"] is None
    assert status_data["last_restic_snapshot_id"] is None
    assert status_data["last_attempt_restic_snapshot_id"] == "b" * 64
    assert status_data["consecutive_failures"] == 1


def test_backup_rejects_artifact_changes_during_snapshot(tmp_path: Path, monkeypatch) -> None:
    config = _config(tmp_path)
    artifact = config.artifact_directory / "test.cdx.json"
    artifact.write_text('{"before":true}', encoding="utf-8")
    monkeypatch.setattr(cli, "STAGING_DIRECTORY", tmp_path / "private-staging")
    operations: list[str] = []

    def run(command, *, env, operation, timeout_seconds):
        del env, timeout_seconds
        operations.append(operation)
        if operation == "restic_preflight":
            return "[]"
        if operation == "postgres_preflight":
            return "1\n"
        if operation == "pg_dump":
            Path(command[command.index("--file") + 1]).write_bytes(b"dump")
        elif operation == "restic_backup":
            artifact.write_text('{"after":true}', encoding="utf-8")
            return json.dumps(
                {"message_type": "summary", "snapshot_id": "c" * 64}
            )
        return ""

    monkeypatch.setattr(cli, "_run", run)
    monkeypatch.setattr(cli.shutil, "which", lambda *_args, **_kwargs: "/usr/bin/restic")
    with pytest.raises(BackupError, match="changed while the backup snapshot"):
        cli.backup(config)
    assert operations == [
        "restic_preflight",
        "postgres_preflight",
        "pg_dump",
        "restic_backup",
    ]


def test_production_configuration_rejects_local_repository_and_inline_database_secret(
    tmp_path: Path,
) -> None:
    config = _config(tmp_path, allow_local=False)
    with pytest.raises(BackupError, match="remote backend"):
        config.validate()

    invalid = BackupConfig(
        repository="s3:https://s3.example.test/bucket",
        restic_password_file=config.restic_password_file,
        database_url="postgresql://backup:password@db/sentinel",
        pgpass_file=config.pgpass_file,
        artifact_directory=config.artifact_directory,
    )
    with pytest.raises(BackupError, match="without an embedded password"):
        invalid.validate()


def test_restore_checks_dump_and_artifact_hashes_before_reporting_success(
    tmp_path: Path,
    monkeypatch,
) -> None:
    config = _config(tmp_path)
    payload = tmp_path / "payload"
    target = tmp_path / "restore"
    staging = payload / "tmp" / "sentinel-backup-staging"
    artifact_root = payload / "var" / "lib" / "sentinel" / "artifacts"
    artifact_root.mkdir(parents=True)
    staging.mkdir(parents=True)
    database_dump = staging / "database.dump"
    database_dump.write_bytes(b"restored database")
    artifact = artifact_root / "component.cdx.json"
    artifact.write_bytes(b"restored sbom")
    manifest = {
        "backup_id": "test-backup",
        "created_at": "2026-12-06T00:00:00+00:00",
        "database_dump": {
            "path": "database.dump",
            "size": database_dump.stat().st_size,
            "sha256": hashlib.sha256(database_dump.read_bytes()).hexdigest(),
        },
        "artifacts": [
            {
                "path": "component.cdx.json",
                "size": artifact.stat().st_size,
                "sha256": hashlib.sha256(artifact.read_bytes()).hexdigest(),
            }
        ],
    }
    (staging / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    calls = []

    def run(command, *, env, operation, timeout_seconds):
        del command, env, timeout_seconds
        calls.append(operation)
        if operation == "restic_restore":
            shutil.copytree(payload, target, dirs_exist_ok=True)
        return ""

    monkeypatch.setattr(cli, "_run", run)
    result = cli.restore(config, snapshot="snapshot-1", target=target)

    assert result["backup_id"] == "test-backup"
    assert result["restic_snapshot_id"] == "snapshot-1"
    assert result["database_dump"] == str(
        target / "tmp" / "sentinel-backup-staging" / "database.dump"
    )
    assert calls == ["restic_integrity_check", "restic_restore"]


def test_restore_rejects_tampered_artifacts(tmp_path: Path, monkeypatch) -> None:
    config = _config(tmp_path)
    payload = tmp_path / "payload"
    target = tmp_path / "restore"
    staging = payload / "tmp" / "sentinel-backup-staging"
    artifact_root = payload / "var" / "lib" / "sentinel" / "artifacts"
    artifact_root.mkdir(parents=True)
    staging.mkdir(parents=True)
    dump = staging / "database.dump"
    dump.write_bytes(b"dump")
    artifact = artifact_root / "component.cdx.json"
    artifact.write_bytes(b"tampered")
    (staging / "manifest.json").write_text(
        json.dumps(
            {
                "backup_id": "test-backup",
                "created_at": "2026-12-06T00:00:00+00:00",
                "database_dump": {
                    "path": "database.dump",
                    "size": dump.stat().st_size,
                    "sha256": hashlib.sha256(dump.read_bytes()).hexdigest(),
                },
                "artifacts": [
                    {"path": "component.cdx.json", "size": 6, "sha256": "a" * 64}
                ],
            }
        ),
        encoding="utf-8",
    )

    def run(command, *, env, operation, timeout_seconds):
        del command, env, timeout_seconds
        if operation == "restic_restore":
            shutil.copytree(payload, target, dirs_exist_ok=True)
        return ""

    monkeypatch.setattr(cli, "_run", run)
    with pytest.raises(BackupError, match="SBOM artifacts failed integrity"):
        cli.restore(config, snapshot="snapshot-1", target=target)


def test_restore_rejects_database_dump_path_traversal(tmp_path: Path) -> None:
    target = tmp_path / "restore"
    staged = target / "tmp" / "sentinel-backup-staging"
    staged.mkdir(parents=True)
    outside_dump = target / "outside.dump"
    outside_dump.write_bytes(b"dump")
    manifest = {
        "database_dump": {
            "path": "../../outside.dump",
            "size": outside_dump.stat().st_size,
            "sha256": hashlib.sha256(outside_dump.read_bytes()).hexdigest(),
        },
        "artifacts": [],
    }

    with pytest.raises(BackupError, match="Database dump metadata.*invalid"):
        cli._verify_restored_files(target, manifest)


def test_restore_rejects_database_dump_symlink_outside_staging(
    tmp_path: Path,
) -> None:
    target = tmp_path / "restore"
    staged = target / "tmp" / "sentinel-backup-staging"
    staged.mkdir(parents=True)
    outside_dump = tmp_path / "outside.dump"
    outside_dump.write_bytes(b"dump")
    try:
        (staged / "database.dump").symlink_to(outside_dump)
    except (OSError, NotImplementedError):
        pytest.skip("Symlink creation is unavailable")
    manifest = {
        "database_dump": {
            "path": "database.dump",
            "size": outside_dump.stat().st_size,
            "sha256": hashlib.sha256(outside_dump.read_bytes()).hexdigest(),
        },
        "artifacts": [],
    }

    with pytest.raises(BackupError, match="database dump failed integrity"):
        cli._verify_restored_files(target, manifest)


def test_scheduled_backup_retries_with_bounded_backoff(tmp_path: Path, monkeypatch) -> None:
    config = _config(tmp_path)
    attempts = 0
    delays: list[int] = []

    def backup(_config):
        nonlocal attempts
        attempts += 1
        if attempts < 3:
            raise BackupError("restic_backup", "temporary failure")
        return {"backup_id": "recovered"}

    monkeypatch.setattr(cli, "backup", backup)
    monkeypatch.setattr(cli.time, "sleep", delays.append)

    assert cli.run_scheduled_backup(config) == {"backup_id": "recovered"}
    assert attempts == 3
    assert delays == [60, 120]


def test_backup_command_timeout_is_reported_without_cli_output(
    monkeypatch,
) -> None:
    def timed_out(*_args, **_kwargs):
        raise cli.subprocess.TimeoutExpired(
            "restic",
            1,
            stderr="Authorization: Bearer private-token",
        )

    monkeypatch.setattr(cli.subprocess, "run", timed_out)
    with pytest.raises(BackupError, match="timed out") as error:
        cli._run(
            ["restic", "backup"],
            env={},
            operation="restic_backup",
            timeout_seconds=1,
        )
    assert error.value.category == "timeout"
    assert "Authorization: [REDACTED]" in str(error.value)
    assert "private-token" not in str(error.value)


def test_secret_files_must_be_owned_by_current_uid_and_private(tmp_path: Path) -> None:
    secret = tmp_path / "secret"
    secret.write_text("representative", encoding="utf-8")
    secret.chmod(0o600)

    cli._validate_secret_file("RESTIC_PASSWORD_FILE", secret)

    if cli.os.name == "posix":
        secret.chmod(0o640)
        with pytest.raises(BackupError, match="no group or world permissions") as error:
            cli._validate_secret_file("RESTIC_PASSWORD_FILE", secret)
        assert error.value.category == "configuration"


def test_secret_inaccessible_to_current_user_is_reported_by_name(
    tmp_path: Path,
    monkeypatch,
) -> None:
    secret = tmp_path / "pgpass"
    secret.write_text("representative", encoding="utf-8")
    secret.chmod(0o600)
    original_open = Path.open

    def deny_secret(self, *args, **kwargs):
        if self == secret:
            raise PermissionError("must not expose this detail")
        return original_open(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", deny_secret)
    with pytest.raises(BackupError, match="PGPASSFILE is unreadable") as error:
        cli._validate_secret_file("PGPASSFILE", secret)
    assert "must not expose this detail" not in str(error.value)


def test_preflight_reports_missing_restic_without_running_commands(
    tmp_path: Path,
    monkeypatch,
) -> None:
    config = _config(tmp_path)
    calls = []
    monkeypatch.setattr(cli.shutil, "which", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(cli, "_run", lambda *args, **kwargs: calls.append(args))

    with pytest.raises(BackupError, match="Restic executable is unavailable") as error:
        cli.preflight(config)

    assert error.value.category == "configuration"
    assert calls == []


@pytest.mark.parametrize(
    ("stderr", "expected_category"),
    [
        ("InvalidAccessKeyId: invalid access key", "authentication"),
        ("AccessDenied: request rejected", "authorization"),
        ("repository does not exist", "repository"),
        ("dial tcp: connection refused", "connectivity"),
        ("unexpected Restic failure", "execution"),
    ],
)
def test_restic_failures_are_classified_with_safe_diagnostics(
    monkeypatch,
    caplog,
    stderr: str,
    expected_category: str,
) -> None:
    monkeypatch.setattr(
        cli.subprocess,
        "run",
        lambda command, **_kwargs: cli.subprocess.CompletedProcess(
            command,
            1,
            "",
            stderr,
        ),
    )
    caplog.set_level("ERROR", logger="sentinel.backup")
    with pytest.raises(BackupError) as error:
        cli._run(
            ["restic", "init"],
            env={},
            operation="restic_init",
            timeout_seconds=10,
        )

    assert error.value.category == expected_category
    assert stderr in str(error.value)
    assert any("exit_code=1" in record.message for record in caplog.records)


def test_restic_diagnostics_redact_credentials_and_signed_query_values(
    monkeypatch,
    caplog,
) -> None:
    stderr = (
        "AccessDenied: request rejected\n"
        "Authorization: Bearer private-token\n"
        "GET /?X-Amz-Signature=private-signature"
        "&X-Amz-Credential=private-credential"
    )
    monkeypatch.setattr(
        cli.subprocess,
        "run",
        lambda command, **_kwargs: cli.subprocess.CompletedProcess(
            command,
            1,
            "",
            stderr,
        ),
    )
    caplog.set_level("ERROR", logger="sentinel.backup")

    with pytest.raises(BackupError) as error:
        cli._run(
            ["restic", "init"],
            env={},
            operation="restic_init",
            timeout_seconds=10,
        )

    output = " ".join(
        [str(error.value), *(record.getMessage() for record in caplog.records)]
    )
    assert error.value.category == "authorization"
    assert "AccessDenied" in output
    for secret in (
        "private-token",
        "private-signature",
        "private-credential",
    ):
        assert secret not in output


def test_backup_status_detects_failure_streak_and_missed_schedule(tmp_path: Path) -> None:
    config = _config(tmp_path)
    failed = {
        "schema_version": 1,
        "last_attempt_state": "failed",
        "last_attempt_started_at": "2026-12-01T00:00:00+00:00",
        "last_attempt_finished_at": "2026-12-01T00:01:00+00:00",
        "last_success_at": "2026-12-01T00:00:00+00:00",
        "last_backup_id": "internal-id",
        "last_restic_snapshot_id": "d" * 64,
        "consecutive_failures": 2,
        "last_failure": {
            "operation": "restic_preflight",
            "category": "connectivity",
            "reason": "Backup operation failed: restic_preflight",
        },
    }
    config.status_file.parent.mkdir(parents=True)
    config.status_file.write_text(json.dumps(failed), encoding="utf-8")
    now = datetime(2026, 12, 3, tzinfo=timezone.utc)

    result = cli.backup_status(config, now=now)

    assert result["healthy"] is False
    assert result["missed_schedule"] is True
    assert result["consecutive_failures"] == 2
    assert result["last_restic_snapshot_id"] == "d" * 64


def test_invalid_backup_configuration_is_persisted_as_failure(tmp_path: Path) -> None:
    config = replace(
        _config(tmp_path),
        repository="local-repository",
        allow_local_repository=False,
    )

    with pytest.raises(BackupError) as error:
        cli.backup(config)

    status_data = json.loads(config.status_file.read_text(encoding="utf-8"))
    assert error.value.category == "configuration"
    assert status_data["last_attempt_state"] == "failed"
    assert status_data["consecutive_failures"] == 1
    assert status_data["last_failure"]["operation"] == "configuration"


def test_snapshot_id_parser_requires_restic_summary() -> None:
    parsed = cli._parse_snapshot_id(
        "\n".join(
            [
                json.dumps({"message_type": "status", "percent_done": 1}),
                json.dumps({"message_type": "summary", "snapshot_id": "e" * 64}),
            ]
        )
    )
    assert parsed == "e" * 64
    with pytest.raises(BackupError, match="without reporting a valid snapshot ID"):
        cli._parse_snapshot_id(json.dumps({"message_type": "summary"}))


def test_preflight_checks_repository_and_authenticated_database(
    tmp_path: Path,
    monkeypatch,
) -> None:
    config = _config(tmp_path)
    operations: list[str] = []
    monkeypatch.setattr(cli.shutil, "which", lambda *_args, **_kwargs: "/usr/bin/restic")

    def run(command, *, env, operation, timeout_seconds):
        del command, env, timeout_seconds
        operations.append(operation)
        return "[]" if operation == "restic_preflight" else "1\n"

    monkeypatch.setattr(cli, "_run", run)

    checks = cli.preflight(config)

    assert checks["repository"] == "ok"
    assert checks["postgres"] == "ok"
    assert operations == ["restic_preflight", "postgres_preflight"]
    assert (tmp_path / "backup-state").is_dir()


def test_scheduler_persists_failed_attempt_and_emits_actionable_log(
    tmp_path: Path,
    monkeypatch,
    caplog,
) -> None:
    config = replace(_config(tmp_path), retry_attempts=1)
    monkeypatch.setattr(cli.shutil, "which", lambda *_args, **_kwargs: "/usr/bin/restic")
    monkeypatch.setattr(
        cli.subprocess,
        "run",
        lambda command, **_kwargs: cli.subprocess.CompletedProcess(
            command,
            1,
            "",
            "AccessDenied",
        ),
    )
    caplog.set_level("ERROR", logger="sentinel.backup")

    with pytest.raises(BackupError) as error:
        cli.run_scheduled_backup(config)

    status_data = json.loads(config.status_file.read_text(encoding="utf-8"))
    assert error.value.category == "authorization"
    assert status_data["last_attempt_state"] == "failed"
    assert status_data["consecutive_failures"] == 1
    assert status_data["last_failure"]["category"] == "authorization"
    failure_logs = [
        record
        for record in caplog.records
        if record.message == "scheduled_backup_attempt_failed"
    ]
    assert len(failure_logs) == 1
    assert failure_logs[0].category == "authorization"
    assert "AccessDenied" not in failure_logs[0].getMessage()
