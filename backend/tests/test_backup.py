import hashlib
import json
import shutil
from pathlib import Path

import pytest

from app.backup import cli
from app.backup.cli import BackupConfig, BackupError


def _config(tmp_path: Path, *, allow_local: bool = True) -> BackupConfig:
    restic_password = tmp_path / "restic-password"
    pgpass = tmp_path / "pgpass"
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir()
    restic_password.write_text("test-restic-password", encoding="utf-8")
    pgpass.write_text("postgres:5432:sentinel:sentinel_backup:test-db-password", encoding="utf-8")
    return BackupConfig(
        repository=str(tmp_path / "restic-repository"),
        restic_password_file=restic_password,
        database_url="postgresql://sentinel_backup@localhost:5432/sentinel",
        pgpass_file=pgpass,
        artifact_directory=artifacts,
        integrity_check_percent=100,
        allow_local_repository=allow_local,
    )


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
        return ""

    monkeypatch.setattr(cli, "_run", run)
    result = cli.backup(config)

    assert result["artifact_count"] == 1
    assert [operation for operation, _ in operations] == [
        "pg_dump",
        "restic_backup",
        "restic_integrity_check",
        "restic_retention",
    ]
    assert "--read-data" in operations[2][1]
    assert operations[3][1][operations[3][1].index("--tag") + 1] == "sentinel"
    assert not (tmp_path / "private-staging" / "database.dump").exists()


def test_backup_failure_is_reported_and_staging_is_removed(tmp_path: Path, monkeypatch) -> None:
    config = _config(tmp_path)
    monkeypatch.setattr(cli, "STAGING_DIRECTORY", tmp_path / "private-staging")

    def run(command, *, env, operation, timeout_seconds):
        del env, timeout_seconds
        if operation == "pg_dump":
            Path(command[command.index("--file") + 1]).write_bytes(b"dump")
        if operation == "restic_integrity_check":
            raise BackupError(operation, "test failure")
        return ""

    monkeypatch.setattr(cli, "_run", run)
    with pytest.raises(BackupError, match="test failure"):
        cli.backup(config)
    assert not (tmp_path / "private-staging" / "database.dump").exists()


def test_backup_rejects_artifact_changes_during_snapshot(tmp_path: Path, monkeypatch) -> None:
    config = _config(tmp_path)
    artifact = config.artifact_directory / "test.cdx.json"
    artifact.write_text('{"before":true}', encoding="utf-8")
    monkeypatch.setattr(cli, "STAGING_DIRECTORY", tmp_path / "private-staging")
    operations: list[str] = []

    def run(command, *, env, operation, timeout_seconds):
        del env, timeout_seconds
        operations.append(operation)
        if operation == "pg_dump":
            Path(command[command.index("--file") + 1]).write_bytes(b"dump")
        elif operation == "restic_backup":
            artifact.write_text('{"after":true}', encoding="utf-8")
        return ""

    monkeypatch.setattr(cli, "_run", run)
    with pytest.raises(BackupError, match="changed while the backup snapshot"):
        cli.backup(config)
    assert operations == ["pg_dump", "restic_backup"]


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
        raise cli.subprocess.TimeoutExpired("restic", 1, stderr="sensitive output")

    monkeypatch.setattr(cli.subprocess, "run", timed_out)
    with pytest.raises(BackupError, match="timed out") as error:
        cli._run(
            ["restic", "backup"],
            env={},
            operation="restic_backup",
            timeout_seconds=1,
        )
    assert "sensitive output" not in str(error.value)
