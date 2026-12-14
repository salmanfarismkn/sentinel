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
        repository=f"local:{tmp_path / 'restic-repository'}",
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
        if operation in {"restic_preflight", "restic_retry_snapshots"}:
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
        "restic_retry_snapshots",
        "pg_dump",
        "restic_backup",
        "restic_integrity_check",
        "restic_retention",
    ]
    assert "--read-data" in operations[5][1]
    backup_command = operations[4][1]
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
        if operation in {"restic_preflight", "restic_retry_snapshots"}:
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


def test_scheduled_retry_reuses_and_verifies_uploaded_snapshot(
    tmp_path: Path,
    monkeypatch,
) -> None:
    config = replace(
        _config(tmp_path),
        retention_enabled=False,
        retry_attempts=2,
    )
    artifact = config.artifact_directory / "test.cdx.json"
    artifact.write_text('{"sbom":true}', encoding="utf-8")
    monkeypatch.setattr(cli, "STAGING_DIRECTORY", tmp_path / "private-staging")
    monkeypatch.setattr(
        cli.shutil,
        "which",
        lambda *_args, **_kwargs: "/usr/bin/restic",
    )
    backup_ids: list[str] = []
    snapshot_queries = 0
    integrity_checks = 0
    saved_manifest = ""
    saved_snapshot_id = "a" * 64
    operations: list[str] = []

    def run(command, *, env, operation, timeout_seconds):
        nonlocal snapshot_queries, integrity_checks, saved_manifest
        del env, timeout_seconds
        operations.append(operation)
        if operation in {"restic_preflight"}:
            return "[]"
        if operation == "postgres_preflight":
            return "1\n"
        if operation == "restic_retry_snapshots":
            snapshot_queries += 1
            if snapshot_queries == 1:
                return "[]"
            return json.dumps(
                [
                    {
                        "id": saved_snapshot_id,
                        "tags": [
                            "sentinel",
                            backup_ids[0],
                            f"sentinel-backup-id:{backup_ids[0]}",
                        ],
                    }
                ]
            )
        if operation == "pg_dump":
            Path(command[command.index("--file") + 1]).write_bytes(b"dump")
        elif operation == "restic_backup":
            backup_ids.extend(
                command[index + 1]
                for index, value in enumerate(command[:-1])
                if value == "--tag" and len(command[index + 1]) == 32
            )
            saved_manifest = (
                cli.STAGING_DIRECTORY / "manifest.json"
            ).read_text(encoding="utf-8")
            return json.dumps(
                {"message_type": "summary", "snapshot_id": saved_snapshot_id}
            )
        elif operation == "restic_integrity_check":
            integrity_checks += 1
            if integrity_checks == 1:
                raise BackupError(operation, "temporary integrity failure")
        elif operation == "restic_retry_list":
            manifest = json.loads(saved_manifest)
            records = [
                {
                    "type": "file",
                    "path": "tmp/sentinel-backup-staging/database.dump",
                    "size": manifest["database_dump"]["size"],
                },
                {
                    "type": "file",
                    "path": "tmp/sentinel-backup-staging/manifest.json",
                    "size": len(saved_manifest.encode("utf-8")),
                },
                {
                    "type": "file",
                    "path": "var/lib/sentinel/artifacts/test.cdx.json",
                    "size": artifact.stat().st_size,
                },
            ]
            return "\n".join(json.dumps(record) for record in records)
        elif operation == "restic_retry_manifest":
            return saved_manifest
        return ""

    monkeypatch.setattr(cli, "_run", run)
    monkeypatch.setattr(cli.time, "sleep", lambda _seconds: None)

    result = cli.run_scheduled_backup(config)

    assert result["restic_snapshot_id"] == saved_snapshot_id
    assert len(backup_ids) == 1
    assert snapshot_queries == 2
    assert integrity_checks == 2
    assert operations.count("restic_backup") == 1
    assert operations.count("pg_dump") == 1
    status_data = json.loads(config.status_file.read_text(encoding="utf-8"))
    assert status_data["last_attempt_state"] == "succeeded"
    assert status_data["scheduled_run_id"] is None


def test_scheduled_retry_rejects_snapshot_without_all_run_tags(
    tmp_path: Path,
    monkeypatch,
) -> None:
    config = _config(tmp_path)
    backup_id = "b" * 32
    snapshot_id = "c" * 64
    operations: list[str] = []

    def run(command, *, env, operation, timeout_seconds):
        del command, env, timeout_seconds
        operations.append(operation)
        if operation == "restic_retry_snapshots":
            return json.dumps(
                [
                    {
                        "id": snapshot_id,
                        "tags": ["sentinel", f"sentinel-backup-id:{backup_id}"],
                    }
                ]
            )
        return "[]"

    monkeypatch.setattr(cli, "_run", run)
    config.status_file.parent.mkdir(parents=True)
    config.status_file.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "last_attempt_state": "running",
                "scheduled_run_id": backup_id,
                "consecutive_failures": 0,
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(BackupError, match="tags do not match"):
        cli._find_completed_run(config, backup_id, {})

    assert operations == ["restic_retry_snapshots"]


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
        if operation in {"restic_preflight", "restic_retry_snapshots"}:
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
        if operation in {"restic_preflight", "restic_retry_snapshots"}:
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
        "restic_retry_snapshots",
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


def test_restore_rejects_database_dump_path_traversal(
    tmp_path: Path,
    monkeypatch,
) -> None:
    target = tmp_path / "restore"
    staged = target / "tmp" / "sentinel-backup-staging"
    staged.mkdir(parents=True)
    outside_dump = target / "outside.dump"
    outside_dump.write_bytes(b"dump")
    outside_content = outside_dump.read_bytes()
    outside_digest = hashlib.sha256(outside_content).hexdigest()
    manifest = {
        "database_dump": {
            "path": "../../outside.dump",
            "size": len(outside_content),
            "sha256": outside_digest,
        },
        "artifacts": [],
    }
    original_hash = cli._sha256_file

    def hash_inside_target(path: Path) -> str:
        assert path != outside_dump
        return original_hash(path)

    monkeypatch.setattr(cli, "_sha256_file", hash_inside_target)

    with pytest.raises(BackupError, match="Database dump metadata.*invalid"):
        cli._verify_restored_files(target, manifest)
    assert outside_dump.read_bytes() == outside_content


def test_restore_rejects_database_dump_symlink_outside_staging(
    tmp_path: Path,
    monkeypatch,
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
    outside_content = outside_dump.read_bytes()
    outside_digest = hashlib.sha256(outside_content).hexdigest()
    manifest = {
        "database_dump": {
            "path": "database.dump",
            "size": len(outside_content),
            "sha256": outside_digest,
        },
        "artifacts": [],
    }
    original_hash = cli._sha256_file

    def hash_inside_target(path: Path) -> str:
        assert path != outside_dump
        return original_hash(path)

    monkeypatch.setattr(cli, "_sha256_file", hash_inside_target)

    with pytest.raises(BackupError, match="database dump failed integrity"):
        cli._verify_restored_files(target, manifest)
    assert outside_dump.read_bytes() == outside_content


def test_scheduled_backup_retries_with_bounded_backoff(tmp_path: Path, monkeypatch) -> None:
    config = _config(tmp_path)
    attempts = 0
    delays: list[int] = []
    backup_ids: list[str] = []

    def backup(_config, *, backup_id, scheduled):
        nonlocal attempts
        attempts += 1
        backup_ids.append(backup_id)
        assert scheduled is True
        assert len(backup_id) == 32
        if attempts < 3:
            raise BackupError("restic_backup", "temporary failure")
        return {"backup_id": "recovered"}

    monkeypatch.setattr(cli, "backup", backup)
    monkeypatch.setattr(cli.time, "sleep", delays.append)

    assert cli.run_scheduled_backup(config) == {"backup_id": "recovered"}
    assert attempts == 3
    assert delays == [60, 120]
    assert len(set(backup_ids)) == 1


def test_scheduled_backup_resumes_persisted_run_identifier(
    tmp_path: Path,
    monkeypatch,
) -> None:
    config = _config(tmp_path)
    persisted_run_id = "d" * 32
    config.status_file.parent.mkdir(parents=True)
    config.status_file.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "last_attempt_state": "running",
                "scheduled_run_id": persisted_run_id,
                "consecutive_failures": 0,
            }
        ),
        encoding="utf-8",
    )
    received_ids: list[str] = []

    def backup(_config, *, backup_id, scheduled):
        assert scheduled is True
        received_ids.append(backup_id)
        return {"backup_id": backup_id}

    monkeypatch.setattr(cli, "backup", backup)

    assert cli.run_scheduled_backup(config) == {"backup_id": persisted_run_id}
    assert received_ids == [persisted_run_id]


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


@pytest.mark.parametrize(
    ("status_data", "expected_healthy"),
    [
        (None, False),
        (
            {
                "schema_version": 1,
                "last_attempt_state": "running",
                "last_attempt_started_at": "2026-12-03T11:59:50+00:00",
                "last_success_at": None,
                "consecutive_failures": 0,
            },
            False,
        ),
        (
            {
                "schema_version": 1,
                "last_attempt_state": "succeeded",
                "last_success_at": "2026-12-03T11:59:50+00:00",
                "consecutive_failures": 0,
            },
            True,
        ),
        (
            {
                "schema_version": 1,
                "last_attempt_state": "failed",
                "last_attempt_started_at": "2026-12-03T11:59:50+00:00",
                "last_success_at": "2026-12-03T11:59:40+00:00",
                "consecutive_failures": 1,
            },
            False,
        ),
        (
            {
                "schema_version": 1,
                "last_attempt_state": "succeeded",
                "last_success_at": "2026-12-01T00:00:00+00:00",
                "consecutive_failures": 0,
            },
            False,
        ),
        (
            {
                "schema_version": 1,
                "last_attempt_state": "running",
                "last_attempt_started_at": "2026-12-03T00:00:00+00:00",
                "last_success_at": "2026-12-03T11:59:40+00:00",
                "consecutive_failures": 0,
            },
            False,
        ),
        (
            {
                "schema_version": 1,
                "last_attempt_state": "running",
                "last_attempt_started_at": "2026-12-03T11:59:50+00:00",
                "last_success_at": "2026-12-01T00:00:00+00:00",
                "consecutive_failures": 0,
            },
            False,
        ),
        (
            {
                "schema_version": 1,
                "last_attempt_state": "running",
                "last_attempt_started_at": "2026-12-03T11:59:50+00:00",
                "last_success_at": "2026-12-03T11:59:40+00:00",
                "consecutive_failures": 0,
            },
            True,
        ),
    ],
    ids=[
        "never-backed-up",
        "first-attempt-running",
        "successful",
        "failed-attempt",
        "stale-success",
        "stale-success-during-new-attempt",
        "timed-out-attempt",
        "fresh-success-during-new-attempt",
    ],
)
def test_backup_health_requires_a_fresh_success(
    tmp_path: Path,
    status_data: dict[str, object] | None,
    expected_healthy: bool,
) -> None:
    config = _config(tmp_path)
    if status_data is not None:
        config.status_file.parent.mkdir(parents=True)
        config.status_file.write_text(json.dumps(status_data), encoding="utf-8")

    result = cli.backup_status(
        config,
        now=datetime(2026, 12, 3, 12, 0, 0, tzinfo=timezone.utc),
    )

    assert result["healthy"] is expected_healthy
    assert result["status"] == ("ok" if expected_healthy else "not_ready")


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
    persisted_run_id = status_data["scheduled_run_id"]
    assert isinstance(persisted_run_id, str)
    assert len(persisted_run_id) == 32
    failure_logs = [
        record
        for record in caplog.records
        if record.message == "scheduled_backup_attempt_failed"
    ]
    assert len(failure_logs) == 1
    assert failure_logs[0].category == "authorization"
    assert "AccessDenied" not in failure_logs[0].getMessage()

    received_ids: list[str] = []

    def resume(_config, *, backup_id, scheduled):
        assert scheduled is True
        received_ids.append(backup_id)
        return {"backup_id": backup_id}

    monkeypatch.setattr(cli, "backup", resume)
    assert cli.run_scheduled_backup(config) == {"backup_id": persisted_run_id}
    assert received_ids == [persisted_run_id]
