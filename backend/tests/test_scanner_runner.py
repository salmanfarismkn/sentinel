import io
import os
import shutil
import tarfile
from pathlib import Path
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr

from app.core.config import Settings
from app.scanners import runner_service
from app.scanners.adapters.grype import GrypeAdapter
from app.scanners.adapters.syft import SBOMTooLarge, SyftAdapter, SyftUnavailable
from app.scanners.process import ProcessTimeoutError
from app.scanners.runner_client import ScannerRunnerError, _read_response

_TOKEN = "a" * 48


def _settings(staging: Path, **overrides: object) -> Settings:
    values: dict[str, object] = {
        "scanner_runner_token": SecretStr(_TOKEN),
        "scanner_runner_scanner_image": (
            "ghcr.io/example/sentinel-scanner@sha256:" + "a" * 64
        ),
        "scanner_runner_docker_host": "unix:///run/sentinel-docker/docker.sock",
        "scanner_runner_staging_dir": str(staging),
        "scanner_runner_egress_network": "scanner-egress",
        "scanner_runner_egress_proxy_url": "http://egress-proxy:3128",
    }
    values.update(overrides)
    return Settings(
        _env_file=None,
        **values,
    )


def _fake_rootless_docker(_settings: Settings, arguments, **_kwargs) -> str:
    if arguments[0] == "info":
        return '["name=seccomp,profile=builtin","name=rootless"]'
    if arguments[0] == "network":
        return "bridge:true"
    if arguments[0] == "ps":
        return ""
    return ""


def test_runner_authentication_and_request_workspace_cleanup(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = _settings(tmp_path / "stage")
    monkeypatch.setattr(runner_service, "get_settings", lambda: settings)
    monkeypatch.setattr(runner_service, "_docker_command", _fake_rootless_docker)
    invoked: list[runner_service.Operation] = []

    def fake_run(operation: runner_service.Operation, **_kwargs) -> bytes:
        invoked.append(operation)
        return b'{"ok":true}'

    monkeypatch.setattr(runner_service, "_run_scanner", fake_run)
    client = TestClient(runner_service.create_app())
    job_id = uuid4()
    valid_headers = {
        "Authorization": f"Bearer {_TOKEN}",
        "X-Scanner-Stage": "sbom",
        "X-Scanner-Attempt": "1",
        "X-Scanner-Input-Format": "tar",
    }

    denied = client.post(
        f"/v1/execute/syft?job_id={job_id}",
        headers={**valid_headers, "Authorization": "Bearer wrong"},
        content=b"not an archive",
    )
    assert denied.status_code == 401
    assert invoked == []

    archive = io.BytesIO()
    with tarfile.open(fileobj=archive, mode="w") as tar:
        member = tarfile.TarInfo("repository/file.txt")
        member.size = 4
        tar.addfile(member, io.BytesIO(b"data"))
    response = client.post(
        f"/v1/execute/syft?job_id={job_id}",
        headers=valid_headers,
        content=archive.getvalue(),
    )
    assert response.status_code == 200
    assert response.content == b'{"ok":true}'
    assert invoked == [runner_service.Operation.syft]
    assert list((tmp_path / "stage").iterdir()) == []


def test_rootless_engine_is_required_and_only_explicit_socket_is_used(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = _settings(tmp_path / "stage")
    commands: list[list[str]] = []

    def fake_docker(_settings: Settings, arguments, **_kwargs) -> str:
        commands.append(list(arguments))
        if arguments[0] == "info":
            return '["name=seccomp,profile=builtin","name=rootless"]'
        return "bridge:true"

    monkeypatch.setattr(runner_service, "_docker_command", fake_docker)
    runner_service._validate_runner_config(settings)
    assert commands == [
        ["info", "--format", "{{json .SecurityOptions}}"],
        [
            "network",
            "inspect",
            "--format={{.Driver}}:{{.Internal}}",
            "scanner-egress",
        ],
    ]

    monkeypatch.setattr(
        runner_service,
        "_docker_command",
        lambda *_args, **_kwargs: '["name=seccomp,profile=builtin"]',
    )
    with pytest.raises(runner_service.RunnerFailure) as error:
        runner_service._validate_runner_config(settings)
    assert error.value.code == "scanner_runner_rootless_required"

    rootful_default = _settings(
        tmp_path / "rootful",
        scanner_runner_docker_host=None,
    )
    with pytest.raises(runner_service.RunnerFailure) as error:
        runner_service._validate_runner_config(rootful_default)
    assert error.value.code == "scanner_runner_configuration_invalid"


def test_runner_rejects_wrong_stage_and_invalid_operation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = _settings(tmp_path / "stage")
    monkeypatch.setattr(runner_service, "get_settings", lambda: settings)
    monkeypatch.setattr(runner_service, "_docker_command", _fake_rootless_docker)
    client = TestClient(runner_service.create_app())
    headers = {
        "Authorization": f"Bearer {_TOKEN}",
        "X-Scanner-Stage": "arbitrary",
        "X-Scanner-Attempt": "1",
        "X-Scanner-Input-Format": "tar",
    }
    response = client.post(
        f"/v1/execute/syft?job_id={uuid4()}",
        headers=headers,
        content=b"",
    )
    assert response.status_code == 400
    assert response.json()["detail"]["code"] == "scanner_protocol_invalid"

    response = client.post(
        f"/v1/execute/custom?job_id={uuid4()}",
        headers=headers,
        content=b"",
    )
    assert response.status_code == 422


def test_scanner_command_policy_uses_fixed_image_and_isolation_flags(
    tmp_path: Path,
) -> None:
    settings = _settings(tmp_path / "stage")
    command = runner_service._scanner_command(
        runner_service.Operation.syft,
        repository=tmp_path / "repo",
        include_history=False,
        image_reference=None,
    )
    args = runner_service._container_arguments(
        settings,
        name="sentinel-scan-test",
        operation=runner_service.Operation.syft,
        input_directory=tmp_path / "input",
        output_directory=tmp_path / "output",
        command=command,
    )
    assert args[0:3] == ["create", "--name", "sentinel-scan-test"]
    assert args[args.index("--network") + 1] == "none"
    assert "--read-only" in args
    assert args[args.index("--cap-drop") + 1] == "ALL"
    assert args[args.index("--security-opt") + 1] == "no-new-privileges:true"
    assert args[args.index("--user") + 1] == "65532:65532"
    assert args[args.index("--cpus") + 1] == "1.0"
    assert args[args.index("--memory") + 1] == "1073741824"
    assert args[args.index("--pids-limit") + 1] == "128"
    assert args[args.index("--label") + 1] == "com.sentinel.scanner=true"
    entrypoint_index = args.index("--entrypoint")
    assert args[entrypoint_index + 1] == "syft"
    assert args[entrypoint_index + 2] == (
        "ghcr.io/example/sentinel-scanner@sha256:" + "a" * 64
    )
    assert "docker.sock" not in args
    assert not any("SENTINEL_SCANNER_RUNNER_TOKEN" in arg for arg in args)


def test_grype_database_is_read_only_and_trivy_uses_only_policy_network(
    tmp_path: Path,
) -> None:
    settings = _settings(tmp_path / "stage")
    grype_args = runner_service._container_arguments(
        settings,
        name="grype",
        operation=runner_service.Operation.grype,
        input_directory=tmp_path / "input",
        output_directory=tmp_path / "output",
        command=["grype", "sbom:/input/sbom.json"],
        grype_database=tmp_path / "db",
    )
    assert grype_args[grype_args.index("--network") + 1] == "none"
    assert any(arg.endswith("target=/var/cache/grype,readonly") for arg in grype_args)
    assert "GRYPE_DB_AUTO_UPDATE=false" in grype_args

    trivy_args = runner_service._container_arguments(
        settings,
        name="trivy",
        operation=runner_service.Operation.trivy,
        input_directory=tmp_path / "input",
        output_directory=tmp_path / "output",
        command=["trivy", "image", "--", "registry.example/a:b"],
        trivy_network=("scanner-egress", "http://egress-proxy:3128"),
    )
    assert trivy_args[trivy_args.index("--network") + 1] == "scanner-egress"
    assert "HTTP_PROXY=http://egress-proxy:3128" in trivy_args
    assert "NO_PROXY=" in trivy_args
    assert "ALL_PROXY=" in trivy_args


def test_runner_grype_updater_keeps_database_lock_writable(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = _settings(tmp_path / "stage")

    def initialize(adapter: GrypeAdapter, **_kwargs) -> None:
        lock_path = adapter._db_cache_dir / ".sentinel-grype-db.lock"
        with lock_path.open("a+b") as lock_file:
            lock_file.write(b"")
        cache = Path(_kwargs["environment"]["GRYPE_DB_CACHE_DIR"])
        (cache / "db.yaml").write_text("trusted-db", encoding="utf-8")

    monkeypatch.setattr(GrypeAdapter, "_prepare_database", initialize)
    database = runner_service._grype_database(settings, tmp_path / "stage")
    assert (database / "db.yaml").read_text(encoding="utf-8") == "trusted-db"
    lock_path = tmp_path / "stage" / "grype-db-state" / ".sentinel-grype-db.lock"
    if os.name != "nt":
        assert lock_path.stat().st_mode & 0o777 == 0o600
    with lock_path.open("a+b") as lock_file:
        lock_file.write(b"writable")


def test_grype_database_commands_run_in_limited_container_through_proxy(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = _settings(tmp_path / "stage")
    cache = tmp_path / "grype-cache"
    cache.mkdir()
    calls: list[tuple[list[str], dict[str, object]]] = []

    def fake_run(arguments, **kwargs) -> str:
        calls.append((list(arguments), kwargs))
        return '{"valid":true}'

    monkeypatch.setattr(runner_service, "_check_scanner_egress", lambda _settings: (
        "scanner-egress",
        "http://egress-proxy:3128",
    ))
    monkeypatch.setattr(runner_service, "run_process", fake_run)
    result = runner_service._run_grype_database_process(
        ["grype", "db", "status", "--output", "json"],
        settings=settings,
        cache_directory=cache,
        cwd=tmp_path,
        env={"GRYPE_DB_CACHE_DIR": str(cache)},
        timeout_seconds=30,
        capture_limit_bytes=16_384,
    )

    arguments, run_options = calls[0]
    assert result == '{"valid":true}'
    assert arguments[1:3] == ["run", "--rm"]
    assert arguments[arguments.index("--network") + 1] == "scanner-egress"
    assert arguments[arguments.index("--user") + 1] == "65532:65532"
    assert arguments[arguments.index("--cap-drop") + 1] == "ALL"
    assert "HTTP_PROXY=http://egress-proxy:3128" in arguments
    assert any(arg.endswith("target=/var/cache/grype") for arg in arguments)
    assert "docker.sock" not in arguments
    environment = run_options["env"]
    assert isinstance(environment, dict)
    assert environment["DOCKER_HOST"] == settings.scanner_runner_docker_host


def test_runner_removes_only_labeled_orphaned_containers(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = _settings(tmp_path / "stage")
    calls: list[list[str]] = []

    def fake_docker(_settings: Settings, arguments, **_kwargs) -> str:
        calls.append(list(arguments))
        if arguments[0] == "ps":
            return "a" * 64
        return ""

    monkeypatch.setattr(runner_service, "_docker_command", fake_docker)
    runner_service._remove_orphaned_scanners(settings)

    assert calls[0] == [
        "ps",
        "--all",
        "--quiet",
        "--filter",
        "label=com.sentinel.scanner=true",
    ]
    assert calls[1] == ["rm", "--force", "a" * 64]


def test_runner_removes_orphaned_workspaces_but_preserves_grype_cache(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    staging = tmp_path / "stage"
    cache = staging / "grype-db-state" / "cache"
    cache.mkdir(parents=True)
    job = staging / str(uuid4()) / "1" / "sbom" / "attempt"
    output = job / "output"
    output.mkdir(parents=True)
    (output / "nested").mkdir()
    (output / "nested" / "result.json").write_text("{}", encoding="utf-8")
    cleaned: list[Path] = []

    def clean_output(_settings: Settings, directory: Path) -> None:
        cleaned.append(directory)
        shutil.rmtree(directory)
        directory.mkdir()

    monkeypatch.setattr(runner_service, "_cleanup_output_directory", clean_output)
    runner_service._remove_orphaned_workspaces(_settings(staging), staging)

    assert cleaned == [output]
    assert not job.parents[2].exists()
    assert cache.is_dir()


@pytest.mark.parametrize("name", ["../escape", "/absolute", "repository\\bad"])
def test_hostile_archive_paths_are_rejected(
    tmp_path: Path,
    name: str,
) -> None:
    archive_path = tmp_path / "hostile.tar"
    with tarfile.open(archive_path, mode="w") as archive:
        member = tarfile.TarInfo(name)
        member.size = 1
        archive.addfile(member, io.BytesIO(b"x"))

    with pytest.raises(runner_service.RunnerFailure) as error:
        runner_service._extract_archive(
            archive_path,
            tmp_path / "extract",
            max_bytes=1024,
        )
    assert error.value.code == "scanner_archive_invalid"
    assert not (tmp_path / "escape").exists()


def test_symlink_archive_entries_are_rejected(tmp_path: Path) -> None:
    archive_path = tmp_path / "symlink.tar"
    with tarfile.open(archive_path, mode="w") as archive:
        member = tarfile.TarInfo("repository/link")
        member.type = tarfile.SYMTYPE
        member.linkname = "../outside"
        archive.addfile(member)

    with pytest.raises(runner_service.RunnerFailure) as error:
        runner_service._extract_archive(
            archive_path,
            tmp_path / "extract",
            max_bytes=1024,
        )
    assert error.value.code == "scanner_archive_invalid"


def test_archive_uncompressed_size_and_special_files_are_rejected(
    tmp_path: Path,
) -> None:
    large_archive = tmp_path / "large.tar"
    with tarfile.open(large_archive, mode="w") as archive:
        member = tarfile.TarInfo("repository/large.bin")
        member.size = 4
        archive.addfile(member, io.BytesIO(b"data"))
    with pytest.raises(runner_service.RunnerFailure) as too_large:
        runner_service._extract_archive(
            large_archive,
            tmp_path / "large-extract",
            max_bytes=3,
        )
    assert too_large.value.code == "scanner_input_too_large"

    special_archive = tmp_path / "special.tar"
    with tarfile.open(special_archive, mode="w") as archive:
        member = tarfile.TarInfo("repository/device")
        member.type = tarfile.CHRTYPE
        archive.addfile(member)
    with pytest.raises(runner_service.RunnerFailure) as special:
        runner_service._extract_archive(
            special_archive,
            tmp_path / "special-extract",
            max_bytes=1024,
        )
    assert special.value.code == "scanner_archive_invalid"


def test_scanners_require_policy_network_and_proxy_before_engine_access(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = _settings(
        tmp_path / "stage",
        scanner_runner_egress_network=None,
        scanner_runner_egress_proxy_url=None,
    )

    def unexpected_engine(*_args, **_kwargs) -> str:
        pytest.fail("Docker must not be accessed without scanner egress policy")

    monkeypatch.setattr(runner_service, "_docker_command", unexpected_engine)
    with pytest.raises(runner_service.RunnerFailure) as error:
        runner_service._check_scanner_egress(settings)
    assert error.value.code == "scanner_egress_not_configured"

    configured = _settings(
        tmp_path / "configured",
        scanner_runner_egress_network="scanner-egress",
        scanner_runner_egress_proxy_url="http://egress-proxy:3128",
    )
    monkeypatch.setattr(
        runner_service,
        "_docker_command",
        lambda *_args, **_kwargs: "bridge:true",
    )
    assert runner_service._check_scanner_egress(configured) == (
        "scanner-egress",
        "http://egress-proxy:3128",
    )


def test_output_response_limit_is_enforced_before_returning_bytes() -> None:
    class Response:
        status_code = 200

        def iter_bytes(self, *, chunk_size: int):
            del chunk_size
            yield b"1234"

    with pytest.raises(ScannerRunnerError) as error:
        _read_response(Response(), 3)  # type: ignore[arg-type]
    assert error.value.error_code == "scanner_output_too_large"


def test_scanner_container_is_removed_after_timeout(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = _settings(tmp_path / "stage")
    workspace = tmp_path / "stage" / str(uuid4()) / "1" / "sbom" / "attempt"
    workspace.mkdir(parents=True)
    (workspace / "output").mkdir()
    archive_path = workspace / "payload.tar"
    with tarfile.open(archive_path, mode="w") as archive:
        member = tarfile.TarInfo("repository/file.txt")
        member.size = 1
        archive.addfile(member, io.BytesIO(b"x"))
    docker_calls: list[list[str]] = []

    def fake_docker(_settings: Settings, arguments, **_kwargs) -> str:
        docker_calls.append(list(arguments))
        return "container-id"

    def timeout(*_args, **_kwargs) -> None:
        raise ProcessTimeoutError

    monkeypatch.setattr(runner_service, "_docker_command", fake_docker)
    monkeypatch.setattr(runner_service, "_start_container_bounded", timeout)
    with pytest.raises(runner_service.RunnerFailure) as error:
        runner_service._run_scanner(
            runner_service.Operation.syft,
            settings=settings,
            staging_root=tmp_path / "stage",
            workspace=workspace,
            input_file=archive_path,
            output_directory=workspace / "output",
            include_history=False,
            image_reference=None,
        )
    assert error.value.code == "syft_timeout"
    assert docker_calls[-2][:3] == ["rm", "--force", docker_calls[-2][-1]]
    assert docker_calls[-1][0] == "run"


def test_adapter_maps_runner_failure_to_existing_error_type(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = tmp_path / f"{uuid4()}-1"
    workspace.mkdir()
    repository = workspace / "repository"
    repository.mkdir()

    def fail(**_kwargs) -> bytes:
        raise ScannerRunnerError("scanner_output_too_large")

    monkeypatch.setattr("app.scanners.adapters.syft.execute_on_runner", fail)
    with pytest.raises(SBOMTooLarge):
        SyftAdapter().generate(
            repository_path=repository,
            output_path=workspace / "sbom.json",
        )


def test_default_adapter_fails_closed_without_a_runner(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = tmp_path / f"{uuid4()}-1"
    workspace.mkdir()
    repository = workspace / "repository"
    repository.mkdir()
    (repository / "requirements.txt").write_text("requests==2.32.3\n", encoding="utf-8")
    settings = Settings(_env_file=None)
    monkeypatch.setattr("app.scanners.runner_client.get_settings", lambda: settings)

    with pytest.raises(SyftUnavailable):
        SyftAdapter().generate(
            repository_path=repository,
            output_path=workspace / "sbom.json",
        )
