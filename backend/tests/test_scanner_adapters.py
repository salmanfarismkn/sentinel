import base64
import json
from pathlib import Path

import pytest

from app.scanners.adapters.git import (
    GitCheckoutAdapter,
    RepositoryCheckoutError,
    RepositoryCheckoutTimeout,
    RepositoryTooLarge,
)
from app.scanners.adapters.grype import (
    GrypeAdapter,
    GrypeExecutionError,
    GrypeInvalidSBOM,
    GrypeOutputTooLarge,
    GrypeTimeout,
)
from app.scanners.adapters.syft import (
    SBOMTooLarge,
    SyftAdapter,
    SyftExecutionError,
    SyftTimeout,
)
from app.scanners.process import ProcessExecutionError, ProcessTimeoutError
from app.services.sbom_validation import InvalidSBOM, normalize_sbom


def make_sbom(
    *,
    components: list[dict[str, object]] | None = None,
    dependencies: list[dict[str, object]] | None = None,
) -> bytes:
    return json.dumps(
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.7",
            "serialNumber": "urn:uuid:1e2c89d6-cc7c-4c81-bbb7-0c1eaa6a2234",
            "version": 1,
            "metadata": {
                "timestamp": "2026-12-03T10:00:00Z",
                "tools": {
                    "components": [
                        {"type": "application", "name": "syft", "version": "1.57.2"}
                    ]
                },
                "component": {"bom-ref": "root-ref", "type": "application", "name": "."},
            },
            "components": components or [],
            "dependencies": dependencies or [],
        }
    ).encode()


def package_component(
    reference: str = "package-ref",
    *,
    purl: str = "pkg:pypi/requests@2.32.3",
    license_id: str = "Apache-2.0",
) -> dict[str, object]:
    return {
        "bom-ref": reference,
        "type": "library",
        "scope": "required",
        "name": "requests",
        "version": "2.32.3",
        "purl": purl,
        "supplier": {"name": "Python Packaging Authority"},
        "licenses": [{"license": {"id": license_id}}],
        "hashes": [{"alg": "SHA-256", "content": "abc123"}],
    }


def test_normalize_valid_cyclonedx_components_and_dependency_edges() -> None:
    normalized = normalize_sbom(
        make_sbom(
            components=[package_component(), {"bom-ref": "file-ref", "type": "file", "name": "requirements.txt"}],
            dependencies=[
                {"ref": "root-ref", "dependsOn": ["package-ref"]},
                {"ref": "package-ref", "dependsOn": ["file-ref"]},
            ],
        )
    )

    assert normalized.tool_version == "1.57.2"
    assert len(normalized.components) == 2
    package = next(component for component in normalized.components if component.purl)
    assert package.name == "requests"
    assert package.scope == "required"
    assert package.supplier == "Python Packaging Authority"
    assert package.licenses == ["Apache-2.0"]
    assert package.hashes == [{"algorithm": "SHA-256", "value": "abc123"}]
    assert normalized.dependencies == [
        ("package-ref", "file-ref"),
        ("root-ref", "package-ref"),
    ]


@pytest.mark.parametrize("components", [[], None])
def test_normalize_empty_repository_or_repository_without_manifest(
    components: list[dict[str, object]] | None,
) -> None:
    normalized = normalize_sbom(make_sbom(components=components))

    assert normalized.components == []
    assert normalized.dependencies == []


def test_normalize_deduplicates_components_and_dependency_relationships() -> None:
    normalized = normalize_sbom(
        make_sbom(
            components=[
                package_component("primary-ref"),
                package_component("duplicate-ref", license_id="MIT"),
            ],
            dependencies=[
                {"ref": "root-ref", "dependsOn": ["primary-ref", "duplicate-ref"]},
            ],
        )
    )

    assert len(normalized.components) == 1
    assert normalized.components[0].licenses == ["Apache-2.0", "MIT"]
    assert normalized.dependencies == [("root-ref", "primary-ref")]


@pytest.mark.parametrize(
    "content",
    [
        b"",
        b"not-json",
        b'{"bomFormat":"SPDX","specVersion":"1.7","metadata":{}}',
        make_sbom(components=[{"type": "library", "name": ""}]),
        make_sbom(
            dependencies=[{"ref": "root-ref", "dependsOn": ["missing-component"]}]
        ),
    ],
)
def test_normalize_rejects_invalid_or_malformed_sbom(content: bytes) -> None:
    with pytest.raises(InvalidSBOM):
        normalize_sbom(content)


def test_normalize_enforces_component_and_dependency_count_limits() -> None:
    with pytest.raises(InvalidSBOM):
        normalize_sbom(
            make_sbom(components=[package_component()]),
            max_components=0,
        )
    with pytest.raises(InvalidSBOM):
        normalize_sbom(
            make_sbom(
                components=[package_component()],
                dependencies=[{"ref": "package-ref", "dependsOn": []}],
            ),
            max_dependencies=0,
        )


def test_git_checkout_uses_exact_sha_without_credentials_in_arguments(tmp_path: Path) -> None:
    commit_sha = "a" * 40
    commands: list[list[str]] = []
    environments: list[dict[str, str]] = []

    def runner(arguments: list[str], **kwargs) -> str | None:
        commands.append(arguments)
        environments.append(kwargs["env"])
        if arguments[1] == "clone":
            Path(arguments[-1]).mkdir()
        if "rev-parse" in arguments:
            return commit_sha
        return None

    checkout = GitCheckoutAdapter(process_runner=runner).checkout(
        full_name="acme/service",
        commit_sha=commit_sha,
        token="private-token-value",
        workspace=tmp_path,
    )

    assert checkout == tmp_path / "repository"
    assert [command[1] for command in commands[:3]] == ["clone", "-C", "-C"]
    assert commit_sha in commands[1]
    assert commit_sha in commands[2]
    assert all("private-token-value" not in argument for command in commands for argument in command)
    assert "private-token-value" not in str(environments)
    assert environments[0]["GIT_CONFIG_VALUE_4"].endswith(
        base64.b64encode(b"x-access-token:private-token-value").decode("ascii")
    )


def test_git_checkout_fetches_full_history_when_requested(tmp_path: Path) -> None:
    commit_sha = "d" * 40
    commands: list[list[str]] = []

    def runner(arguments: list[str], **_kwargs) -> str | None:
        commands.append(arguments)
        if arguments[1] == "clone":
            Path(arguments[-1]).mkdir()
        if "rev-parse" in arguments:
            return commit_sha
        return None

    GitCheckoutAdapter(process_runner=runner).checkout(
        full_name="acme/service",
        commit_sha=commit_sha,
        token="token",
        workspace=tmp_path,
        include_history=True,
    )

    clone_command, fetch_command = commands[:2]
    assert "--depth=1" not in clone_command
    assert "--filter=blob:none" not in clone_command
    assert "--depth=1" not in fetch_command
    assert commit_sha in fetch_command


def test_git_checkout_rejects_path_traversal_before_invoking_git(tmp_path: Path) -> None:
    called = False

    def runner(*_args, **_kwargs) -> None:
        nonlocal called
        called = True

    with pytest.raises(RepositoryCheckoutError):
        GitCheckoutAdapter(process_runner=runner).checkout(
            full_name="../service",
            commit_sha="a" * 40,
            token="token",
            workspace=tmp_path,
        )
    assert not called


def test_git_checkout_enforces_repository_size_limit(tmp_path: Path) -> None:
    commit_sha = "b" * 40

    def runner(arguments: list[str], **_kwargs) -> str | None:
        if arguments[1] == "clone":
            checkout_path = Path(arguments[-1])
            checkout_path.mkdir()
            (checkout_path / "large-manifest").write_bytes(b"x" * 32)
        if "rev-parse" in arguments:
            return commit_sha
        return None

    with pytest.raises(RepositoryTooLarge):
        GitCheckoutAdapter(
            max_repository_size_bytes=16,
            process_runner=runner,
        ).checkout(
            full_name="acme/service",
            commit_sha=commit_sha,
            token="token",
            workspace=tmp_path,
        )


def test_git_checkout_maps_timeout_to_safe_error(tmp_path: Path) -> None:
    def runner(*_args, **_kwargs) -> None:
        raise ProcessTimeoutError

    with pytest.raises(RepositoryCheckoutTimeout):
        GitCheckoutAdapter(process_runner=runner).checkout(
            full_name="acme/service",
            commit_sha="c" * 40,
            token="token",
            workspace=tmp_path,
        )


def test_syft_adapter_requests_cyclonedx_and_limits_output(tmp_path: Path) -> None:
    content = make_sbom()
    repository_path = tmp_path / "repository"
    repository_path.mkdir()
    output_path = tmp_path / "sbom.cdx.json"
    calls: list[list[str]] = []

    def runner(arguments: list[str], **kwargs) -> None:
        calls.append(arguments)
        assert kwargs["cwd"] == repository_path
        output_path.write_bytes(content)

    result = SyftAdapter(process_runner=runner).generate(
        repository_path=repository_path,
        output_path=output_path,
    )

    assert result == content
    assert "dir:." in calls[0]
    assert any(argument.startswith("cyclonedx-json=") for argument in calls[0])


def test_syft_timeout_and_nonzero_exit_are_reported_without_output() -> None:
    def timeout(*_args, **_kwargs) -> None:
        raise ProcessTimeoutError

    with pytest.raises(SyftTimeout):
        SyftAdapter(process_runner=timeout).generate(
            repository_path=Path("."),
            output_path=Path("timeout.cdx.json"),
        )

    def failed(*_args, **_kwargs) -> None:
        raise ProcessExecutionError

    with pytest.raises(SyftExecutionError):
        SyftAdapter(process_runner=failed).generate(
            repository_path=Path("."),
            output_path=Path("failed.cdx.json"),
        )


def test_syft_rejects_oversized_output(tmp_path: Path) -> None:
    repository_path = tmp_path / "repository"
    repository_path.mkdir()
    output_path = tmp_path / "sbom.cdx.json"

    def runner(_arguments: list[str], **_kwargs) -> None:
        output_path.write_bytes(b"x" * 32)

    with pytest.raises(SBOMTooLarge):
        SyftAdapter(
            max_sbom_size_bytes=16,
            process_runner=runner,
        ).generate(repository_path=repository_path, output_path=output_path)


def test_grype_adapter_scans_sbom_using_argv_and_bounded_output(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    sbom_path = workspace / "sbom.cdx.json"
    sbom_path.write_text("{}", encoding="utf-8")
    output_path = workspace / "grype.json"
    content = b'{"matches":[]}'
    calls: list[list[str]] = []

    def runner(arguments: list[str], **kwargs) -> None:
        calls.append(arguments)
        assert kwargs["cwd"] == workspace
        assert kwargs["timeout_seconds"] == 10
        assert kwargs["size_limited_path"] == output_path
        assert kwargs["max_size_bytes"] == 1024
        output_path.write_bytes(content)

    result = GrypeAdapter(
        executable="grype",
        timeout_seconds=10,
        max_output_bytes=1024,
        process_runner=runner,
    ).scan(sbom_path=sbom_path, output_path=output_path, workspace=workspace)

    assert result == content
    assert calls == [
        [
            "grype",
            f"sbom:{sbom_path}",
            "--output",
            "json",
            "--file",
            str(output_path),
            "--by-cve",
            "--quiet",
        ]
    ]


def test_grype_maps_timeout_failure_and_output_limit(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    sbom_path = workspace / "sbom.cdx.json"
    sbom_path.write_text("{}", encoding="utf-8")

    def timeout(*_args, **_kwargs) -> None:
        raise ProcessTimeoutError

    with pytest.raises(GrypeTimeout):
        GrypeAdapter(process_runner=timeout).scan(
            sbom_path=sbom_path,
            output_path=workspace / "timeout.json",
            workspace=workspace,
        )

    def failed(*_args, **_kwargs) -> None:
        raise ProcessExecutionError

    with pytest.raises(GrypeExecutionError):
        GrypeAdapter(process_runner=failed).scan(
            sbom_path=sbom_path,
            output_path=workspace / "failed.json",
            workspace=workspace,
        )

    def oversized(_arguments: list[str], **kwargs) -> None:
        assert kwargs["max_size_bytes"] == 32
        (workspace / "large.json").write_bytes(b"x" * 33)

    with pytest.raises(GrypeOutputTooLarge):
        GrypeAdapter(
            max_output_bytes=32,
            process_runner=oversized,
        ).scan(
            sbom_path=sbom_path,
            output_path=workspace / "large.json",
            workspace=workspace,
        )


def test_grype_rejects_missing_sbom_before_execution(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    called = False

    def runner(*_args, **_kwargs) -> None:
        nonlocal called
        called = True

    with pytest.raises(GrypeInvalidSBOM):
        GrypeAdapter(process_runner=runner).scan(
            sbom_path=workspace / "missing.cdx.json",
            output_path=workspace / "grype.json",
            workspace=workspace,
        )
    assert not called
