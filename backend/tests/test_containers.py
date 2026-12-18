import base64
import json
import socket
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography.fernet import Fernet
from pydantic import SecretStr
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings, get_settings
from app.db.models import (
    ContainerFinding,
    ContainerImage,
    ContainerRemediationStatus,
    ContainerScan,
    ContainerScanOutbox,
    ContainerScanState,
    Membership,
    Repository,
    RepositoryProvider,
    RepositoryVisibility,
    Role,
    Tenant,
    User,
)
from app.integrations.container_image_ref import (
    InvalidImageReference,
    parse_image_reference,
)
from app.integrations.container_registry import decrypt_registry_credentials
from app.scanners.adapters.trivy import (
    TrivyAdapter,
    TrivyExecutionError,
    TrivyImageTooLarge,
    TrivyInvalidImage,
    TrivyOutputTooLarge,
    TrivyRegistryCredentialsUnsupported,
    TrivyTimeout,
)
from app.scanners.process import ProcessExecutionError, ProcessTimeoutError
from app.services.auth import hash_password, issue_access_token
from app.services.container_scans import (
    dispatch_due_container_outbox,
    process_container_scan,
    recover_abandoned_container_scans,
)
from app.services.trivy_normalization import (
    InvalidTrivyOutput,
    normalize_trivy_output,
)

DIGEST = "sha256:" + "a" * 64
OTHER_DIGEST = "sha256:" + "b" * 64
REGISTRY_PASSWORD = "synthetic-registry-password-123"


def _report(*, digest: str = DIGEST) -> bytes:
    report = {
        "SchemaVersion": 2,
        "TrivyVersion": "0.77.0",
        "ArtifactName": f"alpine:3.20@{digest}",
        "ArtifactType": "container_image",
        "Metadata": {
            "RepoDigests": [f"alpine@{digest}"],
        },
        "Results": [
            {
                "Target": "alpine:3.20",
                "Class": "os-pkgs",
                "Type": "alpine",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "cve-2024-12345",
                        "PkgName": "libssl3",
                        "PkgIdentifier": {
                            "PURL": "pkg:apk/alpine/libssl3@3.2.0-r0"
                        },
                        "InstalledVersion": "3.2.0-r0",
                        "FixedVersion": "3.2.1-r0",
                        "Severity": "HIGH",
                        "PrimaryURL": "https://avd.aquasec.com/nvd/cve-2024-12345",
                        "References": ["https://nvd.nist.gov/vuln/detail/CVE-2024-12345"],
                        "Title": "Synthetic vulnerable OS package",
                        "Description": "Deterministic test fixture.",
                        "PublishedDate": "2024-01-02T03:04:05Z",
                        "LastModifiedDate": "2024-02-02T03:04:05Z",
                        "CVSS": {
                            "nvd": {
                                "V3Score": 8.8,
                                "V3Vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                            }
                        },
                    },
                    {
                        "VulnerabilityID": "CVE-2024-12345",
                        "PkgName": "libssl3",
                        "PkgIdentifier": {
                            "PURL": "pkg:apk/alpine/libssl3@3.2.0-r0"
                        },
                        "InstalledVersion": "3.2.0-r0",
                        "FixedVersion": "3.2.1-r0",
                        "Severity": "HIGH",
                        "PrimaryURL": "https://avd.aquasec.com/nvd/cve-2024-12345",
                    },
                ],
            },
            {
                "Target": "app/package-lock.json",
                "Class": "lang-pkgs",
                "Type": "npm",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "GHSA-abcd-efgh-ijkl",
                        "PkgName": "sample-library",
                        "PkgIdentifier": {
                            "PURL": "pkg:npm/sample-library@1.2.3"
                        },
                        "InstalledVersion": "1.2.3",
                        "FixedVersion": "1.2.4",
                        "Severity": "MEDIUM",
                    }
                ],
            },
            {
                "Target": "Dockerfile",
                "Class": "config",
                "Type": "dockerfile",
                "Misconfigurations": [
                    {
                        "ID": "AVD-DS-0001",
                        "Type": "Dockerfile Security Check",
                        "Title": "Run as a non-root user",
                        "Description": "Container defaults to root.",
                        "Message": "No USER instruction is defined.",
                        "Resolution": "Add a USER instruction.",
                        "Severity": "MEDIUM",
                        "References": ["https://avd.aquasec.com/misconfig/ds0001"],
                    }
                ],
            },
        ],
    }
    return json.dumps(report).encode()


def _create_tenant_repository(
    database_engine,
    *,
    role: Role = Role.OWNER,
) -> tuple[uuid.UUID, uuid.UUID, str]:
    with Session(database_engine) as db:
        user = User(
            email=f"container-{uuid.uuid4()}@example.com",
            password_hash=hash_password("test-password"),
        )
        tenant = Tenant(name="Container tenant")
        db.add_all([user, tenant])
        db.flush()
        db.add(Membership(tenant_id=tenant.id, user_id=user.id, role=role))
        repository = Repository(
            tenant_id=tenant.id,
            provider=RepositoryProvider.GITHUB,
            external_repository_id=str(uuid.uuid4()),
            full_name="acme/container-app",
            clone_url="https://github.com/acme/container-app.git",
            default_branch="main",
            visibility=RepositoryVisibility.PRIVATE,
        )
        db.add(repository)
        db.commit()
        user_id, tenant_id, repository_id = user.id, tenant.id, repository.id
    token, _ = issue_access_token(user_id)
    return tenant_id, repository_id, f"Bearer {token}"


def _register_image(
    client,
    *,
    tenant_id: uuid.UUID,
    repository_id: uuid.UUID,
    authorization: str,
    reference: str = f"alpine:3.20@{DIGEST}",
    credentials: bool = False,
):
    payload: dict[str, object] = {"reference": reference}
    if credentials:
        payload.update(
            {
                "registry_username": "synthetic-user",
                "registry_password": REGISTRY_PASSWORD,
            }
        )
    return client.post(
        f"/api/v1/tenants/{tenant_id}/repositories/{repository_id}/container-images",
        headers={"Authorization": authorization},
        json=payload,
    )


def _factory(database_engine):
    return sessionmaker(bind=database_engine, autoflush=False, expire_on_commit=False)


def _patch_registry_resolution(monkeypatch, *addresses: str) -> None:
    records = [
        (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (address, 443))
        for address in addresses
    ]
    monkeypatch.setattr(
        "app.scanners.adapters.trivy.socket.getaddrinfo",
        lambda *_args, **_kwargs: records,
    )


class FakeTrivyAdapter:
    def __init__(self, content: bytes | None = None, error: Exception | None = None):
        self.content = content
        self.error = error
        self.calls = 0
        self.last_arguments: dict[str, object] | None = None

    def scan(self, **kwargs) -> bytes:
        self.calls += 1
        self.last_arguments = kwargs
        if self.error is not None:
            raise self.error
        assert self.content is not None
        return self.content


def test_image_reference_parsing_normalizes_and_rejects_bad_digests() -> None:
    parsed = parse_image_reference(
        "registry.test/team/service:1.0@sha256:" + "A" * 64
    )
    assert parsed.reference == "registry.test/team/service:1.0"
    assert parsed.digest == DIGEST
    assert parsed.registry_host == "registry.test"
    assert parsed.scan_reference.endswith(f"@{DIGEST}")

    for bad_reference in (
        "registry.test/team/service@sha256:123",
        "https://registry.test/service:latest",
        "-option",
        "registry.test/team/../service:latest",
        "registry.test/team/service@sha256:" + "a" * 63 + "g",
    ):
        with pytest.raises(InvalidImageReference):
            parse_image_reference(bad_reference)


def test_trivy_normalizes_vulnerabilities_misconfiguration_and_digest() -> None:
    normalized = normalize_trivy_output(_report())

    assert normalized.scanned_digest == DIGEST
    assert normalized.tool_version == "0.77.0"
    assert len(normalized.findings) == 3
    os_vulnerability = next(
        finding
        for finding in normalized.findings
        if finding.vulnerability_id == "CVE-2024-12345"
    )
    assert os_vulnerability.finding_type == "VULNERABILITY"
    assert os_vulnerability.component_purl == "pkg:apk/alpine/libssl3@3.2.0-r0"
    assert os_vulnerability.fixed_version == "3.2.1-r0"
    assert os_vulnerability.severity == "HIGH"
    assert os_vulnerability.cvss_score == 8.8
    assert os_vulnerability.package_type == "alpine"
    assert os_vulnerability.package_class == "os-pkgs"
    assert os_vulnerability.published_at is not None
    assert os_vulnerability.target == "alpine:3.20"

    misconfiguration = next(
        finding for finding in normalized.findings
        if finding.finding_type == "MISCONFIGURATION"
    )
    assert misconfiguration.vulnerability_id == "AVD-DS-0001"
    assert misconfiguration.resolution == "Add a USER instruction."


@pytest.mark.parametrize(
    "content",
    [
        b"",
        b"not-json",
        b'{"SchemaVersion":2,"Results":{}}',
        b'{"SchemaVersion":2,"Results":[{"Vulnerabilities":[{"VulnerabilityID":"bad id"}]}]}',
        json.dumps(
            {
                "SchemaVersion": 2,
                "Metadata": {
                    "RepoDigests": [
                        f"repo@{DIGEST}",
                        f"repo@{OTHER_DIGEST}",
                    ]
                },
                "Results": [],
            }
        ).encode(),
    ],
)
def test_trivy_rejects_malformed_or_ambiguous_output(content: bytes) -> None:
    with pytest.raises(InvalidTrivyOutput):
        normalize_trivy_output(content)


def test_trivy_adapter_uses_remote_mode_and_private_registry_auth(
    tmp_path: Path,
    monkeypatch,
) -> None:
    _patch_registry_resolution(monkeypatch, "8.8.8.8")
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    calls: list[list[str]] = []
    report = _report()

    def runner(arguments: list[str], **kwargs) -> None:
        calls.append(arguments)
        assert kwargs["cwd"] == workspace
        assert kwargs["timeout_seconds"] == 10
        assert kwargs["size_limited_path"] == workspace
        docker_config = Path(kwargs["env"]["DOCKER_CONFIG"]) / "config.json"
        registry_config = json.loads(docker_config.read_text(encoding="utf-8"))
        auth = registry_config["auths"]["ghcr.io"]["auth"]
        decoded = base64.b64decode(auth).decode("utf-8")
        assert decoded == "synthetic-user:" + REGISTRY_PASSWORD
        assert REGISTRY_PASSWORD not in str(kwargs["env"])
        Path(arguments[arguments.index("--output") + 1]).write_bytes(report)

    result = TrivyAdapter(
        executable="trivy",
        timeout_seconds=10,
        max_output_bytes=100_000,
        max_image_size_bytes=500_000,
        process_runner=runner,
    ).scan(
        image_reference=f"ghcr.io/team/service@{DIGEST}",
        workspace=workspace,
        username="synthetic-user",
        password=REGISTRY_PASSWORD,
    )

    assert result == report
    assert calls[0][0:2] == ["trivy", "image"]
    assert "--image-src" in calls[0]
    assert calls[0][calls[0].index("--image-src") + 1] == "remote"
    assert "--scanners" in calls[0]
    assert "vuln,misconfig" in calls[0]
    assert calls[0][-1] == f"ghcr.io/team/service@{DIGEST}"
    assert not (workspace / "trivy-report.json").exists()
    assert not list(workspace.glob("registry-auth-*"))


@pytest.mark.parametrize(
    ("error", "expected"),
    [
        (ProcessTimeoutError(), TrivyTimeout),
        (ProcessExecutionError(), TrivyExecutionError),
    ],
)
def test_trivy_adapter_maps_timeout_and_registry_errors(
    tmp_path: Path,
    error: Exception,
    expected: type[Exception],
    monkeypatch,
) -> None:
    _patch_registry_resolution(monkeypatch, "8.8.8.8")
    workspace = tmp_path / "workspace"
    workspace.mkdir()

    def runner(*_args, **_kwargs) -> None:
        raise error

    with pytest.raises(expected):
        TrivyAdapter(process_runner=runner).scan(
            image_reference=f"ghcr.io/team/service@{DIGEST}",
            workspace=workspace,
        )


def test_runner_mode_rejects_registry_credentials_without_forwarding_them(
    tmp_path: Path,
    monkeypatch,
) -> None:
    _patch_registry_resolution(monkeypatch, "8.8.8.8")
    monkeypatch.setattr(
        "app.scanners.adapters.trivy.get_settings",
        lambda: Settings(_env_file=None, scanner_execution_mode="runner"),
    )
    workspace = tmp_path / "workspace"
    workspace.mkdir()

    with pytest.raises(TrivyRegistryCredentialsUnsupported):
        TrivyAdapter().scan(
            image_reference=f"ghcr.io/team/service@{DIGEST}",
            workspace=workspace,
            username="synthetic-user",
            password=REGISTRY_PASSWORD,
        )


def test_trivy_adapter_rejects_oversized_report_and_cleans_it(
    tmp_path: Path,
    monkeypatch,
) -> None:
    _patch_registry_resolution(monkeypatch, "8.8.8.8")
    workspace = tmp_path / "workspace"
    workspace.mkdir()

    def runner(arguments: list[str], **_kwargs) -> None:
        Path(arguments[arguments.index("--output") + 1]).write_bytes(b"x" * 100)

    with pytest.raises(TrivyOutputTooLarge):
        TrivyAdapter(max_output_bytes=10, process_runner=runner).scan(
            image_reference=f"ghcr.io/team/service@{DIGEST}",
            workspace=workspace,
        )
    assert not (workspace / "trivy-report.json").exists()


def test_trivy_adapter_enforces_image_workspace_size_limit(
    tmp_path: Path,
    monkeypatch,
) -> None:
    _patch_registry_resolution(monkeypatch, "8.8.8.8")
    workspace = tmp_path / "workspace"
    workspace.mkdir()

    def runner(arguments: list[str], **_kwargs) -> None:
        Path(arguments[arguments.index("--output") + 1]).write_bytes(b"{}")
        (workspace / "image-layers.cache").write_bytes(b"x" * 100)

    with pytest.raises(TrivyImageTooLarge):
        TrivyAdapter(
            max_image_size_bytes=50,
            process_runner=runner,
        ).scan(
            image_reference=f"alpine:3.20@{DIGEST}",
            workspace=workspace,
        )


@pytest.mark.parametrize(
    "image_reference",
    [
        "127.0.0.1:5000/acme/widget:latest",
        "10.0.0.8:5000/acme/widget:latest",
        "169.254.169.254:5000/acme/widget:latest",
    ],
)
def test_trivy_adapter_rejects_non_public_registry_ip_before_execution(
    tmp_path: Path,
    image_reference: str,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    calls = []

    def runner(*_args, **_kwargs) -> None:
        calls.append(True)

    with pytest.raises(TrivyInvalidImage):
        TrivyAdapter(process_runner=runner).scan(
            image_reference=image_reference,
            workspace=workspace,
        )
    assert calls == []


@pytest.mark.parametrize(
    "resolved_addresses",
    [
        ("10.0.0.8",),
        ("8.8.8.8", "192.168.1.10"),
        (),
    ],
)
def test_trivy_adapter_rejects_dns_names_resolving_to_non_public_addresses(
    tmp_path: Path,
    monkeypatch,
    resolved_addresses: tuple[str, ...],
) -> None:
    _patch_registry_resolution(monkeypatch, *resolved_addresses)
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    calls = []

    def runner(*_args, **_kwargs) -> None:
        calls.append(True)

    with pytest.raises(TrivyInvalidImage):
        TrivyAdapter(process_runner=runner).scan(
            image_reference="ghcr.io/acme/widget:latest",
            workspace=workspace,
        )
    assert calls == []


def test_trivy_adapter_rejects_unapproved_registry_host_before_dns_or_execution(
    tmp_path: Path,
    monkeypatch,
) -> None:
    def unexpected_resolution(*_args, **_kwargs):
        raise AssertionError("unapproved hosts must be rejected before DNS resolution")

    monkeypatch.setattr(
        "app.scanners.adapters.trivy.socket.getaddrinfo",
        unexpected_resolution,
    )
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    calls = []

    def runner(*_args, **_kwargs) -> None:
        calls.append(True)

    with pytest.raises(TrivyInvalidImage):
        TrivyAdapter(process_runner=runner).scan(
            image_reference="unapproved.example/acme/widget:latest",
            workspace=workspace,
        )
    assert calls == []


def test_container_image_registration_queue_scan_and_scan_history(
    client,
    database_engine,
    tmp_path: Path,
) -> None:
    tenant_id, repository_id, authorization = _create_tenant_repository(database_engine)
    settings = get_settings()
    settings.registry_credentials_encryption_key = SecretStr(
        Fernet.generate_key().decode("ascii")
    )
    registered = _register_image(
        client,
        tenant_id=tenant_id,
        repository_id=repository_id,
        authorization=authorization,
    )
    assert registered.status_code == 201, registered.text
    image_json = registered.json()
    assert image_json["digest"] == DIGEST
    assert image_json["registry_host"] == "index.docker.io"
    assert image_json["has_registry_credentials"] is False
    assert REGISTRY_PASSWORD not in registered.text
    image_id = uuid.UUID(image_json["id"])

    with Session(database_engine) as db:
        image = db.get(ContainerImage, image_id)
        assert image is not None
        assert REGISTRY_PASSWORD not in (image.encrypted_credentials or "")
        assert image.encrypted_credentials is None

    scan_response = client.post(
        f"/api/v1/tenants/{tenant_id}/container-images/{image_id}/scans",
        headers={"Authorization": authorization},
    )
    assert scan_response.status_code == 202, scan_response.text
    scan_id = uuid.UUID(scan_response.json()["id"])
    assert scan_response.json()["state"] == "QUEUED"

    with Session(database_engine) as db:
        assert db.scalar(select(func.count()).select_from(ContainerScanOutbox)) == 1

    workspace_root = tmp_path / "workspaces"
    workspace_root.mkdir(mode=0o700)
    settings.scan_workspace_dir = str(workspace_root)
    dispatched: list[uuid.UUID] = []
    factory = _factory(database_engine)
    assert dispatch_due_container_outbox(
        factory,
        enqueue=dispatched.append,
    ) == 1
    assert dispatched == [scan_id]
    assert dispatch_due_container_outbox(
        factory,
        enqueue=dispatched.append,
    ) == 0

    adapter = FakeTrivyAdapter(_report())
    process_container_scan(
        scan_id,
        session_factory=factory,
        adapter=adapter,
    )
    process_container_scan(
        scan_id,
        session_factory=factory,
        adapter=adapter,
    )
    assert adapter.calls == 1
    assert adapter.last_arguments is not None
    assert adapter.last_arguments["image_reference"] == f"alpine:3.20@{DIGEST}"
    assert adapter.last_arguments["username"] is None
    assert adapter.last_arguments["password"] is None

    with Session(database_engine) as db:
        scan = db.get(ContainerScan, scan_id)
        image = db.get(ContainerImage, image_id)
        assert scan is not None and scan.state == ContainerScanState.COMPLETED
        assert scan.scanned_digest == DIGEST
        assert scan.report_sha256
        assert image is not None and image.digest == DIGEST
        findings = list(
            db.scalars(
                select(ContainerFinding).where(
                    ContainerFinding.container_scan_id == scan_id
                )
            )
        )
        assert len(findings) == 3

    history = client.get(
        f"/api/v1/tenants/{tenant_id}/container-images/{image_id}/scans",
        headers={"Authorization": authorization},
    )
    assert history.status_code == 200
    assert history.json()["total"] == 1
    assert history.json()["scans"][0]["scanned_digest"] == DIGEST

    finding_list = client.get(
        f"/api/v1/tenants/{tenant_id}/container-scans/{scan_id}/findings",
        headers={"Authorization": authorization},
    )
    assert finding_list.status_code == 200
    assert finding_list.json()["total"] == 3
    cve_finding = next(
        finding
        for finding in finding_list.json()["findings"]
        if finding["vulnerability_id"] == "CVE-2024-12345"
    )
    assert cve_finding["component_purl"] == "pkg:apk/alpine/libssl3@3.2.0-r0"
    assert cve_finding["remediation_status"] == "OPEN"

    updated = client.patch(
        f"/api/v1/tenants/{tenant_id}/container-findings/{cve_finding['id']}/remediation",
        headers={"Authorization": authorization},
        json={
            "status": "ACKNOWLEDGED",
            "justification": "Tracked in the synthetic remediation test case.",
        },
    )
    assert updated.status_code == 200, updated.text
    assert updated.json()["remediation_status"] == "ACKNOWLEDGED"


def test_container_image_registration_rejects_invalid_digest_and_duplicate(
    client,
    database_engine,
) -> None:
    tenant_id, repository_id, authorization = _create_tenant_repository(database_engine)
    invalid = _register_image(
        client,
        tenant_id=tenant_id,
        repository_id=repository_id,
        authorization=authorization,
        reference="registry.test/team/service@sha256:bad",
    )
    assert invalid.status_code == 422

    valid = _register_image(
        client,
        tenant_id=tenant_id,
        repository_id=repository_id,
        authorization=authorization,
    )
    assert valid.status_code == 201, valid.text
    duplicate = _register_image(
        client,
        tenant_id=tenant_id,
        repository_id=repository_id,
        authorization=authorization,
    )
    assert duplicate.status_code == 409


def test_container_image_and_history_are_tenant_and_role_scoped(
    client,
    database_engine,
) -> None:
    tenant_id, repository_id, authorization = _create_tenant_repository(database_engine)
    registered = _register_image(
        client,
        tenant_id=tenant_id,
        repository_id=repository_id,
        authorization=authorization,
    )
    image_id = registered.json()["id"]

    other_tenant, _other_repo, other_auth = _create_tenant_repository(
        database_engine,
        role=Role.OWNER,
    )
    hidden = client.get(
        f"/api/v1/tenants/{other_tenant}/container-images/{image_id}/scans",
        headers={"Authorization": other_auth},
    )
    assert hidden.status_code == 404

    viewer_tenant, viewer_repository, _ = _create_tenant_repository(
        database_engine,
        role=Role.VIEWER,
    )
    viewer_user_id: uuid.UUID
    with Session(database_engine) as db:
        viewer_user_id = db.scalar(
            select(Membership.user_id).where(
                Membership.tenant_id == viewer_tenant
            )
        )
    viewer_token, _ = issue_access_token(viewer_user_id)
    denied = _register_image(
        client,
        tenant_id=viewer_tenant,
        repository_id=viewer_repository,
        authorization=f"Bearer {viewer_token}",
    )
    assert denied.status_code == 403


@pytest.mark.parametrize("failure_kind", ["missing_image", "registry_outage"])
def test_missing_image_and_registry_outage_retry_with_a_bounded_limit(
    client,
    database_engine,
    tmp_path: Path,
    failure_kind: str,
) -> None:
    tenant_id, repository_id, authorization = _create_tenant_repository(database_engine)
    registered = _register_image(
        client,
        tenant_id=tenant_id,
        repository_id=repository_id,
        authorization=authorization,
    )
    image_id = registered.json()["id"]
    scan_response = client.post(
        f"/api/v1/tenants/{tenant_id}/container-images/{image_id}/scans",
        headers={"Authorization": authorization},
    )
    scan_id = uuid.UUID(scan_response.json()["id"])
    with Session(database_engine) as db:
        scan = db.get(ContainerScan, scan_id)
        assert scan is not None
        scan.max_attempts = 2
        outbox = db.scalar(
            select(ContainerScanOutbox).where(ContainerScanOutbox.scan_id == scan_id)
        )
        assert outbox is not None
        outbox.published_at = datetime.now(timezone.utc)
        db.commit()
    settings = get_settings()
    workspace_root = tmp_path / f"workspaces-{failure_kind}"
    workspace_root.mkdir(mode=0o700)
    settings.scan_workspace_dir = str(workspace_root)
    failing_adapter = FakeTrivyAdapter(error=TrivyExecutionError())
    factory = _factory(database_engine)

    process_container_scan(scan_id, session_factory=factory, adapter=failing_adapter)
    with Session(database_engine) as db:
        scan = db.get(ContainerScan, scan_id)
        assert scan is not None
        assert scan.state == ContainerScanState.RETRYING
        assert scan.attempt_count == 1
        pending_outbox = list(
            db.scalars(
                select(ContainerScanOutbox).where(
                    ContainerScanOutbox.scan_id == scan_id,
                    ContainerScanOutbox.published_at.is_(None),
                )
            )
        )
        assert len(pending_outbox) == 1

    with Session(database_engine) as db:
        scan = db.get(ContainerScan, scan_id)
        assert scan is not None
        scan.next_attempt_at = datetime.now(timezone.utc) - timedelta(seconds=1)
        db.commit()
    process_container_scan(scan_id, session_factory=factory, adapter=failing_adapter)

    with Session(database_engine) as db:
        scan = db.get(ContainerScan, scan_id)
        assert scan is not None
        assert scan.state == ContainerScanState.FAILED
        assert scan.attempt_count == 2
        assert db.scalar(
            select(func.count()).select_from(ContainerFinding).where(
                ContainerFinding.container_scan_id == scan_id
            )
        ) == 0


def test_private_registry_password_is_not_returned_when_key_is_missing(
    client,
    database_engine,
) -> None:
    settings = get_settings()
    settings.registry_credentials_encryption_key = None
    tenant_id, repository_id, authorization = _create_tenant_repository(database_engine)
    response = _register_image(
        client,
        tenant_id=tenant_id,
        repository_id=repository_id,
        authorization=authorization,
        credentials=True,
    )
    assert response.status_code == 503
    assert REGISTRY_PASSWORD not in response.text


def test_private_registry_credentials_are_encrypted_and_never_returned(
    client,
    database_engine,
) -> None:
    settings = get_settings()
    settings.registry_credentials_encryption_key = SecretStr(
        Fernet.generate_key().decode("ascii")
    )
    tenant_id, repository_id, authorization = _create_tenant_repository(database_engine)
    response = _register_image(
        client,
        tenant_id=tenant_id,
        repository_id=repository_id,
        authorization=authorization,
        reference=f"registry.test/team/service@{DIGEST}",
        credentials=True,
    )
    assert response.status_code == 201, response.text
    assert response.json()["has_registry_credentials"] is True
    assert REGISTRY_PASSWORD not in response.text
    with Session(database_engine) as db:
        image = db.scalar(
            select(ContainerImage).where(
                ContainerImage.id == uuid.UUID(response.json()["id"])
            )
        )
        assert image is not None
        assert image.encrypted_credentials is not None
        assert REGISTRY_PASSWORD not in image.encrypted_credentials
        assert decrypt_registry_credentials(image.encrypted_credentials) == (
            "synthetic-user",
            REGISTRY_PASSWORD,
        )


def test_tag_scan_records_registry_digest_and_pins_subsequent_scans(
    client,
    database_engine,
    tmp_path: Path,
) -> None:
    tenant_id, repository_id, authorization = _create_tenant_repository(database_engine)
    registered = _register_image(
        client,
        tenant_id=tenant_id,
        repository_id=repository_id,
        authorization=authorization,
        reference="alpine:3.20",
    )
    assert registered.status_code == 201, registered.text
    image_id = registered.json()["id"]
    settings = get_settings()
    workspace_root = tmp_path / "tag-pin-workspaces"
    workspace_root.mkdir(mode=0o700)
    settings.scan_workspace_dir = str(workspace_root)
    factory = _factory(database_engine)

    first_scan = client.post(
        f"/api/v1/tenants/{tenant_id}/container-images/{image_id}/scans",
        headers={"Authorization": authorization},
    )
    first_adapter = FakeTrivyAdapter(_report())
    process_container_scan(
        uuid.UUID(first_scan.json()["id"]),
        session_factory=factory,
        adapter=first_adapter,
    )
    assert first_adapter.last_arguments is not None
    assert first_adapter.last_arguments["image_reference"] == "alpine:3.20"
    with Session(database_engine) as db:
        image = db.get(ContainerImage, uuid.UUID(image_id))
        assert image is not None
        assert image.digest == DIGEST

    second_scan = client.post(
        f"/api/v1/tenants/{tenant_id}/container-images/{image_id}/scans",
        headers={"Authorization": authorization},
    )
    second_adapter = FakeTrivyAdapter(_report())
    process_container_scan(
        uuid.UUID(second_scan.json()["id"]),
        session_factory=factory,
        adapter=second_adapter,
    )
    assert second_adapter.last_arguments is not None
    assert second_adapter.last_arguments["image_reference"] == f"alpine:3.20@{DIGEST}"


def test_abandoned_container_scan_is_requeued_after_lease_expiry(
    client,
    database_engine,
    tmp_path: Path,
) -> None:
    tenant_id, repository_id, authorization = _create_tenant_repository(database_engine)
    registered = _register_image(
        client,
        tenant_id=tenant_id,
        repository_id=repository_id,
        authorization=authorization,
    )
    scan_response = client.post(
        f"/api/v1/tenants/{tenant_id}/container-images/{registered.json()['id']}/scans",
        headers={"Authorization": authorization},
    )
    scan_id = uuid.UUID(scan_response.json()["id"])
    now = datetime.now(timezone.utc)
    with Session(database_engine) as db:
        scan = db.get(ContainerScan, scan_id)
        assert scan is not None
        scan.state = ContainerScanState.RUNNING
        scan.attempt_count = 1
        scan.lease_expires_at = now
        db.commit()
    workspace_root = tmp_path / "recovery-workspaces"
    workspace_root.mkdir(mode=0o700)
    get_settings().scan_workspace_dir = str(workspace_root)

    recovered = recover_abandoned_container_scans(
        _factory(database_engine),
        now=now,
    )

    assert recovered == 1
    with Session(database_engine) as db:
        scan = db.get(ContainerScan, scan_id)
        assert scan is not None
        assert scan.state == ContainerScanState.RETRYING
        assert scan.last_error_code == "worker_lost"
        assert db.scalar(
            select(func.count()).select_from(ContainerScanOutbox).where(
                ContainerScanOutbox.scan_id == scan_id
            )
        ) == 2
