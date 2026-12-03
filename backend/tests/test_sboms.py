import hashlib
import json
from pathlib import Path
import uuid

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from app.core import config
from app.core.config import get_settings
from app.db.models import (
    GitHubConnection,
    GitHubCredentialType,
    Membership,
    Repository,
    RepositoryProvider,
    RepositoryVisibility,
    Role,
    ScanJob,
    ScanSBOM,
    ScanSBOMComponent,
    ScanSBOMDependency,
    Tenant,
    User,
)
from app.integrations.github.credentials import encrypt_token
from app.services.auth import hash_password, issue_access_token
from app.services.scan_execution import process_scan_job

COMMIT = "e" * 40


def create_scan_job(
    client,
    database_engine,
    *,
    role: Role = Role.OWNER,
    commit_sha: str = COMMIT,
    branch: str = "main",
):
    with Session(database_engine) as db:
        user = User(
            email=f"sbom-{uuid.uuid4()}@example.com",
            password_hash=hash_password("test-password"),
        )
        tenant = Tenant(name="SBOM tenant")
        db.add_all([user, tenant])
        db.flush()
        db.add(Membership(tenant_id=tenant.id, user_id=user.id, role=role))
        repository = Repository(
            tenant_id=tenant.id,
            provider=RepositoryProvider.GITHUB,
            external_repository_id=str(uuid.uuid4()),
            full_name="acme/service",
            clone_url="https://github.com/acme/service.git",
            default_branch="main",
            visibility=RepositoryVisibility.PRIVATE,
        )
        db.add(repository)
        db.commit()
        user_id, tenant_id, repository_id, external_id = (
            user.id,
            tenant.id,
            repository.id,
            repository.external_repository_id,
        )

    token, _ = issue_access_token(user_id)
    headers = {"Authorization": f"Bearer {token}"}
    response = client.post(
        f"/api/v1/tenants/{tenant_id}/repositories/{repository_id}/scan-jobs",
        headers=headers,
        json={"commit_sha": commit_sha, "branch": branch},
    )
    assert response.status_code == 201, response.text
    with Session(database_engine) as db:
        db.add(
            GitHubConnection(
                tenant_id=tenant_id,
                credential_type=GitHubCredentialType.PERSONAL_ACCESS_TOKEN,
                encrypted_token=encrypt_token("fixture-token"),
                github_user_id="123",
                github_login="fixture",
            )
        )
        db.commit()
    return (
        uuid.UUID(response.json()["id"]),
        user_id,
        tenant_id,
        repository_id,
        external_id,
        headers,
    )


def session_factory(database_engine):
    return sessionmaker(bind=database_engine, autoflush=False, expire_on_commit=False)


def make_sbom(*, include_components: bool = True, request_version: str = "2.32.3") -> bytes:
    components: list[dict[str, object]] = []
    dependencies: list[dict[str, object]] = []
    if include_components:
        components = [
            {
                "bom-ref": "requests-ref",
                "type": "library",
                "name": "requests",
                "version": request_version,
                "purl": f"pkg:pypi/requests@{request_version}",
                "supplier": {"name": "Python Packaging Authority"},
                "licenses": [{"license": {"id": "Apache-2.0"}}],
                "hashes": [{"alg": "SHA-256", "content": "abc123"}],
            },
            {"bom-ref": "manifest-ref", "type": "file", "name": "/requirements.txt"},
        ]
        dependencies = [
            {"ref": "root-ref", "dependsOn": ["requests-ref"]},
            {"ref": "requests-ref", "dependsOn": ["manifest-ref"]},
        ]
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
            "components": components,
            "dependencies": dependencies,
        }
    ).encode()


class FakeGitHubClient:
    response_size_kb = 1
    external_repository_id = ""

    def __init__(self, *_args, **_kwargs) -> None:
        pass

    def __enter__(self):
        return self

    def __exit__(self, *_args) -> None:
        pass

    def get_repository(self, owner: str, repository: str) -> dict[str, object]:
        return {
            "id": self.external_repository_id,
            "full_name": f"{owner}/{repository}",
            "size": self.response_size_kb,
        }


class FakeCheckoutAdapter:
    write_manifest = True

    def checkout(self, *, workspace: Path, **_kwargs) -> Path:
        path = workspace / "repository"
        path.mkdir()
        if self.write_manifest:
            (path / "requirements.txt").write_text("requests==2.32.3\n", encoding="utf-8")
        return path


class FakeSyftAdapter:
    content = make_sbom()

    def generate(self, *, output_path: Path, **_kwargs) -> bytes:
        output_path.write_bytes(self.content)
        return self.content


class FakeGrypeAdapter:
    content = json.dumps(
        {"descriptor": {"name": "grype", "version": "0.122.1"}, "matches": []}
    ).encode()

    def scan(self, **_kwargs) -> bytes:
        return self.content


class FakeGitleaksAdapter:
    def scan(self, **_kwargs) -> bytes:
        return b"[]"


def install_pipeline_fakes(
    monkeypatch,
    external_repository_id: str,
    *,
    empty_repository: bool = False,
) -> None:
    from app.services import scan_pipeline

    FakeGitHubClient.external_repository_id = external_repository_id
    FakeGitHubClient.response_size_kb = 1
    FakeCheckoutAdapter.write_manifest = not empty_repository
    monkeypatch.setattr(scan_pipeline, "GitHubAPIClient", FakeGitHubClient)
    monkeypatch.setattr(scan_pipeline, "GitCheckoutAdapter", FakeCheckoutAdapter)
    monkeypatch.setattr(scan_pipeline, "SyftAdapter", FakeSyftAdapter)
    monkeypatch.setattr(scan_pipeline, "GrypeAdapter", FakeGrypeAdapter)
    monkeypatch.setattr(scan_pipeline, "GitleaksAdapter", FakeGitleaksAdapter)


def configure_storage(settings, tmp_path: Path) -> None:
    for current_settings in (settings, config.get_settings()):
        current_settings.sbom_artifact_dir = str(tmp_path / "artifacts")
        current_settings.scan_workspace_dir = str(tmp_path / "workspaces")


def test_scan_job_persists_sbom_components_dependencies_and_authorized_download(
    client,
    database_engine,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    settings = get_settings()
    configure_storage(settings, tmp_path)
    (
        scan_job_id,
        _user_id,
        tenant_id,
        repository_id,
        external_id,
        headers,
    ) = create_scan_job(client, database_engine)
    install_pipeline_fakes(monkeypatch, external_id)

    process_scan_job(scan_job_id, session_factory=session_factory(database_engine))
    process_scan_job(scan_job_id, session_factory=session_factory(database_engine))

    with Session(database_engine) as db:
        job = db.get(ScanJob, scan_job_id)
        sbom = db.scalar(select(ScanSBOM).where(ScanSBOM.scan_job_id == scan_job_id))
        assert job is not None and job.state.value == "completed"
        assert sbom is not None
        assert sbom.repository_id == repository_id
        assert sbom.commit_sha == COMMIT
        assert sbom.tool_name == "syft"
        assert sbom.tool_version == "1.57.2"
        assert sbom.sha256 == hashlib.sha256(FakeSyftAdapter.content).hexdigest()
        assert db.scalar(select(func.count()).select_from(ScanSBOM)) == 1
        assert db.scalar(select(func.count()).select_from(ScanSBOMComponent)) == 2
        assert db.scalar(select(func.count()).select_from(ScanSBOMDependency)) == 2

    base_url = f"/api/v1/tenants/{tenant_id}/scan-jobs/{scan_job_id}/sbom"
    downloaded = client.get(base_url, headers=headers)
    assert downloaded.status_code == 200
    assert downloaded.content == FakeSyftAdapter.content
    assert downloaded.headers["content-type"].startswith("application/vnd.cyclonedx+json")

    components = client.get(f"{base_url}/components", headers=headers)
    assert components.status_code == 200
    assert components.json()["sbom"]["commit_sha"] == COMMIT
    assert components.json()["sbom"]["sha256"] == hashlib.sha256(
        FakeSyftAdapter.content
    ).hexdigest()
    assert components.json()["total"] == 2
    assert next(item for item in components.json()["components"] if item["purl"])[
        "licenses"
    ] == ["Apache-2.0"]

    dependencies = client.get(f"{base_url}/dependencies", headers=headers)
    assert dependencies.status_code == 200
    assert dependencies.json()["total"] == 2
    assert dependencies.json()["dependencies"][0]["source_ref"] == "requests-ref"


def test_empty_repository_scan_persists_a_real_empty_sbom(
    client,
    database_engine,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    settings = get_settings()
    configure_storage(settings, tmp_path)
    scan_job_id, _user, tenant_id, _repository, external_id, headers = create_scan_job(
        client,
        database_engine,
    )
    install_pipeline_fakes(monkeypatch, external_id, empty_repository=True)
    monkeypatch.setattr(FakeSyftAdapter, "content", make_sbom(include_components=False))

    process_scan_job(scan_job_id, session_factory=session_factory(database_engine))

    result = client.get(
        f"/api/v1/tenants/{tenant_id}/scan-jobs/{scan_job_id}/sbom/components",
        headers=headers,
    )
    assert result.status_code == 200
    assert result.json()["total"] == 0
    assert result.json()["components"] == []


def test_dependency_history_compares_consecutive_commits_and_is_tenant_scoped(
    client,
    database_engine,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    settings = get_settings()
    configure_storage(settings, tmp_path)
    (
        first_job,
        _user_id,
        tenant_id,
        repository_id,
        external_id,
        headers,
    ) = create_scan_job(client, database_engine)
    install_pipeline_fakes(monkeypatch, external_id)
    monkeypatch.setattr(FakeSyftAdapter, "content", make_sbom(request_version="2.32.3"))
    process_scan_job(first_job, session_factory=session_factory(database_engine))

    next_commit = "f" * 40
    response = client.post(
        f"/api/v1/tenants/{tenant_id}/repositories/{repository_id}/scan-jobs",
        headers=headers,
        json={"commit_sha": next_commit, "branch": "main"},
    )
    assert response.status_code == 201, response.text
    third_commit = "1" * 40
    third_response = client.post(
        f"/api/v1/tenants/{tenant_id}/repositories/{repository_id}/scan-jobs",
        headers=headers,
        json={"commit_sha": third_commit, "branch": "main"},
    )
    assert third_response.status_code == 201, third_response.text
    monkeypatch.setattr(FakeSyftAdapter, "content", make_sbom(request_version="2.32.5"))
    process_scan_job(
        uuid.UUID(third_response.json()["id"]),
        session_factory=session_factory(database_engine),
    )
    monkeypatch.setattr(FakeSyftAdapter, "content", make_sbom(request_version="2.32.4"))
    process_scan_job(
        uuid.UUID(response.json()["id"]),
        session_factory=session_factory(database_engine),
    )
    fourth_commit = "2" * 40
    fourth_response = client.post(
        f"/api/v1/tenants/{tenant_id}/repositories/{repository_id}/scan-jobs",
        headers=headers,
        json={"commit_sha": fourth_commit, "branch": "main"},
    )
    assert fourth_response.status_code == 201, fourth_response.text
    monkeypatch.setattr(FakeSyftAdapter, "content", make_sbom(request_version="2.32.5"))
    process_scan_job(
        uuid.UUID(fourth_response.json()["id"]),
        session_factory=session_factory(database_engine),
    )

    history = client.get(
        f"/api/v1/tenants/{tenant_id}/repositories/{repository_id}/dependency-history",
        headers=headers,
    )
    assert history.status_code == 200, history.text
    assert history.json()["total"] == 2
    assert history.json()["comparison_total"] == 3
    assert any(summary["change_count"] == 0 for summary in history.json()["comparisons"])
    changes_by_commit = {
        (change["previous_commit_sha"], change["current_commit_sha"]): change
        for change in history.json()["changes"]
    }
    assert set(changes_by_commit) == {
        (COMMIT, next_commit),
        (next_commit, third_commit),
    }
    assert all(change["branch"] == "main" for change in changes_by_commit.values())
    assert all(change["change_kind"] == "version_upgrade" for change in changes_by_commit.values())
    assert all(change["classification"] == "VERSION_CHANGE" for change in changes_by_commit.values())

    _other_job, _other_user, other_tenant, _other_repo, _id, other_headers = create_scan_job(
        client,
        database_engine,
    )
    denied = client.get(
        f"/api/v1/tenants/{other_tenant}/repositories/{repository_id}/dependency-history",
        headers=other_headers,
    )
    assert denied.status_code == 404


def test_syft_failure_records_stage_error_and_cleans_workspace(
    client,
    database_engine,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    from app.scanners.adapters.syft import SyftTimeout
    from app.services import scan_pipeline

    settings = get_settings()
    settings.scan_job_max_attempts = 1
    config.get_settings().scan_job_max_attempts = 1
    configure_storage(settings, tmp_path)
    scan_job_id, _user, _tenant, _repository, external_id, _headers = create_scan_job(
        client,
        database_engine,
    )
    install_pipeline_fakes(monkeypatch, external_id)

    class TimedOutSyft:
        def generate(self, **_kwargs) -> bytes:
            raise SyftTimeout

    monkeypatch.setattr(scan_pipeline, "SyftAdapter", TimedOutSyft)
    process_scan_job(scan_job_id, session_factory=session_factory(database_engine))

    with Session(database_engine) as db:
        job = db.get(ScanJob, scan_job_id)
        assert job is not None
        assert job.state.value == "failed"
        assert job.last_error_code == "syft_timeout"
        assert db.scalar(select(func.count()).select_from(ScanSBOM)) == 0
    assert list((tmp_path / "workspaces").iterdir()) == []
    assert not (tmp_path / "artifacts").exists()


def test_tenant_cannot_download_another_tenants_sbom(
    client,
    database_engine,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    settings = get_settings()
    configure_storage(settings, tmp_path)
    scan_job_id, _user, tenant_id, _repository, external_id, _headers = create_scan_job(
        client,
        database_engine,
    )
    install_pipeline_fakes(monkeypatch, external_id)
    process_scan_job(scan_job_id, session_factory=session_factory(database_engine))
    _other_job, _other_user, other_tenant, _other_repo, _id, other_headers = create_scan_job(
        client,
        database_engine,
    )

    response = client.get(
        f"/api/v1/tenants/{other_tenant}/scan-jobs/{scan_job_id}/sbom",
        headers=other_headers,
    )
    assert response.status_code == 404


def test_github_repository_size_preflight_prevents_checkout(
    client,
    database_engine,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    from app.services import scan_pipeline

    settings = get_settings()
    settings.scan_job_max_attempts = 1
    settings.scan_max_repository_size_bytes = 1024
    config.get_settings().scan_job_max_attempts = 1
    config.get_settings().scan_max_repository_size_bytes = 1024
    configure_storage(settings, tmp_path)
    scan_job_id, _user, _tenant, _repository, external_id, _headers = create_scan_job(
        client,
        database_engine,
    )
    install_pipeline_fakes(monkeypatch, external_id)
    FakeGitHubClient.response_size_kb = 2

    class CheckoutMustNotRun:
        def checkout(self, **_kwargs) -> Path:
            pytest.fail("checkout must not start for an oversized repository")

    monkeypatch.setattr(scan_pipeline, "GitCheckoutAdapter", CheckoutMustNotRun)
    process_scan_job(scan_job_id, session_factory=session_factory(database_engine))

    with Session(database_engine) as db:
        job = db.get(ScanJob, scan_job_id)
        assert job is not None
        assert job.state.value == "failed"
        assert job.last_error_code == "repository_too_large"
        assert db.scalar(select(func.count()).select_from(ScanSBOM)) == 0
