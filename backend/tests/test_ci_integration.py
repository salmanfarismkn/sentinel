import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import UUID, uuid4

from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from app.core import config
from app.db.models import (
    CIRepositoryCredential,
    ScanJob,
    ScanJobOutbox,
    ScanJobStage,
    ScanJobState,
)
from app.services import scan_pipeline
from app.services.scan_execution import process_scan_job

PASSWORD = "correct-horse-battery-staple"
COMMIT = "a" * 40


def _owner_headers(client: TestClient, email: str = "ci-owner@example.com") -> dict[str, str]:
    registered = client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": PASSWORD},
    )
    assert registered.status_code == 201, registered.text
    login = client.post(
        "/api/v1/auth/token",
        json={"email": email, "password": PASSWORD},
    )
    assert login.status_code == 200, login.text
    return {"Authorization": f"Bearer {login.json()['access_token']}"}


def _repository(
    client: TestClient,
    headers: dict[str, str],
    *,
    tenant_name: str = "CI tenant",
) -> tuple[str, str]:
    tenant_response = client.post(
        "/api/v1/tenants",
        headers=headers,
        json={"name": tenant_name},
    )
    assert tenant_response.status_code == 201, tenant_response.text
    tenant_id = tenant_response.json()["id"]
    repository_response = client.post(
        f"/api/v1/tenants/{tenant_id}/repositories",
        headers=headers,
        json={
            "provider": "github",
            "external_repository_id": f"ci-{tenant_name}",
            "full_name": "acme/ci-service",
            "clone_url": "https://github.com/acme/ci-service.git",
            "default_branch": "main",
            "visibility": "private",
        },
    )
    assert repository_response.status_code == 201, repository_response.text
    return tenant_id, repository_response.json()["id"]


def _create_credential(
    client: TestClient,
    headers: dict[str, str],
    tenant_id: str,
    repository_id: str,
    *,
    name: str = "github-actions",
    scopes: list[str] | None = None,
    expires_at: datetime | None = None,
) -> dict:
    payload: dict[str, object] = {"name": name}
    if scopes is not None:
        payload["scopes"] = scopes
    if expires_at is not None:
        payload["expires_at"] = expires_at.isoformat()
    response = client.post(
        f"/api/v1/tenants/{tenant_id}/repositories/{repository_id}/ci-credentials",
        headers=headers,
        json=payload,
    )
    assert response.status_code == 201, response.text
    return response.json()


def _make_sbom(*, timestamp: str = "2026-12-04T10:00:00Z") -> bytes:
    return json.dumps(
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.7",
            "serialNumber": "urn:uuid:1e2c89d6-cc7c-4c81-bbb7-0c1eaa6a2234",
            "version": 1,
            "metadata": {
                "timestamp": timestamp,
                "tools": {
                    "components": [
                        {"type": "application", "name": "syft", "version": "1.57.2"}
                    ]
                },
                "component": {"bom-ref": "root-ref", "type": "application", "name": "."},
            },
            "components": [],
            "dependencies": [],
        }
    ).encode()


def _submit(
    client: TestClient,
    *,
    repository_id: str,
    token: str,
    content: bytes,
    commit_sha: str = COMMIT,
):
    return client.post(
        f"/api/v1/ci/repositories/{repository_id}/scan-submissions",
        params={"commit_sha": commit_sha, "branch": "main"},
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/vnd.cyclonedx+json",
        },
        content=content,
    )


def test_ci_credentials_are_one_time_rotatable_and_revocable(
    client: TestClient,
    database_engine,
) -> None:
    headers = _owner_headers(client)
    tenant_id, repository_id = _repository(client, headers)
    credential = _create_credential(client, headers, tenant_id, repository_id)
    credential_id = credential["id"]
    original_token = credential["token"]
    assert credential["scopes"] == ["scan:submit", "scan:read", "decision:evaluate"]

    with Session(database_engine) as db:
        record = db.get(CIRepositoryCredential, UUID(credential_id))
        assert record is not None
        assert record.secret_hash not in original_token
        assert record.secret_hash != original_token

    listed = client.get(
        f"/api/v1/tenants/{tenant_id}/repositories/{repository_id}/ci-credentials",
        headers=headers,
    )
    assert listed.status_code == 200
    assert "token" not in listed.text

    rotate = client.post(
        f"/api/v1/tenants/{tenant_id}/repositories/{repository_id}/ci-credentials/"
        f"{credential_id}/rotate",
        headers=headers,
    )
    assert rotate.status_code == 200, rotate.text
    new_token = rotate.json()["token"]
    scan_id = str(uuid4())
    old_token_response = client.get(
        f"/api/v1/ci/scan-submissions/{scan_id}",
        headers={"Authorization": f"Bearer {original_token}"},
    )
    new_token_response = client.get(
        f"/api/v1/ci/scan-submissions/{scan_id}",
        headers={"Authorization": f"Bearer {new_token}"},
    )
    assert old_token_response.status_code == 401
    assert new_token_response.status_code == 404

    revoke = client.delete(
        f"/api/v1/tenants/{tenant_id}/repositories/{repository_id}/ci-credentials/"
        f"{credential_id}",
        headers=headers,
    )
    assert revoke.status_code == 204
    revoked_response = client.get(
        f"/api/v1/ci/scan-submissions/{scan_id}",
        headers={"Authorization": f"Bearer {new_token}"},
    )
    assert revoked_response.status_code == 401


def test_ci_submission_is_deduplicated_and_conflicting_content_rejected(
    client: TestClient,
    database_engine,
    tmp_path: Path,
) -> None:
    config.get_settings().sbom_artifact_dir = str(tmp_path / "artifacts")
    headers = _owner_headers(client)
    tenant_id, repository_id = _repository(client, headers)
    credential = _create_credential(client, headers, tenant_id, repository_id)
    token = credential["token"]
    sbom = _make_sbom()

    first = _submit(
        client,
        repository_id=repository_id,
        token=token,
        content=sbom,
    )
    assert first.status_code == 202, first.text
    assert first.json()["created"] is True
    duplicate = _submit(
        client,
        repository_id=repository_id,
        token=token,
        content=sbom,
    )
    assert duplicate.status_code == 200, duplicate.text
    assert duplicate.json()["created"] is False
    assert duplicate.json()["scan_id"] == first.json()["scan_id"]

    conflict = _submit(
        client,
        repository_id=repository_id,
        token=token,
        content=_make_sbom(timestamp="2026-12-04T11:00:00Z"),
    )
    assert conflict.status_code == 409

    with Session(database_engine) as db:
        assert db.scalar(select(func.count(ScanJob.id))) == 1
        assert db.scalar(select(func.count(ScanJobOutbox.id))) == 1


def test_ci_credential_cannot_submit_for_another_repository(
    client: TestClient,
    tmp_path: Path,
) -> None:
    config.get_settings().sbom_artifact_dir = str(tmp_path / "artifacts")
    headers = _owner_headers(client)
    tenant_id, repository_id = _repository(client, headers)
    _, other_repository_id = _repository(client, headers, tenant_name="Other tenant")
    credential = _create_credential(client, headers, tenant_id, repository_id)

    response = _submit(
        client,
        repository_id=other_repository_id,
        token=credential["token"],
        content=_make_sbom(),
    )
    assert response.status_code == 404


def test_ci_credential_admin_scope_and_expiry_enforcement(
    client: TestClient,
    database_engine,
) -> None:
    owner_headers = _owner_headers(client, "ci-admin@example.com")
    tenant_id, repository_id = _repository(client, owner_headers)

    developer_email = "ci-developer@example.com"
    registered = client.post(
        "/api/v1/auth/register",
        json={"email": developer_email, "password": PASSWORD},
    )
    assert registered.status_code == 201
    membership = client.post(
        f"/api/v1/tenants/{tenant_id}/memberships",
        headers=owner_headers,
        json={"email": developer_email, "role": "DEVELOPER"},
    )
    assert membership.status_code == 201, membership.text
    developer_login = client.post(
        "/api/v1/auth/token",
        json={"email": developer_email, "password": PASSWORD},
    )
    assert developer_login.status_code == 200
    developer_headers = {
        "Authorization": f"Bearer {developer_login.json()['access_token']}"
    }
    unauthorized_create = client.post(
        f"/api/v1/tenants/{tenant_id}/repositories/{repository_id}/ci-credentials",
        headers=developer_headers,
        json={"name": "developer-must-not-create"},
    )
    assert unauthorized_create.status_code == 403

    expires_at = datetime.now(timezone.utc) + timedelta(days=1)
    credential = _create_credential(
        client,
        owner_headers,
        tenant_id,
        repository_id,
        name="read-only",
        scopes=["scan:read"],
        expires_at=expires_at,
    )
    submit_forbidden = _submit(
        client,
        repository_id=repository_id,
        token=credential["token"],
        content=_make_sbom(),
    )
    assert submit_forbidden.status_code == 403

    with Session(database_engine) as db:
        stored_credential = db.get(CIRepositoryCredential, UUID(credential["id"]))
        assert stored_credential is not None
        stored_credential.expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
        db.commit()
    expired = client.get(
        f"/api/v1/ci/scan-submissions/{uuid4()}",
        headers={"Authorization": f"Bearer {credential['token']}"},
    )
    assert expired.status_code == 401


def test_ci_gate_returns_policy_decision_and_analysis_errors_as_error(
    client: TestClient,
    database_engine,
    monkeypatch,
    tmp_path: Path,
) -> None:
    config.get_settings().sbom_artifact_dir = str(tmp_path / "artifacts")
    headers = _owner_headers(client)
    tenant_id, repository_id = _repository(client, headers)
    credential = _create_credential(client, headers, tenant_id, repository_id)
    submission = _submit(
        client,
        repository_id=repository_id,
        token=credential["token"],
        content=_make_sbom(),
    )
    assert submission.status_code == 202, submission.text
    scan_id = submission.json()["scan_id"]

    vulnerability_calls: list[dict[str, object]] = []

    def fake_vulnerability_analysis(**kwargs: object) -> None:
        vulnerability_calls.append(kwargs)

    monkeypatch.setattr(
        scan_pipeline,
        "analyze_vulnerabilities",
        fake_vulnerability_analysis,
    )
    process_scan_job(
        UUID(scan_id),
        session_factory=sessionmaker(
            bind=database_engine,
            autoflush=False,
            expire_on_commit=False,
        ),
    )
    with Session(database_engine) as db:
        job = db.get(ScanJob, UUID(scan_id))
        assert job is not None
        assert job.state == ScanJobState.COMPLETED
        stage_names = list(
            db.scalars(
                select(ScanJobStage.stage_name).where(
                    ScanJobStage.scan_job_id == UUID(scan_id)
                )
            )
        )
        assert set(stage_names) == {"dependency_analysis", "vulnerabilities"}
    assert len(vulnerability_calls) == 1

    policy_response = client.post(
        f"/api/v1/tenants/{tenant_id}/policies",
        headers=headers,
        json={
            "name": "CI gate policy",
            "rules": [
                {
                    "id": "block-critical",
                    "condition": {
                        "field": "severity",
                        "operator": "equals",
                        "value": "CRITICAL",
                    },
                    "action": "BLOCK",
                    "on_missing": "PASS",
                }
            ],
        },
    )
    assert policy_response.status_code == 201, policy_response.text
    policy_id = policy_response.json()["id"]

    decision = client.post(
        f"/api/v1/ci/scan-submissions/{scan_id}/decision",
        headers={"Authorization": f"Bearer {credential['token']}"},
        json={"policy_id": policy_id},
    )
    assert decision.status_code == 200, decision.text
    assert decision.json()["outcome"] == "PASS"
    assert decision.json()["exit_code"] == 0
    assert decision.json()["decision_id"]

    with Session(database_engine) as db:
        job = db.get(ScanJob, UUID(scan_id))
        assert job is not None
        job.state = ScanJobState.FAILED
        db.commit()

    failed_status = client.get(
        f"/api/v1/ci/scan-submissions/{scan_id}",
        headers={"Authorization": f"Bearer {credential['token']}"},
    )
    assert failed_status.status_code == 200
    assert failed_status.json()["error_code"] == "analysis_failed"
    error_decision = client.post(
        f"/api/v1/ci/scan-submissions/{scan_id}/decision",
        headers={"Authorization": f"Bearer {credential['token']}"},
        json={"policy_id": policy_id},
    )
    assert error_decision.status_code == 200, error_decision.text
    assert error_decision.json()["outcome"] == "ERROR"
    assert error_decision.json()["exit_code"] == 20


def test_ci_submission_rejects_oversize_and_invalid_sbom(
    client: TestClient,
    tmp_path: Path,
) -> None:
    settings = config.get_settings()
    settings.scan_max_sbom_size_bytes = 25
    settings.sbom_artifact_dir = str(tmp_path / "artifacts")
    headers = _owner_headers(client)
    tenant_id, repository_id = _repository(client, headers)
    credential = _create_credential(client, headers, tenant_id, repository_id)

    oversized = _submit(
        client,
        repository_id=repository_id,
        token=credential["token"],
        content=b"x" * 26,
    )
    invalid = _submit(
        client,
        repository_id=repository_id,
        token=credential["token"],
        content=b'{"bomFormat":"SPDX"}',
        commit_sha="b" * 40,
    )
    assert oversized.status_code == 413
    assert invalid.status_code == 422
