import hashlib
import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID

from pydantic import SecretStr
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.routes import provenance as provenance_routes
from app.core.config import Settings
from app.db.models import (
    ArtifactProvenanceVerification,
    AuditEvent,
    ScanJob,
    ScanJobState,
    ScanSBOM,
)
from app.services.artifact_provenance import ProvenanceOutcome, verify_artifact_provenance
from app.services.policy_engine import collect_scan_facts, evaluate_policy
from app.schemas.policy import PolicyDefinition


WORKFLOW = "acme/service/.github/workflows/release.yml"
COMMIT = "a" * 40
PREDICATE = "https://slsa.dev/provenance/v1"


def _settings(workflows: list[str] | None = None) -> Settings:
    return Settings(
        provenance_trusted_workflows=[WORKFLOW] if workflows is None else workflows,
        github_attestation_token=SecretStr("test-token-not-for-logs"),
    )


def _verified_output(digest: str) -> str:
    return json.dumps(
        [
            {
                "verificationResult": {
                    "statement": {
                        "subject": [{"name": "sbom.cdx.json", "digest": {"sha256": digest}}],
                        "predicateType": PREDICATE,
                        "predicate": {"buildDefinition": {}, "runDetails": {}},
                    },
                    "signature": {
                        "certificate": {
                            "subjectAlternativeName": f"https://github.com/{WORKFLOW}"
                        }
                    },
                    "verifiedTimestamps": [{"source": "rekor"}],
                }
            }
        ]
    )


def _invoke(
    artifact: Path,
    *,
    runner,
    repository: str = "acme/service",
    workflow: str = WORKFLOW,
    commit: str = COMMIT,
    settings: Settings | None = None,
):
    return verify_artifact_provenance(
        artifact_path=artifact,
        expected_sha256=hashlib.sha256(artifact.read_bytes()).hexdigest(),
        repository_full_name=repository,
        commit_sha=commit,
        workflow_identity=workflow,
        settings=settings or _settings(),
        runner=runner,
    )


def test_gh_verification_pins_repository_workflow_commit_and_artifact(tmp_path: Path) -> None:
    artifact = tmp_path / "sbom.cdx.json"
    artifact.write_bytes(b'{"bomFormat":"CycloneDX"}')
    expected_digest = hashlib.sha256(artifact.read_bytes()).hexdigest()
    calls = []

    def runner(command, **_kwargs):
        calls.append((command, _kwargs))
        return subprocess.CompletedProcess(command, 0, _verified_output(expected_digest), "")

    result = _invoke(artifact, runner=runner)

    assert result.status == "VERIFIED"
    assert result.predicate_type == PREDICATE
    command, kwargs = calls[0]
    assert command[command.index("--repo") + 1] == "acme/service"
    assert command[command.index("--signer-workflow") + 1] == WORKFLOW
    assert command[command.index("--source-digest") + 1] == COMMIT
    assert command[command.index("--predicate-type") + 1] == PREDICATE
    assert kwargs["env"]["GH_TOKEN"] == "test-token-not-for-logs"
    assert "test-token-not-for-logs" not in " ".join(command)


def test_gh_verification_preserves_configured_cli_auth_context(
    tmp_path: Path,
    monkeypatch,
) -> None:
    artifact = tmp_path / "sbom.cdx.json"
    artifact.write_bytes(b"sbom")
    config_directory = str(tmp_path / "gh-config")
    appdata_directory = str(tmp_path / "appdata")
    monkeypatch.setenv("GH_CONFIG_DIR", config_directory)
    monkeypatch.setenv("APPDATA", appdata_directory)
    captured_environment = {}

    def runner(command, **kwargs):
        captured_environment.update(kwargs["env"])
        return subprocess.CompletedProcess(
            command,
            0,
            _verified_output(hashlib.sha256(artifact.read_bytes()).hexdigest()),
            "",
        )

    result = _invoke(
        artifact,
        runner=runner,
        settings=Settings(
            provenance_trusted_workflows=[WORKFLOW],
            github_attestation_token=SecretStr(""),
        ),
    )

    assert result.status == "VERIFIED"
    assert captured_environment["GH_CONFIG_DIR"] == config_directory
    assert captured_environment["APPDATA"] == appdata_directory
    assert "GH_TOKEN" not in captured_environment


def test_modified_artifact_is_rejected_before_attestation_lookup(tmp_path: Path) -> None:
    artifact = tmp_path / "sbom.cdx.json"
    artifact.write_bytes(b"modified")
    called = False

    def runner(command, **_kwargs):
        nonlocal called
        called = True
        return subprocess.CompletedProcess(command, 0, "[]", "")

    result = verify_artifact_provenance(
        artifact_path=artifact,
        expected_sha256="b" * 64,
        repository_full_name="acme/service",
        commit_sha=COMMIT,
        workflow_identity=WORKFLOW,
        settings=_settings(),
        runner=runner,
    )

    assert result.status == "REJECTED"
    assert result.error_code == "ARTIFACT_DIGEST_MISMATCH"
    assert not called


def test_untrusted_workflow_is_rejected_without_external_verifier(tmp_path: Path) -> None:
    artifact = tmp_path / "sbom.cdx.json"
    artifact.write_bytes(b"sbom")
    called = False

    def runner(command, **_kwargs):
        nonlocal called
        called = True
        return subprocess.CompletedProcess(command, 0, "[]", "")

    result = _invoke(
        artifact,
        runner=runner,
        workflow="acme/service/.github/workflows/untrusted.yml",
    )

    assert result.status == "REJECTED"
    assert result.error_code == "UNTRUSTED_WORKFLOW"
    assert not called


def test_invalid_signature_or_wrong_repository_is_rejected(tmp_path: Path) -> None:
    artifact = tmp_path / "sbom.cdx.json"
    artifact.write_bytes(b"sbom")
    calls = []

    def runner(command, **_kwargs):
        calls.append(command)
        return subprocess.CompletedProcess(command, 1, "", "signature verification failed")

    result = _invoke(artifact, runner=runner)

    assert result.status == "REJECTED"
    assert result.error_code == "ATTESTATION_VERIFICATION_FAILED"
    assert calls[0][calls[0].index("--repo") + 1] == "acme/service"


def test_missing_attestation_is_persistable_rejection(tmp_path: Path) -> None:
    artifact = tmp_path / "sbom.cdx.json"
    artifact.write_bytes(b"sbom")

    def runner(command, **_kwargs):
        return subprocess.CompletedProcess(command, 1, "", "no attestations found")

    result = _invoke(artifact, runner=runner)

    assert result.status == "REJECTED"
    assert result.error_code == "ATTESTATION_MISSING"


def test_github_authentication_failure_is_an_error_not_an_invalid_attestation(
    tmp_path: Path,
) -> None:
    artifact = tmp_path / "sbom.cdx.json"
    artifact.write_bytes(b"sbom")

    def runner(command, **_kwargs):
        return subprocess.CompletedProcess(
            command,
            1,
            "",
            "To get started with GitHub CLI, please run: gh auth login",
        )

    result = _invoke(artifact, runner=runner)

    assert result.status == "ERROR"
    assert result.error_code == "VERIFIER_AUTHENTICATION_FAILED"


def test_github_authorization_failure_is_distinct_from_invalid_attestation(
    tmp_path: Path,
) -> None:
    artifact = tmp_path / "sbom.cdx.json"
    artifact.write_bytes(b"sbom")

    def runner(command, **_kwargs):
        return subprocess.CompletedProcess(
            command,
            1,
            "",
            "HTTP 403: Resource not accessible by integration",
        )

    result = _invoke(artifact, runner=runner)

    assert result.status == "ERROR"
    assert result.error_code == "VERIFIER_AUTHORIZATION_FAILED"


def test_wrong_commit_and_malformed_provenance_fail_closed(tmp_path: Path) -> None:
    artifact = tmp_path / "sbom.cdx.json"
    artifact.write_bytes(b"sbom")
    calls = []

    def runner(command, **kwargs):
        calls.append(command)
        return subprocess.CompletedProcess(
            command,
            0,
            json.dumps([{"verificationResult": {"statement": {"predicateType": PREDICATE}}}]),
            "",
        )

    result = _invoke(artifact, runner=runner, commit="c" * 40)

    assert result.status == "REJECTED"
    assert result.error_code == "MALFORMED_OR_MISMATCHED_PROVENANCE"
    assert calls[0][calls[0].index("--source-digest") + 1] == "c" * 40


def test_provenance_api_persists_result_and_enforces_scan_tenant(
    client,
    database_engine,
    tmp_path: Path,
    monkeypatch,
) -> None:
    email = "provenance-api@example.com"
    assert client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": "correct-horse-battery-staple"},
    ).status_code == 201
    token = client.post(
        "/api/v1/auth/token",
        json={"email": email, "password": "correct-horse-battery-staple"},
    )
    headers = {"Authorization": f"Bearer {token.json()['access_token']}"}
    tenant = client.post("/api/v1/tenants", headers=headers, json={"name": "Provenance API"})
    other_tenant = client.post(
        "/api/v1/tenants",
        headers=headers,
        json={"name": "Other Provenance API"},
    )
    tenant_id = UUID(tenant.json()["id"])
    other_tenant_id = UUID(other_tenant.json()["id"])
    repository_response = client.post(
        f"/api/v1/tenants/{tenant_id}/repositories",
        headers=headers,
        json={
            "provider": "github",
            "external_repository_id": "provenance-api",
            "full_name": "acme/service",
            "clone_url": "https://github.com/acme/service.git",
            "default_branch": "main",
            "visibility": "private",
        },
    )
    repository_id = UUID(repository_response.json()["id"])
    now = datetime.now(timezone.utc)
    with Session(database_engine) as db:
        job = ScanJob(
            tenant_id=tenant_id,
            repository_id=repository_id,
            commit_sha=COMMIT,
            branch="main",
            source_event="push",
            state=ScanJobState.COMPLETED,
        )
        db.add(job)
        db.flush()
        sbom = ScanSBOM(
            tenant_id=tenant_id,
            repository_id=repository_id,
            scan_job_id=job.id,
            commit_sha=COMMIT,
            generated_at=now,
            format="CycloneDX",
            sha256="d" * 64,
            artifact_key=f"{tenant_id}/{repository_id}/{job.id}/{'d' * 64}.cdx.json",
            artifact_size_bytes=4,
            component_count=0,
            dependency_count=0,
            tool_name="syft",
            tool_version="test",
        )
        db.add(sbom)
        db.commit()
        job_id = job.id

    artifact_path = tmp_path / "sbom.cdx.json"
    artifact_path.write_bytes(b"sbom")
    monkeypatch.setattr(
        provenance_routes,
        "get_settings",
        lambda: Settings(
            provenance_trusted_workflows=[WORKFLOW],
            github_attestation_verifier_version="2.97.0",
        ),
    )
    monkeypatch.setattr(
        provenance_routes,
        "resolve_sbom_artifact",
        lambda _key: artifact_path,
    )
    monkeypatch.setattr(
        provenance_routes,
        "verify_artifact_provenance",
        lambda **_kwargs: ProvenanceOutcome(
            "VERIFIED",
            None,
            PREDICATE,
            {"certificate": {"subjectAlternativeName": WORKFLOW}},
        ),
    )

    response = client.post(
        f"/api/v1/tenants/{tenant_id}/scan-jobs/{job_id}/provenance/verify",
        headers=headers,
        json={"workflow_identity": WORKFLOW},
    )
    assert response.status_code == 201, response.text
    assert response.json()["status"] == "VERIFIED"
    history = client.get(
        f"/api/v1/tenants/{tenant_id}/scan-jobs/{job_id}/provenance",
        headers=headers,
    )
    assert history.status_code == 200
    assert history.json()["total"] == 1
    cross_tenant = client.get(
        f"/api/v1/tenants/{other_tenant_id}/scan-jobs/{job_id}/provenance",
        headers=headers,
    )
    assert cross_tenant.status_code == 404
    with Session(database_engine) as db:
        audit_event = db.scalar(
            select(AuditEvent).where(
                AuditEvent.action == "artifact.provenance_verified",
                AuditEvent.resource_id == str(job_id),
            )
        )
        assert audit_event is not None
        assert audit_event.actor_user_id is not None


def test_provenance_policy_fact_uses_only_latest_persisted_verification(
    client,
    database_engine,
    monkeypatch,
    tmp_path: Path,
) -> None:
    from app.services import policy_engine, sbom_artifacts

    registered = client.post(
        "/api/v1/auth/register",
        json={"email": "provenance-owner@example.com", "password": "correct-horse-battery-staple"},
    )
    assert registered.status_code == 201
    token = client.post(
        "/api/v1/auth/token",
        json={"email": "provenance-owner@example.com", "password": "correct-horse-battery-staple"},
    )
    headers = {"Authorization": f"Bearer {token.json()['access_token']}"}
    tenant = client.post("/api/v1/tenants", headers=headers, json={"name": "Provenance tenant"})
    assert tenant.status_code == 201
    tenant_id = UUID(tenant.json()["id"])
    repo = client.post(
        f"/api/v1/tenants/{tenant_id}/repositories",
        headers=headers,
        json={
            "provider": "github",
            "external_repository_id": "provenance-test",
            "full_name": "acme/service",
            "clone_url": "https://github.com/acme/service.git",
            "default_branch": "main",
            "visibility": "private",
        },
    )
    assert repo.status_code == 201
    repository_id = UUID(repo.json()["id"])
    now = datetime.now(timezone.utc)
    artifact_content = b'{"bomFormat":"CycloneDX"}'
    artifact_digest = hashlib.sha256(artifact_content).hexdigest()
    artifact_root = tmp_path / "sbom-artifacts"
    with Session(database_engine) as db:
        job = ScanJob(
            tenant_id=tenant_id,
            repository_id=repository_id,
            commit_sha=COMMIT,
            branch="main",
            source_event="push",
            state=ScanJobState.COMPLETED,
        )
        db.add(job)
        db.flush()
        sbom = ScanSBOM(
            tenant_id=tenant_id,
            repository_id=repository_id,
            scan_job_id=job.id,
            commit_sha=COMMIT,
            generated_at=now,
            format="CycloneDX",
            sha256=artifact_digest,
            artifact_key=f"{tenant_id}/{repository_id}/{job.id}/{artifact_digest}.cdx.json",
            artifact_size_bytes=len(artifact_content),
            component_count=0,
            dependency_count=0,
            tool_name="syft",
            tool_version="test",
        )
        db.add(sbom)
        db.flush()
        db.add(
            ArtifactProvenanceVerification(
                tenant_id=tenant_id,
                repository_id=repository_id,
                scan_job_id=job.id,
                scan_sbom_id=sbom.id,
                artifact_sha256=sbom.sha256,
                repository_full_name="acme/service",
                commit_sha=COMMIT,
                workflow_identity=WORKFLOW,
                predicate_type=PREDICATE,
                status="VERIFIED",
                verifier="gh-attestation",
                verifier_version="2.97.0",
                evidence={"certificate": {"subjectAlternativeName": WORKFLOW}},
                checked_at=now,
            )
        )
        db.commit()
        job_id = job.id
    artifact_path = (
        artifact_root
        / str(tenant_id)
        / str(repository_id)
        / str(job_id)
        / f"{artifact_digest}.cdx.json"
    )
    artifact_path.parent.mkdir(parents=True)
    artifact_path.write_bytes(artifact_content)
    monkeypatch.setattr(
        sbom_artifacts.config,
        "get_settings",
        lambda: Settings(sbom_artifact_dir=str(artifact_root)),
    )
    with Session(database_engine) as db:
        job = db.get(ScanJob, job_id)
        assert job is not None
        definition = PolicyDefinition.model_validate(
            {
                "name": "require-provenance",
                "rules": [
                    {
                        "id": "block-unverified",
                        "condition": {
                            "field": "provenance_verified",
                            "operator": "equals",
                            "value": True,
                        },
                        "action": "BLOCK",
                        "on_missing": "BLOCK",
                    }
                ],
            }
        )
        monkeypatch.setattr(
            policy_engine,
            "get_settings",
            lambda: Settings(provenance_trusted_workflows=[WORKFLOW]),
        )
        facts = collect_scan_facts(db, job=job)
        fact = next(item for item in facts if item.source == "provenance")
        decision = evaluate_policy(definition, facts)
        assert fact.fields["provenance_verified"] is True
        assert decision["decision"] == "BLOCK"

        artifact_path.write_bytes(artifact_content + b"tampered")
        tampered_fact = next(
            item
            for item in collect_scan_facts(db, job=job)
            if item.source == "provenance"
        )
        assert tampered_fact.fields["provenance_verified"] is False
        artifact_path.write_bytes(artifact_content)

        monkeypatch.setattr(
            policy_engine,
            "get_settings",
            lambda: Settings(provenance_trusted_workflows=[]),
        )
        untrusted_fact = next(
            item
            for item in collect_scan_facts(db, job=job)
            if item.source == "provenance"
        )
        assert untrusted_fact.fields["provenance_verified"] is False
