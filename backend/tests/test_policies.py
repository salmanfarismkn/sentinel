from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import (
    ContainerFinding,
    ContainerImage,
    ContainerScan,
    ContainerScanState,
)
from app.db.models import (
    ScanJob,
    ScanJobStage,
    ScanJobStageState,
    ScanJobState,
    SecurityPolicyDecision,
)
from app.schemas.policy import PolicyDefinition
from app.services.policy_engine import PolicyFact, evaluate_policy

PASSWORD = "correct-horse-battery-staple"
POLICY = {
    "name": "production-policy",
    "rules": [
        {
            "id": "block-critical",
            "condition": {"field": "severity", "operator": "equals", "value": "CRITICAL"},
            "action": "BLOCK",
            "on_missing": "WARN",
        },
        {
            "id": "warn-high-risk",
            "condition": {"field": "risk_score", "operator": "greater_than_or_equal", "value": 80},
            "action": "WARN",
            "on_missing": "PASS",
        },
    ],
}
EVALUATED_AT = datetime(2026, 12, 4, tzinfo=timezone.utc)


def _headers(client: TestClient, email: str) -> dict[str, str]:
    registered = client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": PASSWORD},
    )
    assert registered.status_code == 201, registered.text
    token = client.post(
        "/api/v1/auth/token",
        json={"email": email, "password": PASSWORD},
    )
    assert token.status_code == 200, token.text
    return {"Authorization": f"Bearer {token.json()['access_token']}"}


def _tenant_and_repository(client: TestClient, headers: dict[str, str]) -> tuple[str, str]:
    tenant_response = client.post(
        "/api/v1/tenants",
        headers=headers,
        json={"name": "Policy Tenant"},
    )
    assert tenant_response.status_code == 201, tenant_response.text
    tenant_id = tenant_response.json()["id"]
    repository_response = client.post(
        f"/api/v1/tenants/{tenant_id}/repositories",
        headers=headers,
        json={
            "provider": "github",
            "external_repository_id": "policy-test",
            "full_name": "acme/policy-test",
            "clone_url": "https://github.com/acme/policy-test.git",
            "default_branch": "main",
            "visibility": "private",
        },
    )
    assert repository_response.status_code == 201, repository_response.text
    return tenant_id, repository_response.json()["id"]


def _completed_scan(database_engine, tenant_id: str, repository_id: str) -> UUID:
    with Session(database_engine) as db:
        job = ScanJob(
            tenant_id=UUID(tenant_id),
            repository_id=UUID(repository_id),
            commit_sha="a" * 40,
            branch="main",
            source_event="push",
            state=ScanJobState.COMPLETED,
        )
        db.add(job)
        db.flush()
        db.add(
            ScanJobStage(
                scan_job_id=job.id,
                attempt_number=1,
                stage_name="secret_detection",
                state=ScanJobStageState.COMPLETED,
                started_at=EVALUATED_AT,
                completed_at=EVALUATED_AT,
            )
        )
        db.commit()
        return job.id


def test_policy_schema_rejects_invalid_operators_and_malformed_rules() -> None:
    with pytest.raises(ValueError):
        PolicyDefinition.model_validate(
            {
                "name": "invalid",
                "rules": [
                    {
                        "id": "severity-range",
                        "condition": {
                            "field": "severity",
                            "operator": "greater_than",
                            "value": "HIGH",
                        },
                        "action": "BLOCK",
                    }
                ],
            }
        )
    with pytest.raises(ValueError):
        PolicyDefinition.model_validate(
            {
                "name": "duplicate-rules",
                "rules": [
                    {
                        "id": "same",
                        "condition": {
                            "field": "kev_listed",
                            "operator": "equals",
                            "value": True,
                        },
                        "action": "BLOCK",
                    },
                    {
                        "id": "same",
                        "condition": {
                            "field": "kev_listed",
                            "operator": "equals",
                            "value": True,
                        },
                        "action": "WARN",
                    },
                ],
            }
        )


def test_policy_evaluates_all_rules_and_resolves_conflicts_to_block() -> None:
    definition = PolicyDefinition.model_validate(POLICY)
    findings = [
        PolicyFact(
            source="vulnerability",
            finding_id=uuid4(),
            fields={
                "severity": "CRITICAL",
                "risk_score": 92.5,
                "finding_type": "vulnerability",
            },
        )
    ]

    result = evaluate_policy(definition, findings, evaluated_at=EVALUATED_AT)

    assert result["decision"].value == "BLOCK"
    assert [rule["rule_id"] for rule in result["triggered_rules"]] == [
        "block-critical",
        "warn-high-risk",
    ]


@pytest.mark.parametrize(
    ("field", "source", "value", "fields"),
    [
        ("kev_listed", "vulnerability", True, {"kev_listed": True}),
        ("risk_score", "vulnerability", 91.0, {"risk_score": 91.0}),
        ("secret_detected", "secret", True, {"secret_detected": True}),
        (
            "container_misconfiguration",
            "container_misconfiguration",
            True,
            {"container_misconfiguration": True},
        ),
        ("dependency_anomaly", "dependency", True, {"dependency_anomaly": True}),
    ],
)
def test_policy_fields_cover_external_security_evidence(
    field: str,
    source: str,
    value: bool | float,
    fields: dict[str, bool | float],
) -> None:
    definition = PolicyDefinition.model_validate(
        {
            "name": f"require-{field}",
            "rules": [
                {
                    "id": f"require-{field}",
                    "condition": {"field": field, "operator": "equals", "value": value},
                    "action": "BLOCK",
                    "on_missing": "WARN",
                }
            ],
        }
    )
    result = evaluate_policy(
        definition,
        [PolicyFact(source=source, finding_id=uuid4(), fields=fields)],
        evaluated_at=EVALUATED_AT,
    )

    assert result["decision"].value == "BLOCK"
    assert result["triggered_rules"][0]["reason"] == "condition_matched"


def test_missing_evidence_uses_explicit_missing_action_and_is_recorded() -> None:
    definition = PolicyDefinition.model_validate(
        {
            "name": "require-provenance",
            "rules": [
                {
                    "id": "require-attestation",
                    "condition": {
                        "field": "provenance_verified",
                        "operator": "equals",
                        "value": True,
                    },
                    "action": "PASS",
                    "on_missing": "BLOCK",
                }
            ],
        }
    )

    result = evaluate_policy(definition, [], evaluated_at=EVALUATED_AT)

    assert result["decision"].value == "BLOCK"
    assert result["triggered_rules"][0]["reason"] == "missing_evidence"
    assert result["rejected_evidence"][0]["field"] == "provenance_verified"


def test_time_limited_exception_can_suppress_missing_evidence_action() -> None:
    definition = PolicyDefinition.model_validate(
        {
            "name": "require-provenance",
            "rules": [
                {
                    "id": "require-attestation",
                    "condition": {
                        "field": "provenance_verified",
                        "operator": "equals",
                        "value": True,
                    },
                    "action": "PASS",
                    "on_missing": "BLOCK",
                }
            ],
        }
    )

    class ExceptionRecord:
        id = uuid4()
        rule_id = "require-attestation"
        repository_id = None
        finding_id = None
        expires_at = EVALUATED_AT + timedelta(days=1)
        revoked_at = None

    result = evaluate_policy(
        definition,
        [],
        exceptions=[ExceptionRecord()],
        evaluated_at=EVALUATED_AT,
    )

    assert result["decision"].value == "PASS"
    assert result["rejected_evidence"][0]["reason"] == "active_exception"


def test_active_exception_suppresses_match_but_expired_exception_does_not() -> None:
    definition = PolicyDefinition.model_validate(
        {
            "name": "block-kev",
            "rules": [
                {
                    "id": "block-kev",
                    "condition": {"field": "kev_listed", "operator": "equals", "value": True},
                    "action": "BLOCK",
                    "on_missing": "PASS",
                }
            ],
        }
    )
    finding_id = uuid4()
    fact = PolicyFact(
        source="vulnerability",
        finding_id=finding_id,
        fields={"kev_listed": True},
    )

    class ExceptionRecord:
        def __init__(self, expiry: datetime):
            self.id = uuid4()
            self.rule_id = "block-kev"
            self.repository_id = None
            self.finding_id = finding_id
            self.expires_at = expiry
            self.revoked_at = None

    active = evaluate_policy(
        definition,
        [fact],
        exceptions=[ExceptionRecord(EVALUATED_AT + timedelta(days=1))],
        evaluated_at=EVALUATED_AT,
    )
    expired = evaluate_policy(
        definition,
        [fact],
        exceptions=[ExceptionRecord(EVALUATED_AT - timedelta(seconds=1))],
        evaluated_at=EVALUATED_AT,
    )

    assert active["decision"].value == "PASS"
    assert active["rejected_evidence"][0]["reason"] == "active_exception"
    assert expired["decision"].value == "BLOCK"


def test_repeat_evaluation_is_deterministic() -> None:
    definition = PolicyDefinition.model_validate(POLICY)
    fact = PolicyFact(
        source="vulnerability",
        finding_id=uuid4(),
        fields={"severity": "HIGH", "risk_score": 80, "finding_type": "vulnerability"},
    )

    first = evaluate_policy(definition, [fact], evaluated_at=EVALUATED_AT)
    second = evaluate_policy(definition, [fact], evaluated_at=EVALUATED_AT)

    assert first == second


def test_policy_crud_versions_decision_history_and_tenant_isolation(
    client: TestClient,
    database_engine,
) -> None:
    owner_headers = _headers(client, "policy-owner@example.com")
    tenant_id, repository_id = _tenant_and_repository(client, owner_headers)
    scan_id = _completed_scan(database_engine, tenant_id, repository_id)

    created = client.post(
        f"/api/v1/tenants/{tenant_id}/policies",
        headers=owner_headers,
        json=POLICY,
    )
    assert created.status_code == 201, created.text
    policy_id = created.json()["id"]
    assert created.json()["latest_version"] == 1

    newer_definition = {**POLICY, "name": "production-policy-v2"}
    version = client.put(
        f"/api/v1/tenants/{tenant_id}/policies/{policy_id}",
        headers=owner_headers,
        json=newer_definition,
    )
    assert version.status_code == 200, version.text
    assert version.json()["version"] == 2
    versions = client.get(
        f"/api/v1/tenants/{tenant_id}/policies/{policy_id}/versions",
        headers=owner_headers,
    )
    assert [item["version"] for item in versions.json()] == [1, 2]

    evaluated = client.post(
        f"/api/v1/tenants/{tenant_id}/scan-jobs/{scan_id}/policy-decisions",
        headers=owner_headers,
        json={"policy_id": policy_id, "version": 1},
    )
    assert evaluated.status_code == 201, evaluated.text
    decision_id = evaluated.json()["id"]
    assert evaluated.json()["commit_sha"] == "a" * 40
    assert evaluated.json()["decision"] == "WARN"
    assert any(
        item["reason"] == "missing_evidence"
        for item in evaluated.json()["triggered_rules"]
    )

    history = client.get(
        f"/api/v1/tenants/{tenant_id}/repositories/{repository_id}/policy-decisions",
        headers=owner_headers,
    )
    assert history.status_code == 200
    assert history.json()["total"] == 1
    assert history.json()["decisions"][0]["id"] == decision_id
    with Session(database_engine) as db:
        stored = db.scalar(
            select(SecurityPolicyDecision).where(
                SecurityPolicyDecision.id == UUID(decision_id)
            )
        )
        assert stored is not None
        assert stored.policy_version == 1

    other_headers = _headers(client, "other-policy-owner@example.com")
    other_tenant_id, _ = _tenant_and_repository(client, other_headers)
    denied = client.get(
        f"/api/v1/tenants/{other_tenant_id}/policies/{policy_id}",
        headers=other_headers,
    )
    assert denied.status_code == 404


def test_policy_exception_api_requires_future_expiry_and_is_audited(
    client: TestClient,
    database_engine,
) -> None:
    headers = _headers(client, "exception-owner@example.com")
    tenant_id, repository_id = _tenant_and_repository(client, headers)
    scan_id = _completed_scan(database_engine, tenant_id, repository_id)
    policy = client.post(
        f"/api/v1/tenants/{tenant_id}/policies",
        headers=headers,
        json=POLICY,
    )
    policy_id = policy.json()["id"]

    created = client.post(
        f"/api/v1/tenants/{tenant_id}/policies/{policy_id}/exceptions",
        headers=headers,
        json={
            "rule_id": "block-critical",
            "justification": "Temporary approved remediation window",
            "expires_at": (datetime.now(timezone.utc) + timedelta(days=2)).isoformat(),
        },
    )
    assert created.status_code == 201, created.text
    assert created.json()["revoked_at"] is None

    expired = client.post(
        f"/api/v1/tenants/{tenant_id}/policies/{policy_id}/exceptions",
        headers=headers,
        json={
            "rule_id": "block-critical",
            "justification": "This exception already expired",
            "expires_at": (datetime.now(timezone.utc) - timedelta(days=1)).isoformat(),
        },
    )
    assert expired.status_code == 422

    required = client.post(
        f"/api/v1/tenants/{tenant_id}/policies",
        headers=headers,
        json={
            "name": "require-provenance",
            "rules": [
                {
                    "id": "require-attestation",
                    "condition": {
                        "field": "provenance_verified",
                        "operator": "equals",
                        "value": True,
                    },
                    "action": "PASS",
                    "on_missing": "BLOCK",
                }
            ],
        },
    )
    required_id = required.json()["id"]
    before_exception = client.post(
        f"/api/v1/tenants/{tenant_id}/scan-jobs/{scan_id}/policy-decisions",
        headers=headers,
        json={"policy_id": required_id},
    )
    assert before_exception.json()["decision"] == "BLOCK"

    exception = client.post(
        f"/api/v1/tenants/{tenant_id}/policies/{required_id}/exceptions",
        headers=headers,
        json={
            "rule_id": "require-attestation",
            "repository_id": repository_id,
            "justification": "Temporary documented attestation migration",
            "expires_at": (datetime.now(timezone.utc) + timedelta(days=1)).isoformat(),
        },
    )
    assert exception.status_code == 201, exception.text
    with_exception = client.post(
        f"/api/v1/tenants/{tenant_id}/scan-jobs/{scan_id}/policy-decisions",
        headers=headers,
        json={"policy_id": required_id},
    )
    assert with_exception.json()["decision"] == "PASS"
    assert any(
        item["reason"] == "active_exception"
        for item in with_exception.json()["rejected_evidence"]
    )

    revoked = client.post(
        f"/api/v1/tenants/{tenant_id}/policy-exceptions/{exception.json()['id']}/revoke",
        headers=headers,
    )
    assert revoked.status_code == 200
    after_revoke = client.post(
        f"/api/v1/tenants/{tenant_id}/scan-jobs/{scan_id}/policy-decisions",
        headers=headers,
        json={"policy_id": required_id},
    )
    assert after_revoke.json()["decision"] == "BLOCK"


def test_container_scan_findings_can_trigger_policy_decisions(
    client: TestClient,
    database_engine,
) -> None:
    headers = _headers(client, "container-policy-owner@example.com")
    tenant_id, repository_id = _tenant_and_repository(client, headers)
    scan_id = _completed_scan(database_engine, tenant_id, repository_id)
    policy = client.post(
        f"/api/v1/tenants/{tenant_id}/policies",
        headers=headers,
        json={
            "name": "container-hardening",
            "rules": [
                {
                    "id": "block-misconfiguration",
                    "condition": {
                        "field": "container_misconfiguration",
                        "operator": "equals",
                        "value": True,
                    },
                    "action": "BLOCK",
                    "on_missing": "WARN",
                }
            ],
        },
    )
    assert policy.status_code == 201, policy.text

    with Session(database_engine) as db:
        image = ContainerImage(
            tenant_id=UUID(tenant_id),
            repository_id=UUID(repository_id),
            reference="ghcr.io/acme/app:latest",
            registry_host="ghcr.io",
        )
        db.add(image)
        db.flush()
        container_scan = ContainerScan(
            tenant_id=UUID(tenant_id),
            repository_id=UUID(repository_id),
            image_id=image.id,
            state=ContainerScanState.COMPLETED,
            max_attempts=3,
        )
        db.add(container_scan)
        db.flush()
        finding = ContainerFinding(
            tenant_id=UUID(tenant_id),
            container_scan_id=container_scan.id,
            fingerprint="b" * 64,
            finding_type="MISCONFIGURATION",
            vulnerability_id="AVD-TEST-1",
            misconfiguration_type="dockerfile",
        )
        db.add(finding)
        db.commit()
        container_scan_id = container_scan.id

    evaluated = client.post(
        f"/api/v1/tenants/{tenant_id}/scan-jobs/{scan_id}/policy-decisions",
        headers=headers,
        json={
            "policy_id": policy.json()["id"],
            "container_scan_id": str(container_scan_id),
        },
    )

    assert evaluated.status_code == 201, evaluated.text
    assert evaluated.json()["decision"] == "BLOCK"
    assert evaluated.json()["container_scan_id"] == str(container_scan_id)
    assert evaluated.json()["relevant_findings"][0]["source"] == "container_misconfiguration"
