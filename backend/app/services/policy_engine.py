from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import (
    ContainerFinding,
    ContainerScan,
    IntelligenceProvider,
    ScanDependencyChange,
    ScanJob,
    ScanJobStage,
    ScanJobStageState,
    ScanSBOM,
    ScanSBOMComparison,
    ScanVulnerabilityFinding,
    SecretFinding,
    SecretFindingOccurrence,
    VulnerabilityFindingIntelligence,
    VulnerabilityRiskAssessment,
    VulnerabilityScan,
)
from app.schemas.policy import (
    PolicyAction,
    PolicyCondition,
    PolicyDefinition,
    PolicyField,
    PolicyOperator,
)

FIELD_SOURCES: dict[PolicyField, frozenset[str]] = {
    PolicyField.SEVERITY: frozenset({"vulnerability", "container_vulnerability"}),
    PolicyField.KEV_LISTED: frozenset({"vulnerability"}),
    PolicyField.RISK_SCORE: frozenset({"vulnerability"}),
    PolicyField.FINDING_TYPE: frozenset(
        {
            "vulnerability",
            "secret",
            "container_vulnerability",
            "container_misconfiguration",
            "dependency",
            "provenance",
        }
    ),
    PolicyField.SECRET_DETECTED: frozenset({"secret"}),
    PolicyField.CONTAINER_MISCONFIGURATION: frozenset({"container_misconfiguration"}),
    PolicyField.DEPENDENCY_ANOMALY: frozenset({"dependency"}),
    PolicyField.PROVENANCE_VERIFIED: frozenset({"provenance"}),
}
ACTION_PRIORITY = {
    PolicyAction.PASS: 0,
    PolicyAction.WARN: 1,
    PolicyAction.BLOCK: 2,
}


@dataclass(frozen=True)
class PolicyFact:
    source: str
    finding_id: UUID | None
    fields: dict[str, Any]


def _condition_matches(condition: PolicyCondition, observed: Any) -> bool:
    expected = condition.value
    operator = condition.operator
    if operator == PolicyOperator.EQUALS:
        return observed == expected
    if operator == PolicyOperator.NOT_EQUALS:
        return observed != expected
    if operator == PolicyOperator.IN:
        return observed in expected if isinstance(expected, list) else False
    if operator == PolicyOperator.NOT_IN:
        return observed not in expected if isinstance(expected, list) else False
    if isinstance(observed, bool) or not isinstance(observed, (int, float)):
        return False
    if isinstance(expected, bool) or not isinstance(expected, (int, float)):
        return False
    if operator == PolicyOperator.GREATER_THAN:
        return observed > expected
    if operator == PolicyOperator.GREATER_THAN_OR_EQUAL:
        return observed >= expected
    if operator == PolicyOperator.LESS_THAN:
        return observed < expected
    if operator == PolicyOperator.LESS_THAN_OR_EQUAL:
        return observed <= expected
    return False


def _exception_is_active(exception: Any, *, now: datetime) -> bool:
    if exception.revoked_at is not None:
        return False
    expires_at = exception.expires_at
    if expires_at.tzinfo is None or expires_at.utcoffset() is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    return expires_at > now


def evaluate_policy(
    definition: PolicyDefinition,
    facts: list[PolicyFact],
    *,
    exceptions: list[Any] | None = None,
    repository_id: UUID | None = None,
    evaluated_at: datetime | None = None,
) -> dict[str, Any]:
    """Evaluate every rule against typed evidence without executing policy code."""
    now = evaluated_at or datetime.now(timezone.utc)
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("Policy evaluation time must include a timezone")
    active_exceptions = [
        item for item in (exceptions or []) if _exception_is_active(item, now=now)
    ]
    active_exceptions.sort(key=lambda item: str(item.id))
    triggered: list[dict[str, Any]] = []
    rejected: list[dict[str, Any]] = []
    relevant: dict[tuple[str, str], dict[str, Any]] = {}
    applied_actions: list[PolicyAction] = []

    for rule in definition.rules:
        condition = rule.condition
        applicable = [
            fact for fact in facts if fact.source in FIELD_SOURCES[condition.field]
        ]
        if not applicable:
            rejected.append(
                {
                    "rule_id": rule.id,
                    "reason": "missing_evidence",
                    "field": condition.field.value,
                    "detail": "No applicable scan evidence was available.",
                }
            )
            triggered.append(
                {
                    "rule_id": rule.id,
                    "action": rule.on_missing.value,
                    "reason": "missing_evidence",
                    "finding_ids": [],
                }
            )
            applied_actions.append(rule.on_missing)
            continue

        matched_ids: list[str] = []
        matched_exception_ids: list[str] = []
        matched_count = 0
        matched_unexcepted_count = 0
        missing_count = 0
        for fact in applicable:
            observed = fact.fields.get(condition.field.value)
            if condition.field.value not in fact.fields or observed is None:
                missing_count += 1
                rejected.append(
                    {
                        "rule_id": rule.id,
                        "reason": "missing_field",
                        "field": condition.field.value,
                        "source": fact.source,
                        "finding_id": str(fact.finding_id) if fact.finding_id else None,
                    }
                )
                continue
            if not _condition_matches(condition, observed):
                rejected.append(
                    {
                        "rule_id": rule.id,
                        "reason": "condition_not_met",
                        "field": condition.field.value,
                        "observed": observed,
                        "source": fact.source,
                        "finding_id": str(fact.finding_id) if fact.finding_id else None,
                    }
                )
                continue

            matched_count += 1
            matched_exception = next(
                (
                    exception
                    for exception in active_exceptions
                    if exception.rule_id == rule.id
                    and (
                        exception.repository_id is None
                        or exception.repository_id == repository_id
                    )
                    and (
                        exception.finding_id is None
                        or exception.finding_id == fact.finding_id
                    )
                ),
                None,
            )
            finding_key = str(fact.finding_id) if fact.finding_id else "scan"
            finding_record = relevant.setdefault(
                (fact.source, finding_key),
                {
                    "source": fact.source,
                    "finding_id": finding_key if finding_key != "scan" else "",
                    "matched_fields": {},
                },
            )
            finding_record["matched_fields"][condition.field.value] = observed
            if matched_exception is not None:
                matched_exception_ids.append(str(matched_exception.id))
                rejected.append(
                    {
                        "rule_id": rule.id,
                        "reason": "active_exception",
                        "exception_id": str(matched_exception.id),
                        "finding_id": str(fact.finding_id) if fact.finding_id else None,
                    }
                )
            else:
                matched_unexcepted_count += 1
                if fact.finding_id is not None:
                    matched_ids.append(str(fact.finding_id))

        if matched_unexcepted_count:
            triggered.append(
                {
                    "rule_id": rule.id,
                    "action": rule.action.value,
                    "reason": "condition_matched",
                    "finding_ids": sorted(set(matched_ids)),
                    "excepted_finding_ids": sorted(set(matched_exception_ids)),
                }
            )
            applied_actions.append(rule.action)
        elif matched_count and matched_exception_ids:
            triggered.append(
                {
                    "rule_id": rule.id,
                    "action": rule.action.value,
                    "reason": "condition_matched_exception_applied",
                    "finding_ids": [],
                    "excepted_finding_ids": sorted(set(matched_exception_ids)),
                }
            )
        elif missing_count == len(applicable):
            triggered.append(
                {
                    "rule_id": rule.id,
                    "action": rule.on_missing.value,
                    "reason": "missing_evidence",
                    "finding_ids": [],
                }
            )
            applied_actions.append(rule.on_missing)

    decision = max(applied_actions or [PolicyAction.PASS], key=ACTION_PRIORITY.__getitem__)
    return {
        "decision": decision,
        "triggered_rules": triggered,
        "rejected_evidence": rejected,
        "relevant_findings": [
            relevant[key] for key in sorted(relevant)
        ],
        "evaluated_at": now,
    }


def _kev_value(records: list[VulnerabilityFindingIntelligence]) -> bool | None:
    kev = next(
        (record for record in records if record.provider == IntelligenceProvider.CISA_KEV),
        None,
    )
    if kev is None or kev.stale:
        return None
    if kev.status == "MATCHED":
        return True
    if kev.status == "NOT_LISTED":
        return False
    return None


def collect_scan_facts(
    db: Session,
    *,
    job: ScanJob,
    container_scan: ContainerScan | None = None,
) -> list[PolicyFact]:
    facts: list[PolicyFact] = []
    vulnerability_scan = db.scalar(
        select(VulnerabilityScan).where(
            VulnerabilityScan.scan_job_id == job.id,
            VulnerabilityScan.tenant_id == job.tenant_id,
            VulnerabilityScan.repository_id == job.repository_id,
        )
    )
    if vulnerability_scan is not None:
        findings = list(
            db.scalars(
                select(ScanVulnerabilityFinding)
                .where(ScanVulnerabilityFinding.vulnerability_scan_id == vulnerability_scan.id)
                .order_by(ScanVulnerabilityFinding.id)
            )
        )
        for finding in findings:
            assessment = db.get(VulnerabilityRiskAssessment, finding.id)
            intelligence = list(
                db.scalars(
                    select(VulnerabilityFindingIntelligence).where(
                        VulnerabilityFindingIntelligence.finding_id == finding.id
                    )
                )
            )
            facts.append(
                PolicyFact(
                    source="vulnerability",
                    finding_id=finding.id,
                    fields={
                        "finding_type": "vulnerability",
                        "severity": finding.severity.upper() if finding.severity else None,
                        "kev_listed": _kev_value(intelligence),
                        "risk_score": assessment.score if assessment is not None else None,
                    },
                )
            )

    secret_occurrences = list(
        db.execute(
            select(SecretFinding, SecretFindingOccurrence)
            .join(
                SecretFindingOccurrence,
                SecretFindingOccurrence.finding_id == SecretFinding.id,
            )
            .where(
                SecretFinding.tenant_id == job.tenant_id,
                SecretFindingOccurrence.scan_job_id == job.id,
            )
            .order_by(SecretFinding.id)
        )
    )
    secret_ids: set[UUID] = set()
    for finding, _occurrence in secret_occurrences:
        if finding.id in secret_ids:
            continue
        secret_ids.add(finding.id)
        facts.append(
            PolicyFact(
                source="secret",
                finding_id=finding.id,
                fields={
                    "finding_type": "secret",
                    "secret_detected": True,
                },
            )
        )
    secret_stage = db.scalar(
        select(ScanJobStage.id).where(
            ScanJobStage.scan_job_id == job.id,
            ScanJobStage.stage_name == "secret_detection",
            ScanJobStage.state == ScanJobStageState.COMPLETED,
        )
    )
    if secret_stage is not None and not secret_ids:
        facts.append(
            PolicyFact(
                source="secret",
                finding_id=None,
                fields={"finding_type": "secret", "secret_detected": False},
            )
        )

    current_sbom_id = db.scalar(
        select(ScanSBOM.id).where(ScanSBOM.scan_job_id == job.id)
    )
    if current_sbom_id is not None:
        comparison_id = db.scalar(
            select(ScanSBOMComparison.id).where(
                ScanSBOMComparison.current_sbom_id == current_sbom_id
            )
        )
        if comparison_id is not None:
            changes = list(
                db.scalars(
                    select(ScanDependencyChange)
                    .where(ScanDependencyChange.comparison_id == comparison_id)
                    .order_by(ScanDependencyChange.id)
                )
            )
            for change in changes:
                anomaly = bool(change.anomaly_indicators) or change.classification.value in {
                    "UNEXPECTED_CHANGE",
                    "INSUFFICIENT_METADATA",
                }
                facts.append(
                    PolicyFact(
                        source="dependency",
                        finding_id=change.id,
                        fields={
                            "finding_type": "dependency_anomaly",
                            "dependency_anomaly": anomaly,
                        },
                    )
                )
            if not changes:
                facts.append(
                    PolicyFact(
                        source="dependency",
                        finding_id=None,
                        fields={
                            "finding_type": "dependency_anomaly",
                            "dependency_anomaly": False,
                        },
                    )
                )

    if container_scan is not None:
        container_findings = list(
            db.scalars(
                select(ContainerFinding)
                .where(ContainerFinding.container_scan_id == container_scan.id)
                .order_by(ContainerFinding.id)
            )
        )
        misconfiguration_count = 0
        for finding in container_findings:
            if finding.finding_type == "MISCONFIGURATION":
                misconfiguration_count += 1
                facts.append(
                    PolicyFact(
                        source="container_misconfiguration",
                        finding_id=finding.id,
                        fields={
                            "finding_type": "container_misconfiguration",
                            "container_misconfiguration": True,
                        },
                    )
                )
            else:
                facts.append(
                    PolicyFact(
                        source="container_vulnerability",
                        finding_id=finding.id,
                        fields={
                            "finding_type": "container_vulnerability",
                            "severity": finding.severity.upper() if finding.severity else None,
                            "container_misconfiguration": False,
                        },
                    )
                )
        if not misconfiguration_count:
            facts.append(
                PolicyFact(
                    source="container_misconfiguration",
                    finding_id=None,
                    fields={
                        "finding_type": "container_misconfiguration",
                        "container_misconfiguration": False,
                    },
                )
            )
    return facts
