from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.logging import get_logger
from app.db.models import (
    ArtifactProvenanceVerification,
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
    Repository,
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
from app.services.sbom_artifacts import ArtifactStorageError, resolve_sbom_artifact, sha256_file

logger = get_logger(__name__)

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


def _matching_exception(
    exceptions: list[Any],
    *,
    rule_id: str,
    repository_id: UUID | None,
    finding_id: UUID | None,
) -> Any | None:
    return next(
        (
            exception
            for exception in exceptions
            if exception.rule_id == rule_id
            and (
                exception.repository_id is None
                or exception.repository_id == repository_id
            )
            and (
                exception.finding_id is None
                or exception.finding_id == finding_id
            )
        ),
        None,
    )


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
            missing_exception = _matching_exception(
                active_exceptions,
                rule_id=rule.id,
                repository_id=repository_id,
                finding_id=None,
            )
            rejected.append(
                {
                    "rule_id": rule.id,
                    "reason": (
                        "active_exception"
                        if missing_exception is not None
                        else "missing_evidence"
                    ),
                    "field": condition.field.value,
                    "detail": "No applicable scan evidence was available.",
                    "exception_id": (
                        str(missing_exception.id)
                        if missing_exception is not None
                        else None
                    ),
                }
            )
            triggered.append(
                {
                    "rule_id": rule.id,
                    "action": (
                        PolicyAction.PASS.value
                        if missing_exception is not None
                        else rule.on_missing.value
                    ),
                    "reason": (
                        "condition_matched_exception_applied"
                        if missing_exception is not None
                        else "missing_evidence"
                    ),
                    "finding_ids": [],
                }
            )
            if missing_exception is None:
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
            matched_exception = _matching_exception(
                active_exceptions,
                rule_id=rule.id,
                repository_id=repository_id,
                finding_id=fact.finding_id,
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
            missing_exception = _matching_exception(
                active_exceptions,
                rule_id=rule.id,
                repository_id=repository_id,
                finding_id=None,
            )
            triggered.append({
                "rule_id": rule.id,
                "action": (
                    PolicyAction.PASS.value
                    if missing_exception is not None
                    else rule.on_missing.value
                ),
                "reason": (
                    "condition_matched_exception_applied"
                    if missing_exception is not None
                    else "missing_evidence"
                ),
                "finding_ids": [],
            })
            if missing_exception is not None:
                rejected.append(
                    {
                        "rule_id": rule.id,
                        "reason": "active_exception",
                        "exception_id": str(missing_exception.id),
                        "field": condition.field.value,
                    }
                )
            else:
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
    sbom = db.scalar(
        select(ScanSBOM).where(
            ScanSBOM.scan_job_id == job.id,
            ScanSBOM.tenant_id == job.tenant_id,
            ScanSBOM.repository_id == job.repository_id,
        )
    )
    repository = db.scalar(
        select(Repository).where(
            Repository.id == job.repository_id,
            Repository.tenant_id == job.tenant_id,
        )
    )
    provenance = db.scalar(
        select(ArtifactProvenanceVerification)
        .where(
            ArtifactProvenanceVerification.tenant_id == job.tenant_id,
            ArtifactProvenanceVerification.repository_id == job.repository_id,
            ArtifactProvenanceVerification.scan_job_id == job.id,
        )
        .order_by(
            ArtifactProvenanceVerification.created_at.desc(),
            ArtifactProvenanceVerification.id,
        )
        .limit(1)
    )
    provenance_verified: bool | None = None
    if provenance is not None:
        trusted_workflows = get_settings().provenance_trusted_workflows
        artifact_integrity_valid = False
        artifact_integrity_check_failed = False
        if sbom is not None:
            try:
                artifact_integrity_valid = (
                    sha256_file(resolve_sbom_artifact(sbom.artifact_key)) == sbom.sha256
                )
            except (ArtifactStorageError, OSError):
                artifact_integrity_check_failed = True
                logger.warning(
                    "provenance_sbom_artifact_integrity_check_failed",
                    scan_job_id=str(job.id),
                )
            if not artifact_integrity_check_failed and not artifact_integrity_valid:
                logger.warning(
                    "provenance_sbom_artifact_integrity_mismatch",
                    scan_job_id=str(job.id),
                )
        provenance_verified = bool(
            sbom is not None
            and repository is not None
            and provenance.status == "VERIFIED"
            and provenance.artifact_sha256 == sbom.sha256
            and provenance.repository_full_name == repository.full_name
            and provenance.commit_sha == job.commit_sha
            and provenance.workflow_identity in trusted_workflows
            and artifact_integrity_valid
        )
    facts.append(
        PolicyFact(
            source="provenance",
            finding_id=None,
            fields={
                "finding_type": "provenance",
                "provenance_verified": provenance_verified,
            },
        )
    )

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
        finding_ids = [finding.id for finding in findings]
        assessments = {
            item.finding_id: item
            for item in db.scalars(
                select(VulnerabilityRiskAssessment).where(
                    VulnerabilityRiskAssessment.finding_id.in_(finding_ids)
                )
            )
        } if finding_ids else {}
        intelligence_by_finding = {
            item.finding_id: item
            for item in db.scalars(
                select(VulnerabilityFindingIntelligence).where(
                    VulnerabilityFindingIntelligence.finding_id.in_(finding_ids),
                    VulnerabilityFindingIntelligence.provider == IntelligenceProvider.CISA_KEV,
                )
            )
        } if finding_ids else {}
        for finding in findings:
            assessment = assessments.get(finding.id)
            kev = intelligence_by_finding.get(finding.id)
            facts.append(
                PolicyFact(
                    source="vulnerability",
                    finding_id=finding.id,
                    fields={
                        "finding_type": "vulnerability",
                        "severity": finding.severity.upper() if finding.severity else None,
                        "kev_listed": _kev_value([kev] if kev is not None else []),
                        "risk_score": assessment.score if assessment is not None else None,
                    },
                )
            )

    secret_findings = list(
        db.scalars(
            select(SecretFinding)
            .join(
                SecretFindingOccurrence,
                SecretFindingOccurrence.finding_id == SecretFinding.id,
            )
            .where(
                SecretFinding.tenant_id == job.tenant_id,
                SecretFinding.repository_id == job.repository_id,
                SecretFindingOccurrence.scan_job_id == job.id,
            )
            .distinct()
            .order_by(SecretFinding.id)
        )
    )
    secret_ids: set[UUID] = set()
    for finding in secret_findings:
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
                ScanSBOMComparison.current_sbom_id == current_sbom_id,
                ScanSBOMComparison.tenant_id == job.tenant_id,
                ScanSBOMComparison.repository_id == job.repository_id,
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
