import hashlib
from datetime import datetime, timezone
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.logging import get_logger
from app.db.models import (
    CIRepositoryCredential,
    Repository,
    ScanJob,
    ScanJobState,
    ScanSBOM,
    SecurityPolicy,
    SecurityPolicyDecision,
    SecurityPolicyException,
    SecurityPolicyVersion,
    ContainerImage,
    ContainerScan,
    ContainerScanState,
)
from app.repositories.audit import record_audit_event as add_audit_event
from app.schemas.ci import CIGateOutcome
from app.schemas.policy import PolicyDefinition
from app.services.policy_engine import collect_scan_facts, evaluate_policy
from app.services.scan_jobs import get_or_create_scan_job
from app.services.sbom_artifacts import (
    ArtifactStorageError,
    delete_sbom_artifact,
    store_sbom_artifact,
)
from app.services.sbom_persistence import add_sbom_records
from app.services.sbom_validation import normalize_sbom

logger = get_logger(__name__)
CI_SBOM_SOURCE = "github_actions_sbom"


class CISubmissionConflict(Exception):
    pass


class CISubmissionPersistenceError(Exception):
    pass


class CIJobIncomplete(Exception):
    pass


class CIPolicyNotFound(Exception):
    pass


def create_ci_sbom_submission(
    db: Session,
    *,
    credential: CIRepositoryCredential,
    repository: Repository,
    commit_sha: str,
    branch: str,
    scan_profile: str,
    content: bytes,
) -> tuple[ScanJob, bool]:
    if (
        repository.id != credential.repository_id
        or repository.tenant_id != credential.tenant_id
    ):
        raise CISubmissionConflict
    settings = get_settings()
    normalized = normalize_sbom(
        content,
        max_components=settings.scan_max_sbom_components,
        max_dependencies=settings.scan_max_sbom_dependencies,
    )

    job, created = get_or_create_scan_job(
        db,
        repository=repository,
        commit_sha=commit_sha,
        branch=branch,
        scan_profile=scan_profile,
        source_event=CI_SBOM_SOURCE,
    )
    if not created:
        existing_sbom = db.scalar(
            select(ScanSBOM).where(
                ScanSBOM.scan_job_id == job.id,
                ScanSBOM.tenant_id == credential.tenant_id,
                ScanSBOM.repository_id == credential.repository_id,
            )
        )
        digest = hashlib.sha256(content).hexdigest()
        if (
            job.source_event != CI_SBOM_SOURCE
            or existing_sbom is None
            or existing_sbom.sha256 != digest
        ):
            raise CISubmissionConflict
        return job, False

    artifact_key: str | None = None
    artifact_created = False
    try:
        artifact_key, sha256, artifact_created = store_sbom_artifact(
            tenant_id=credential.tenant_id,
            repository_id=credential.repository_id,
            scan_job_id=job.id,
            content=content,
        )
        add_sbom_records(
            db,
            tenant_id=credential.tenant_id,
            repository_id=credential.repository_id,
            scan_job_id=job.id,
            commit_sha=commit_sha,
            content_size_bytes=len(content),
            sha256=sha256,
            artifact_key=artifact_key,
            normalized=normalized,
        )
        add_audit_event(
            db,
            tenant_id=credential.tenant_id,
            actor_user_id=credential.created_by_user_id,
            action="ci.sbom_submitted",
            resource_type="scan_job",
            resource_id=job.id,
            event_metadata={
                "repository_id": str(repository.id),
                "credential_id": str(credential.id),
                "component_count": len(normalized.components),
                "sbom_sha256": sha256,
            },
        )
        db.commit()
        db.refresh(job)
    except (ArtifactStorageError, SQLAlchemyError) as error:
        db.rollback()
        if artifact_created and artifact_key is not None:
            try:
                delete_sbom_artifact(artifact_key)
            except ArtifactStorageError:
                logger.error("ci_sbom_artifact_cleanup_failed", scan_job_id=str(job.id))
        logger.error(
            "ci_sbom_submission_persist_failed",
            scan_job_id=str(job.id),
            error_type=type(error).__name__,
        )
        raise CISubmissionPersistenceError from error
    return job, True


def create_ci_policy_decision(
    db: Session,
    *,
    credential: CIRepositoryCredential,
    job: ScanJob,
    policy_id: UUID,
    version_number: int | None,
    container_scan_id: UUID | None,
) -> SecurityPolicyDecision:
    if job.state != ScanJobState.COMPLETED:
        raise CIJobIncomplete
    policy = db.scalar(
        select(SecurityPolicy).where(
            SecurityPolicy.id == policy_id,
            SecurityPolicy.tenant_id == credential.tenant_id,
            SecurityPolicy.active.is_(True),
        )
    )
    if policy is None:
        raise CIPolicyNotFound
    selected_version = version_number or policy.latest_version
    version = db.scalar(
        select(SecurityPolicyVersion).where(
            SecurityPolicyVersion.policy_id == policy.id,
            SecurityPolicyVersion.version == selected_version,
        )
    )
    if version is None:
        raise CIPolicyNotFound

    container_scan = None
    if container_scan_id is not None:
        container_scan = db.scalar(
            select(ContainerScan)
            .join(ContainerImage, ContainerImage.id == ContainerScan.image_id)
            .where(
                ContainerScan.id == container_scan_id,
                ContainerScan.tenant_id == credential.tenant_id,
                ContainerScan.repository_id == credential.repository_id,
                ContainerScan.state == ContainerScanState.COMPLETED,
                ContainerImage.tenant_id == credential.tenant_id,
                ContainerImage.repository_id == credential.repository_id,
            )
        )
        if container_scan is None:
            raise CIPolicyNotFound

    now = datetime.now(timezone.utc)
    exceptions = list(
        db.scalars(
            select(SecurityPolicyException).where(
                SecurityPolicyException.tenant_id == credential.tenant_id,
                SecurityPolicyException.policy_id == policy.id,
                SecurityPolicyException.revoked_at.is_(None),
                SecurityPolicyException.expires_at > now,
            )
        )
    )
    definition = PolicyDefinition.model_validate(version.definition)
    result = evaluate_policy(
        definition,
        collect_scan_facts(db, job=job, container_scan=container_scan),
        exceptions=exceptions,
        repository_id=credential.repository_id,
        evaluated_at=now,
    )
    decision = SecurityPolicyDecision(
        tenant_id=credential.tenant_id,
        repository_id=credential.repository_id,
        scan_id=job.id,
        container_scan_id=container_scan.id if container_scan is not None else None,
        commit_sha=job.commit_sha,
        policy_id=policy.id,
        policy_version_id=version.id,
        policy_version=version.version,
        decision=result["decision"].value,
        triggered_rules=result["triggered_rules"],
        rejected_evidence=result["rejected_evidence"],
        relevant_findings=result["relevant_findings"],
        evaluated_at=now,
        evaluation_source="CI",
        created_by_user_id=credential.created_by_user_id,
    )
    db.add(decision)
    add_audit_event(
        db,
        tenant_id=credential.tenant_id,
        actor_user_id=credential.created_by_user_id,
        action="ci.policy_evaluated",
        resource_type="security_policy_decision",
        resource_id=decision.id,
        event_metadata={
            "policy_id": str(policy.id),
            "policy_version": version.version,
            "scan_id": str(job.id),
            "decision": decision.decision,
            "credential_id": str(credential.id),
        },
    )
    try:
        db.commit()
        db.refresh(decision)
    except SQLAlchemyError:
        db.rollback()
        raise
    return decision


def ci_outcome_for_decision(value: str) -> tuple[CIGateOutcome, int]:
    if value == "BLOCK":
        return CIGateOutcome.BLOCK, 10
    if value in {"PASS", "WARN"}:
        return CIGateOutcome(value), 0
    raise ValueError("Unknown stored policy decision")
