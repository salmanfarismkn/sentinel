from datetime import datetime, timezone
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.api.dependencies import (
    ADMIN_ROLES,
    READ_ROLES,
    get_current_user,
    require_tenant_roles,
)
from app.core.config import get_settings
from app.core.logging import get_logger
from app.db.models import (
    ArtifactProvenanceVerification,
    Membership,
    Repository,
    RepositoryProvider,
    ScanJob,
    ScanJobState,
    ScanSBOM,
    User,
)
from app.db.session import get_db
from app.repositories.audit import record_audit_event
from app.schemas.provenance import (
    ProvenanceVerificationListResponse,
    ProvenanceVerificationRequest,
    ProvenanceVerificationResponse,
)
from app.services.artifact_provenance import ProvenanceOutcome, verify_artifact_provenance
from app.services.sbom_artifacts import ArtifactStorageError, resolve_sbom_artifact


router = APIRouter(prefix="/api/v1/tenants/{tenant_id}/scan-jobs", tags=["artifact-provenance"])
logger = get_logger(__name__)


def _get_job(db: Session, *, tenant_id: UUID, scan_job_id: UUID) -> ScanJob:
    job = db.scalar(
        select(ScanJob).where(
            ScanJob.id == scan_job_id,
            ScanJob.tenant_id == tenant_id,
        )
    )
    if job is None:
        raise HTTPException(status_code=404, detail="Scan job not found")
    return job


def _response(
    verification: ArtifactProvenanceVerification,
) -> ProvenanceVerificationResponse:
    return ProvenanceVerificationResponse.model_validate(verification)


@router.post(
    "/{scan_job_id}/provenance/verify",
    response_model=ProvenanceVerificationResponse,
    status_code=status.HTTP_201_CREATED,
)
def verify_scan_artifact(
    tenant_id: UUID,
    scan_job_id: UUID,
    payload: ProvenanceVerificationRequest,
    current_user: Annotated[User, Depends(get_current_user)],
    _: Annotated[Membership, Depends(require_tenant_roles(*ADMIN_ROLES))],
    db: Annotated[Session, Depends(get_db)],
) -> ProvenanceVerificationResponse:
    job = _get_job(db, tenant_id=tenant_id, scan_job_id=scan_job_id)
    if job.state != ScanJobState.COMPLETED:
        raise HTTPException(status_code=409, detail="Scan job has no completed artifact")
    repository = db.scalar(
        select(Repository).where(
            Repository.id == job.repository_id,
            Repository.tenant_id == tenant_id,
        )
    )
    if repository is None:
        raise HTTPException(status_code=404, detail="Repository not found")
    if repository.provider != RepositoryProvider.GITHUB:
        raise HTTPException(status_code=409, detail="Repository is not a GitHub source")
    sbom = db.scalar(
        select(ScanSBOM).where(
            ScanSBOM.scan_job_id == job.id,
            ScanSBOM.tenant_id == tenant_id,
            ScanSBOM.repository_id == repository.id,
        )
    )
    if sbom is None:
        raise HTTPException(status_code=404, detail="SBOM artifact not found")
    try:
        artifact_path = resolve_sbom_artifact(sbom.artifact_key)
    except ArtifactStorageError as error:
        logger.error("provenance_artifact_unavailable", scan_job_id=str(scan_job_id))
        raise HTTPException(
            status_code=503,
            detail="SBOM artifact is unavailable",
        ) from error

    repository_full_name = repository.full_name
    commit_sha = job.commit_sha
    artifact_sha256 = sbom.sha256
    if sbom.commit_sha != commit_sha:
        outcome = ProvenanceOutcome("REJECTED", "ARTIFACT_COMMIT_MISMATCH", None, {})
    else:
        db.commit()
        outcome = verify_artifact_provenance(
            artifact_path=artifact_path,
            expected_sha256=artifact_sha256,
            repository_full_name=repository_full_name,
            commit_sha=commit_sha,
            workflow_identity=payload.workflow_identity,
            settings=get_settings(),
        )

    checked_at = datetime.now(timezone.utc)
    verification = ArtifactProvenanceVerification(
        tenant_id=tenant_id,
        repository_id=repository.id,
        scan_job_id=job.id,
        scan_sbom_id=sbom.id,
        artifact_sha256=artifact_sha256,
        repository_full_name=repository_full_name,
        commit_sha=commit_sha,
        workflow_identity=payload.workflow_identity,
        predicate_type=outcome.predicate_type,
        status=outcome.status,
        error_code=outcome.error_code,
        verifier="gh-attestation",
        verifier_version=get_settings().github_attestation_verifier_version,
        evidence=outcome.evidence,
        checked_at=checked_at,
    )
    db.add(verification)
    record_audit_event(
        db,
        tenant_id=tenant_id,
        actor_user_id=current_user.id,
        action="artifact.provenance_verified",
        resource_type="scan_job",
        resource_id=job.id,
        event_metadata={
            "status": outcome.status,
            "error_code": outcome.error_code,
            "workflow_identity": payload.workflow_identity,
        },
    )
    try:
        db.commit()
        db.refresh(verification)
    except SQLAlchemyError as error:
        db.rollback()
        logger.error("provenance_result_persist_failed", scan_job_id=str(scan_job_id))
        raise HTTPException(status_code=503, detail="Unable to save verification result") from error
    logger.info(
        "artifact_provenance_checked",
        scan_job_id=str(scan_job_id),
        status=outcome.status,
        error_code=outcome.error_code,
    )
    return _response(verification)


@router.get(
    "/{scan_job_id}/provenance",
    response_model=ProvenanceVerificationListResponse,
)
def list_provenance_verifications(
    tenant_id: UUID,
    scan_job_id: UUID,
    _: Annotated[Membership, Depends(require_tenant_roles(*READ_ROLES))],
    db: Annotated[Session, Depends(get_db)],
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> ProvenanceVerificationListResponse:
    _get_job(db, tenant_id=tenant_id, scan_job_id=scan_job_id)
    query = select(ArtifactProvenanceVerification).where(
        ArtifactProvenanceVerification.tenant_id == tenant_id,
        ArtifactProvenanceVerification.scan_job_id == scan_job_id,
    )
    total = db.scalar(
        select(func.count()).select_from(ArtifactProvenanceVerification).where(
            ArtifactProvenanceVerification.tenant_id == tenant_id,
            ArtifactProvenanceVerification.scan_job_id == scan_job_id,
        )
    ) or 0
    entries = list(
        db.scalars(
            query.order_by(
                ArtifactProvenanceVerification.created_at.desc(),
                ArtifactProvenanceVerification.id,
            )
            .offset(offset)
            .limit(limit)
        )
    )
    return ProvenanceVerificationListResponse(
        scan_job_id=scan_job_id,
        total=total,
        limit=limit,
        offset=offset,
        verifications=[_response(entry) for entry in entries],
    )
