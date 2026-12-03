from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy import select, update
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.api.dependencies import READ_ROLES, get_current_user, require_tenant_roles
from app.core.config import get_settings
from app.core.logging import get_logger
from app.db.models import (
    Membership,
    Repository,
    RepositoryStatus,
    Role,
    ScanJob,
    ScanJobOutbox,
    ScanJobStage,
    ScanJobState,
    User,
)
from app.db.session import get_db
from app.repositories.audit import record_audit_event
from app.schemas.scan_job import ScanJobCreateRequest, ScanJobResponse, ScanJobStageResponse
from app.services.scan_jobs import add_outbox_message, get_or_create_scan_job, utc_now

router = APIRouter(prefix="/api/v1/tenants/{tenant_id}", tags=["scan jobs"])
logger = get_logger(__name__)
SCAN_ROLES = (Role.OWNER, Role.ADMIN, Role.SECURITY_ANALYST, Role.DEVELOPER)


def _job_response(db: Session, job: ScanJob) -> ScanJobResponse:
    stages = list(
        db.scalars(
            select(ScanJobStage)
            .where(ScanJobStage.scan_job_id == job.id)
            .order_by(ScanJobStage.attempt_number, ScanJobStage.started_at, ScanJobStage.stage_name)
        )
    )
    return ScanJobResponse(
        id=job.id,
        tenant_id=job.tenant_id,
        repository_id=job.repository_id,
        commit_sha=job.commit_sha,
        branch=job.branch,
        scan_profile=job.scan_profile,
        source_event=job.source_event,
        state=job.state,
        attempt_count=job.attempt_count,
        max_attempts=job.max_attempts,
        last_error_code=job.last_error_code,
        created_at=job.created_at,
        queued_at=job.queued_at,
        started_at=job.started_at,
        next_attempt_at=job.next_attempt_at,
        completed_at=job.completed_at,
        stages=[
            ScanJobStageResponse(
                id=stage.id,
                attempt_number=stage.attempt_number,
                stage_name=stage.stage_name,
                state=stage.state,
                started_at=stage.started_at,
                completed_at=stage.completed_at,
                duration_ms=stage.duration_ms,
                error_code=stage.error_code,
            )
            for stage in stages
        ],
    )


@router.post(
    "/repositories/{repository_id}/scan-jobs",
    response_model=ScanJobResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_scan_job(
    payload: ScanJobCreateRequest,
    tenant_id: UUID,
    repository_id: UUID,
    response: Response,
    current_user: Annotated[User, Depends(get_current_user)],
    _: Annotated[Membership, Depends(require_tenant_roles(*SCAN_ROLES))],
    db: Annotated[Session, Depends(get_db)],
) -> ScanJobResponse:
    repository = db.scalar(
        select(Repository).where(
            Repository.id == repository_id,
            Repository.tenant_id == tenant_id,
            Repository.status == RepositoryStatus.ACTIVE,
        )
    )
    if repository is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Repository not found")

    job, created = get_or_create_scan_job(
        db,
        repository=repository,
        commit_sha=payload.commit_sha,
        branch=payload.branch,
        scan_profile=payload.scan_profile,
        source_event="manual",
    )
    if created:
        record_audit_event(
            db,
            tenant_id=tenant_id,
            actor_user_id=current_user.id,
            action="scan_job.created",
            resource_type="scan_job",
            resource_id=job.id,
            event_metadata={"repository_id": str(repository_id), "scan_profile": job.scan_profile},
        )
    try:
        db.commit()
    except SQLAlchemyError:
        db.rollback()
        logger.error("scan_job_create_failed", tenant_id=str(tenant_id))
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Scan job could not be created",
        )
    if not created:
        response.status_code = status.HTTP_200_OK
    return _job_response(db, job)


@router.get("/scan-jobs", response_model=list[ScanJobResponse])
def list_scan_jobs(
    tenant_id: UUID,
    _: Annotated[Membership, Depends(require_tenant_roles(*READ_ROLES))],
    db: Annotated[Session, Depends(get_db)],
    limit: int = 50,
) -> list[ScanJobResponse]:
    if not 1 <= limit <= 100:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Invalid limit")
    jobs = list(
        db.scalars(
            select(ScanJob)
            .where(ScanJob.tenant_id == tenant_id)
            .order_by(ScanJob.created_at.desc(), ScanJob.id)
            .limit(limit)
        )
    )
    return [_job_response(db, job) for job in jobs]


@router.get("/scan-jobs/{scan_job_id}", response_model=ScanJobResponse)
def get_scan_job(
    tenant_id: UUID,
    scan_job_id: UUID,
    _: Annotated[Membership, Depends(require_tenant_roles(*READ_ROLES))],
    db: Annotated[Session, Depends(get_db)],
) -> ScanJobResponse:
    job = db.scalar(
        select(ScanJob).where(ScanJob.id == scan_job_id, ScanJob.tenant_id == tenant_id)
    )
    if job is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan job not found")
    return _job_response(db, job)


@router.post("/scan-jobs/{scan_job_id}/retry", response_model=ScanJobResponse, status_code=202)
def retry_scan_job(
    tenant_id: UUID,
    scan_job_id: UUID,
    current_user: Annotated[User, Depends(get_current_user)],
    _: Annotated[
        Membership,
        Depends(require_tenant_roles(Role.OWNER, Role.ADMIN, Role.SECURITY_ANALYST)),
    ],
    db: Annotated[Session, Depends(get_db)],
) -> ScanJobResponse:
    job = db.scalar(
        select(ScanJob)
        .where(ScanJob.id == scan_job_id, ScanJob.tenant_id == tenant_id)
        .with_for_update()
    )
    if job is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan job not found")
    if job.state != ScanJobState.FAILED:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Only failed scan jobs can be retried",
        )

    job.state = ScanJobState.QUEUED
    job.max_attempts = job.attempt_count + get_settings().scan_job_max_attempts
    job.last_error_code = None
    job.started_at = None
    job.completed_at = None
    job.next_attempt_at = None
    job.lease_expires_at = None
    job.queued_at = utc_now()
    add_outbox_message(db, scan_job_id=job.id)
    record_audit_event(
        db,
        tenant_id=tenant_id,
        actor_user_id=current_user.id,
        action="scan_job.retried",
        resource_type="scan_job",
        resource_id=job.id,
    )
    db.commit()
    return _job_response(db, job)


@router.post("/scan-jobs/{scan_job_id}/cancel", response_model=ScanJobResponse)
def cancel_scan_job(
    tenant_id: UUID,
    scan_job_id: UUID,
    current_user: Annotated[User, Depends(get_current_user)],
    _: Annotated[
        Membership,
        Depends(require_tenant_roles(Role.OWNER, Role.ADMIN, Role.SECURITY_ANALYST)),
    ],
    db: Annotated[Session, Depends(get_db)],
) -> ScanJobResponse:
    job = db.scalar(
        select(ScanJob)
        .where(ScanJob.id == scan_job_id, ScanJob.tenant_id == tenant_id)
        .with_for_update()
    )
    if job is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan job not found")
    if job.state not in (ScanJobState.QUEUED, ScanJobState.RETRYING):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Scan job cannot be safely cancelled in its current state",
        )

    now = utc_now()
    job.state = ScanJobState.CANCELLED
    job.completed_at = now
    job.next_attempt_at = None
    job.lease_expires_at = None
    db.execute(
        update(ScanJobOutbox)
        .where(
            ScanJobOutbox.scan_job_id == job.id,
            ScanJobOutbox.published_at.is_(None),
        )
        .values(published_at=now)
    )
    record_audit_event(
        db,
        tenant_id=tenant_id,
        actor_user_id=current_user.id,
        action="scan_job.cancelled",
        resource_type="scan_job",
        resource_id=job.id,
    )
    db.commit()
    return _job_response(db, job)
