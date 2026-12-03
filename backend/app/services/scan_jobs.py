from datetime import datetime, timedelta, timezone
from typing import Callable
from uuid import UUID

from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import get_settings
from app.core.logging import get_logger
from app.db.models import (
    Repository,
    ScanJob,
    ScanJobOutbox,
    ScanJobStage,
    ScanJobStageState,
    ScanJobState,
)
from app.services.scan_workspaces import cleanup_scan_workspace

logger = get_logger(__name__)


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def retry_delay(attempt_number: int) -> int:
    settings = get_settings()
    delay = min(settings.scan_job_retry_base_seconds, settings.scan_job_retry_max_seconds)
    for _ in range(max(0, attempt_number - 1)):
        if delay >= settings.scan_job_retry_max_seconds:
            break
        delay = min(delay * 2, settings.scan_job_retry_max_seconds)
    return delay


def add_outbox_message(db: Session, *, scan_job_id: UUID, available_at: datetime | None = None) -> None:
    db.add(
        ScanJobOutbox(
            scan_job_id=scan_job_id,
            available_at=available_at or utc_now(),
        )
    )


def get_or_create_scan_job(
    db: Session,
    *,
    repository: Repository,
    commit_sha: str,
    branch: str,
    scan_profile: str,
    source_event: str,
    pull_request_number: int | None = None,
) -> tuple[ScanJob, bool]:
    query = select(ScanJob).where(
        ScanJob.repository_id == repository.id,
        ScanJob.commit_sha == commit_sha,
        ScanJob.scan_profile == scan_profile,
    )
    existing = db.scalar(query)
    if existing is not None:
        return existing, False

    settings = get_settings()
    candidate = ScanJob(
        tenant_id=repository.tenant_id,
        repository_id=repository.id,
        commit_sha=commit_sha,
        branch=branch,
        scan_profile=scan_profile,
        source_event=source_event,
        pull_request_number=pull_request_number,
        created_at=utc_now(),
        state=ScanJobState.QUEUED,
        max_attempts=settings.scan_job_max_attempts,
        queued_at=utc_now(),
    )
    try:
        with db.begin_nested():
            db.add(candidate)
            db.flush()
    except IntegrityError:
        existing = db.scalar(query)
        if existing is None:
            raise
        return existing, False

    add_outbox_message(db, scan_job_id=candidate.id)
    return candidate, True


def dispatch_due_outbox(
    session_factory: sessionmaker[Session],
    *,
    enqueue: Callable[[UUID], None],
    limit: int | None = None,
    now: datetime | None = None,
) -> int:
    settings = get_settings()
    dispatch_time = now or utc_now()
    batch_size = limit or settings.scan_outbox_batch_size
    dispatched = 0

    with session_factory() as db:
        messages = list(
            db.scalars(
                select(ScanJobOutbox)
                .where(
                    ScanJobOutbox.published_at.is_(None),
                    ScanJobOutbox.available_at <= dispatch_time,
                )
                .order_by(ScanJobOutbox.created_at, ScanJobOutbox.id)
                .limit(batch_size)
                .with_for_update(skip_locked=True)
            )
        )
        for message in messages:
            try:
                enqueue(message.scan_job_id)
            except Exception:
                attempts = message.publish_attempts + 1
                message.publish_attempts = attempts
                message.last_error_code = "queue_dispatch_failed"
                message.available_at = dispatch_time + timedelta(seconds=retry_delay(attempts))
                logger.warning(
                    "scan_job_outbox_dispatch_failed",
                    outbox_id=str(message.id),
                    scan_job_id=str(message.scan_job_id),
                    attempt=attempts,
                )
            else:
                message.publish_attempts += 1
                message.last_error_code = None
                message.published_at = dispatch_time
                dispatched += 1
        db.commit()
    return dispatched


def recover_abandoned_jobs(
    session_factory: sessionmaker[Session],
    *,
    now: datetime | None = None,
) -> int:
    recovery_time = now or utc_now()
    recovered = 0
    with session_factory() as db:
        jobs = list(
            db.scalars(
                select(ScanJob)
                .where(
                    ScanJob.state == ScanJobState.RUNNING,
                    ScanJob.lease_expires_at <= recovery_time,
                )
                .order_by(ScanJob.lease_expires_at, ScanJob.id)
                .with_for_update(skip_locked=True)
            )
        )
        for job in jobs:
            workspace_removed = cleanup_scan_workspace(job.id, job.attempt_count)
            db.execute(
                update(ScanJobStage)
                .where(
                    ScanJobStage.scan_job_id == job.id,
                    ScanJobStage.attempt_number == job.attempt_count,
                    ScanJobStage.state == ScanJobStageState.RUNNING,
                )
                .values(
                    state=ScanJobStageState.FAILED,
                    completed_at=recovery_time,
                    error_code="worker_lost",
                )
            )
            job.lease_expires_at = None
            if not workspace_removed:
                job.state = ScanJobState.FAILED
                job.last_error_code = "workspace_cleanup_failed"
                job.completed_at = recovery_time
                job.next_attempt_at = None
            elif job.attempt_count >= job.max_attempts:
                job.state = ScanJobState.FAILED
                job.last_error_code = "worker_lost"
                job.completed_at = recovery_time
                job.next_attempt_at = None
            else:
                next_attempt = recovery_time + timedelta(seconds=retry_delay(job.attempt_count))
                job.state = ScanJobState.RETRYING
                job.last_error_code = "worker_lost"
                job.next_attempt_at = next_attempt
                add_outbox_message(db, scan_job_id=job.id, available_at=next_attempt)
            recovered += 1
            logger.warning(
                "abandoned_scan_job_recovered",
                scan_job_id=str(job.id),
                attempt=job.attempt_count,
                state=job.state.value,
            )
        db.commit()
    return recovered
