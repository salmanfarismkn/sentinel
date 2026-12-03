import re
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import timedelta, timezone
from pathlib import Path
from uuid import UUID

from dramatiq.threading import Interrupt
from sqlalchemy import select, update
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import get_settings
from app.core.logging import get_logger
from app.db.models import (
    Repository,
    RepositoryProvider,
    RepositoryStatus,
    ScanJob,
    ScanJobStage,
    ScanJobStageState,
    ScanJobState,
)
from app.services.scan_jobs import add_outbox_message, retry_delay, utc_now
from app.services.scan_workspaces import cleanup_scan_workspace, create_scan_workspace

logger = get_logger(__name__)
_STAGE_NAME = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,99}$")
_ERROR_CODE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,99}$")


class ScanPipelineUnavailable(Exception):
    error_code = "scanner_pipeline_unavailable"


@dataclass(frozen=True)
class ScanJobSnapshot:
    id: UUID
    tenant_id: UUID
    repository_id: UUID
    repository_provider: RepositoryProvider
    repository_full_name: str
    external_repository_id: str
    commit_sha: str
    branch: str
    scan_profile: str
    attempt_count: int


class ScanExecutionContext:
    def __init__(
        self,
        *,
        scan_job_id: UUID,
        attempt_number: int,
        workspace: Path,
        session_factory: sessionmaker[Session],
    ) -> None:
        self.scan_job_id = scan_job_id
        self.attempt_number = attempt_number
        self.workspace = workspace
        self._session_factory = session_factory

    @property
    def session_factory(self) -> sessionmaker[Session]:
        return self._session_factory

    def run_stage(self, name: str, action: Callable[[Path], None]) -> None:
        if not _STAGE_NAME.fullmatch(name):
            raise ValueError("Invalid scan stage name")

        started = utc_now()
        timer = time.monotonic()
        stage = ScanJobStage(
            scan_job_id=self.scan_job_id,
            attempt_number=self.attempt_number,
            stage_name=name,
            state=ScanJobStageState.RUNNING,
            started_at=started,
        )
        with self._session_factory() as db:
            db.add(stage)
            db.commit()
            stage_id = stage.id

        try:
            action(self.workspace)
        except BaseException as error:
            error_code = getattr(error, "error_code", None)
            if not isinstance(error_code, str) or not _ERROR_CODE.fullmatch(error_code):
                error_code = (
                    "stage_interrupted"
                    if isinstance(error, (Interrupt, KeyboardInterrupt, SystemExit))
                    else "stage_failed"
                )
            with self._session_factory() as db:
                db.execute(
                    update(ScanJobStage)
                    .where(ScanJobStage.id == stage_id)
                    .values(
                        state=ScanJobStageState.FAILED,
                        completed_at=utc_now(),
                        duration_ms=int((time.monotonic() - timer) * 1000),
                        error_code=error_code,
                    )
                )
                db.commit()
            raise

        with self._session_factory() as db:
            db.execute(
                update(ScanJobStage)
                .where(ScanJobStage.id == stage_id)
                .values(
                    state=ScanJobStageState.COMPLETED,
                    completed_at=utc_now(),
                    duration_ms=int((time.monotonic() - timer) * 1000),
                )
            )
            db.commit()


def execute_scan_job(job: ScanJobSnapshot, context: ScanExecutionContext) -> None:
    from app.services.scan_pipeline import execute_scan_job as run_scan_pipeline

    run_scan_pipeline(job, context)


def process_scan_job(
    scan_job_id: UUID,
    *,
    session_factory: sessionmaker[Session],
    executor: Callable[[ScanJobSnapshot, ScanExecutionContext], None] = execute_scan_job,
) -> None:
    settings = get_settings()
    now = utc_now()
    lease_until = now + timedelta(
        seconds=(
            settings.scan_job_execution_timeout_seconds
            + settings.scan_job_recovery_grace_seconds
        )
    )

    with session_factory() as db:
        record = db.execute(
            select(ScanJob, Repository)
            .join(Repository, Repository.id == ScanJob.repository_id)
            .where(ScanJob.id == scan_job_id)
            .with_for_update()
        ).first()
        if record is None:
            logger.warning("scan_job_message_not_found", scan_job_id=str(scan_job_id))
            return
        job, repository = record

        if job.tenant_id != repository.tenant_id or repository.status != RepositoryStatus.ACTIVE:
            if job.state in (ScanJobState.QUEUED, ScanJobState.RETRYING):
                job.state = ScanJobState.FAILED
                job.last_error_code = "repository_scope_invalid"
                job.completed_at = now
                job.next_attempt_at = None
                db.commit()
            logger.error("scan_job_repository_scope_invalid", scan_job_id=str(scan_job_id))
            return

        if not re.fullmatch(r"[0-9a-f]{40}", job.commit_sha):
            if job.state in (ScanJobState.QUEUED, ScanJobState.RETRYING):
                job.state = ScanJobState.FAILED
                job.last_error_code = "invalid_commit_reference"
                job.completed_at = now
                job.next_attempt_at = None
                db.commit()
            return

        if job.state not in (ScanJobState.QUEUED, ScanJobState.RETRYING):
            return
        retry_at = job.next_attempt_at
        if retry_at is not None:
            if retry_at.tzinfo is None:
                retry_at = retry_at.replace(tzinfo=timezone.utc)
            if retry_at > now:
                return

        attempt = job.attempt_count + 1
        result = db.execute(
            update(ScanJob)
            .where(
                ScanJob.id == scan_job_id,
                ScanJob.state.in_((ScanJobState.QUEUED, ScanJobState.RETRYING)),
            )
            .values(
                state=ScanJobState.RUNNING,
                attempt_count=ScanJob.attempt_count + 1,
                started_at=now,
                lease_expires_at=lease_until,
                next_attempt_at=None,
                updated_at=now,
            )
        )
        if not result.rowcount:
            db.rollback()
            return
        snapshot = ScanJobSnapshot(
            id=job.id,
            tenant_id=job.tenant_id,
            repository_id=job.repository_id,
            repository_provider=repository.provider,
            repository_full_name=repository.full_name,
            external_repository_id=repository.external_repository_id,
            commit_sha=job.commit_sha,
            branch=job.branch,
            scan_profile=job.scan_profile,
            attempt_count=attempt,
        )
        db.commit()

    failure_code: str | None = None
    workspace: Path | None = None
    try:
        workspace = create_scan_workspace(scan_job_id, attempt)
        context = ScanExecutionContext(
            scan_job_id=scan_job_id,
            attempt_number=attempt,
            workspace=workspace,
            session_factory=session_factory,
        )
        executor(snapshot, context)
    except Interrupt:
        failure_code = "execution_timeout"
    except Exception as error:
        failure_code = getattr(error, "error_code", "execution_failed")
        if not isinstance(failure_code, str) or not _ERROR_CODE.fullmatch(failure_code):
            failure_code = "execution_failed"
        logger.warning(
            "scan_job_execution_failed",
            scan_job_id=str(scan_job_id),
            attempt=attempt,
            error_code=failure_code,
            error_type=type(error).__name__,
        )
    finally:
        if workspace is not None and not cleanup_scan_workspace(scan_job_id, attempt):
            failure_code = "workspace_cleanup_failed"

    if failure_code is not None:
        _finish_failed_attempt(
            scan_job_id,
            attempt=attempt,
            error_code=failure_code,
            session_factory=session_factory,
        )
    else:
        with session_factory() as db:
            db.execute(
                update(ScanJob)
                .where(
                    ScanJob.id == scan_job_id,
                    ScanJob.state == ScanJobState.RUNNING,
                    ScanJob.attempt_count == attempt,
                )
                .values(
                    state=ScanJobState.COMPLETED,
                    completed_at=utc_now(),
                    lease_expires_at=None,
                    last_error_code=None,
                    updated_at=utc_now(),
                )
            )
            db.commit()
        logger.info("scan_job_completed", scan_job_id=str(scan_job_id), attempt=attempt)


def _finish_failed_attempt(
    scan_job_id: UUID,
    *,
    attempt: int,
    error_code: str,
    session_factory: sessionmaker[Session],
) -> None:
    now = utc_now()
    with session_factory() as db:
        job = db.scalar(select(ScanJob).where(ScanJob.id == scan_job_id).with_for_update())
        if job is None or job.state != ScanJobState.RUNNING or job.attempt_count != attempt:
            return
        db.execute(
            update(ScanJobStage)
            .where(
                ScanJobStage.scan_job_id == job.id,
                ScanJobStage.attempt_number == attempt,
                ScanJobStage.state == ScanJobStageState.RUNNING,
            )
            .values(
                state=ScanJobStageState.FAILED,
                completed_at=now,
                error_code=error_code,
            )
        )
        job.last_error_code = error_code
        job.lease_expires_at = None
        if attempt >= job.max_attempts or error_code == "workspace_cleanup_failed":
            job.state = ScanJobState.FAILED
            job.completed_at = now
            job.next_attempt_at = None
        else:
            retry_at = now + timedelta(seconds=retry_delay(attempt))
            job.state = ScanJobState.RETRYING
            job.next_attempt_at = retry_at
            add_outbox_message(db, scan_job_id=job.id, available_at=retry_at)
        job.updated_at = now
        db.commit()
