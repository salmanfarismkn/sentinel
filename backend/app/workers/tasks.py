from datetime import datetime, timezone
from uuid import UUID

import dramatiq
from sqlalchemy import update

from app.core.logging import configure_logging, get_logger
from app.db.models import ScanJob, ScanJobState
from app.db.session import get_session_factory
from app.workers.broker import broker

configure_logging()
logger = get_logger(__name__)


@dramatiq.actor(broker=broker, queue_name="default")
def worker_probe() -> None:
    logger.info("worker_probe_processed")


def enqueue_scan_job(scan_job_id: UUID) -> None:
    scan_job_ready.send(str(scan_job_id))


@dramatiq.actor(broker=broker, queue_name="default", max_retries=10)
def scan_job_ready(scan_job_id: str) -> None:
    try:
        job_id = UUID(scan_job_id)
    except ValueError:
        logger.error("invalid_scan_job_message")
        return

    with get_session_factory()() as db:
        result = db.execute(
            update(ScanJob)
            .where(
                ScanJob.id == job_id,
                ScanJob.state.in_([ScanJobState.PENDING, ScanJobState.ENQUEUED]),
            )
            .values(state=ScanJobState.QUEUED, queued_at=datetime.now(timezone.utc))
        )
        if result.rowcount:
            db.commit()
            logger.info("scan_job_queued", scan_job_id=str(job_id))
        elif db.get(ScanJob, job_id) is None:
            logger.warning("scan_job_not_found", scan_job_id=str(job_id))
