from uuid import UUID

import dramatiq

from app.core.config import get_settings
from app.core.logging import configure_logging, get_logger
from app.db.session import get_session_factory
from app.services.scan_execution import execute_scan_job, process_scan_job
from app.services.container_scans import process_container_scan
from app.services.intelligence_refresh import process_intelligence_refresh
from app.workers.broker import broker

configure_logging()
logger = get_logger(__name__)
settings = get_settings()


@dramatiq.actor(broker=broker, queue_name="default")
def worker_probe() -> None:
    logger.info("worker_probe_processed")


def enqueue_scan_job(scan_job_id: UUID) -> None:
    scan_job_ready.send(str(scan_job_id))


@dramatiq.actor(
    broker=broker,
    queue_name="default",
    max_retries=10,
    time_limit=settings.scan_job_execution_timeout_seconds * 1000,
)
def scan_job_ready(scan_job_id: str) -> None:
    try:
        job_id = UUID(scan_job_id)
    except (ValueError, TypeError):
        logger.error("invalid_scan_job_message")
        return

    process_scan_job(
        job_id,
        session_factory=get_session_factory(),
        executor=execute_scan_job,
    )


def enqueue_intelligence_refresh(request_id: UUID) -> None:
    intelligence_refresh_ready.send(str(request_id))


@dramatiq.actor(
    broker=broker,
    queue_name="default",
    max_retries=0,
    time_limit=(settings.intelligence_refresh_lease_seconds - 10) * 1000,
)
def intelligence_refresh_ready(request_id: str) -> None:
    try:
        refresh_id = UUID(request_id)
    except (ValueError, TypeError):
        logger.error("invalid_intelligence_refresh_message")
        return
    process_intelligence_refresh(
        refresh_id,
        session_factory=get_session_factory(),
    )


def enqueue_container_scan(scan_id: UUID) -> None:
    container_scan_ready.send(str(scan_id))


@dramatiq.actor(
    broker=broker,
    queue_name="default",
    max_retries=0,
    time_limit=(settings.scan_trivy_timeout_seconds + 60) * 1000,
)
def container_scan_ready(scan_id: str) -> None:
    try:
        container_scan_id = UUID(scan_id)
    except (ValueError, TypeError):
        logger.error("invalid_container_scan_message")
        return
    process_container_scan(
        container_scan_id,
        session_factory=get_session_factory(),
    )
