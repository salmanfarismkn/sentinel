import signal
from threading import Event

from redis.exceptions import RedisError
from sqlalchemy.exc import SQLAlchemyError

from app.core.config import get_settings
from app.core.logging import configure_logging, get_logger
from app.db.session import close_database, get_session_factory
from app.services.health import close_redis, get_redis_client
from app.services.intelligence_refresh import (
    dispatch_due_intelligence_refreshes,
    enqueue_due_scheduled_refreshes,
    recover_abandoned_intelligence_refreshes,
)
from app.services.scan_jobs import dispatch_due_outbox, recover_abandoned_jobs
from app.services.container_scans import (
    dispatch_due_container_outbox,
    recover_abandoned_container_scans,
)
from app.workers.tasks import (
    enqueue_container_scan,
    enqueue_intelligence_refresh,
    enqueue_scan_job,
)

configure_logging()
logger = get_logger(__name__)
_shutdown = Event()
_HEARTBEAT_KEY = "sentinel:dispatcher:heartbeat"


def dispatcher_is_healthy() -> bool:
    try:
        return bool(get_redis_client().exists(_HEARTBEAT_KEY))
    except RedisError:
        return False


def _record_dispatcher_heartbeat(poll_interval_seconds: int) -> None:
    ttl = max(60, poll_interval_seconds * 3)
    get_redis_client().set(_HEARTBEAT_KEY, "ok", ex=ttl)


def request_shutdown(_signum: int, _frame: object) -> None:
    del _signum, _frame
    _shutdown.set()


def run_dispatcher() -> None:
    settings = get_settings()
    session_factory = get_session_factory()
    signal.signal(signal.SIGTERM, request_shutdown)
    signal.signal(signal.SIGINT, request_shutdown)
    logger.info("scan_outbox_dispatcher_started")
    try:
        try:
            get_redis_client().delete(_HEARTBEAT_KEY)
        except RedisError:
            logger.error("scan_outbox_dispatcher_heartbeat_initialization_failed")
        while not _shutdown.is_set():
            try:
                recover_abandoned_jobs(session_factory)
                dispatch_due_outbox(session_factory, enqueue=enqueue_scan_job)
                recover_abandoned_container_scans(session_factory)
                dispatch_due_container_outbox(
                    session_factory,
                    enqueue=enqueue_container_scan,
                )
                recover_abandoned_intelligence_refreshes(session_factory)
                enqueue_due_scheduled_refreshes(session_factory)
                dispatch_due_intelligence_refreshes(
                    session_factory,
                    enqueue=enqueue_intelligence_refresh,
                )
                _record_dispatcher_heartbeat(
                    settings.scan_outbox_poll_interval_seconds,
                )
            except (SQLAlchemyError, RedisError):
                logger.error("scan_outbox_dispatch_cycle_failed")
            _shutdown.wait(settings.scan_outbox_poll_interval_seconds)
    finally:
        try:
            get_redis_client().delete(_HEARTBEAT_KEY)
        except RedisError:
            logger.warning("scan_outbox_dispatcher_heartbeat_cleanup_failed")
        close_database()
        close_redis()
        logger.info("scan_outbox_dispatcher_stopped")


if __name__ == "__main__":
    run_dispatcher()
