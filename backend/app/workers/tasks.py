import dramatiq

from app.core.logging import configure_logging, get_logger
from app.workers.broker import broker

configure_logging()
logger = get_logger(__name__)


@dramatiq.actor(broker=broker, queue_name="default")
def worker_probe() -> str:
    logger.info("worker_probe_processed")
    return "ok"
