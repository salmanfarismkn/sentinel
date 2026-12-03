import dramatiq
from dramatiq.brokers.redis import RedisBroker

from app.core.config import get_settings
from app.workers.health import WorkerHeartbeatMiddleware

broker = RedisBroker(
    url=get_settings().redis_url,
    socket_connect_timeout=5,
    socket_timeout=5,
)
broker.add_middleware(WorkerHeartbeatMiddleware())
dramatiq.set_broker(broker)
