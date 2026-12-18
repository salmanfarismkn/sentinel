import ctypes
import os
import platform
from threading import Event, Thread
from uuid import uuid4

from dramatiq.middleware import Middleware
from redis.exceptions import RedisError

from app.core.config import get_settings
from app.core.logging import get_logger
from app.services.health import get_redis_client

logger = get_logger(__name__)
_WORKER_KEY_PREFIX = "sentinel:workers:"
_PR_SET_DUMPABLE = 4
_WORKER_SECRET_ENVIRONMENT = (
    "SENTINEL_DATABASE_URL",
    "SENTINEL_REDIS_URL",
    "SENTINEL_JWT_SECRET_KEY",
    "SENTINEL_GITHUB_TOKEN_ENCRYPTION_KEY",
    "SENTINEL_GITHUB_ATTESTATION_TOKEN",
    "SENTINEL_GITHUB_WEBHOOK_SECRET",
    "SENTINEL_REGISTRY_CREDENTIALS_ENCRYPTION_KEY",
    "SENTINEL_SCANNER_RUNNER_TOKEN",
    "POSTGRES_PASSWORD",
    "REDIS_PASSWORD",
)


def harden_worker_process() -> None:
    for name in _WORKER_SECRET_ENVIRONMENT:
        os.environ.pop(name, None)

    if platform.system() != "Linux":
        return

    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(_PR_SET_DUMPABLE, 0, 0, 0, 0) != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))


class WorkerHeartbeatMiddleware(Middleware):
    def __init__(self) -> None:
        self._stop = Event()
        self._thread: Thread | None = None
        self._key: str | None = None

    def after_worker_boot(self, broker, worker) -> None:
        del broker, worker
        settings = get_settings()
        harden_worker_process()
        self._stop.clear()
        self._key = f"{_WORKER_KEY_PREFIX}{uuid4()}"
        self._thread = Thread(
            target=self._heartbeat_loop,
            args=(settings.scan_worker_heartbeat_interval_seconds,),
            name="sentinel-worker-heartbeat",
            daemon=True,
        )
        self._thread.start()

    def before_worker_shutdown(self, broker, worker) -> None:
        del broker, worker
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=get_settings().scan_worker_heartbeat_interval_seconds + 1)
        if self._key is not None:
            try:
                get_redis_client().delete(self._key)
            except RedisError:
                logger.warning("worker_heartbeat_cleanup_failed")

    def _heartbeat_loop(self, interval: int) -> None:
        ttl = get_settings().scan_worker_heartbeat_ttl_seconds
        while not self._stop.is_set():
            try:
                if self._key is not None:
                    get_redis_client().set(self._key, "ok", ex=ttl)
            except RedisError:
                logger.warning("worker_heartbeat_write_failed")
            self._stop.wait(interval)


def worker_heartbeat_count() -> int:
    return sum(1 for _ in get_redis_client().scan_iter(match=f"{_WORKER_KEY_PREFIX}*"))
