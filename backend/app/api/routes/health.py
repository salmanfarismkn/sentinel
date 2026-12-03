from collections.abc import Callable
from typing import Literal

from fastapi import APIRouter, Response, status
from redis.exceptions import RedisError
from sqlalchemy.exc import SQLAlchemyError

from app.core.logging import get_logger
from app.schemas.health import HealthResponse
from app.services.health import check_database, check_redis
from app.workers.health import worker_heartbeat_count

router = APIRouter(prefix="/health", tags=["health"])
logger = get_logger(__name__)


@router.get("/live", response_model=HealthResponse)
def liveness() -> HealthResponse:
    return HealthResponse(status="ok")


@router.get("/ready", response_model=HealthResponse)
def readiness(response: Response) -> HealthResponse:
    dependencies: dict[str, Literal["ok", "unavailable"]] = {}
    checks: dict[str, Callable[[], None]] = {
        "postgres": check_database,
        "redis": check_redis,
    }

    for name, check in checks.items():
        try:
            check()
            dependencies[name] = "ok"
        except (SQLAlchemyError, RedisError):
            logger.warning("dependency_not_ready", dependency=name)
            dependencies[name] = "unavailable"

    is_ready = all(value == "ok" for value in dependencies.values())
    if not is_ready:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    return HealthResponse(
        status="ok" if is_ready else "not_ready",
        dependencies=dependencies,
    )


@router.get("/worker", response_model=HealthResponse)
def worker_health(response: Response) -> HealthResponse:
    try:
        available = worker_heartbeat_count() > 0
    except RedisError:
        available = False
    if not available:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    return HealthResponse(
        status="ok" if available else "not_ready",
        dependencies={"worker": "ok" if available else "unavailable"},
    )
