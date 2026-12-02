from contextlib import asynccontextmanager
from typing import AsyncIterator

from fastapi import FastAPI

from app.api.routes.health import router as health_router
from app.core.logging import configure_logging, get_logger
from app.db.session import close_database
from app.services.health import close_redis

logger = get_logger(__name__)


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    configure_logging()
    logger.info("api_started")
    try:
        yield
    finally:
        close_database()
        close_redis()
        logger.info("api_stopped")


def create_app() -> FastAPI:
    application = FastAPI(
        title="Sentinel API",
        version="0.1.0",
        lifespan=lifespan,
    )
    application.include_router(health_router)
    return application


app = create_app()
