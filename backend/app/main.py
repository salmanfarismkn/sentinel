from contextlib import asynccontextmanager
from typing import AsyncIterator

from fastapi import FastAPI

from app.api.routes.auth import router as auth_router
from app.api.routes.dependency_history import router as dependency_history_router
from app.api.routes.containers import router as containers_router
from app.api.routes.ci import router as ci_router
from app.api.routes.ci_credentials import router as ci_credentials_router
from app.api.routes.health import router as health_router
from app.api.routes.repositories import router as repositories_router
from app.api.routes.policies import router as policies_router
from app.api.routes.provenance import router as provenance_router
from app.api.routes.security_intelligence import router as security_intelligence_router
from app.api.routes.secrets import router as secrets_router
from app.api.routes.scan_jobs import router as scan_jobs_router
from app.api.routes.sboms import router as sboms_router
from app.api.routes.tenants import router as tenants_router
from app.api.routes.vulnerabilities import router as vulnerabilities_router
from app.integrations.github.routes import router as github_router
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
    application.include_router(auth_router)
    application.include_router(tenants_router)
    application.include_router(github_router)
    application.include_router(repositories_router)
    application.include_router(scan_jobs_router)
    application.include_router(sboms_router)
    application.include_router(dependency_history_router)
    application.include_router(containers_router)
    application.include_router(vulnerabilities_router)
    application.include_router(security_intelligence_router)
    application.include_router(secrets_router)
    application.include_router(policies_router)
    application.include_router(provenance_router)
    application.include_router(ci_credentials_router)
    application.include_router(ci_router)
    return application


app = create_app()
