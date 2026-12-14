from collections.abc import Iterator
import os
from urllib.parse import urlparse

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.core import config
from app.core.config import Settings
from app.db.base import Base
from app.db.session import get_db
from app.main import app
from app.services import auth_rate_limit


class _RateLimitRedis:
    def __init__(self) -> None:
        self.counters: dict[str, int] = {}

    def eval(self, script: str, numkeys: int, key: str, window: int) -> int:
        del script, numkeys, window
        self.counters[key] = self.counters.get(key, 0) + 1
        return self.counters[key]


@pytest.fixture
def database_engine():
    test_database_url = os.getenv("SENTINEL_TEST_DATABASE_URL")
    if test_database_url:
        database_name = urlparse(test_database_url).path.rsplit("/", 1)[-1]
        if database_name != "sentinel_test":
            raise RuntimeError("SENTINEL_TEST_DATABASE_URL must point to a database named sentinel_test")
        engine = create_engine(test_database_url)
    else:
        engine = create_engine(
            "sqlite+pysqlite://",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )

        @event.listens_for(engine, "connect")
        def enable_foreign_keys(connection, _record) -> None:
            cursor = connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()

    Base.metadata.create_all(engine)
    yield engine
    Base.metadata.drop_all(engine)
    engine.dispose()


@pytest.fixture
def client(database_engine, monkeypatch: pytest.MonkeyPatch) -> Iterator[TestClient]:
    settings = Settings(
        jwt_secret_key=SecretStr("test-signing-key-that-is-at-least-32-characters-long"),
        jwt_issuer="sentinel-tests",
        github_webhook_secret=SecretStr("test-webhook-secret-that-is-at-least-32-characters"),
        github_token_encryption_key=SecretStr(
            "YMH1YHqCiSxV_R_HzVrUFCvuOSjwnM24XX_-8niWpXA="
        ),
        github_api_url="https://api.github.test",
    )
    monkeypatch.setattr(config, "get_settings", lambda: settings)
    rate_limit_redis = _RateLimitRedis()
    monkeypatch.setattr(auth_rate_limit, "get_redis_client", lambda: rate_limit_redis)
    test_session_factory = sessionmaker(
        bind=database_engine,
        autoflush=False,
        expire_on_commit=False,
    )

    def override_get_db() -> Iterator[Session]:
        session = test_session_factory()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()
