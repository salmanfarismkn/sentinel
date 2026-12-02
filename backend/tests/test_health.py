from fastapi.testclient import TestClient
import pytest

from app.api.routes import health
from app.main import app


def test_liveness_does_not_depend_on_infrastructure() -> None:
    with TestClient(app) as client:
        response = client.get("/health/live")

    assert response.status_code == 200
    assert response.json() == {"status": "ok", "dependencies": None}


def test_readiness_reports_healthy_dependencies(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(health, "check_database", lambda: None)
    monkeypatch.setattr(health, "check_redis", lambda: None)

    with TestClient(app) as client:
        response = client.get("/health/ready")

    assert response.status_code == 200
    assert response.json() == {
        "status": "ok",
        "dependencies": {"postgres": "ok", "redis": "ok"},
    }


def test_readiness_returns_service_unavailable_when_dependency_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from redis.exceptions import ConnectionError as RedisConnectionError

    monkeypatch.setattr(health, "check_database", lambda: None)

    def fail_redis_check() -> None:
        raise RedisConnectionError("redis is down")

    monkeypatch.setattr(health, "check_redis", fail_redis_check)

    with TestClient(app) as client:
        response = client.get("/health/ready")

    assert response.status_code == 503
    assert response.json() == {
        "status": "not_ready",
        "dependencies": {"postgres": "ok", "redis": "unavailable"},
    }
