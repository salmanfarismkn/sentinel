import ipaddress

from fastapi import Request
from redis.exceptions import RedisError

from app.core import config
from app.core.config import Settings
from app.services import auth_rate_limit


class CounterRedis:
    def __init__(self) -> None:
        self.counters: dict[str, int] = {}

    def eval(self, script: str, numkeys: int, key: str, window: int) -> int:
        del script, numkeys, window
        self.counters[key] = self.counters.get(key, 0) + 1
        return self.counters[key]


def test_registration_rate_limit_returns_429(client, monkeypatch) -> None:
    settings = config.get_settings()
    settings.auth_registration_ip_limit = 1
    redis = CounterRedis()
    monkeypatch.setattr(auth_rate_limit, "get_redis_client", lambda: redis)

    first = client.post(
        "/api/v1/auth/register",
        json={"email": "first@example.com", "password": "correct-horse-battery-staple"},
    )
    limited = client.post(
        "/api/v1/auth/register",
        json={"email": "second@example.com", "password": "correct-horse-battery-staple"},
    )

    assert first.status_code == 201
    assert limited.status_code == 429
    assert limited.headers["retry-after"] == "3600"


def test_login_rate_limit_is_account_scoped(client, monkeypatch) -> None:
    settings = config.get_settings()
    settings.auth_login_account_limit = 1
    redis = CounterRedis()
    monkeypatch.setattr(auth_rate_limit, "get_redis_client", lambda: redis)
    payload = {"email": "unknown@example.com", "password": "incorrect-password"}

    first = client.post("/api/v1/auth/token", json=payload)
    limited = client.post("/api/v1/auth/token", json=payload)

    assert first.status_code == 401
    assert limited.status_code == 429


def test_rate_limit_store_failure_fails_closed(client, monkeypatch) -> None:
    class UnavailableRedis:
        def eval(self, *args: object, **kwargs: object) -> None:
            del args, kwargs
            raise RedisError("unavailable")

    monkeypatch.setattr(
        auth_rate_limit,
        "get_redis_client",
        lambda: UnavailableRedis(),
    )
    response = client.post(
        "/api/v1/auth/register",
        json={"email": "new@example.com", "password": "correct-horse-battery-staple"},
    )

    assert response.status_code == 503
    assert response.json()["detail"] == "Authentication is temporarily unavailable"


def test_forwarded_ip_is_used_only_from_a_trusted_proxy(monkeypatch) -> None:
    settings = Settings(
        jwt_secret_key="test-signing-key-that-is-at-least-32-characters-long",
        auth_trusted_proxy_cidrs="172.16.0.0/12",
    )
    monkeypatch.setattr(config, "get_settings", lambda: settings)
    trusted_request = Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/api/v1/auth/token",
            "headers": [(b"x-forwarded-for", b"203.0.113.7, 172.20.0.1")],
            "client": ("172.20.0.2", 12345),
            "server": ("sentinel", 8000),
            "scheme": "http",
            "query_string": b"",
        }
    )
    untrusted_request = Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/api/v1/auth/token",
            "headers": [(b"x-forwarded-for", b"203.0.113.7")],
            "client": ("192.0.2.10", 12345),
            "server": ("sentinel", 8000),
            "scheme": "http",
            "query_string": b"",
        }
    )

    assert auth_rate_limit._client_ip(trusted_request) == "203.0.113.7"
    assert auth_rate_limit._client_ip(untrusted_request) == str(
        ipaddress.ip_address("192.0.2.10")
    )
