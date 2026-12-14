from types import ModuleType, SimpleNamespace
from typing import Any

import pytest

from redis.exceptions import RedisError


class _DispatcherRedis:
    def __init__(self) -> None:
        self.heartbeat: str | None = None
        self.ttl: int | None = None
        self.recorded_ttls: list[int] = []

    def delete(self, key: str) -> int:
        del key
        self.heartbeat = None
        self.ttl = None
        return 1

    def exists(self, key: str) -> int:
        del key
        return int(self.heartbeat is not None)

    def set(self, key: str, value: str, *, ex: int) -> bool:
        del key
        self.heartbeat = value
        self.ttl = ex
        self.recorded_ttls.append(ex)
        return True


class _StopAfterOneCycle:
    def __init__(self) -> None:
        self.stopped = False

    def is_set(self) -> bool:
        return self.stopped

    def wait(self, timeout: float) -> bool:
        del timeout
        self.stopped = True
        return True


def _no_op(*args: Any, **kwargs: Any) -> None:
    del args, kwargs


def _patch_dispatcher_cycle(
    monkeypatch: pytest.MonkeyPatch,
    dispatcher: ModuleType,
    redis_client: _DispatcherRedis,
) -> None:
    monkeypatch.setattr(
        dispatcher,
        "get_settings",
        lambda: SimpleNamespace(scan_outbox_poll_interval_seconds=2),
    )
    monkeypatch.setattr(dispatcher, "get_session_factory", lambda: object())
    monkeypatch.setattr(dispatcher, "get_redis_client", lambda: redis_client)
    monkeypatch.setattr(dispatcher, "close_database", lambda: None)
    monkeypatch.setattr(dispatcher, "close_redis", lambda: None)
    monkeypatch.setattr(dispatcher.signal, "signal", _no_op)
    monkeypatch.setattr(dispatcher, "_shutdown", _StopAfterOneCycle())
    for name in (
        "recover_abandoned_jobs",
        "dispatch_due_outbox",
        "recover_abandoned_container_scans",
        "dispatch_due_container_outbox",
        "recover_abandoned_intelligence_refreshes",
        "enqueue_due_scheduled_refreshes",
        "dispatch_due_intelligence_refreshes",
    ):
        monkeypatch.setattr(dispatcher, name, _no_op)


def test_dispatcher_health_requires_redis_heartbeat(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from app.workers import dispatcher

    redis_client = _DispatcherRedis()
    monkeypatch.setattr(dispatcher, "get_redis_client", lambda: redis_client)
    assert dispatcher.dispatcher_is_healthy() is False

    redis_client.heartbeat = "ok"
    assert dispatcher.dispatcher_is_healthy() is True


def test_dispatcher_records_heartbeat_after_successful_cycle(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from app.workers import dispatcher

    redis_client = _DispatcherRedis()
    _patch_dispatcher_cycle(monkeypatch, dispatcher, redis_client)
    dispatcher.run_dispatcher()
    assert redis_client.recorded_ttls == [60]
    assert redis_client.heartbeat is None


def test_dispatcher_does_not_refresh_heartbeat_after_failed_cycle(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from app.workers import dispatcher

    redis_client = _DispatcherRedis()
    _patch_dispatcher_cycle(monkeypatch, dispatcher, redis_client)

    def fail_dispatch(*args: Any, **kwargs: Any) -> None:
        del args, kwargs
        raise RedisError("unavailable")

    monkeypatch.setattr(dispatcher, "dispatch_due_outbox", fail_dispatch)
    dispatcher.run_dispatcher()
    assert redis_client.heartbeat is None
