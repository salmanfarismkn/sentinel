import ctypes
import os

import pytest


def test_worker_hardening_removes_secrets_and_disables_proc_access(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from app.workers import health

    names = (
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
    for name in names:
        monkeypatch.setenv(name, "test-only-value")

    calls: list[tuple[int, ...]] = []

    class FakeLibC:
        def prctl(self, *args: int) -> int:
            calls.append(args)
            return 0

    def fake_cdll(*args: object, **kwargs: object) -> FakeLibC:
        del args, kwargs
        return FakeLibC()

    monkeypatch.setattr(health.platform, "system", lambda: "Linux")
    monkeypatch.setattr(health.ctypes, "CDLL", fake_cdll)
    health.harden_worker_process()

    assert all(name not in os.environ for name in names)
    assert calls == [(4, 0, 0, 0, 0)]


def test_worker_hardening_fails_if_proc_access_cannot_be_disabled(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from app.workers import health

    class FailedLibC:
        def prctl(self, *args: int) -> int:
            del args
            ctypes.set_errno(1)
            return -1

    def failed_cdll(*args: object, **kwargs: object) -> FailedLibC:
        del args, kwargs
        return FailedLibC()

    monkeypatch.setattr(health.platform, "system", lambda: "Linux")
    monkeypatch.setattr(health.ctypes, "CDLL", failed_cdll)
    with pytest.raises(OSError):
        health.harden_worker_process()
