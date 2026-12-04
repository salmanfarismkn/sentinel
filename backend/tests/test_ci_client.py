import importlib.util
import json
from pathlib import Path
from urllib.request import Request

import pytest

CLIENT_PATH = (
    Path(__file__).resolve().parents[2]
    / "examples"
    / "github-actions"
    / "sentinel_gate.py"
)
SPEC = importlib.util.spec_from_file_location("sentinel_gate", CLIENT_PATH)
assert SPEC is not None and SPEC.loader is not None
sentinel_gate = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(sentinel_gate)


class FakeResponse:
    def __init__(self, value: dict[str, object]) -> None:
        self._content = json.dumps(value).encode()

    def __enter__(self) -> "FakeResponse":
        return self

    def __exit__(self, *args: object) -> None:
        del args
        return None

    def read(self, limit: int) -> bytes:
        return self._content[:limit]


def _fake_network(
    monkeypatch: pytest.MonkeyPatch,
    *,
    outcome: str = "PASS",
    queued_polls: int = 0,
) -> list[Request]:
    requests: list[Request] = []
    status_responses = [
        {"terminal": False, "status": "queued"} for _ in range(queued_polls)
    ] + [{"terminal": True, "status": "completed"}]

    def fake_urlopen(request: Request, *, timeout: int) -> FakeResponse:
        assert 0 < timeout <= 30
        requests.append(request)
        if request.full_url.endswith("/scan-submissions?commit_sha=" + "a" * 40 + "&branch=main"):
            return FakeResponse({"scan_id": "scan-uuid"})
        if request.full_url.endswith("/scan-submissions/scan-uuid"):
            return FakeResponse(status_responses.pop(0))
        if request.full_url.endswith("/scan-submissions/scan-uuid/decision"):
            exit_code = 10 if outcome == "BLOCK" else 20 if outcome == "ERROR" else 0
            return FakeResponse(
                {"outcome": outcome, "exit_code": exit_code, "reason_code": "test"}
            )
        raise AssertionError(f"Unexpected URL: {request.full_url}")

    monkeypatch.setattr(sentinel_gate, "urlopen", fake_urlopen)
    return requests


def test_ci_client_submits_polls_and_returns_pass(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    requests = _fake_network(monkeypatch, queued_polls=2)
    delays: list[float] = []
    monkeypatch.setattr(sentinel_gate.time, "sleep", delays.append)
    monkeypatch.setattr(sentinel_gate.time, "monotonic", lambda: 10.0)
    sbom = tmp_path / "sbom.cdx.json"
    sbom.write_text('{"bomFormat":"CycloneDX"}', encoding="utf-8")

    code, decision = sentinel_gate.run_gate(
        base_url="https://sentinel.example/",
        repository_id="repo-uuid",
        policy_id="policy-uuid",
        token="synthetic-ci-token",
        sbom_path=sbom,
        commit_sha="a" * 40,
        branch="main",
        timeout_seconds=30,
        poll_initial_seconds=1,
        poll_max_seconds=2,
    )

    assert code == 0
    assert decision["outcome"] == "PASS"
    assert [request.get_method() for request in requests] == ["POST", "GET", "GET", "GET", "POST"]
    assert delays == [1, 2]
    assert all(
        request.get_header("Authorization") == "Bearer synthetic-ci-token"
        for request in requests
    )


@pytest.mark.parametrize(
    ("outcome", "expected_code"),
    [("BLOCK", 10), ("ERROR", 20)],
)
def test_ci_client_preserves_block_and_error_exit_semantics(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    outcome: str,
    expected_code: int,
) -> None:
    _fake_network(monkeypatch, outcome=outcome)
    sbom = tmp_path / "sbom.cdx.json"
    sbom.write_text('{"bomFormat":"CycloneDX"}', encoding="utf-8")

    code, decision = sentinel_gate.run_gate(
        base_url="https://sentinel.example",
        repository_id="repo-uuid",
        policy_id="policy-uuid",
        token="synthetic-ci-token",
        sbom_path=sbom,
        commit_sha="a" * 40,
        branch="main",
    )

    assert code == expected_code
    assert decision["outcome"] == outcome


def test_ci_client_rejects_bad_decision_exit_code(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    _fake_network(monkeypatch)
    original = sentinel_gate.urlopen

    def mismatched_urlopen(request: Request, *, timeout: int) -> FakeResponse:
        response = original(request, timeout=timeout)
        if request.full_url.endswith("/decision"):
            return FakeResponse({"outcome": "BLOCK", "exit_code": 0})
        return response

    monkeypatch.setattr(sentinel_gate, "urlopen", mismatched_urlopen)
    sbom = tmp_path / "sbom.cdx.json"
    sbom.write_text('{"bomFormat":"CycloneDX"}', encoding="utf-8")
    with pytest.raises(sentinel_gate.GateError, match="invalid_decision_response"):
        sentinel_gate.run_gate(
            base_url="https://sentinel.example",
            repository_id="repo-uuid",
            policy_id="policy-uuid",
            token="synthetic-ci-token",
            sbom_path=sbom,
            commit_sha="a" * 40,
            branch="main",
        )


def test_ci_client_times_out_while_waiting_for_scan(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    requests = _fake_network(monkeypatch, queued_polls=5)
    timestamps = iter([0.0, 0.0, 0.0, 0.0, 1.1])
    monkeypatch.setattr(sentinel_gate.time, "monotonic", lambda: next(timestamps))
    delays: list[float] = []
    monkeypatch.setattr(sentinel_gate.time, "sleep", delays.append)
    sbom = tmp_path / "sbom.cdx.json"
    sbom.write_text('{"bomFormat":"CycloneDX"}', encoding="utf-8")

    with pytest.raises(sentinel_gate.GateError, match="scan_timeout"):
        sentinel_gate.run_gate(
            base_url="https://sentinel.example",
            repository_id="repo-uuid",
            policy_id="policy-uuid",
            token="synthetic-ci-token",
            sbom_path=sbom,
            commit_sha="a" * 40,
            branch="main",
            timeout_seconds=1,
        )
    assert len(requests) == 2
    assert delays == [1]


def test_ci_client_requires_tls_except_for_loopback() -> None:
    with pytest.raises(sentinel_gate.GateError, match="sentinel_url_must_use_https"):
        sentinel_gate._validate_base_url("http://sentinel.example")
    sentinel_gate._validate_base_url("http://localhost:8000")
    sentinel_gate._validate_base_url("https://sentinel.example")
