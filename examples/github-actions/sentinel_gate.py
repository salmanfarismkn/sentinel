#!/usr/bin/env python3
"""Submit a CycloneDX SBOM to Sentinel and enforce its asynchronous policy gate."""

import json
import os
import re
import sys
import time
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

PASS_EXIT = 0
BLOCK_EXIT = 10
ERROR_EXIT = 20
MAX_SBOM_BYTES = 100 * 1024 * 1024
COMMIT_PATTERN = re.compile(r"^[0-9a-fA-F]{40}$")


class GateError(Exception):
    """A safe, user-facing CI gate error without response bodies or credentials."""


class _RejectRedirects(HTTPRedirectHandler):
    def redirect_request(
        self,
        req: Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> Request | None:
        del req, fp, code, msg, headers, newurl
        return None


_NO_REDIRECT_OPENER = build_opener(_RejectRedirects())
urlopen = _NO_REDIRECT_OPENER.open


def _environment(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise GateError("configuration_missing")
    return value


def _validate_base_url(value: str) -> None:
    try:
        parsed = urlsplit(value)
    except ValueError as error:
        raise GateError("invalid_sentinel_url") from error
    if (
        parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or not parsed.hostname
    ):
        raise GateError("invalid_sentinel_url")
    if parsed.scheme == "https":
        return
    if parsed.scheme == "http" and parsed.hostname.casefold() in {
        "localhost",
        "127.0.0.1",
        "::1",
    }:
        return
    raise GateError("sentinel_url_must_use_https")


def _request_json(
    url: str,
    *,
    token: str,
    method: str,
    body: bytes | None = None,
    content_type: str = "application/json",
    timeout: float = 30,
) -> dict[str, Any]:
    headers = {
        "Accept": "application/json",
        "Authorization": f"Bearer {token}",
    }
    if body is not None:
        headers["Content-Type"] = content_type
    request = Request(url, data=body, headers=headers, method=method)
    try:
        with urlopen(request, timeout=timeout) as response:
            raw = response.read(2 * 1024 * 1024 + 1)
    except HTTPError as error:
        raise GateError("sentinel_http_error") from error
    except (URLError, TimeoutError, OSError) as error:
        raise GateError("sentinel_unavailable") from error
    if len(raw) > 2 * 1024 * 1024:
        raise GateError("sentinel_response_too_large")
    try:
        payload = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise GateError("invalid_sentinel_response") from error
    if not isinstance(payload, dict):
        raise GateError("invalid_sentinel_response")
    return payload


def run_gate(
    *,
    base_url: str,
    repository_id: str,
    policy_id: str,
    token: str,
    sbom_path: Path,
    commit_sha: str,
    branch: str,
    timeout_seconds: int = 1200,
    poll_initial_seconds: float = 2,
    poll_max_seconds: float = 30,
) -> tuple[int, dict[str, Any]]:
    if timeout_seconds < 1:
        raise GateError("invalid_timeout")
    _validate_base_url(base_url)
    if not COMMIT_PATTERN.fullmatch(commit_sha):
        raise GateError("invalid_commit_sha")
    if not branch or len(branch) > 255:
        raise GateError("invalid_branch")
    try:
        sbom_size = sbom_path.stat().st_size
    except OSError as error:
        raise GateError("sbom_unavailable") from error
    if sbom_size <= 0 or sbom_size > MAX_SBOM_BYTES:
        raise GateError("invalid_sbom_size")
    try:
        with sbom_path.open("rb") as sbom_file:
            sbom = sbom_file.read(MAX_SBOM_BYTES + 1)
    except OSError as error:
        raise GateError("sbom_unavailable") from error
    if len(sbom) > MAX_SBOM_BYTES:
        raise GateError("invalid_sbom_size")

    base = base_url.rstrip("/")
    deadline = time.monotonic() + timeout_seconds
    submission_url = (
        f"{base}/api/v1/ci/repositories/{quote(repository_id, safe='')}"
        f"/scan-submissions?{urlencode({'commit_sha': commit_sha, 'branch': branch})}"
    )
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise GateError("scan_timeout")
    submission = _request_json(
        submission_url,
        token=token,
        method="POST",
        body=sbom,
        content_type="application/vnd.cyclonedx+json",
        timeout=min(30, remaining),
    )
    scan_id = submission.get("scan_id")
    if not isinstance(scan_id, str) or not scan_id:
        raise GateError("invalid_submission_response")
    status_url = f"{base}/api/v1/ci/scan-submissions/{quote(scan_id, safe='')}"
    delay = poll_initial_seconds
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise GateError("scan_timeout")
        scan_status = _request_json(
            status_url,
            token=token,
            method="GET",
            timeout=min(30, remaining),
        )
        if scan_status.get("terminal") is True:
            break
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise GateError("scan_timeout")
        time.sleep(min(delay, remaining))
        delay = min(delay * 2, poll_max_seconds)

    decision_url = f"{status_url}/decision"
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise GateError("scan_timeout")
    decision = _request_json(
        decision_url,
        token=token,
        method="POST",
        body=json.dumps({"policy_id": policy_id}, separators=(",", ":")).encode("utf-8"),
        timeout=min(30, remaining),
    )
    outcome = decision.get("outcome")
    expected_exit = {
        "PASS": PASS_EXIT,
        "WARN": PASS_EXIT,
        "BLOCK": BLOCK_EXIT,
        "ERROR": ERROR_EXIT,
    }.get(outcome)
    if expected_exit is None or decision.get("exit_code") != expected_exit:
        raise GateError("invalid_decision_response")
    return expected_exit, decision


def main() -> int:
    try:
        timeout = int(os.environ.get("SENTINEL_POLICY_TIMEOUT_SECONDS", "1200"))
        if timeout < 1 or timeout > 3600:
            raise GateError("invalid_timeout")
        exit_code, decision = run_gate(
            base_url=_environment("SENTINEL_URL"),
            repository_id=_environment("SENTINEL_REPOSITORY_ID"),
            policy_id=_environment("SENTINEL_POLICY_ID"),
            token=_environment("SENTINEL_TOKEN"),
            sbom_path=Path(_environment("SENTINEL_SBOM_PATH")),
            commit_sha=_environment("SENTINEL_COMMIT_SHA"),
            branch=_environment("SENTINEL_BRANCH"),
            timeout_seconds=timeout,
        )
        print(json.dumps(decision, sort_keys=True))
        return exit_code
    except (GateError, ValueError) as error:
        reason = str(error) if isinstance(error, GateError) else "invalid_timeout"
        print(json.dumps({"outcome": "ERROR", "reason_code": reason}), file=sys.stderr)
        return ERROR_EXIT


if __name__ == "__main__":
    raise SystemExit(main())
