import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import PurePosixPath
from typing import Any
from uuid import UUID

_RULE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
_COMMIT_SHA = re.compile(r"^[0-9a-fA-F]{7,64}$")
_REDACTED_EVIDENCE = "Potential secret detected; matched evidence redacted by Sentinel."


class InvalidGitleaksOutput(ValueError):
    error_code = "gitleaks_invalid_output"


@dataclass(frozen=True)
class NormalizedSecretFinding:
    finding_type: str
    file_path: str
    line_number: int
    rule_id: str
    commit_sha: str
    redacted_evidence: str
    fingerprint: str
    detected_at: datetime


def _mapping(value: object) -> dict[str, Any]:
    if isinstance(value, dict) and all(isinstance(key, str) for key in value):
        return value
    raise InvalidGitleaksOutput


def _text(value: object, *, maximum: int) -> str:
    if not isinstance(value, str):
        raise InvalidGitleaksOutput
    text = value.strip()
    if not text or len(text) > maximum or "\x00" in text:
        raise InvalidGitleaksOutput
    return text


def _redact_text(value: str, sensitive_values: set[str]) -> str:
    redacted = value
    for sensitive_value in sorted(sensitive_values, key=len, reverse=True):
        if sensitive_value:
            redacted = redacted.replace(sensitive_value, "[REDACTED]")
    return redacted


def _safe_file_path(value: object, *, sensitive_values: set[str]) -> str:
    raw_path = _text(value, maximum=4096).replace("\\", "/")
    if raw_path.startswith("/") or re.match(r"^[A-Za-z]:", raw_path):
        raise InvalidGitleaksOutput
    path = PurePosixPath(raw_path)
    if not path.parts or any(part in {"", ".", ".."} for part in path.parts):
        raise InvalidGitleaksOutput
    sanitized = _redact_text(path.as_posix(), sensitive_values)
    if len(sanitized) > 2048:
        raise InvalidGitleaksOutput
    return sanitized


def _line_number(value: object, *, required: bool) -> int:
    if value is None and not required:
        return 0
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise InvalidGitleaksOutput
    if required and value < 1:
        raise InvalidGitleaksOutput
    return value


def _fingerprint(
    *,
    repository_id: UUID,
    file_path: str,
    rule_id: str,
    line_number: int,
    column_number: int,
) -> str:
    identity = json.dumps(
        [str(repository_id), file_path, rule_id, line_number, column_number],
        ensure_ascii=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(identity.encode("utf-8")).hexdigest()


def normalize_gitleaks_output(
    content: bytes,
    *,
    repository_id: UUID,
    default_commit_sha: str,
    detected_at: datetime | None = None,
) -> list[NormalizedSecretFinding]:
    if not _COMMIT_SHA.fullmatch(default_commit_sha):
        raise InvalidGitleaksOutput
    try:
        parsed: object = json.loads(content)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise InvalidGitleaksOutput from error
    if not isinstance(parsed, list):
        raise InvalidGitleaksOutput

    timestamp = detected_at or datetime.now(timezone.utc)
    if timestamp.tzinfo is None or timestamp.utcoffset() is None:
        raise ValueError("Detection timestamp must include a timezone")
    findings: dict[tuple[str, str], NormalizedSecretFinding] = {}
    for raw_item in parsed:
        item = _mapping(raw_item)
        sensitive_values = {
            value
            for value in (item.get("Secret"), item.get("Match"))
            if isinstance(value, str) and value
        }
        raw_rule_id = _text(item.get("RuleID"), maximum=128)
        if not _RULE_ID.fullmatch(raw_rule_id):
            raise InvalidGitleaksOutput
        rule_id = _redact_text(raw_rule_id, sensitive_values)
        raw_path = _safe_file_path(
            item.get("File"),
            sensitive_values=sensitive_values,
        )
        line_number = _line_number(item.get("StartLine"), required=True)
        column_number = _line_number(item.get("StartColumn"), required=False)
        if column_number > 1_000_000:
            raise InvalidGitleaksOutput

        raw_commit = item.get("Commit")
        if raw_commit in (None, ""):
            commit_sha = default_commit_sha.lower()
        else:
            commit_text = _text(raw_commit, maximum=64)
            if not _COMMIT_SHA.fullmatch(commit_text):
                raise InvalidGitleaksOutput
            commit_sha = commit_text.lower()
        finding_fingerprint = _fingerprint(
            repository_id=repository_id,
            file_path=raw_path,
            rule_id=rule_id,
            line_number=line_number,
            column_number=column_number,
        )
        finding = NormalizedSecretFinding(
            finding_type="secret",
            file_path=raw_path,
            line_number=line_number,
            rule_id=rule_id,
            commit_sha=commit_sha,
            redacted_evidence=_REDACTED_EVIDENCE,
            fingerprint=finding_fingerprint,
            detected_at=timestamp,
        )
        findings[(finding_fingerprint, commit_sha)] = finding
    return sorted(
        findings.values(),
        key=lambda item: (
            item.file_path,
            item.line_number,
            item.rule_id,
            item.commit_sha,
            item.fingerprint,
        ),
    )
