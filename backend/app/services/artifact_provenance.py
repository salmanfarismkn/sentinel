import json
import os
import re
import subprocess
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pydantic import SecretStr

from app.core.config import Settings, get_settings
from app.services.sbom_artifacts import sha256_file

_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_COMMIT_SHA = re.compile(r"^[0-9a-fA-F]{40,64}$")
_PREDICATE_TYPE = "https://slsa.dev/provenance/v1"
_MAX_VERIFICATION_OUTPUT_BYTES = 2 * 1024 * 1024
_AUTHENTICATION_ERROR_MARKERS = (
    "gh auth login",
    "populate the gh_token",
    "http 401",
    "bad credentials",
    "requires authentication",
    "not authenticated",
    "authentication failed",
)
_AUTHORIZATION_ERROR_MARKERS = (
    "resource not accessible by integration",
)


@dataclass(frozen=True)
class ProvenanceOutcome:
    status: str
    error_code: str | None
    predicate_type: str | None
    evidence: dict[str, Any]


def _failure(error_code: str, *, evidence: dict[str, Any] | None = None) -> ProvenanceOutcome:
    return ProvenanceOutcome(
        status="REJECTED",
        error_code=error_code,
        predicate_type=None,
        evidence=evidence or {},
    )


def _command_environment(token: SecretStr | None) -> dict[str, str]:
    environment = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": os.environ.get("HOME") or os.environ.get("USERPROFILE", "/tmp"),
        "GH_PROMPT_DISABLED": "1",
        "GH_NO_UPDATE_NOTIFIER": "1",
    }
    for name in (
        "GH_CONFIG_DIR",
        "GH_HOST",
        "XDG_CONFIG_HOME",
        "APPDATA",
        "LOCALAPPDATA",
        "USERPROFILE",
        "SYSTEMROOT",
        "WINDIR",
    ):
        value = os.environ.get(name)
        if value:
            environment[name] = value
    if "GH_CONFIG_DIR" not in environment and os.name == "nt" and environment.get("APPDATA"):
        environment["GH_CONFIG_DIR"] = str(Path(environment["APPDATA"]) / "GitHub CLI")
    token_value = token.get_secret_value() if token is not None else None
    if token_value:
        environment["GH_TOKEN"] = token_value
    return environment


def _extract_evidence(
    output: str,
    *,
    expected_digest: str,
) -> tuple[str, dict[str, Any]] | None:
    if len(output.encode("utf-8")) > _MAX_VERIFICATION_OUTPUT_BYTES:
        return None
    try:
        attestations = json.loads(output)
    except json.JSONDecodeError:
        return None
    if not isinstance(attestations, list):
        return None

    for attestation in attestations:
        if not isinstance(attestation, dict):
            continue
        verification_result = attestation.get("verificationResult")
        if not isinstance(verification_result, dict):
            continue
        statement = verification_result.get("statement")
        signature = verification_result.get("signature")
        if not isinstance(statement, dict) or not isinstance(signature, dict):
            continue
        certificate = signature.get("certificate")
        predicate = statement.get("predicate")
        predicate_type = statement.get("predicateType")
        subjects = statement.get("subject")
        if (
            not isinstance(certificate, dict)
            or not isinstance(predicate, dict)
            or not isinstance(predicate.get("buildDefinition"), dict)
            or not isinstance(predicate.get("runDetails"), dict)
            or predicate_type != _PREDICATE_TYPE
            or not isinstance(subjects, list)
        ):
            continue
        matching_subject = any(
            isinstance(subject, dict)
            and isinstance(subject.get("digest"), dict)
            and subject["digest"].get("sha256") == expected_digest
            for subject in subjects
        )
        if matching_subject:
            return predicate_type, {
                "statement": statement,
                "certificate": certificate,
                "verified_timestamps": verification_result.get("verifiedTimestamps", []),
            }
    return None


def verify_artifact_provenance(
    *,
    artifact_path: Path,
    expected_sha256: str,
    repository_full_name: str,
    commit_sha: str,
    workflow_identity: str,
    settings: Settings | None = None,
    runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
) -> ProvenanceOutcome:
    resolved_settings = settings or get_settings()
    if not _SHA256.fullmatch(expected_sha256):
        return _failure("INVALID_EXPECTED_DIGEST")
    if not _COMMIT_SHA.fullmatch(commit_sha):
        return _failure("INVALID_EXPECTED_COMMIT")
    if not repository_full_name or any(char in repository_full_name for char in "\r\n\x00"):
        return _failure("INVALID_SOURCE_REPOSITORY")
    if workflow_identity not in resolved_settings.provenance_trusted_workflows:
        return _failure("UNTRUSTED_WORKFLOW")
    if not workflow_identity or any(char in workflow_identity for char in "\r\n\x00"):
        return _failure("INVALID_WORKFLOW_IDENTITY")

    try:
        actual_digest = sha256_file(artifact_path)
    except OSError:
        return _failure("ARTIFACT_UNAVAILABLE")
    if actual_digest != expected_sha256:
        return _failure(
            "ARTIFACT_DIGEST_MISMATCH",
            evidence={"actual_sha256": actual_digest},
        )

    command = [
        resolved_settings.github_attestation_executable,
        "attestation",
        "verify",
        str(artifact_path),
        "--repo",
        repository_full_name,
        "--signer-workflow",
        workflow_identity,
        "--source-digest",
        commit_sha,
        "--predicate-type",
        _PREDICATE_TYPE,
        "--limit",
        "5",
        "--format",
        "json",
    ]
    execute = runner or subprocess.run
    try:
        result = execute(
            command,
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=resolved_settings.github_attestation_timeout_seconds,
            env=_command_environment(resolved_settings.github_attestation_token),
        )
    except subprocess.TimeoutExpired:
        return ProvenanceOutcome("ERROR", "VERIFIER_TIMEOUT", None, {})
    except FileNotFoundError:
        return ProvenanceOutcome("ERROR", "VERIFIER_UNAVAILABLE", None, {})

    if result.returncode:
        error_text = (result.stderr or "").lower()
        if any(marker in error_text for marker in _AUTHENTICATION_ERROR_MARKERS):
            return ProvenanceOutcome("ERROR", "VERIFIER_AUTHENTICATION_FAILED", None, {})
        if any(marker in error_text for marker in _AUTHORIZATION_ERROR_MARKERS):
            return ProvenanceOutcome("ERROR", "VERIFIER_AUTHORIZATION_FAILED", None, {})
        error_code = (
            "ATTESTATION_MISSING"
            if "no attest" in error_text or "not found" in error_text
            else "ATTESTATION_VERIFICATION_FAILED"
        )
        return _failure(error_code)
    if len(result.stdout.encode("utf-8")) > _MAX_VERIFICATION_OUTPUT_BYTES:
        return _failure("VERIFIER_OUTPUT_TOO_LARGE")
    evidence = _extract_evidence(result.stdout, expected_digest=expected_sha256)
    if evidence is None:
        return _failure("MALFORMED_OR_MISMATCHED_PROVENANCE")

    predicate_type, verified_evidence = evidence
    return ProvenanceOutcome(
        status="VERIFIED",
        error_code=None,
        predicate_type=predicate_type,
        evidence=verified_evidence,
    )
