import json
import uuid
from datetime import datetime, timezone
from pathlib import Path

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from app.db.models import (
    Membership,
    Repository,
    RepositoryProvider,
    RepositoryVisibility,
    Role,
    ScanJob,
    ScanJobState,
    SecretFinding,
    SecretFindingOccurrence,
    SecretFindingStatus,
    Tenant,
    User,
)
from app.scanners.adapters.gitleaks import (
    GitleaksAdapter,
    GitleaksExecutionError,
    GitleaksOutputTooLarge,
    GitleaksTimeout,
)
from app.scanners.process import ProcessExecutionError, ProcessTimeoutError
from app.services.auth import hash_password, issue_access_token
from app.services.scan_execution import ScanJobSnapshot
from app.services.secret_detection import scan_repository_for_secrets
from app.services.secret_normalization import (
    InvalidGitleaksOutput,
    normalize_gitleaks_output,
)

COMMIT = "a" * 40
API_KEY = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"
AWS_KEY = "AKIA1234567890ABCDEF"
PRIVATE_KEY = (
    "-----BEGIN PRIVATE KEY-----\n"
    "MIIEowIBAAKCAQEA0123456789syntheticfixture\n"
    "-----END PRIVATE KEY-----"
)


def _finding(
    *,
    secret: str,
    rule_id: str,
    file_path: str,
    line: int,
    column: int = 1,
) -> dict[str, object]:
    return {
        "Description": "synthetic credential fixture",
        "File": file_path,
        "StartLine": line,
        "StartColumn": column,
        "RuleID": rule_id,
        "Commit": COMMIT,
        "Secret": secret,
        "Match": f"credential = {secret}",
        "Fingerprint": f"{file_path}:{line}:{secret}",
    }


def _create_scan(
    database_engine,
    *,
    role: Role = Role.SECURITY_ANALYST,
) -> tuple[ScanJobSnapshot, uuid.UUID, uuid.UUID, str]:
    with Session(database_engine) as db:
        user = User(
            email=f"secret-{uuid.uuid4()}@example.com",
            password_hash=hash_password("test-password"),
        )
        tenant = Tenant(name="Secret detection tenant")
        db.add_all([user, tenant])
        db.flush()
        db.add(Membership(tenant_id=tenant.id, user_id=user.id, role=role))
        repository = Repository(
            tenant_id=tenant.id,
            provider=RepositoryProvider.GITHUB,
            external_repository_id=str(uuid.uuid4()),
            full_name="acme/secrets",
            clone_url="https://github.com/acme/secrets.git",
            default_branch="main",
            visibility=RepositoryVisibility.PRIVATE,
        )
        db.add(repository)
        db.flush()
        job = ScanJob(
            tenant_id=tenant.id,
            repository_id=repository.id,
            commit_sha=COMMIT,
            branch="main",
            scan_profile="default",
            source_event="api",
            state=ScanJobState.RUNNING,
        )
        db.add(job)
        db.commit()
        snapshot = ScanJobSnapshot(
            id=job.id,
            tenant_id=tenant.id,
            repository_id=repository.id,
            repository_provider=repository.provider,
            repository_full_name=repository.full_name,
            external_repository_id=repository.external_repository_id,
            commit_sha=job.commit_sha,
            branch=job.branch,
            scan_profile=job.scan_profile,
            attempt_count=1,
        )
        ids = job.id, tenant.id, repository.id, user.id

    token, _ = issue_access_token(ids[3])
    return snapshot, ids[1], ids[2], f"Bearer {token}"


class FakeGitleaksAdapter:
    def __init__(self, content: bytes) -> None:
        self.content = content

    def scan(self, **_kwargs) -> bytes:
        return self.content


def test_normalization_discards_synthetic_api_cloud_and_private_key_values() -> None:
    output = json.dumps(
        [
            _finding(
                secret=API_KEY,
                rule_id="generic-api-key",
                file_path="src/settings.py",
                line=4,
            ),
            _finding(
                secret=AWS_KEY,
                rule_id="aws-access-token",
                file_path="infra/deploy.yml",
                line=10,
            ),
            _finding(
                secret=PRIVATE_KEY,
                rule_id="private-key",
                file_path="testdata/key.pem",
                line=1,
            ),
        ]
    ).encode()

    findings = normalize_gitleaks_output(
        output,
        repository_id=uuid.uuid4(),
        default_commit_sha=COMMIT,
    )

    assert len(findings) == 3
    for finding in findings:
        assert finding.redacted_evidence == (
            "Potential secret detected; matched evidence redacted by Sentinel."
        )
    serialized = repr(findings)
    assert API_KEY not in serialized
    assert AWS_KEY not in serialized
    assert PRIVATE_KEY not in serialized


def test_normalization_deduplicates_results_and_rejects_traversal() -> None:
    raw_finding = _finding(
        secret=API_KEY,
        rule_id="generic-api-key",
        file_path="src/settings.py",
        line=4,
    )
    output = json.dumps([raw_finding, raw_finding]).encode()
    findings = normalize_gitleaks_output(
        output,
        repository_id=uuid.uuid4(),
        default_commit_sha=COMMIT,
    )
    assert len(findings) == 1

    raw_finding["File"] = "../outside.txt"
    with pytest.raises(InvalidGitleaksOutput):
        normalize_gitleaks_output(
            json.dumps([raw_finding]).encode(),
            repository_id=uuid.uuid4(),
            default_commit_sha=COMMIT,
        )
    with pytest.raises(InvalidGitleaksOutput):
        normalize_gitleaks_output(
            b"not-json",
            repository_id=uuid.uuid4(),
            default_commit_sha=COMMIT,
        )


def test_gitleaks_adapter_uses_argv_and_deletes_temporary_report(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    repository = workspace / "repository"
    repository.mkdir()
    report = workspace / "gitleaks.json"
    report_content = json.dumps([_finding(
        secret=API_KEY,
        rule_id="generic-api-key",
        file_path="settings.py",
        line=4,
    )]).encode()
    calls: list[list[str]] = []

    def runner(arguments: list[str], **kwargs) -> None:
        calls.append(arguments)
        assert kwargs["cwd"] == workspace
        assert kwargs["timeout_seconds"] == 10
        assert kwargs["size_limited_path"] == report
        assert kwargs["max_size_bytes"] == 2048
        report.write_bytes(report_content)

    result = GitleaksAdapter(
        executable="gitleaks",
        timeout_seconds=10,
        max_output_bytes=2048,
        process_runner=runner,
    ).scan(
        repository_path=repository,
        output_path=report,
        workspace=workspace,
    )

    assert result == report_content
    assert not report.exists()
    assert calls[0][:2] == ["gitleaks", "dir"]
    assert "--redact" in calls[0]
    assert "100" in calls[0]
    assert isinstance(calls[0], list)


def test_gitleaks_adapter_uses_git_mode_for_history_scans(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    repository = workspace / "repository"
    repository.mkdir()
    output_path = workspace / "history.json"
    calls: list[list[str]] = []

    def runner(arguments: list[str], **kwargs) -> None:
        calls.append(arguments)
        assert kwargs["env"]["GIT_CONFIG_NOSYSTEM"] == "1"
        assert kwargs["env"]["GIT_TERMINAL_PROMPT"] == "0"
        output_path.write_bytes(b"[]")

    result = GitleaksAdapter(process_runner=runner).scan(
        repository_path=repository,
        output_path=output_path,
        workspace=workspace,
        include_history=True,
    )

    assert calls[0][1] == "git"
    assert result == b"[]"
    assert not output_path.exists()


def test_gitleaks_adapter_reports_timeout_failure_and_output_limit(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    repository = workspace / "repository"
    repository.mkdir()

    def timeout(*_args, **_kwargs) -> None:
        raise ProcessTimeoutError

    with pytest.raises(GitleaksTimeout):
        GitleaksAdapter(process_runner=timeout).scan(
            repository_path=repository,
            output_path=workspace / "timeout.json",
            workspace=workspace,
        )

    def failed(*_args, **_kwargs) -> None:
        raise ProcessExecutionError

    with pytest.raises(GitleaksExecutionError):
        GitleaksAdapter(process_runner=failed).scan(
            repository_path=repository,
            output_path=workspace / "failed.json",
            workspace=workspace,
        )

    def oversized(_arguments: list[str], **_kwargs) -> None:
        (workspace / "large.json").write_bytes(b"x" * 33)

    with pytest.raises(GitleaksOutputTooLarge):
        GitleaksAdapter(
            max_output_bytes=32,
            process_runner=oversized,
        ).scan(
            repository_path=repository,
            output_path=workspace / "large.json",
            workspace=workspace,
        )
    assert not (workspace / "large.json").exists()


def test_secret_findings_persist_redacted_history_and_enforce_access(
    client,
    database_engine,
    tmp_path: Path,
) -> None:
    snapshot, tenant_id, repository_id, auth_header = _create_scan(database_engine)
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    repository_path = workspace / "repository"
    repository_path.mkdir()
    content = json.dumps(
        [
            _finding(
                secret=API_KEY,
                rule_id="generic-api-key",
                file_path="src/settings.py",
                line=4,
            ),
            _finding(
                secret=API_KEY,
                rule_id="generic-api-key",
                file_path="src/settings.py",
                line=4,
            ),
            _finding(
                secret=AWS_KEY,
                rule_id="aws-access-token",
                file_path="infra/deploy.yml",
                line=10,
            ),
        ]
    ).encode()
    factory = sessionmaker(
        bind=database_engine,
        autoflush=False,
        expire_on_commit=False,
    )
    adapter = FakeGitleaksAdapter(content)

    result = scan_repository_for_secrets(
        job=snapshot,
        repository_path=repository_path,
        workspace=workspace,
        session_factory=factory,
        include_history=False,
        adapter=adapter,
    )
    replay_result = scan_repository_for_secrets(
        job=snapshot,
        repository_path=repository_path,
        workspace=workspace,
        session_factory=factory,
        include_history=False,
        adapter=adapter,
    )
    assert result == replay_result == 2

    with Session(database_engine) as db:
        findings = list(db.scalars(select(SecretFinding)))
        assert len(findings) == 2
        assert db.scalar(select(func.count()).select_from(SecretFindingOccurrence)) == 2
        assert all(API_KEY not in finding.redacted_evidence for finding in findings)
        assert all(AWS_KEY not in finding.redacted_evidence for finding in findings)

    base_url = f"/api/v1/tenants/{tenant_id}"
    scan_response = client.get(
        f"{base_url}/scan-jobs/{snapshot.id}/secret-findings",
        headers={"Authorization": auth_header},
    )
    assert scan_response.status_code == 200
    assert scan_response.json()["total"] == 2
    assert API_KEY not in scan_response.text
    assert AWS_KEY not in scan_response.text

    history_response = client.get(
        f"{base_url}/repositories/{repository_id}/secret-history",
        headers={"Authorization": auth_header},
    )
    assert history_response.status_code == 200
    assert len(history_response.json()["findings"]) == 2

    finding_id = scan_response.json()["findings"][0]["id"]
    suppressed = client.post(
        f"{base_url}/secret-findings/{finding_id}/suppress",
        headers={"Authorization": auth_header},
        json={"justification": "Confirmed synthetic test fixture; not a credential."},
    )
    assert suppressed.status_code == 200
    assert suppressed.json()["suppressed"] is True
    assert len(suppressed.json()["occurrences"]) == 1
    assert API_KEY not in suppressed.text

    viewer_snapshot, viewer_tenant_id, _viewer_repo, viewer_auth = _create_scan(
        database_engine,
        role=Role.VIEWER,
    )
    viewer_response = client.get(
        f"/api/v1/tenants/{viewer_tenant_id}/scan-jobs/{viewer_snapshot.id}/secret-findings",
        headers={"Authorization": viewer_auth},
    )
    assert viewer_response.status_code == 403
    _, cross_tenant_id, _cross_tenant_repo, cross_tenant_auth = _create_scan(
        database_engine,
        role=Role.SECURITY_ANALYST,
    )
    cross_tenant = client.get(
        f"/api/v1/tenants/{cross_tenant_id}/secret-findings/{finding_id}",
        headers={"Authorization": cross_tenant_auth},
    )
    assert cross_tenant.status_code == 404


def test_secret_history_suppression_justification_redacts_common_credentials(
    client,
    database_engine,
) -> None:
    snapshot, tenant_id, _repository_id, auth_header = _create_scan(database_engine)
    raw_synthetic = "token=ghp_abcdefghijklmnopqrstuvwxyz0123456789"
    with Session(database_engine) as db:
        finding = SecretFinding(
            tenant_id=tenant_id,
            repository_id=snapshot.repository_id,
            scan_profile=snapshot.scan_profile,
            branch=snapshot.branch,
            finding_type="secret",
            file_path="src/settings.py",
            line_number=4,
            rule_id="generic-api-key",
            redacted_evidence="Potential secret detected; matched evidence redacted by Sentinel.",
            fingerprint="b" * 64,
            status=SecretFindingStatus.NEW,
            first_seen_at=datetime.now(timezone.utc),
            last_seen_at=datetime.now(timezone.utc),
        )
        db.add(finding)
        db.commit()
        finding_id = finding.id

    response = client.post(
        f"/api/v1/tenants/{tenant_id}/secret-findings/{finding_id}/suppress",
        headers={"Authorization": auth_header},
        json={"justification": f"False positive; {raw_synthetic}"},
    )
    assert response.status_code == 200
    assert "ghp_abcdefghijklmnopqrstuvwxyz0123456789" not in response.text
    assert "[REDACTED CREDENTIAL]" in response.text
    assert raw_synthetic not in response.text
