import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
import uuid

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app.core import config
from app.core.config import get_settings
from app.db.models import (
    IntelligenceFindingStatus,
    Membership,
    Repository,
    RepositoryProvider,
    RepositoryVisibility,
    Role,
    ScanJob,
    ScanJobState,
    ScanSBOM,
    ScanSBOMComponent,
    ScanVulnerabilityFinding,
    Tenant,
    User,
    VulnerabilityFindingStatus,
    VulnerabilityRiskAssessment,
    VulnerabilityScan,
    VulnerabilityScanState,
)
from app.scanners.adapters.grype import (
    GrypeDatabaseInitializationError,
    GrypeTimeout,
)
from app.services.auth import hash_password, issue_access_token
from app.services.sbom_artifacts import resolve_sbom_artifact, store_sbom_artifact
from app.services.vulnerability_analysis import (
    VulnerabilityScanInputError,
    analyze_vulnerabilities,
)
from app.services.vulnerability_normalization import (
    InvalidGrypeOutput,
    normalize_grype_output,
    normalize_vulnerability_id,
)
from app.services.vulnerability_risk import update_finding_risk_context
from app.services.scan_execution import ScanJobSnapshot


def _grype_match(
    vulnerability_id: str,
    purl: str,
    *,
    version: str | None = None,
    source: str = "https://example.test/advisory",
    severity: str | None = "High",
    fixed_versions: list[str] | None = None,
    cvss_score: float | None = 8.2,
    affected_range: str = "< 2.0.0",
) -> dict[str, object]:
    vulnerability: dict[str, object] = {
        "id": vulnerability_id,
        "dataSource": source,
        "urls": ["https://example.test/reference"],
        "fix": {"versions": fixed_versions or []},
        "cvss": (
            [
                {
                    "version": "3.1",
                    "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    "metrics": {"baseScore": cvss_score},
                }
            ]
            if cvss_score is not None
            else []
        ),
        "affectedRange": affected_range,
    }
    if severity is not None:
        vulnerability["severity"] = severity
    artifact: dict[str, object] = {"purl": purl}
    if version is not None:
        artifact["version"] = version
    return {
        "artifact": artifact,
        "vulnerability": vulnerability,
        "matchDetails": [{"searchedBy": {"versionConstraint": affected_range}}],
    }


def _report(matches: list[dict[str, object]]) -> bytes:
    return json.dumps(
        {"descriptor": {"name": "grype", "version": "0.122.1"}, "matches": matches}
    ).encode()


def _component(
    purl: str = "pkg:pypi/requests@1.0.0",
    *,
    version: str | None = "1.0.0",
) -> ScanSBOMComponent:
    return ScanSBOMComponent(
        id=uuid.uuid4(),
        scan_sbom_id=uuid.uuid4(),
        component_key=hashlib.sha256(purl.encode()).hexdigest(),
        name="not-used-for-matching",
        version=version,
        type="library",
        purl=purl,
        licenses=[],
        hashes=[],
    )


def test_normalize_matches_by_purl_and_preserves_cve_metadata() -> None:
    component = _component()
    result = normalize_grype_output(
        _report(
            [
                _grype_match(
                    "cve-2024-12345",
                    "pkg:pypi/requests@1.0.0",
                    version="1.0.0",
                    fixed_versions=["2.0.0"],
                )
            ]
        ),
        [component],
    )

    finding = result.findings[0]
    assert result.tool_version == "0.122.1"
    assert finding.component_id == component.id
    assert finding.vulnerability_id == "CVE-2024-12345"
    assert finding.component_purl == component.purl
    assert finding.severity == "HIGH"
    assert finding.cvss_score == 8.2
    assert finding.fixed_version == "2.0.0"
    assert finding.affected_range == "< 2.0.0"
    assert finding.references == ["https://example.test/reference"]


def test_normalizer_handles_multiple_vulnerabilities_components_and_missing_data() -> None:
    first = _component()
    second = _component("pkg:npm/lodash@4.0.0", version="4.0.0")
    result = normalize_grype_output(
        _report(
            [
                _grype_match("CVE-2024-12345", first.purl or "", version=None),
                _grype_match(
                    "CVE-2024-23456",
                    first.purl or "",
                    version="1.0.0",
                    severity=None,
                    cvss_score=None,
                ),
                _grype_match(
                    "CVE-2024-12345",
                    second.purl or "",
                    version="4.0.0",
                ),
            ]
        ),
        [first, second],
    )

    assert len(result.findings) == 3
    requests_missing_version = next(
        item
        for item in result.findings
        if item.component_id == first.id and item.vulnerability_id.endswith("12345")
    )
    missing_severity = next(
        item for item in result.findings if item.vulnerability_id.endswith("23456")
    )
    assert requests_missing_version.installed_version == "1.0.0"
    assert missing_severity.severity is None
    assert missing_severity.cvss_score is None
    assert next(item for item in result.findings if item.component_id == second.id)


def test_normalizer_preserves_missing_installed_version() -> None:
    component = _component("pkg:pypi/requests", version=None)
    result = normalize_grype_output(
        _report(
            [
                _grype_match(
                    "CVE-2024-12345",
                    "pkg:pypi/requests",
                    version=None,
                )
            ]
        ),
        [component],
    )

    assert result.findings[0].installed_version is None


def test_normalizer_preserves_unsupported_severity_without_promoting_it() -> None:
    component = _component()
    result = normalize_grype_output(
        _report(
            [
                _grype_match(
                    "CVE-2024-12345",
                    component.purl or "",
                    severity="Unknown",
                )
            ]
        ),
        [component],
    )

    assert result.findings[0].severity is None
    assert result.findings[0].severity_raw == "Unknown"


def test_normalizer_deduplicates_and_keeps_conflicting_intelligence_explicit() -> None:
    component = _component()
    match = _grype_match("CVE-2024-12345", component.purl or "")
    conflicting = _grype_match(
        "CVE-2024-12345",
        component.purl or "",
        severity="Critical",
        cvss_score=6.5,
        fixed_versions=["3.0.0"],
        affected_range="< 3.0.0",
    )

    result = normalize_grype_output(_report([match, conflicting]), [component])

    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.severity is None
    assert finding.fixed_versions == ["3.0.0"]
    assert finding.affected_ranges == ["< 2.0.0", "< 3.0.0"]
    assert {item["field"] for item in finding.intelligence_conflicts} >= {
        "severity",
        "cvss_score",
    }


def test_normalizer_marks_cross_source_conflicts_without_losing_attribution() -> None:
    component = _component()
    result = normalize_grype_output(
        _report(
            [
                _grype_match(
                    "CVE-2024-12345",
                    component.purl or "",
                    source="https://source-one.test",
                    cvss_score=8.2,
                ),
                _grype_match(
                    "CVE-2024-12345",
                    component.purl or "",
                    source="https://source-two.test",
                    cvss_score=5.1,
                ),
            ]
        ),
        [component],
    )

    assert len(result.findings) == 2
    assert {item.source for item in result.findings} == {
        "https://source-one.test",
        "https://source-two.test",
    }
    assert all(
        any(
            conflict["field"] == "cvss_score"
            for conflict in item.intelligence_conflicts
        )
        for item in result.findings
    )


@pytest.mark.parametrize(
    "content",
    [
        b"",
        b"not-json",
        b'{"descriptor":{},"matches":{}}',
        _report([_grype_match("bad id", "pkg:pypi/requests@1.0.0")]),
    ],
)
def test_normalizer_rejects_malformed_scanner_output(content: bytes) -> None:
    with pytest.raises(InvalidGrypeOutput):
        normalize_grype_output(content, [_component()])


def test_normalizer_rejects_name_only_or_ambiguous_component_association() -> None:
    component = _component()
    with pytest.raises(InvalidGrypeOutput):
        normalize_grype_output(
            _report(
                [
                    _grype_match(
                        "CVE-2024-12345",
                        "pkg:pypi/other-package@1.0.0",
                        version="1.0.0",
                    )
                ]
            ),
            [component],
        )


def test_normalizer_does_not_match_conflicting_purl_registry_qualifiers() -> None:
    component = _component(
        "pkg:pypi/requests@1.0.0?registry=https%3A%2F%2Fregistry-one.test"
    )
    with pytest.raises(InvalidGrypeOutput):
        normalize_grype_output(
            _report(
                [
                    _grype_match(
                        "CVE-2024-12345",
                        "pkg:pypi/requests@1.0.0?registry=https%3A%2F%2Fregistry-two.test",
                        version="1.0.0",
                    )
                ]
            ),
            [component],
        )


def test_normalizer_rejects_conflicting_purl_and_installed_versions() -> None:
    component = _component()
    with pytest.raises(InvalidGrypeOutput):
        normalize_grype_output(
            _report(
                [
                    _grype_match(
                        "CVE-2024-12345",
                        "pkg:pypi/requests@2.0.0",
                        version="1.0.0",
                    )
                ]
            ),
            [component],
        )


def test_normalize_vulnerability_id_canonicalizes_cve_and_preserves_other_sources() -> None:
    assert normalize_vulnerability_id(" cve-2023-01234 ") == "CVE-2023-01234"
    assert normalize_vulnerability_id("ghsa-abcd-efgh-ijkl") == "GHSA-ABCD-EFGH-IJKL"
    with pytest.raises(InvalidGrypeOutput):
        normalize_vulnerability_id("CVE-2023-nope")


class FakeGrypeAdapter:
    def __init__(self, content: bytes | None = None, error: Exception | None = None) -> None:
        self.content = content or _report([])
        self.error = error
        self.calls = 0

    def scan(self, **_kwargs) -> bytes:
        self.calls += 1
        if self.error is not None:
            raise self.error
        return self.content


def _create_job_and_sbom(
    *,
    session_factory: sessionmaker[Session],
    tenant_id: uuid.UUID,
    repository_id: uuid.UUID,
    sequence: int,
    version: str = "1.0.0",
    include_component: bool = True,
) -> tuple[ScanJobSnapshot, uuid.UUID, ScanSBOMComponent | None]:
    job_id = uuid.uuid4()
    commit_sha = f"{sequence:040x}"
    sbom_content = f'{{"sbom":{sequence}}}'.encode()
    artifact_key, sha256, _ = store_sbom_artifact(
        tenant_id=tenant_id,
        repository_id=repository_id,
        scan_job_id=job_id,
        content=sbom_content,
    )
    created_at = datetime(2024, 1, sequence, tzinfo=timezone.utc)
    with session_factory() as db:
        job = ScanJob(
            id=job_id,
            tenant_id=tenant_id,
            repository_id=repository_id,
            commit_sha=commit_sha,
            branch="main",
            scan_profile="default",
            source_event="push",
            state=ScanJobState.RUNNING,
            attempt_count=1,
            created_at=created_at,
        )
        db.add(job)
        db.flush()
        sbom = ScanSBOM(
            tenant_id=tenant_id,
            repository_id=repository_id,
            scan_job_id=job.id,
            commit_sha=commit_sha,
            generated_at=created_at,
            format="CycloneDX",
            sha256=sha256,
            artifact_key=artifact_key,
            artifact_size_bytes=len(sbom_content),
            component_count=int(include_component),
            dependency_count=0,
            tool_name="syft",
            tool_version="1.57.2",
        )
        db.add(sbom)
        db.flush()
        component = None
        if include_component:
            purl = f"pkg:pypi/requests@{version}"
            component = ScanSBOMComponent(
                scan_sbom_id=sbom.id,
                component_key=hashlib.sha256(purl.encode()).hexdigest(),
                name="requests",
                version=version,
                type="library",
                purl=purl,
                licenses=[],
                hashes=[],
            )
            db.add(component)
            db.flush()
        snapshot = ScanJobSnapshot(
            id=job.id,
            tenant_id=job.tenant_id,
            repository_id=job.repository_id,
            repository_provider=RepositoryProvider.GITHUB,
            repository_full_name="acme/service",
            external_repository_id="repository-id",
            commit_sha=job.commit_sha,
            branch=job.branch,
            scan_profile=job.scan_profile,
            attempt_count=1,
        )
        sbom_id = sbom.id
        component_result = component
        db.commit()
    return snapshot, sbom_id, component_result


def _create_tenant_and_repository(
    session_factory: sessionmaker[Session],
) -> tuple[uuid.UUID, uuid.UUID, uuid.UUID]:
    with session_factory() as db:
        user = User(
            email=f"vulnerability-{uuid.uuid4()}@example.com",
            password_hash=hash_password("test-password"),
        )
        tenant = Tenant(name="Vulnerability tenant")
        db.add_all([user, tenant])
        db.flush()
        db.add(Membership(tenant_id=tenant.id, user_id=user.id, role=Role.VIEWER))
        repository = Repository(
            tenant_id=tenant.id,
            provider=RepositoryProvider.GITHUB,
            external_repository_id=str(uuid.uuid4()),
            full_name="acme/service",
            clone_url="https://github.com/acme/service.git",
            default_branch="main",
            visibility=RepositoryVisibility.PRIVATE,
        )
        db.add(repository)
        db.commit()
        return user.id, tenant.id, repository.id


def _configure_artifacts(tmp_path: Path) -> None:
    artifact_dir = str(tmp_path / "artifacts")
    get_settings().sbom_artifact_dir = artifact_dir
    config.get_settings().sbom_artifact_dir = artifact_dir


def test_vulnerability_scan_is_idempotent_and_raw_output_is_downloadable(
    client,
    database_engine,
    tmp_path: Path,
) -> None:
    _configure_artifacts(tmp_path)
    factory = sessionmaker(bind=database_engine, autoflush=False, expire_on_commit=False)
    user_id, tenant_id, repository_id = _create_tenant_and_repository(factory)
    job, sbom_id, _ = _create_job_and_sbom(
        session_factory=factory,
        tenant_id=tenant_id,
        repository_id=repository_id,
        sequence=1,
    )
    output = _report(
        [
            _grype_match(
                "CVE-2024-12345",
                "pkg:pypi/requests@1.0.0",
                fixed_versions=["2.0.0"],
            )
        ]
    )
    adapter = FakeGrypeAdapter(output)
    workspace = tmp_path / "workspace"
    workspace.mkdir()

    first_id = analyze_vulnerabilities(
        job=job,
        sbom_id=sbom_id,
        workspace=workspace,
        session_factory=factory,
        adapter=adapter,
    )
    second_id = analyze_vulnerabilities(
        job=job,
        sbom_id=sbom_id,
        workspace=workspace,
        session_factory=factory,
        adapter=adapter,
    )
    assert first_id == second_id
    assert adapter.calls == 1

    with Session(database_engine) as db:
        scan = db.get(VulnerabilityScan, first_id)
        finding = db.scalar(
            select(ScanVulnerabilityFinding).where(
                ScanVulnerabilityFinding.vulnerability_scan_id == first_id
            )
        )
        assert scan is not None
        assert scan.state == VulnerabilityScanState.COMPLETED
        assert finding is not None
        assert finding.status == VulnerabilityFindingStatus.NEW
        risk = db.scalar(
            select(VulnerabilityRiskAssessment).where(
                VulnerabilityRiskAssessment.finding_id == finding.id
            )
        )
        assert risk is not None
        assert risk.model_version == "sentinel-contextual-1.0"
        assert "cvss" in {factor["key"] for factor in risk.factors}
        access_token, _ = issue_access_token(user_id)
    headers = {"Authorization": f"Bearer {access_token}"}
    base = f"/api/v1/tenants/{tenant_id}/scan-jobs/{job.id}/vulnerabilities"
    response = client.get(base, headers=headers)
    assert response.status_code == 200
    assert response.json()["total"] == 1
    assert response.json()["findings"][0]["vulnerability_id"] == "CVE-2024-12345"
    initial_risk = response.json()["findings"][0]["risk"]
    assert initial_risk["model_version"] == "sentinel-contextual-1.0"
    assert initial_risk["explanation"]
    enrichment = response.json()["findings"][0]["intelligence"]
    assert {item["provider"] for item in enrichment} == {"OSV", "CISA_KEV"}
    assert all(item["status"] == IntelligenceFindingStatus.NOT_QUERIED for item in enrichment)

    with Session(database_engine) as db:
        finding = db.scalar(
            select(ScanVulnerabilityFinding).where(
                ScanVulnerabilityFinding.vulnerability_scan_id == first_id
            )
        )
        assert finding is not None
        updated_risk = update_finding_risk_context(
            db,
            finding.id,
            epss_probability=0.9,
            epss_checked_at=datetime.now(timezone.utc),
            epss_source="https://epss.example.test",
            fix_available=False,
            application_exposure="internal",
        )
        db.commit()
        assert updated_risk.score > initial_risk["score"]
        assert updated_risk.input_evidence["epss_source"] == "https://epss.example.test"
    updated_response = client.get(base, headers=headers)
    assert updated_response.status_code == 200
    refreshed_risk = updated_response.json()["findings"][0]["risk"]
    assert refreshed_risk["score"] > initial_risk["score"]
    assert refreshed_risk["input_evidence"]["epss_probability"] == 0.9
    raw_response = client.get(f"{base}/raw", headers=headers)
    assert raw_response.status_code == 200
    assert raw_response.content == output


@pytest.mark.parametrize(
    ("current_version", "provided_fixed_versions", "expected_status"),
    [
        ("2.0.0", ["2.0.0"], VulnerabilityFindingStatus.FIXED),
        ("3.0.0", ["2.0.0"], VulnerabilityFindingStatus.NOT_DETECTED),
    ],
)
def test_lifecycle_requires_exact_scanner_fixed_version(
    database_engine,
    tmp_path: Path,
    current_version: str,
    provided_fixed_versions: list[str],
    expected_status: VulnerabilityFindingStatus,
) -> None:
    _configure_artifacts(tmp_path)
    factory = sessionmaker(bind=database_engine, autoflush=False, expire_on_commit=False)
    _, tenant_id, repository_id = _create_tenant_and_repository(factory)
    first_job, first_sbom, _ = _create_job_and_sbom(
        session_factory=factory,
        tenant_id=tenant_id,
        repository_id=repository_id,
        sequence=1,
    )
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    first_adapter = FakeGrypeAdapter(
        _report(
            [
                _grype_match(
                    "CVE-2024-12345",
                    "pkg:pypi/requests@1.0.0",
                    fixed_versions=provided_fixed_versions,
                )
            ]
        )
    )
    previous_scan_id = analyze_vulnerabilities(
        job=first_job,
        sbom_id=first_sbom,
        workspace=workspace,
        session_factory=factory,
        adapter=first_adapter,
    )
    second_job, second_sbom, _ = _create_job_and_sbom(
        session_factory=factory,
        tenant_id=tenant_id,
        repository_id=repository_id,
        sequence=2,
        version=current_version,
    )
    current_scan_id = analyze_vulnerabilities(
        job=second_job,
        sbom_id=second_sbom,
        workspace=workspace,
        session_factory=factory,
        adapter=FakeGrypeAdapter(_report([])),
    )

    with Session(database_engine) as db:
        previous_finding = db.scalar(
            select(ScanVulnerabilityFinding).where(
                ScanVulnerabilityFinding.vulnerability_scan_id == previous_scan_id
            )
        )
        assert previous_finding is not None
        assert previous_finding.status == expected_status
        assert previous_finding.closed_in_scan_id == current_scan_id


@pytest.mark.parametrize(
    ("error", "error_code"),
    [
        (GrypeTimeout(), "grype_timeout"),
        (
            GrypeDatabaseInitializationError(),
            "grype_database_initialization_failed",
        ),
    ],
)
def test_vulnerability_failure_is_persisted_without_fabricated_findings(
    database_engine,
    tmp_path: Path,
    error: Exception,
    error_code: str,
) -> None:
    _configure_artifacts(tmp_path)
    factory = sessionmaker(bind=database_engine, autoflush=False, expire_on_commit=False)
    _, tenant_id, repository_id = _create_tenant_and_repository(factory)
    job, sbom_id, _ = _create_job_and_sbom(
        session_factory=factory,
        tenant_id=tenant_id,
        repository_id=repository_id,
        sequence=1,
    )
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    with pytest.raises(type(error)):
        analyze_vulnerabilities(
            job=job,
            sbom_id=sbom_id,
            workspace=workspace,
            session_factory=factory,
            adapter=FakeGrypeAdapter(error=error),
        )

    with Session(database_engine) as db:
        scan = db.scalar(
            select(VulnerabilityScan).where(VulnerabilityScan.scan_job_id == job.id)
        )
        assert scan is not None
        assert scan.state == VulnerabilityScanState.FAILED
        assert scan.last_error_code == error_code
        assert db.scalar(
            select(ScanVulnerabilityFinding).where(
                ScanVulnerabilityFinding.vulnerability_scan_id == scan.id
            )
        ) is None


def test_invalid_output_is_retained_for_audit_but_scan_fails(
    database_engine,
    tmp_path: Path,
) -> None:
    _configure_artifacts(tmp_path)
    factory = sessionmaker(bind=database_engine, autoflush=False, expire_on_commit=False)
    _, tenant_id, repository_id = _create_tenant_and_repository(factory)
    job, sbom_id, _ = _create_job_and_sbom(
        session_factory=factory,
        tenant_id=tenant_id,
        repository_id=repository_id,
        sequence=1,
    )
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    invalid_output = b'{"matches":[]}'
    with pytest.raises(InvalidGrypeOutput):
        analyze_vulnerabilities(
            job=job,
            sbom_id=sbom_id,
            workspace=workspace,
            session_factory=factory,
            adapter=FakeGrypeAdapter(invalid_output),
        )
    with Session(database_engine) as db:
        scan = db.scalar(
            select(VulnerabilityScan).where(VulnerabilityScan.scan_job_id == job.id)
        )
        assert scan is not None
        assert scan.state == VulnerabilityScanState.FAILED
        assert scan.raw_output_key is not None
        assert scan.raw_output_sha256 == hashlib.sha256(invalid_output).hexdigest()


def test_tampered_sbom_is_rejected_before_grype_runs(
    database_engine,
    tmp_path: Path,
) -> None:
    _configure_artifacts(tmp_path)
    factory = sessionmaker(bind=database_engine, autoflush=False, expire_on_commit=False)
    _, tenant_id, repository_id = _create_tenant_and_repository(factory)
    job, sbom_id, _ = _create_job_and_sbom(
        session_factory=factory,
        tenant_id=tenant_id,
        repository_id=repository_id,
        sequence=1,
    )
    with Session(database_engine) as db:
        sbom = db.get(ScanSBOM, sbom_id)
        assert sbom is not None
        artifact = resolve_sbom_artifact(sbom.artifact_key)
    artifact.write_bytes(b"tampered")
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    adapter = FakeGrypeAdapter(_report([]))

    with pytest.raises(VulnerabilityScanInputError):
        analyze_vulnerabilities(
            job=job,
            sbom_id=sbom_id,
            workspace=workspace,
            session_factory=factory,
            adapter=adapter,
        )

    assert adapter.calls == 0
    with Session(database_engine) as db:
        scan = db.scalar(
            select(VulnerabilityScan).where(VulnerabilityScan.scan_job_id == job.id)
        )
        assert scan is not None
        assert scan.state == VulnerabilityScanState.FAILED

