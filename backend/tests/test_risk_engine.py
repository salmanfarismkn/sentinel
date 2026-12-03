from datetime import datetime, timedelta, timezone

import pytest

from app.risk.engine import (
    RiskAssessmentInput,
    VEXEvidence,
    score_vulnerability_risk,
)

NOW = datetime(2026, 12, 3, 12, 0, tzinfo=timezone.utc)


def _inputs(
    *,
    cvss_score: float | None = 8.0,
    vulnerability_id: str | None = "CVE-2024-12345",
    component_purl: str | None = "pkg:pypi/requests@2.31.0",
    original_cvss_severity: str | None = "HIGH",
    epss_probability: float | None = None,
    epss_checked_at: datetime | None = None,
    kev_listed: bool | None = False,
    fix_available: bool | None = True,
    dependency_scope: str | None = "runtime",
    is_direct: bool | None = True,
    application_exposure: str | None = "internet_facing",
    vex_evidence: tuple[VEXEvidence, ...] = (),
    assessed_at: datetime | None = NOW,
) -> RiskAssessmentInput:
    return RiskAssessmentInput(
        cvss_score=cvss_score,
        vulnerability_id=vulnerability_id,
        component_purl=component_purl,
        original_cvss_severity=original_cvss_severity,
        epss_probability=epss_probability,
        epss_checked_at=epss_checked_at,
        kev_listed=kev_listed,
        fix_available=fix_available,
        dependency_scope=dependency_scope,
        is_direct=is_direct,
        application_exposure=application_exposure,
        vex_evidence=vex_evidence,
        assessed_at=assessed_at,
    )


def test_critical_cve_with_kev_is_critical_and_explained() -> None:
    result = score_vulnerability_risk(
        _inputs(cvss_score=10.0, original_cvss_severity="CRITICAL", kev_listed=True)
    )

    assert result.band.value == "Critical"
    assert result.score == 88.0
    assert result.original_cvss_severity == "CRITICAL"
    assert any(factor.key == "cisa_kev" and factor.points == 20 for factor in result.factors)
    assert "not proof of exploitability" in result.explanation


def test_critical_cve_without_kev_listing_is_not_assumed_safe() -> None:
    result = score_vulnerability_risk(
        _inputs(cvss_score=10.0, original_cvss_severity="CRITICAL", kev_listed=False)
    )

    assert result.band.value == "High"
    assert result.score == 68.0
    assert "absence is not evidence of safety" in next(
        factor.explanation for factor in result.factors if factor.key == "cisa_kev"
    )


def test_high_epss_contributes_only_when_timestamp_is_fresh() -> None:
    baseline = score_vulnerability_risk(_inputs())
    with_epss = score_vulnerability_risk(
        _inputs(epss_probability=0.9, epss_checked_at=NOW - timedelta(days=1))
    )

    assert with_epss.score - baseline.score == 18.0
    assert with_epss.band.value == "High"
    assert "epss" not in with_epss.missing_inputs


def test_stale_epss_is_reported_but_not_scored() -> None:
    result = score_vulnerability_risk(
        _inputs(epss_probability=0.99, epss_checked_at=NOW - timedelta(days=31))
    )

    assert "epss_stale" in result.missing_inputs
    assert next(factor for factor in result.factors if factor.key == "epss").points == 0


def test_no_available_fix_increases_priority() -> None:
    result = score_vulnerability_risk(_inputs(fix_available=False))

    assert next(
        factor.points for factor in result.factors if factor.key == "fix_availability"
    ) == 8


def test_development_dependency_reduces_priority_without_declaring_safety() -> None:
    runtime = score_vulnerability_risk(_inputs(dependency_scope="runtime"))
    development = score_vulnerability_risk(_inputs(dependency_scope="development"))

    assert runtime.score - development.score == 8
    assert "does not make the dependency safe" in next(
        factor.explanation
        for factor in development.factors
        if factor.key == "dependency_scope"
    )


def test_missing_cvss_epss_and_exposure_are_explicit() -> None:
    result = score_vulnerability_risk(
        _inputs(
            cvss_score=None,
            epss_probability=None,
            epss_checked_at=None,
            application_exposure=None,
        )
    )

    assert {"cvss_score", "epss_probability", "application_exposure"} <= set(
        result.missing_inputs
    )
    assert next(factor for factor in result.factors if factor.key == "cvss").points == 0
    assert next(factor for factor in result.factors if factor.key == "epss").points == 0


def test_valid_not_affected_vex_changes_score_and_retains_cvss_severity() -> None:
    vex = VEXEvidence(
        statement_id="urn:example:vex:1",
        status="not_affected",
        source="verified-vendor",
        issued_at=NOW - timedelta(days=1),
        expires_at=NOW + timedelta(days=1),
        verified=True,
        vulnerability_id="CVE-2024-12345",
        component_purl="pkg:pypi/requests@2.31.0",
    )
    result = score_vulnerability_risk(_inputs(vex_evidence=(vex,)))

    assert result.vex_resolution == "not_affected"
    assert result.original_cvss_severity == "HIGH"
    assert next(factor.points for factor in result.factors if factor.key == "vex") == -35


def test_expired_vex_is_ignored_and_reported() -> None:
    vex = VEXEvidence(
        statement_id="urn:example:vex:expired",
        status="not_affected",
        source="verified-vendor",
        issued_at=NOW - timedelta(days=10),
        expires_at=NOW - timedelta(days=1),
        verified=True,
        vulnerability_id="CVE-2024-12345",
        component_purl="pkg:pypi/requests@2.31.0",
    )
    result = score_vulnerability_risk(_inputs(vex_evidence=(vex,)))

    assert result.vex_resolution == "unusable"
    assert "vex_expired" in result.missing_inputs
    assert next(factor.points for factor in result.factors if factor.key == "vex") == 0


def test_conflicting_valid_vex_is_not_used() -> None:
    evidence = (
        VEXEvidence(
            statement_id="urn:example:vex:affected",
            status="affected",
            source="verified-vendor",
            issued_at=NOW - timedelta(days=1),
            verified=True,
            vulnerability_id="CVE-2024-12345",
            component_purl="pkg:pypi/requests@2.31.0",
        ),
        VEXEvidence(
            statement_id="urn:example:vex:not-affected",
            status="not_affected",
            source="verified-coordinator",
            issued_at=NOW - timedelta(days=1),
            verified=True,
            vulnerability_id="CVE-2024-12345",
            component_purl="pkg:pypi/requests@2.31.0",
        ),
    )
    result = score_vulnerability_risk(_inputs(vex_evidence=evidence))

    assert result.vex_resolution == "conflicting"
    assert "vex_conflicting_evidence" in result.missing_inputs
    assert next(factor.points for factor in result.factors if factor.key == "vex") == 0


def test_vex_for_different_component_or_vulnerability_is_ignored() -> None:
    vex = VEXEvidence(
        statement_id="urn:example:vex:other",
        status="not_affected",
        source="verified-vendor",
        issued_at=NOW - timedelta(days=1),
        verified=True,
        vulnerability_id="CVE-2024-99999",
        component_purl="pkg:pypi/other@1.0.0",
    )
    result = score_vulnerability_risk(_inputs(vex_evidence=(vex,)))

    assert result.vex_resolution == "unusable"
    assert "vex_subject_mismatch" in result.missing_inputs
    assert next(factor.points for factor in result.factors if factor.key == "vex") == 0


def test_rejects_naive_assessment_timestamp() -> None:
    with pytest.raises(ValueError, match="timezone"):
        score_vulnerability_risk(_inputs(assessed_at=datetime(2026, 12, 3, 12, 0)))

