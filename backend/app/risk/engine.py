from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum
import math


class RiskBand(str, Enum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFORMATIONAL = "Informational"


class DependencyScope(str, Enum):
    RUNTIME = "runtime"
    DEVELOPMENT = "development"
    OPTIONAL = "optional"
    EXCLUDED = "excluded"


class ApplicationExposure(str, Enum):
    INTERNET_FACING = "internet_facing"
    INTERNAL = "internal"
    NOT_EXPOSED = "not_exposed"


class VEXStatus(str, Enum):
    AFFECTED = "affected"
    NOT_AFFECTED = "not_affected"
    FIXED = "fixed"
    UNDER_INVESTIGATION = "under_investigation"


@dataclass(frozen=True)
class VEXEvidence:
    statement_id: str
    status: str
    source: str
    issued_at: datetime | None
    expires_at: datetime | None = None
    verified: bool = False
    vulnerability_id: str | None = None
    component_purl: str | None = None


@dataclass(frozen=True)
class RiskScoringConfig:
    model_version: str = "sentinel-contextual-1.0"
    cvss_weight: float = 50.0
    epss_weight: float = 20.0
    kev_bonus: float = 20.0
    no_fix_bonus: float = 8.0
    runtime_bonus: float = 3.0
    development_adjustment: float = -5.0
    direct_dependency_bonus: float = 5.0
    internet_exposure_bonus: float = 10.0
    internal_exposure_bonus: float = 4.0
    vex_not_affected_adjustment: float = -35.0
    vex_affected_bonus: float = 5.0
    critical_threshold: float = 85.0
    high_threshold: float = 65.0
    medium_threshold: float = 40.0
    low_threshold: float = 15.0
    epss_max_age_days: int = 30

    def __post_init__(self) -> None:
        if not self.model_version.strip() or len(self.model_version) > 64:
            raise ValueError("Risk model version must contain 1 to 64 characters")
        if not (
            100 >= self.critical_threshold >= self.high_threshold
            >= self.medium_threshold >= self.low_threshold >= 0
        ):
            raise ValueError("Risk band thresholds must descend between 0 and 100")
        for weight in (
            self.cvss_weight,
            self.epss_weight,
            self.kev_bonus,
            self.no_fix_bonus,
            self.runtime_bonus,
            self.direct_dependency_bonus,
            self.internet_exposure_bonus,
            self.internal_exposure_bonus,
            self.vex_affected_bonus,
        ):
            if not math.isfinite(weight) or weight < 0:
                raise ValueError("Risk score bonuses must be finite and non-negative")
        for adjustment in (
            self.development_adjustment,
            self.vex_not_affected_adjustment,
        ):
            if not math.isfinite(adjustment) or adjustment > 0:
                raise ValueError("Risk score adjustments must be finite and non-positive")
        if self.epss_max_age_days < 1:
            raise ValueError("EPSS maximum age must be positive")


@dataclass(frozen=True)
class RiskAssessmentInput:
    cvss_score: float | None
    vulnerability_id: str | None = None
    component_purl: str | None = None
    original_cvss_severity: str | None = None
    epss_probability: float | None = None
    epss_checked_at: datetime | None = None
    kev_listed: bool | None = None
    fix_available: bool | None = None
    dependency_scope: str | None = None
    is_direct: bool | None = None
    application_exposure: str | None = None
    vex_evidence: tuple[VEXEvidence, ...] = ()
    assessed_at: datetime | None = None


@dataclass(frozen=True)
class RiskFactor:
    key: str
    input_value: object
    normalized_value: object
    points: float
    explanation: str


@dataclass(frozen=True)
class RiskAssessment:
    score: float
    band: RiskBand
    model_version: str
    original_cvss_severity: str | None
    factors: tuple[RiskFactor, ...]
    missing_inputs: tuple[str, ...]
    vex_resolution: str
    explanation: str


DEFAULT_RISK_SCORING_CONFIG = RiskScoringConfig()


def _number(value: float | None, *, maximum: float, name: str) -> float | None:
    if value is None:
        return None
    if isinstance(value, bool) or not math.isfinite(value) or not 0 <= value <= maximum:
        raise ValueError(f"{name} must be a finite number between 0 and {maximum}")
    return float(value)


def _normalize_choice(
    value: str | Enum | None,
    *,
    aliases: dict[str, str],
) -> str | None:
    if value is None:
        return None
    normalized = value.value if isinstance(value, Enum) else value
    if not isinstance(normalized, str):
        return None
    key = normalized.strip().casefold().replace("-", "_").replace(" ", "_")
    return aliases.get(key)


def _aware(value: datetime | None) -> bool:
    return value is not None and value.tzinfo is not None and value.utcoffset() is not None


def _band(score: float, config: RiskScoringConfig) -> RiskBand:
    if score >= config.critical_threshold:
        return RiskBand.CRITICAL
    if score >= config.high_threshold:
        return RiskBand.HIGH
    if score >= config.medium_threshold:
        return RiskBand.MEDIUM
    if score >= config.low_threshold:
        return RiskBand.LOW
    return RiskBand.INFORMATIONAL


def score_vulnerability_risk(
    inputs: RiskAssessmentInput,
    *,
    config: RiskScoringConfig = DEFAULT_RISK_SCORING_CONFIG,
) -> RiskAssessment:
    """Return a deterministic, explainable prioritization score; never an exploit verdict."""
    now = inputs.assessed_at or datetime.now(timezone.utc)
    if not _aware(now):
        raise ValueError("Assessment time must include a timezone")
    cvss = _number(inputs.cvss_score, maximum=10, name="CVSS")
    epss = _number(inputs.epss_probability, maximum=1, name="EPSS")
    factors: list[RiskFactor] = []
    missing: set[str] = set()

    def add(
        key: str,
        input_value: object,
        normalized_value: object,
        points: float,
        explanation: str,
    ) -> None:
        factors.append(
            RiskFactor(
                key=key,
                input_value=input_value,
                normalized_value=normalized_value,
                points=round(points, 2),
                explanation=explanation,
            )
        )

    if cvss is None:
        missing.add("cvss_score")
        add("cvss", None, None, 0, "CVSS is unavailable; no CVSS-derived points were applied.")
    else:
        points = cvss / 10 * config.cvss_weight
        add(
            "cvss",
            cvss,
            round(cvss / 10, 4),
            points,
            f"CVSS {cvss:.1f}/10 contributes {points:.1f} points.",
        )

    epss_is_fresh = epss is not None
    if epss is not None:
        if inputs.epss_checked_at is None:
            missing.add("epss_checked_at")
            epss_is_fresh = False
        elif not _aware(inputs.epss_checked_at):
            raise ValueError("EPSS timestamp must include a timezone")
        elif inputs.epss_checked_at > now:
            missing.add("epss_timestamp_in_future")
            epss_is_fresh = False
        elif now - inputs.epss_checked_at > timedelta(days=config.epss_max_age_days):
            missing.add("epss_stale")
            epss_is_fresh = False
    if not epss_is_fresh:
        if epss is None:
            missing.add("epss_probability")
        add(
            "epss",
            epss,
            None,
            0,
            "EPSS is missing or stale; no EPSS-derived points were applied.",
        )
    else:
        assert epss is not None
        points = epss * config.epss_weight
        add(
            "epss",
            epss,
            round(epss, 4),
            points,
            f"EPSS probability {epss:.3f} contributes {points:.1f} points.",
        )

    if inputs.kev_listed is True:
        add(
            "cisa_kev",
            True,
            "listed",
            config.kev_bonus,
            f"CISA KEV listing adds {config.kev_bonus:.1f} prioritization points.",
        )
    elif inputs.kev_listed is False:
        add(
            "cisa_kev",
            False,
            "not_listed",
            0,
            "The current catalog does not list this CVE; absence is not evidence of safety.",
        )
    else:
        missing.add("cisa_kev_status")
        add(
            "cisa_kev",
            None,
            "unavailable",
            0,
            "CISA KEV status is unavailable; no negative conclusion was inferred.",
        )

    if inputs.fix_available is False:
        add(
            "fix_availability",
            False,
            "no_fix_reported",
            config.no_fix_bonus,
            f"No fix is reported; {config.no_fix_bonus:.1f} urgency points were added.",
        )
    elif inputs.fix_available is True:
        add(
            "fix_availability",
            True,
            "fix_available",
            0,
            "A fix is reported; this does not reduce the finding's underlying severity.",
        )
    else:
        missing.add("fix_availability")
        add(
            "fix_availability",
            None,
            "unknown",
            0,
            "Fix availability is unknown; no fix-related adjustment was applied.",
        )

    scope_aliases = {
        "runtime": DependencyScope.RUNTIME.value,
        "production": DependencyScope.RUNTIME.value,
        "prod": DependencyScope.RUNTIME.value,
        "required": DependencyScope.RUNTIME.value,
        "excluded": DependencyScope.EXCLUDED.value,
        "development": DependencyScope.DEVELOPMENT.value,
        "dev": DependencyScope.DEVELOPMENT.value,
        "test": DependencyScope.DEVELOPMENT.value,
        "build": DependencyScope.DEVELOPMENT.value,
        "optional": DependencyScope.OPTIONAL.value,
    }
    scope = _normalize_choice(inputs.dependency_scope, aliases=scope_aliases)
    if scope is None:
        missing.add("dependency_scope")
        add("dependency_scope", inputs.dependency_scope, "unknown", 0, "Dependency scope is unknown.")
    elif scope == DependencyScope.RUNTIME.value:
        add(
            "dependency_scope",
            inputs.dependency_scope,
            scope,
            config.runtime_bonus,
            f"Runtime dependency adds {config.runtime_bonus:.1f} points.",
        )
    elif scope == DependencyScope.DEVELOPMENT.value:
        add(
            "dependency_scope",
            inputs.dependency_scope,
            scope,
            config.development_adjustment,
            "Development scope lowers priority slightly, but does not make the dependency safe.",
        )
    elif scope == DependencyScope.OPTIONAL.value:
        add(
            "dependency_scope",
            inputs.dependency_scope,
            scope,
            0,
            "Optional dependency scope has no score adjustment.",
        )
    else:
        add(
            "dependency_scope",
            inputs.dependency_scope,
            scope,
            0,
            "CycloneDX marks this component as excluded; no scope adjustment was applied.",
        )

    if inputs.is_direct is True:
        add(
            "dependency_reachability",
            True,
            "direct",
            config.direct_dependency_bonus,
            f"Direct dependency adds {config.direct_dependency_bonus:.1f} points.",
        )
    elif inputs.is_direct is False:
        add(
            "dependency_reachability",
            False,
            "transitive",
            0,
            "Transitive dependency; no directness adjustment was applied.",
        )
    else:
        missing.add("dependency_reachability")
        add(
            "dependency_reachability",
            None,
            "unknown",
            0,
            "Direct or transitive reachability is unavailable.",
        )

    exposure_aliases = {
        "internet_facing": ApplicationExposure.INTERNET_FACING.value,
        "internet": ApplicationExposure.INTERNET_FACING.value,
        "public": ApplicationExposure.INTERNET_FACING.value,
        "external": ApplicationExposure.INTERNET_FACING.value,
        "internal": ApplicationExposure.INTERNAL.value,
        "not_exposed": ApplicationExposure.NOT_EXPOSED.value,
        "none": ApplicationExposure.NOT_EXPOSED.value,
    }
    exposure = _normalize_choice(inputs.application_exposure, aliases=exposure_aliases)
    if exposure is None:
        missing.add("application_exposure")
        add(
            "application_exposure",
            inputs.application_exposure,
            "unknown",
            0,
            "Application exposure is missing; no exposure adjustment was applied.",
        )
    elif exposure == ApplicationExposure.INTERNET_FACING.value:
        add(
            "application_exposure",
            inputs.application_exposure,
            exposure,
            config.internet_exposure_bonus,
            f"Internet-facing application adds {config.internet_exposure_bonus:.1f} points.",
        )
    elif exposure == ApplicationExposure.INTERNAL.value:
        add(
            "application_exposure",
            inputs.application_exposure,
            exposure,
            config.internal_exposure_bonus,
            f"Internal application exposure adds {config.internal_exposure_bonus:.1f} points.",
        )
    else:
        add(
            "application_exposure",
            inputs.application_exposure,
            exposure,
            0,
            "Application is marked not exposed; this does not establish that the dependency is safe.",
        )

    valid_vex: list[VEXEvidence] = []
    ignored_vex: list[dict[str, str]] = []
    for evidence in inputs.vex_evidence:
        status = _normalize_choice(
            evidence.status,
            aliases={item.value: item.value for item in VEXStatus},
        )
        invalid_reason: str | None = None
        if not evidence.verified:
            invalid_reason = "unverified"
            missing.add("vex_unverified")
        elif not evidence.statement_id.strip() or not evidence.source.strip():
            invalid_reason = "missing_source_identity"
            missing.add("vex_source_identity")
        elif not evidence.vulnerability_id or not evidence.component_purl:
            invalid_reason = "missing_subject_identity"
            missing.add("vex_subject_identity")
        elif (
            evidence.vulnerability_id.strip().casefold()
            != (inputs.vulnerability_id or "").strip().casefold()
            or evidence.component_purl.strip()
            != (inputs.component_purl or "").strip()
        ):
            invalid_reason = "subject_mismatch"
            missing.add("vex_subject_mismatch")
        elif status is None:
            invalid_reason = "unknown_status"
            missing.add("vex_unknown_status")
        elif not _aware(evidence.issued_at):
            invalid_reason = "invalid_issued_at"
            missing.add("vex_issued_at_invalid")
        elif evidence.issued_at is not None and evidence.issued_at > now:
            invalid_reason = "not_yet_valid"
            missing.add("vex_not_yet_valid")
        elif evidence.expires_at is not None and not _aware(evidence.expires_at):
            invalid_reason = "invalid_expiration"
            missing.add("vex_expiration_invalid")
        elif evidence.expires_at is not None and evidence.expires_at <= now:
            invalid_reason = "expired"
            missing.add("vex_expired")
        if invalid_reason is not None:
            ignored_vex.append(
                {"statement_id": evidence.statement_id, "reason": invalid_reason}
            )
            continue
        valid_vex.append(evidence)

    valid_statuses = {
        _normalize_choice(item.status, aliases={status.value: status.value for status in VEXStatus})
        for item in valid_vex
    }
    if not inputs.vex_evidence:
        missing.add("vex_evidence")
        vex_resolution = "unavailable"
        add("vex", None, vex_resolution, 0, "No VEX evidence was supplied.")
    elif len(valid_statuses) > 1:
        missing.add("vex_conflicting_evidence")
        vex_resolution = "conflicting"
        add(
            "vex",
            sorted(status for status in valid_statuses if status is not None),
            vex_resolution,
            0,
            "Conflicting valid VEX statements were ignored; no VEX score adjustment was applied.",
        )
    elif not valid_vex:
        vex_resolution = "unusable"
        add(
            "vex",
            ignored_vex,
            vex_resolution,
            0,
            "VEX evidence was expired, unverified, or invalid and was not used.",
        )
    else:
        vex_resolution = next(iter(valid_statuses)) or "unknown"
        if vex_resolution == VEXStatus.NOT_AFFECTED.value:
            add(
                "vex",
                [item.statement_id for item in valid_vex],
                vex_resolution,
                config.vex_not_affected_adjustment,
                "Verified, current NOT_AFFECTED VEX lowers this finding's score; the dependency itself is not declared safe.",
            )
        elif vex_resolution == VEXStatus.AFFECTED.value:
            add(
                "vex",
                [item.statement_id for item in valid_vex],
                vex_resolution,
                config.vex_affected_bonus,
                f"Verified, current AFFECTED VEX adds {config.vex_affected_bonus:.1f} points.",
            )
        else:
            add(
                "vex",
                [item.statement_id for item in valid_vex],
                vex_resolution,
                0,
                f"Verified VEX status {vex_resolution} has no score adjustment.",
            )
    if ignored_vex:
        add(
            "vex_ignored_evidence",
            ignored_vex,
            "ignored",
            0,
            "Expired or invalid VEX statements were retained as evidence but did not affect the score.",
        )

    raw_score = sum(factor.points for factor in factors)
    score = round(min(100.0, max(0.0, raw_score)), 1)
    if score != raw_score:
        factors.append(
            RiskFactor(
                key="score_bounds",
                input_value=round(raw_score, 2),
                normalized_value=score,
                points=round(score - raw_score, 2),
                explanation="The configured model score was bounded to the 0–100 scale.",
            )
        )
    band = _band(score, config)
    missing_inputs = tuple(sorted(missing))
    contributors = [
        factor.explanation for factor in factors if factor.points != 0
    ]
    explanation = (
        f"{band.value} contextual risk: {score:.1f}/100 using model "
        f"{config.model_version}. "
        + (" ".join(contributors) if contributors else "No positive or negative score factors were available. ")
        + (
            "Missing or unusable inputs: " + ", ".join(missing_inputs) + ". "
            if missing_inputs
            else ""
        )
        + "This deterministic score prioritizes review; it is not proof of exploitability. "
        + "Absence from exploit intelligence does not mean the dependency is safe."
    )
    return RiskAssessment(
        score=score,
        band=band,
        model_version=config.model_version,
        original_cvss_severity=inputs.original_cvss_severity,
        factors=tuple(factors),
        missing_inputs=missing_inputs,
        vex_resolution=vex_resolution,
        explanation=explanation,
    )
