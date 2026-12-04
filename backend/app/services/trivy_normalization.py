import hashlib
import json
import re
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from typing import Any

_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_DIGEST = re.compile(r"sha256:[0-9a-fA-F]{64}$")
_SEVERITIES = {"UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"}


class InvalidTrivyOutput(ValueError):
    error_code = "trivy_invalid_output"


@dataclass(frozen=True)
class NormalizedContainerFinding:
    fingerprint: str
    finding_type: str
    vulnerability_id: str
    source: str | None
    component_name: str | None
    component_purl: str | None
    installed_version: str | None
    fixed_version: str | None
    package_type: str | None
    package_class: str | None
    target: str | None
    severity: str | None
    severity_raw: str | None
    cvss_score: float | None
    cvss_vector: str | None
    cvss_metadata: list[dict[str, str | float | None]]
    published_at: datetime | None
    modified_at: datetime | None
    title: str | None
    description: str | None
    references: list[str]
    misconfiguration_type: str | None
    resolution: str | None


@dataclass(frozen=True)
class NormalizedTrivyReport:
    tool_version: str | None
    scanned_digest: str | None
    findings: list[NormalizedContainerFinding]


def _mapping(value: object, *, required: bool = False) -> dict[str, Any]:
    if isinstance(value, dict) and all(isinstance(key, str) for key in value):
        return value
    if required:
        raise InvalidTrivyOutput
    return {}


def _text(
    value: object,
    *,
    maximum: int,
    required: bool = False,
) -> str | None:
    if value is None:
        if required:
            raise InvalidTrivyOutput
        return None
    if not isinstance(value, str):
        raise InvalidTrivyOutput
    normalized = value.strip()
    if (required and not normalized) or len(normalized) > maximum or "\x00" in normalized:
        raise InvalidTrivyOutput
    return normalized or None


def _strings(value: object, *, maximum: int = 2048) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise InvalidTrivyOutput
    items: set[str] = set()
    for candidate in value:
        text = _text(candidate, maximum=maximum)
        if text is not None:
            items.add(text)
    return sorted(items)


def _references(value: object) -> list[str]:
    references = _strings(value)
    return [
        reference
        for reference in references
        if reference.startswith(("https://", "http://"))
    ]


def _severity(value: object) -> tuple[str | None, str | None]:
    raw = _text(value, maximum=64)
    if raw is None:
        return None, None
    normalized = raw.upper()
    if normalized not in _SEVERITIES:
        return None, raw
    return normalized, raw


def _timestamp(value: object) -> datetime | None:
    text = _text(value, maximum=64)
    if text is None:
        return None
    try:
        timestamp = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError as error:
        raise InvalidTrivyOutput from error
    if timestamp.tzinfo is None or timestamp.utcoffset() is None:
        raise InvalidTrivyOutput
    return timestamp.astimezone(timezone.utc)


def _cvss(value: object) -> tuple[
    float | None,
    str | None,
    list[dict[str, str | float | None]],
]:
    if value is None:
        return None, None, []
    entries = _mapping(value, required=True)
    metadata: list[dict[str, str | float | None]] = []
    for source, raw_entry in entries.items():
        entry = _mapping(raw_entry, required=True)
        score: float | None = None
        vectors: set[str] = set()
        for score_key, vector_key, version in (
            ("V3Score", "V3Vector", "3"),
            ("V2Score", "V2Vector", "2"),
        ):
            raw_score = entry.get(score_key)
            if raw_score is not None:
                if isinstance(raw_score, bool) or not isinstance(raw_score, (int, float)):
                    raise InvalidTrivyOutput
                normalized_score = float(raw_score)
                if not 0 <= normalized_score <= 10:
                    raise InvalidTrivyOutput
                metadata.append(
                    {
                        "source": source[:256],
                        "version": version,
                        "score": normalized_score,
                        "vector": _text(entry.get(vector_key), maximum=512),
                    }
                )
                if version == "3":
                    score = normalized_score
            vector = _text(entry.get(vector_key), maximum=512)
            if vector is not None and version == "3":
                vectors.add(vector)
        if score is not None and len(vectors) <= 1:
            distinct_scores = {
                item["score"]
                for item in metadata
                if item["version"] == "3" and item["score"] is not None
            }
            if len(distinct_scores) > 1:
                score = None
    scores = {
        item["score"]
        for item in metadata
        if item["version"] == "3" and item["score"] is not None
    }
    vectors = {
        item["vector"]
        for item in metadata
        if item["version"] == "3" and item["vector"] is not None
    }
    return (
        next(iter(scores)) if len(scores) == 1 else None,
        next(iter(vectors)) if len(vectors) == 1 else None,
        sorted(
            {
                json.dumps(item, sort_keys=True, separators=(",", ":")): item
                for item in metadata
            }.values(),
            key=lambda item: json.dumps(item, sort_keys=True),
        ),
    )


def _identifier(value: object) -> str:
    identifier = _text(value, maximum=128, required=True)
    if identifier is None or not _ID.fullmatch(identifier):
        raise InvalidTrivyOutput
    return identifier.upper()


def _fingerprint(fields: list[str | None]) -> str:
    canonical = json.dumps(fields, ensure_ascii=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _merge_duplicate(
    existing: NormalizedContainerFinding,
    incoming: NormalizedContainerFinding,
) -> NormalizedContainerFinding:
    merged_values: dict[str, object] = {}
    for field in (
        "source",
        "component_name",
        "component_purl",
        "installed_version",
        "fixed_version",
        "package_type",
        "package_class",
        "target",
        "severity",
        "severity_raw",
        "cvss_score",
        "cvss_vector",
        "published_at",
        "modified_at",
        "title",
        "description",
        "misconfiguration_type",
        "resolution",
    ):
        candidates = {
            value
            for value in (getattr(existing, field), getattr(incoming, field))
            if value is not None
        }
        merged_values[field] = next(iter(candidates)) if len(candidates) == 1 else None

    metadata = {
        json.dumps(item, sort_keys=True, separators=(",", ":")): item
        for item in [*existing.cvss_metadata, *incoming.cvss_metadata]
    }
    return replace(
        existing,
        **merged_values,
        cvss_metadata=[
            metadata[key]
            for key in sorted(metadata)
        ],
        references=sorted(set(existing.references) | set(incoming.references)),
    )


def _normalize_vulnerability(
    value: object,
    *,
    target: str | None,
    package_type: str | None,
    package_class: str | None,
) -> NormalizedContainerFinding:
    vulnerability = _mapping(value, required=True)
    identifier = _identifier(vulnerability.get("VulnerabilityID"))
    component_name = _text(vulnerability.get("PkgName"), maximum=1024)
    package_identifier = _mapping(vulnerability.get("PkgIdentifier"))
    purl = _text(package_identifier.get("PURL"), maximum=2048)
    if purl is None:
        purl = _text(vulnerability.get("PURL"), maximum=2048)
    installed_version = _text(vulnerability.get("InstalledVersion"), maximum=1024)
    fixed_version = _text(vulnerability.get("FixedVersion"), maximum=1024)
    severity, severity_raw = _severity(vulnerability.get("Severity"))
    cvss_score, cvss_vector, cvss_metadata = _cvss(vulnerability.get("CVSS"))
    title = _text(vulnerability.get("Title"), maximum=1024)
    description = _text(vulnerability.get("Description"), maximum=32_000)
    source = _text(vulnerability.get("PrimaryURL"), maximum=2048)
    fingerprint = _fingerprint(
        [
            "VULNERABILITY",
            identifier,
            purl or component_name,
            installed_version,
            target,
        ]
    )
    return NormalizedContainerFinding(
        fingerprint=fingerprint,
        finding_type="VULNERABILITY",
        vulnerability_id=identifier,
        source=source,
        component_name=component_name,
        component_purl=purl,
        installed_version=installed_version,
        fixed_version=fixed_version,
        package_type=package_type,
        package_class=package_class,
        target=target,
        severity=severity,
        severity_raw=severity_raw,
        cvss_score=cvss_score,
        cvss_vector=cvss_vector,
        cvss_metadata=cvss_metadata,
        published_at=_timestamp(vulnerability.get("PublishedDate")),
        modified_at=_timestamp(vulnerability.get("LastModifiedDate")),
        title=title,
        description=description,
        references=_references(vulnerability.get("References")),
        misconfiguration_type=None,
        resolution=None,
    )


def _normalize_misconfiguration(
    value: object,
    *,
    target: str | None,
    package_type: str | None,
    package_class: str | None,
) -> NormalizedContainerFinding:
    misconfiguration = _mapping(value, required=True)
    identifier = _identifier(misconfiguration.get("ID"))
    misconfiguration_type = _text(misconfiguration.get("Type"), maximum=128)
    title = _text(misconfiguration.get("Title"), maximum=1024)
    description = _text(misconfiguration.get("Description"), maximum=32_000)
    message = _text(misconfiguration.get("Message"), maximum=32_000)
    resolution = _text(misconfiguration.get("Resolution"), maximum=32_000)
    severity, severity_raw = _severity(misconfiguration.get("Severity"))
    fingerprint = _fingerprint(
        ["MISCONFIGURATION", identifier, misconfiguration_type, target]
    )
    return NormalizedContainerFinding(
        fingerprint=fingerprint,
        finding_type="MISCONFIGURATION",
        vulnerability_id=identifier,
        source=None,
        component_name=None,
        component_purl=None,
        installed_version=None,
        fixed_version=None,
        package_type=package_type,
        package_class=package_class,
        target=target,
        severity=severity,
        severity_raw=severity_raw,
        cvss_score=None,
        cvss_vector=None,
        cvss_metadata=[],
        published_at=None,
        modified_at=None,
        title=title,
        description=description or message,
        references=_references(misconfiguration.get("References")),
        misconfiguration_type=misconfiguration_type,
        resolution=resolution,
    )


def normalize_trivy_output(content: bytes) -> NormalizedTrivyReport:
    try:
        payload: object = json.loads(content)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise InvalidTrivyOutput from error
    report = _mapping(payload, required=True)
    if isinstance(report.get("SchemaVersion"), bool) or not isinstance(
        report.get("SchemaVersion"), int
    ):
        raise InvalidTrivyOutput
    raw_metadata = report.get("Metadata")
    metadata = _mapping(raw_metadata, required=raw_metadata is not None)
    image_digests = metadata.get("RepoDigests", [])
    if image_digests is None:
        image_digests = []
    if not isinstance(image_digests, list):
        raise InvalidTrivyOutput
    digests: set[str] = set()
    for value in image_digests:
        text = _text(value, maximum=1024)
        if text is None:
            continue
        candidate = text.rsplit("@", 1)[-1]
        if _DIGEST.fullmatch(candidate):
            digests.add(candidate.lower())
    if len(digests) > 1:
        raise InvalidTrivyOutput
    raw_results = report.get("Results")
    if not isinstance(raw_results, list):
        raise InvalidTrivyOutput

    findings: dict[str, NormalizedContainerFinding] = {}
    for raw_result in raw_results:
        result = _mapping(raw_result, required=True)
        target = _text(result.get("Target"), maximum=2048)
        package_type = _text(result.get("Type"), maximum=64)
        package_class = _text(result.get("Class"), maximum=64)
        raw_vulnerabilities = result.get("Vulnerabilities")
        if raw_vulnerabilities is None:
            raw_vulnerabilities = []
        if not isinstance(raw_vulnerabilities, list):
            raise InvalidTrivyOutput
        for raw_finding in raw_vulnerabilities:
            finding = _normalize_vulnerability(
                raw_finding,
                target=target,
                package_type=package_type,
                package_class=package_class,
            )
            existing = findings.get(finding.fingerprint)
            findings[finding.fingerprint] = (
                _merge_duplicate(existing, finding) if existing else finding
            )
        raw_misconfigurations = result.get("Misconfigurations")
        if raw_misconfigurations is None:
            raw_misconfigurations = []
        if not isinstance(raw_misconfigurations, list):
            raise InvalidTrivyOutput
        for raw_finding in raw_misconfigurations:
            finding = _normalize_misconfiguration(
                raw_finding,
                target=target,
                package_type=package_type,
                package_class=package_class,
            )
            existing = findings.get(finding.fingerprint)
            findings[finding.fingerprint] = (
                _merge_duplicate(existing, finding) if existing else finding
            )

    return NormalizedTrivyReport(
        tool_version=_text(report.get("TrivyVersion"), maximum=64),
        scanned_digest=next(iter(digests)) if digests else None,
        findings=[findings[key] for key in sorted(findings)],
    )
