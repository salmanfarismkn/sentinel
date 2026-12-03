from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import date, datetime, timedelta, timezone
import hashlib
import json
import re
from typing import Any
from urllib.parse import quote
from uuid import UUID

from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import get_settings
from app.core.logging import get_logger
from app.db.models import (
    CISAKnownExploitedVulnerability,
    IntelligenceFindingStatus,
    IntelligenceProvider,
    IntelligenceSyncState,
    OSVPackageVersionCache,
    OSVVulnerability,
    ScanSBOMComponent,
    ScanVulnerabilityFinding,
    VulnerabilityFindingIntelligence,
    VulnerabilityScan,
    VulnerabilityScanState,
)
from app.integrations.intelligence.cisa_kev import (
    CISA_KEV_SOURCE_URL,
    CISAKEVClient,
)
from app.integrations.intelligence.http import (
    IntelligenceClientError,
    IntelligenceInvalidResponse,
)
from app.integrations.intelligence.osv import (
    OSV_SOURCE_URL,
    OSVClient,
    OSVPackageQuery,
    OSVVulnerabilityReference,
)
from app.services.package_identity import parse_package_url

logger = get_logger(__name__)
_CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_OSV_ECOSYSTEMS = {
    "cargo": "crates.io",
    "composer": "Packagist",
    "gem": "RubyGems",
    "hex": "Hex",
    "maven": "Maven",
    "npm": "npm",
    "pub": "Pub",
    "pypi": "PyPI",
    "nuget": "NuGet",
    "golang": "Go",
}


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _as_utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _parse_timestamp(value: object, *, required: bool = False) -> datetime | None:
    if value is None:
        if required:
            raise IntelligenceInvalidResponse
        return None
    if not isinstance(value, str) or not value:
        raise IntelligenceInvalidResponse
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise IntelligenceInvalidResponse from error
    if parsed.tzinfo is None:
        raise IntelligenceInvalidResponse
    return parsed.astimezone(timezone.utc)


def _text(
    value: object,
    *,
    maximum: int,
    required: bool = False,
) -> str | None:
    if value is None:
        if required:
            raise IntelligenceInvalidResponse
        return None
    if not isinstance(value, str):
        raise IntelligenceInvalidResponse
    result = value.strip()
    if (required and not result) or len(result) > maximum:
        raise IntelligenceInvalidResponse
    return result or None


def _string_list(value: object, *, maximum_item: int) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise IntelligenceInvalidResponse
    result: set[str] = set()
    for item in value:
        normalized = _text(item, maximum=maximum_item)
        if normalized:
            result.add(normalized)
    return sorted(result)


def _canonical_id(value: str) -> str:
    return value.strip().upper()


def osv_query_for_component(
    component: ScanSBOMComponent,
) -> tuple[OSVPackageQuery | None, str | None]:
    identity = parse_package_url(component.purl)
    if identity is None:
        return None, "missing_or_invalid_purl"
    ecosystem = _OSV_ECOSYSTEMS.get(identity.ecosystem)
    if ecosystem is None:
        return None, "unsupported_ecosystem"
    version = component.version or identity.version
    if component.version and identity.version and component.version != identity.version:
        return None, "conflicting_component_version"
    if not version:
        return None, "missing_version"

    namespace = list(identity.namespace)
    if identity.ecosystem == "maven":
        package_name = f"{'.'.join(namespace)}:{identity.name}" if namespace else identity.name
    elif identity.ecosystem == "golang":
        package_name = "/".join([*namespace, identity.name])
    elif identity.ecosystem == "npm" and namespace:
        package_name = "/".join([*namespace, identity.name])
    elif identity.ecosystem == "composer" and namespace:
        package_name = "/".join([*namespace, identity.name])
    else:
        package_name = identity.name
    if not package_name:
        return None, "missing_package_name"
    return OSVPackageQuery(ecosystem, package_name, version), None


def _sync_state(db: Session, provider: str) -> IntelligenceSyncState:
    state = db.get(IntelligenceSyncState, provider)
    if state is None:
        state = IntelligenceSyncState(provider=provider)
        db.add(state)
        db.flush()
    return state


def _record_osv_document(
    payload: dict[str, Any],
    *,
    fetched_at: datetime,
) -> OSVVulnerability:
    vulnerability_id = _text(payload.get("id"), maximum=128, required=True)
    if vulnerability_id is None:
        raise IntelligenceInvalidResponse
    aliases = _string_list(payload.get("aliases", []), maximum_item=128)
    summary = _text(payload.get("summary"), maximum=100_000)
    affected = payload.get("affected", [])
    if not isinstance(affected, list) or any(not isinstance(item, dict) for item in affected):
        raise IntelligenceInvalidResponse
    references = payload.get("references", [])
    if not isinstance(references, list):
        raise IntelligenceInvalidResponse
    reference_urls: list[str] = []
    for reference in references:
        if not isinstance(reference, dict):
            raise IntelligenceInvalidResponse
        url = _text(reference.get("url"), maximum=2048, required=True)
        if url:
            reference_urls.append(url)
    return OSVVulnerability(
        vulnerability_id=vulnerability_id,
        aliases=aliases,
        summary=summary,
        published_at=_parse_timestamp(payload.get("published")),
        modified_at=_parse_timestamp(payload.get("modified")),
        references=sorted(set(reference_urls)),
        affected=affected,
        raw_record=payload,
        source_url=f"{OSV_SOURCE_URL}/vulnerability/{quote(vulnerability_id, safe='')}",
        fetched_at=fetched_at,
    )


def _save_osv_documents(
    documents: dict[str, OSVVulnerability],
    *,
    session_factory: sessionmaker[Session],
) -> None:
    if not documents:
        return
    with session_factory() as db:
        for vulnerability_id, document in documents.items():
            existing = db.get(OSVVulnerability, vulnerability_id)
            if existing is None:
                db.add(document)
                continue
            existing.aliases = document.aliases
            existing.summary = document.summary
            existing.published_at = document.published_at
            existing.modified_at = document.modified_at
            existing.references = document.references
            existing.affected = document.affected
            existing.raw_record = document.raw_record
            existing.source_url = document.source_url
            existing.fetched_at = document.fetched_at
        db.commit()
def _fetch_osv_documents(
    references: dict[str, str | None],
    *,
    client: OSVClient,
    session_factory: sessionmaker[Session],
) -> tuple[dict[str, OSVVulnerability], set[str]]:
    with session_factory() as db:
        existing = {
            row.vulnerability_id: row
            for row in db.scalars(
                select(OSVVulnerability).where(
                    OSVVulnerability.vulnerability_id.in_(list(references))
                )
            )
        } if references else {}
    needed: list[str] = []
    for vulnerability_id, modified in references.items():
        existing_row = existing.get(vulnerability_id)
        existing_modified = (
            _as_utc(existing_row.modified_at) if existing_row is not None else None
        )
        requested_modified = _parse_timestamp(modified)
        if existing_row is None or (
            requested_modified is not None and existing_modified != requested_modified
        ):
            needed.append(vulnerability_id)
    settings = get_settings()
    limited_ids = sorted(needed)[: settings.intelligence_max_detail_fetches]
    limited_out = set(needed) - set(limited_ids)
    documents: dict[str, OSVVulnerability] = {}
    failed: set[str] = set(limited_out)
    if not limited_ids:
        return documents, failed
    with ThreadPoolExecutor(max_workers=8) as executor:
        futures = {
            executor.submit(client.get_vulnerability, vulnerability_id): vulnerability_id
            for vulnerability_id in limited_ids
        }
        for future in as_completed(futures):
            vulnerability_id = futures[future]
            try:
                payload = future.result()
                document = _record_osv_document(payload, fetched_at=_utc_now())
                if document.vulnerability_id.casefold() != vulnerability_id.casefold():
                    raise IntelligenceInvalidResponse
                documents[document.vulnerability_id] = document
            except IntelligenceClientError:
                failed.add(vulnerability_id)
    _save_osv_documents(documents, session_factory=session_factory)
    return documents, failed


def _save_osv_cache(
    query: OSVPackageQuery,
    *,
    references: list[OSVVulnerabilityReference] | None,
    details_complete: bool,
    error_code: str | None,
    retry_after_at: datetime | None,
    now: datetime,
    session_factory: sessionmaker[Session],
) -> None:
    with session_factory() as db:
        cache = db.get(OSVPackageVersionCache, query.cache_key)
        if cache is None:
            cache = OSVPackageVersionCache(
                cache_key=query.cache_key,
                ecosystem=query.ecosystem,
                package_name=query.package_name,
                version=query.version,
                vulnerabilities=[],
                details_complete=False,
                expires_at=now,
            )
            db.add(cache)
            try:
                db.flush()
            except IntegrityError:
                db.rollback()
                cache = db.get(OSVPackageVersionCache, query.cache_key)
                if cache is None:
                    raise
        if references is not None:
            cache.vulnerabilities = [
                {"id": reference.vulnerability_id, "modified": reference.modified}
                for reference in references
            ]
            cache.checked_at = now
            cache.expires_at = now + timedelta(
                seconds=get_settings().intelligence_cache_ttl_seconds
            )
            cache.details_complete = details_complete
        cache.last_error_code = error_code
        cache.retry_after_at = retry_after_at
        db.commit()


def sync_osv_package_queries(
    queries: list[OSVPackageQuery],
    *,
    session_factory: sessionmaker[Session],
    client: OSVClient | None = None,
    force: bool = False,
    now: datetime | None = None,
) -> set[str]:
    settings = get_settings()
    sync_time = now or _utc_now()
    unique_queries = {query.cache_key: query for query in queries}
    if not unique_queries:
        return set()
    with session_factory() as db:
        cached = {
            row.cache_key: row
            for row in db.scalars(
                select(OSVPackageVersionCache).where(
                    OSVPackageVersionCache.cache_key.in_(list(unique_queries))
                )
            )
        }
    to_refresh = []
    for key, query in unique_queries.items():
        row = cached.get(key)
        expires_at = _as_utc(row.expires_at) if row is not None else None
        retry_after = _as_utc(row.retry_after_at) if row is not None else None
        if retry_after is not None and retry_after > sync_time and not force:
            continue
        if (
            force
            or row is None
            or expires_at is None
            or expires_at <= sync_time
            or not row.details_complete
        ):
            to_refresh.append(query)
    if not to_refresh:
        return set()

    owned_client = client is None
    osv = client or OSVClient()
    failures: set[str] = set()
    successes: dict[str, tuple[OSVPackageQuery, list[OSVVulnerabilityReference]]] = {}
    try:
        for offset in range(0, len(to_refresh), settings.intelligence_batch_size):
            batch = to_refresh[offset : offset + settings.intelligence_batch_size]
            try:
                batch_results = osv.query_batch(batch)
            except IntelligenceClientError:
                failures.update(query.cache_key for query in batch)
                continue
            for query, references in zip(batch, batch_results, strict=True):
                successes[query.cache_key] = query, references
    finally:
        if owned_client:
            osv.close()

    reference_modified: dict[str, str | None] = {}
    for _, references in successes.values():
        for reference in references:
            reference_modified[reference.vulnerability_id] = reference.modified
    detail_failures: set[str] = set()
    if reference_modified:
        owned_client = client is None
        osv = client or OSVClient()
        try:
            _, detail_failures = _fetch_osv_documents(
                reference_modified,
                client=osv,
                session_factory=session_factory,
            )
        finally:
            if owned_client:
                osv.close()

    for key, (query, references) in successes.items():
        query_detail_ids = {reference.vulnerability_id for reference in references}
        missing_details = query_detail_ids.intersection(detail_failures)
        _save_osv_cache(
            query,
            references=references,
            details_complete=not missing_details,
            error_code="osv_detail_refresh_incomplete" if missing_details else None,
            retry_after_at=(
                sync_time + timedelta(seconds=settings.intelligence_retry_max_seconds)
                if missing_details
                else None
            ),
            now=sync_time,
            session_factory=session_factory,
        )
        if missing_details:
            failures.add(key)
    for key in failures:
        if key in successes:
            continue
        query = unique_queries[key]
        _save_osv_cache(
            query,
            references=None,
            details_complete=False,
            error_code="osv_unavailable",
            retry_after_at=(
                sync_time + timedelta(seconds=settings.intelligence_retry_max_seconds)
            ),
            now=sync_time,
            session_factory=session_factory,
        )
    with session_factory() as db:
        state = _sync_state(db, IntelligenceProvider.OSV)
        state.last_attempt_at = sync_time
        if successes:
            state.last_success_at = sync_time
        state.last_error_code = "osv_partial_failure" if failures else None
        state.record_count = len(unique_queries)
        state.next_sync_at = sync_time + timedelta(
            seconds=settings.intelligence_osv_sync_interval_seconds
        )
        db.commit()
    return failures


def _parse_kev_catalog(payload: dict[str, Any]) -> tuple[
    str,
    datetime,
    list[CISAKnownExploitedVulnerability],
]:
    catalog_version = _text(payload.get("catalogVersion"), maximum=64, required=True)
    if catalog_version is None:
        raise IntelligenceInvalidResponse
    title = _text(payload.get("title"), maximum=256, required=True)
    if title is None or "known exploited vulnerabilities" not in title.casefold():
        raise IntelligenceInvalidResponse
    catalog_timestamp = _parse_timestamp(payload.get("dateReleased"))
    if catalog_timestamp is None:
        raise IntelligenceInvalidResponse
    raw_entries = payload.get("vulnerabilities")
    declared_count = payload.get("count")
    if (
        not isinstance(raw_entries, list)
        or len(raw_entries) > 100_000
        or isinstance(declared_count, bool)
        or not isinstance(declared_count, int)
        or declared_count != len(raw_entries)
    ):
        raise IntelligenceInvalidResponse

    entries: list[CISAKnownExploitedVulnerability] = []
    seen_cves: set[str] = set()
    for raw_entry in raw_entries:
        if not isinstance(raw_entry, dict):
            raise IntelligenceInvalidResponse
        cve_id = _text(raw_entry.get("cveID"), maximum=32, required=True)
        if cve_id is None or not _CVE_ID.fullmatch(cve_id):
            raise IntelligenceInvalidResponse
        cve_id = cve_id.upper()
        if cve_id in seen_cves:
            raise IntelligenceInvalidResponse
        seen_cves.add(cve_id)
        try:
            date_added = date.fromisoformat(
                _text(raw_entry.get("dateAdded"), maximum=10, required=True) or ""
            )
            due_date_text = _text(raw_entry.get("dueDate"), maximum=10)
            due_date = date.fromisoformat(due_date_text) if due_date_text else None
        except ValueError as error:
            raise IntelligenceInvalidResponse from error
        entries.append(
            CISAKnownExploitedVulnerability(
                cve_id=cve_id,
                vendor_project=_text(
                    raw_entry.get("vendorProject"),
                    maximum=512,
                    required=True,
                )
                or "",
                product=_text(raw_entry.get("product"), maximum=512, required=True) or "",
                vulnerability_name=_text(
                    raw_entry.get("vulnerabilityName"),
                    maximum=1024,
                    required=True,
                )
                or "",
                date_added=date_added,
                short_description=_text(
                    raw_entry.get("shortDescription"),
                    maximum=100_000,
                    required=True,
                )
                or "",
                required_action=_text(
                    raw_entry.get("requiredAction"),
                    maximum=100_000,
                    required=True,
                )
                or "",
                due_date=due_date,
                known_ransomware_campaign_use=_text(
                    raw_entry.get("knownRansomwareCampaignUse"),
                    maximum=32,
                    required=True,
                )
                or "",
                notes=_text(raw_entry.get("notes"), maximum=100_000) or "",
                cwes=_string_list(raw_entry.get("cwes", []), maximum_item=64),
                catalog_version=catalog_version,
                catalog_timestamp=catalog_timestamp,
                source_url=CISA_KEV_SOURCE_URL,
            )
        )
    return catalog_version, catalog_timestamp, entries


def synchronize_cisa_kev_catalog(
    *,
    session_factory: sessionmaker[Session],
    client: CISAKEVClient | None = None,
    now: datetime | None = None,
) -> bool:
    sync_time = now or _utc_now()
    with session_factory() as db:
        state = _sync_state(db, IntelligenceProvider.CISA_KEV)
        state.last_attempt_at = sync_time
        etag = state.etag
        last_modified = state.last_modified
        db.commit()

    owned_client = client is None
    cisa = client or CISAKEVClient()
    try:
        result = cisa.fetch_catalog(etag=etag, last_modified=last_modified)
    except IntelligenceClientError as error:
        with session_factory() as db:
            state = _sync_state(db, IntelligenceProvider.CISA_KEV)
            state.last_error_code = (
                "cisa_catalog_invalid"
                if isinstance(error, IntelligenceInvalidResponse)
                else "cisa_catalog_unavailable"
            )
            db.commit()
        raise
    finally:
        if owned_client:
            cisa.close()

    settings = get_settings()
    if result.not_modified:
        with session_factory() as db:
            state = _sync_state(db, IntelligenceProvider.CISA_KEV)
            state.last_success_at = sync_time
            state.last_error_code = None
            state.next_sync_at = sync_time + timedelta(
                seconds=settings.intelligence_kev_sync_interval_seconds
            )
            state.etag = result.etag
            state.last_modified = result.last_modified
            db.commit()
        return False
    if result.payload is None:
        with session_factory() as db:
            state = _sync_state(db, IntelligenceProvider.CISA_KEV)
            state.last_error_code = "cisa_catalog_invalid"
            db.commit()
        raise IntelligenceInvalidResponse
    try:
        version, catalog_timestamp, entries = _parse_kev_catalog(result.payload)
    except IntelligenceInvalidResponse:
        with session_factory() as db:
            state = _sync_state(db, IntelligenceProvider.CISA_KEV)
            state.last_error_code = "cisa_catalog_invalid"
            db.commit()
        raise
    payload_sha256 = hashlib.sha256(
        json.dumps(
            result.payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
    ).hexdigest()

    with session_factory() as db:
        state = _sync_state(db, IntelligenceProvider.CISA_KEV)
        changed = state.payload_sha256 != payload_sha256
        if changed:
            db.execute(delete(CISAKnownExploitedVulnerability))
            db.add_all(entries)
        state.last_success_at = sync_time
        state.last_error_code = None
        state.next_sync_at = sync_time + timedelta(
            seconds=settings.intelligence_kev_sync_interval_seconds
        )
        state.etag = result.etag
        state.last_modified = result.last_modified
        state.catalog_version = version
        state.catalog_timestamp = catalog_timestamp
        state.record_count = len(entries)
        state.payload_sha256 = payload_sha256
        db.commit()
    return changed


def _get_scan_data(
    db: Session,
    scan_id: UUID,
) -> tuple[
    VulnerabilityScan,
    list[ScanVulnerabilityFinding],
    dict[UUID, ScanSBOMComponent],
]:
    scan = db.scalar(
        select(VulnerabilityScan).where(
            VulnerabilityScan.id == scan_id,
            VulnerabilityScan.state == VulnerabilityScanState.COMPLETED,
        )
    )
    if scan is None:
        raise ValueError("Completed vulnerability scan not found")
    findings = list(
        db.scalars(
            select(ScanVulnerabilityFinding).where(
                ScanVulnerabilityFinding.vulnerability_scan_id == scan.id
            )
        )
    )
    component_ids = {finding.component_id for finding in findings}
    components = (
        {
            component.id: component
            for component in db.scalars(
                select(ScanSBOMComponent).where(
                    ScanSBOMComponent.id.in_(component_ids)
                )
            )
        }
        if component_ids
        else {}
    )
    return scan, findings, components


def _rows_for_values(
    db: Session,
    *,
    model: Any,
    column: Any,
    values: set[Any],
) -> list[Any]:
    if not values:
        return []
    batch_size = get_settings().intelligence_batch_size
    result: list[Any] = []
    ordered_values = list(values)
    for offset in range(0, len(ordered_values), batch_size):
        result.extend(
            db.scalars(
                select(model).where(
                    column.in_(ordered_values[offset : offset + batch_size])
                )
            )
        )
    return result


def _record_finding_intelligence(
    db: Session,
    *,
    existing_by_key: dict[tuple[UUID, str], VulnerabilityFindingIntelligence],
    finding_id: UUID,
    provider: str,
    status: str,
    matched_ids: list[str],
    evidence: dict[str, object],
    source_url: str | None,
    catalog_version: str | None,
    source_updated_at: datetime | None,
    checked_at: datetime,
    stale: bool,
) -> None:
    key = (finding_id, provider)
    result = existing_by_key.get(key)
    if result is None:
        result = VulnerabilityFindingIntelligence(
            finding_id=finding_id,
            provider=provider,
            status=status,
            matched_ids=matched_ids,
            evidence=evidence,
            source_url=source_url,
            catalog_version=catalog_version,
            source_updated_at=source_updated_at,
            checked_at=checked_at,
            stale=stale,
        )
        db.add(result)
        existing_by_key[key] = result
    else:
        result.status = status
        result.matched_ids = matched_ids
        result.evidence = evidence
        result.source_url = source_url
        result.catalog_version = catalog_version
        result.source_updated_at = source_updated_at
        result.checked_at = checked_at
        result.stale = stale


def _osv_matches_for_finding(
    *,
    finding: ScanVulnerabilityFinding,
    query: OSVPackageQuery,
    cache: OSVPackageVersionCache | None,
    documents: dict[str, OSVVulnerability],
    now: datetime,
) -> tuple[str, list[str], list[dict[str, object]], datetime | None, bool, dict[str, object]]:
    if cache is None or cache.checked_at is None:
        return (
            IntelligenceFindingStatus.UNAVAILABLE,
            [],
            [],
            None,
            True,
            {"package": query.package_name, "ecosystem": query.ecosystem, "reason": "cache_miss"},
        )
    checked_at = _as_utc(cache.checked_at) or now
    expires_at = _as_utc(cache.expires_at)
    fresh = expires_at is not None and expires_at > now and cache.last_error_code is None
    refs = cache.vulnerabilities
    returned_ids = {
        _canonical_id(item["id"])
        for item in refs
        if isinstance(item, dict) and isinstance(item.get("id"), str)
    }
    finding_id = _canonical_id(finding.vulnerability_id)
    matched: list[OSVVulnerability] = []
    direct_match = finding_id in returned_ids
    for reference in refs:
        if not isinstance(reference, dict) or not isinstance(reference.get("id"), str):
            continue
        document = documents.get(reference["id"].casefold())
        if document is not None and finding_id in {
            _canonical_id(document.vulnerability_id),
            *(_canonical_id(alias) for alias in document.aliases),
        }:
            matched.append(document)
    matched_ids = sorted(
        {document.vulnerability_id for document in matched}
        | (
            {
                item["id"]
                for item in refs
                if isinstance(item, dict)
                and isinstance(item.get("id"), str)
                and _canonical_id(item["id"]) == finding_id
            }
            if direct_match
            else set()
        )
    )
    doc_ids = {document.vulnerability_id.casefold() for document in matched}
    evidence: list[dict[str, object]] = []
    updated: list[datetime] = []
    for reference in refs:
        if not isinstance(reference, dict) or not isinstance(reference.get("id"), str):
            continue
        document = documents.get(reference["id"].casefold())
        if document is None or document.vulnerability_id.casefold() not in doc_ids:
            continue
        evidence.append(
            {
                "id": document.vulnerability_id,
                "aliases": document.aliases,
                "modified": document.modified_at.isoformat()
                if document.modified_at is not None
                else reference.get("modified"),
                "references": document.references,
                "source_url": document.source_url,
            }
        )
        if document.modified_at is not None:
            updated.append(_as_utc(document.modified_at) or now)

    if matched_ids:
        status = IntelligenceFindingStatus.MATCHED
    elif fresh and (cache.details_complete or not refs):
        status = IntelligenceFindingStatus.NO_MATCH
    else:
        status = IntelligenceFindingStatus.UNAVAILABLE
    stale = not fresh
    return (
        status,
        matched_ids,
        evidence,
        max(updated) if updated else None,
        stale,
        {
            "package": query.package_name,
            "ecosystem": query.ecosystem,
            "version": query.version,
            "checked_at": checked_at.isoformat(),
            "cache_error": cache.last_error_code,
        },
    )


def enrich_completed_vulnerability_scan(
    scan_id: UUID,
    *,
    session_factory: sessionmaker[Session],
    osv_client: OSVClient | None = None,
) -> None:
    with session_factory() as db:
        _, findings, components = _get_scan_data(db, scan_id)
        query_by_component: dict[UUID, OSVPackageQuery | None] = {}
        queries: dict[str, OSVPackageQuery] = {}
        for finding in findings:
            component = components.get(finding.component_id)
            if component is None:
                continue
            query, _ = osv_query_for_component(component)
            query_by_component[component.id] = query
            if query is not None:
                queries[query.cache_key] = query

    if queries:
        try:
            sync_osv_package_queries(
                list(queries.values()),
                session_factory=session_factory,
                client=osv_client,
            )
        except IntelligenceClientError as error:
            logger.warning(
                "osv_enrichment_unavailable",
                scan_id=str(scan_id),
                error_code=error.error_code,
            )
    _enrich_scan_from_local_intelligence(
        scan_id,
        query_by_component=query_by_component,
        session_factory=session_factory,
    )


def refresh_cached_osv_queries(
    *,
    session_factory: sessionmaker[Session],
    client: OSVClient | None = None,
    now: datetime | None = None,
) -> set[str]:
    settings = get_settings()
    sync_time = now or _utc_now()
    owned_client = client is None
    osv = client or OSVClient()
    failures: set[str] = set()
    cursor: str | None = None
    try:
        while True:
            with session_factory() as db:
                query = select(OSVPackageVersionCache).order_by(
                    OSVPackageVersionCache.cache_key
                )
                if cursor is not None:
                    query = query.where(OSVPackageVersionCache.cache_key > cursor)
                rows = list(
                    db.scalars(query.limit(settings.intelligence_batch_size))
                )
            if not rows:
                break
            cursor = rows[-1].cache_key
            queries = [
                OSVPackageQuery(row.ecosystem, row.package_name, row.version)
                for row in rows
            ]
            failures.update(
                sync_osv_package_queries(
                    queries,
                    session_factory=session_factory,
                    client=osv,
                    force=True,
                    now=sync_time,
                )
            )
    finally:
        if owned_client:
            osv.close()
    if not cursor:
        with session_factory() as db:
            state = _sync_state(db, IntelligenceProvider.OSV)
            state.last_attempt_at = sync_time
            state.last_success_at = sync_time
            state.last_error_code = None
            state.record_count = 0
            state.next_sync_at = sync_time + timedelta(
                seconds=settings.intelligence_osv_sync_interval_seconds
            )
            db.commit()
    return failures


def reenrich_all_completed_scans(
    *,
    session_factory: sessionmaker[Session],
) -> int:
    with session_factory() as db:
        scan_ids = list(
            db.scalars(
                select(VulnerabilityScan.id)
                .where(VulnerabilityScan.state == VulnerabilityScanState.COMPLETED)
                .order_by(VulnerabilityScan.id)
            )
        )
    for scan_id in scan_ids:
        _enrich_scan_from_local_intelligence(
            scan_id,
            session_factory=session_factory,
        )
    return len(scan_ids)


def _enrich_scan_from_local_intelligence(
    scan_id: UUID,
    *,
    query_by_component: dict[UUID, OSVPackageQuery | None] | None = None,
    session_factory: sessionmaker[Session],
) -> None:
    now = _utc_now()
    with session_factory() as db:
        _, findings, components = _get_scan_data(db, scan_id)
        component_queries = query_by_component or {}
        if not component_queries:
            for component in components.values():
                query, _ = osv_query_for_component(component)
                component_queries[component.id] = query
        cache_keys = {
            query.cache_key
            for query in component_queries.values()
            if query is not None
        }
        caches = {
            row.cache_key: row
            for row in _rows_for_values(
                db,
                model=OSVPackageVersionCache,
                column=OSVPackageVersionCache.cache_key,
                values=cache_keys,
            )
        }
        returned_osv_ids = {
            item["id"]
            for cache in caches.values()
            for item in cache.vulnerabilities
            if isinstance(item, dict) and isinstance(item.get("id"), str)
        }
        documents = {
            row.vulnerability_id.casefold(): row
            for row in _rows_for_values(
                db,
                model=OSVVulnerability,
                column=OSVVulnerability.vulnerability_id,
                values=returned_osv_ids,
            )
        }
        cisa_state = db.get(
            IntelligenceSyncState,
            IntelligenceProvider.CISA_KEV,
        )
        kev_is_fresh = False
        if cisa_state is not None and cisa_state.last_success_at is not None:
            last_success = _as_utc(cisa_state.last_success_at)
            kev_is_fresh = (
                last_success is not None
                and now - last_success
                <= timedelta(seconds=get_settings().intelligence_max_stale_kev_seconds)
            )

        osv_results: dict[
            UUID,
            tuple[
                str,
                list[str],
                list[dict[str, object]],
                datetime | None,
                bool,
                dict[str, object],
            ],
        ] = {}
        cve_ids_by_finding: dict[UUID, set[str]] = {}
        all_cve_ids: set[str] = set()
        for finding in findings:
            component = components.get(finding.component_id)
            query = component_queries.get(finding.component_id)
            if component is None:
                osv_result = (
                    IntelligenceFindingStatus.NOT_QUERIED,
                    [],
                    [],
                    None,
                    True,
                    {"reason": "component_missing"},
                )
            elif query is None:
                _, reason = osv_query_for_component(component)
                osv_result = (
                    IntelligenceFindingStatus.NOT_QUERIED,
                    [],
                    [],
                    None,
                    True,
                    {"reason": reason or "not_queryable"},
                )
            else:
                cache = caches.get(query.cache_key)
                osv_result = _osv_matches_for_finding(
                    finding=finding,
                    query=query,
                    cache=cache,
                    documents=documents,
                    now=now,
                )
            osv_results[finding.id] = osv_result
            cve_ids: set[str] = set()
            if _CVE_ID.fullmatch(finding.vulnerability_id):
                cve_ids.add(_canonical_id(finding.vulnerability_id))
            osv_evidence = osv_result[2]
            for item in osv_evidence:
                for possible_id in [item.get("id"), *item.get("aliases", [])]:
                    if isinstance(possible_id, str) and _CVE_ID.fullmatch(possible_id):
                        cve_ids.add(_canonical_id(possible_id))
            cve_ids_by_finding[finding.id] = cve_ids
            all_cve_ids.update(cve_ids)

        kev_by_cve: dict[str, CISAKnownExploitedVulnerability] = {
            entry.cve_id: entry
            for entry in _rows_for_values(
                db,
                model=CISAKnownExploitedVulnerability,
                column=CISAKnownExploitedVulnerability.cve_id,
                values=all_cve_ids,
            )
        }
        finding_ids = {finding.id for finding in findings}
        existing_by_key = {
            (item.finding_id, item.provider): item
            for item in _rows_for_values(
                db,
                model=VulnerabilityFindingIntelligence,
                column=VulnerabilityFindingIntelligence.finding_id,
                values=finding_ids,
            )
        }
        osv_source_url = f"{get_settings().osv_api_url.rstrip('/')}/v1/querybatch"
        for finding in findings:
            (
                osv_status,
                osv_matched_ids,
                osv_evidence,
                osv_updated,
                osv_stale,
                osv_package_evidence,
            ) = osv_results[finding.id]
            _record_finding_intelligence(
                db,
                existing_by_key=existing_by_key,
                finding_id=finding.id,
                provider=IntelligenceProvider.OSV,
                status=osv_status,
                matched_ids=osv_matched_ids,
                evidence={
                    "package_query": osv_package_evidence,
                    "vulnerabilities": osv_evidence,
                },
                source_url=osv_source_url,
                catalog_version=None,
                source_updated_at=osv_updated,
                checked_at=now,
                stale=osv_stale,
            )

            cve_ids = cve_ids_by_finding[finding.id]
            kev_entries = [kev_by_cve[cve_id] for cve_id in sorted(cve_ids) if cve_id in kev_by_cve]
            if kev_entries:
                kev_status = IntelligenceFindingStatus.MATCHED
                kev_matched_ids = sorted(entry.cve_id for entry in kev_entries)
                kev_stale = not kev_is_fresh
            elif not cve_ids:
                kev_status = (
                    IntelligenceFindingStatus.UNAVAILABLE
                    if osv_status == IntelligenceFindingStatus.UNAVAILABLE
                    else IntelligenceFindingStatus.NOT_QUERIED
                )
                kev_matched_ids = []
                kev_stale = True
            elif kev_is_fresh:
                kev_status = IntelligenceFindingStatus.NOT_LISTED
                kev_matched_ids = []
                kev_stale = False
            else:
                kev_status = IntelligenceFindingStatus.UNAVAILABLE
                kev_matched_ids = []
                kev_stale = True
            _record_finding_intelligence(
                db,
                existing_by_key=existing_by_key,
                finding_id=finding.id,
                provider=IntelligenceProvider.CISA_KEV,
                status=kev_status,
                matched_ids=kev_matched_ids,
                evidence={
                    "catalog_checked_at": cisa_state.last_success_at.isoformat()
                    if cisa_state is not None and cisa_state.last_success_at is not None
                    else None,
                    "known_exploited": True if kev_entries else None,
                    "vulnerabilities": [
                        {
                            "cve_id": entry.cve_id,
                            "vendor_project": entry.vendor_project,
                            "product": entry.product,
                            "vulnerability_name": entry.vulnerability_name,
                            "date_added": entry.date_added.isoformat(),
                            "due_date": entry.due_date.isoformat() if entry.due_date else None,
                            "known_ransomware_campaign_use": entry.known_ransomware_campaign_use,
                            "short_description": entry.short_description,
                            "required_action": entry.required_action,
                        }
                        for entry in kev_entries
                    ],
                    "negative_result_is_not_proof_of_non_exploitation": True,
                },
                source_url=CISA_KEV_SOURCE_URL,
                catalog_version=cisa_state.catalog_version if cisa_state else None,
                source_updated_at=cisa_state.catalog_timestamp if cisa_state else None,
                checked_at=now,
                stale=kev_stale,
            )
        db.commit()
    from app.services.vulnerability_risk import recalculate_scan_risk_assessments

    recalculate_scan_risk_assessments(
        scan_id,
        session_factory=session_factory,
        assessed_at=now,
    )
