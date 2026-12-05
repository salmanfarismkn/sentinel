from datetime import datetime, timedelta, timezone
import hashlib
import json
import uuid

import httpx
import pytest
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from app.db.models import (
    CISAKnownExploitedVulnerability,
    IntelligenceFindingStatus,
    IntelligenceProvider,
    IntelligenceRefreshRequest,
    IntelligenceRefreshState,
    IntelligenceSyncState,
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
    SecurityEvent,
    SecurityPolicy,
    SecurityPolicyDecision,
    SecurityPolicyVersion,
    Tenant,
    User,
    OSVVulnerability,
    VulnerabilityFindingIntelligence,
    VulnerabilityFindingStatus,
    VulnerabilityRiskAssessment,
    VulnerabilityScan,
    VulnerabilityScanState,
)
from app.integrations.intelligence.cisa_kev import (
    KEVCatalogResponse,
)
from app.integrations.intelligence.http import (
    IntelligenceHTTPClient,
    IntelligenceInvalidResponse,
    IntelligenceUnavailable,
)
from app.integrations.intelligence.osv import (
    OSVClient,
    OSVPackageQuery,
    OSVVulnerabilityReference,
)
from app.services.auth import hash_password, issue_access_token
from app.services.intelligence_refresh import (
    create_manual_refresh_requests,
    dispatch_due_intelligence_refreshes,
    enqueue_due_scheduled_refreshes,
    process_intelligence_refresh,
    recover_abandoned_intelligence_refreshes,
)
from app.services.security_intelligence import (
    enrich_completed_vulnerability_scan,
    synchronize_cisa_kev_catalog,
)
from app.services.vulnerability_monitoring import (
    monitor_stored_sboms,
    refresh_stored_sbom_queries,
)

NOW = datetime.now(timezone.utc)


def _kev_entry(cve_id: str = "CVE-2024-12345") -> dict[str, object]:
    return {
        "cveID": cve_id,
        "vendorProject": "Example Vendor",
        "product": "Example Product",
        "vulnerabilityName": "Example vulnerability",
        "dateAdded": "2024-01-02",
        "shortDescription": "Recorded deterministic fixture.",
        "requiredAction": "Apply the vendor update.",
        "dueDate": "2024-02-02",
        "knownRansomwareCampaignUse": "Unknown",
        "notes": "",
        "cwes": ["CWE-79"],
    }


def _kev_payload(entries: list[dict[str, object]]) -> dict[str, object]:
    return {
        "title": "CISA Known Exploited Vulnerabilities Catalog",
        "catalogVersion": "2026.12.03",
        "dateReleased": "2026-12-03T00:00:00.000Z",
        "count": len(entries),
        "vulnerabilities": entries,
    }


class FakeKEVClient:
    def __init__(
        self,
        payload: dict[str, object] | None = None,
        *,
        not_modified: bool = False,
    ) -> None:
        self.payload = payload
        self.not_modified = not_modified
        self.received_etag: str | None = None

    def fetch_catalog(
        self,
        *,
        etag: str | None = None,
        last_modified: str | None = None,
    ) -> KEVCatalogResponse:
        del last_modified
        self.received_etag = etag
        return KEVCatalogResponse(
            not_modified=self.not_modified,
            payload=self.payload,
            etag='"catalog-v1"',
            last_modified="Wed, 03 Dec 2026 00:00:00 GMT",
        )

    def close(self) -> None:
        return None


class FakeOSVClient:
    def __init__(
        self,
        *,
        references: list[OSVVulnerabilityReference] | None = None,
        documents: dict[str, dict[str, object]] | None = None,
        fail_queries: bool = False,
    ) -> None:
        self.references = references or []
        self.documents = documents or {}
        self.fail_queries = fail_queries
        self.queries: list[OSVPackageQuery] = []

    def query_batch(
        self,
        queries: list[OSVPackageQuery],
    ) -> list[list[OSVVulnerabilityReference]]:
        self.queries.extend(queries)
        if self.fail_queries:
            raise IntelligenceUnavailable
        return [list(self.references)         for _ in queries]

    def get_vulnerability(self, vulnerability_id: str) -> dict[str, object]:
        return self.documents[vulnerability_id]

    def close(self) -> None:
        return None


def _osv_document() -> dict[str, object]:
    return {
        "id": "OSV-2024-123",
        "aliases": ["CVE-2024-12345", "GHSA-abcd-efgh-ijkl"],
        "summary": "Recorded vulnerability fixture.",
        "modified": "2026-12-01T10:00:00Z",
        "published": "2024-01-01T00:00:00Z",
        "affected": [],
        "references": [{"type": "WEB", "url": "https://osv.dev/vulnerability/OSV-2024-123"}],
    }


def _create_completed_scan(
    factory: sessionmaker[Session],
    *,
    vulnerability_id: str = "CVE-2024-12345",
) -> tuple[uuid.UUID, uuid.UUID, uuid.UUID]:
    with factory() as db:
        user = User(
            email=f"intelligence-{uuid.uuid4()}@example.test",
            password_hash=hash_password("test-password"),
        )
        tenant = Tenant(name="Intelligence tenant")
        db.add_all([user, tenant])
        db.flush()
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
        db.flush()
        job = ScanJob(
            tenant_id=tenant.id,
            repository_id=repository.id,
            commit_sha="a" * 40,
            branch="main",
            scan_profile="default",
            source_event="push",
            state=ScanJobState.COMPLETED,
        )
        db.add(job)
        db.flush()
        sbom = ScanSBOM(
            tenant_id=tenant.id,
            repository_id=repository.id,
            scan_job_id=job.id,
            commit_sha=job.commit_sha,
            generated_at=NOW,
            format="CycloneDX",
            sha256="b" * 64,
            artifact_key="sbom-test",
            artifact_size_bytes=1,
            component_count=1,
            dependency_count=0,
            tool_name="syft",
            tool_version="1.57.2",
        )
        db.add(sbom)
        db.flush()
        component = ScanSBOMComponent(
            scan_sbom_id=sbom.id,
            component_key=hashlib.sha256(b"requests").hexdigest(),
            name="requests",
            version="2.31.0",
            type="library",
            purl="pkg:pypi/requests@2.31.0",
            licenses=[],
            hashes=[],
        )
        db.add(component)
        db.flush()
        scan = VulnerabilityScan(
            tenant_id=tenant.id,
            repository_id=repository.id,
            scan_job_id=job.id,
            sbom_id=sbom.id,
            state=VulnerabilityScanState.COMPLETED,
            tool_name="grype",
            started_at=NOW,
            completed_at=NOW,
        )
        db.add(scan)
        db.flush()
        finding = ScanVulnerabilityFinding(
            vulnerability_scan_id=scan.id,
            component_id=component.id,
            vulnerability_id=vulnerability_id,
            source="https://grype.anchore.io",
            source_key=hashlib.sha256(b"grype").hexdigest(),
            component_purl=component.purl or "",
            installed_version=component.version,
            affected_range="< 2.32.0",
            affected_ranges=["< 2.32.0"],
            fixed_version="2.32.0",
            fixed_versions=["2.32.0"],
            severity="HIGH",
            severity_raw="High",
            cvss_score=8.2,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            cvss_metadata=[],
            references=["https://example.test/advisory"],
            intelligence_conflicts=[],
            status=VulnerabilityFindingStatus.NEW,
        )
        db.add(finding)
        db.commit()
        return tenant.id, scan.id, finding.id


def test_osv_batch_client_paginates_and_preserves_input_order() -> None:
    requests: list[dict[str, object]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/v1/querybatch"):
            body = json.loads(request.content)
            requests.append(body)
            page_token = body["queries"][0].get("page_token")
            return httpx.Response(
                200,
                json={
                    "results": [
                        {
                            "vulns": [
                                {"id": "OSV-2024-123", "modified": "2026-12-01T10:00:00Z"}
                            ]
                            if page_token is None
                            else [{"id": "GHSA-abcd-efgh-ijkl"}],
                            "next_page_token": "next-page" if page_token is None else None,
                        }
                    ]
                },
            )
        return httpx.Response(
            200,
            json={
                "id": "OSV-2024-123",
                "aliases": ["CVE-2024-12345"],
                "affected": [],
                "references": [],
            },
        )

    transport = httpx.MockTransport(handler)
    http = httpx.Client(transport=transport)
    http_client = IntelligenceHTTPClient(client=http, max_retries=1)
    client = OSVClient(http=http_client)
    query = OSVPackageQuery("PyPI", "requests", "2.31.0")
    try:
        references = client.query_batch([query])
    finally:
        client.close()
        http.close()

    assert [ref.vulnerability_id for ref in references[0]] == [
        "OSV-2024-123",
        "GHSA-abcd-efgh-ijkl",
    ]
    assert requests[1]["queries"][0]["page_token"] == "next-page"


def test_osv_queries_multiple_packages_in_one_batch_request() -> None:
    request_bodies: list[dict[str, object]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        request_bodies.append(body)
        return httpx.Response(
            200,
            json={"results": [{"vulns": []} for _ in body["queries"]]},
        )

    http = httpx.Client(transport=httpx.MockTransport(handler))
    http_client = IntelligenceHTTPClient(client=http, max_retries=1)
    client = OSVClient(http=http_client)
    queries = [
        OSVPackageQuery("PyPI", "requests", "2.31.0"),
        OSVPackageQuery("npm", "lodash", "4.17.21"),
    ]
    try:
        assert client.query_batch(queries) == [[], []]
    finally:
        client.close()
        http.close()

    assert len(request_bodies) == 1
    assert len(request_bodies[0]["queries"]) == 2


def test_intelligence_http_retries_rate_limit_with_bounded_retry_after() -> None:
    attempts = 0
    sleeps: list[float] = []

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        del _request
        attempts += 1
        if attempts == 1:
            return httpx.Response(429, headers={"Retry-After": "2"})
        return httpx.Response(200, content=b"{}")

    http = httpx.Client(transport=httpx.MockTransport(handler))
    client = IntelligenceHTTPClient(
        client=http,
        max_retries=2,
        sleeper=sleeps.append,
    )
    try:
        response = client.request("GET", "https://api.example.test/intel")
    finally:
        http.close()
    assert response.status_code == 200
    assert attempts == 2
    assert sleeps == [2.0]


def test_cisa_catalog_sync_replaces_atomically_and_handles_not_modified(
    database_engine,
) -> None:
    factory = sessionmaker(bind=database_engine, autoflush=False, expire_on_commit=False)
    changed = synchronize_cisa_kev_catalog(
        session_factory=factory,
        client=FakeKEVClient(_kev_payload([_kev_entry()])),
        now=NOW,
    )
    assert changed is True
    with Session(database_engine) as db:
        assert db.get(CISAKnownExploitedVulnerability, "CVE-2024-12345") is not None
        state = db.get(IntelligenceSyncState, IntelligenceProvider.CISA_KEV)
        assert state is not None
        assert state.catalog_version == "2026.12.03"
        assert state.record_count == 1
        etag = state.etag

    not_modified = FakeKEVClient(not_modified=True)
    assert (
        synchronize_cisa_kev_catalog(
            session_factory=factory,
            client=not_modified,
            now=NOW + timedelta(hours=1),
        )
        is False
    )
    assert not_modified.received_etag == etag

    with pytest.raises(IntelligenceInvalidResponse):
        synchronize_cisa_kev_catalog(
            session_factory=factory,
            client=FakeKEVClient(_kev_payload([_kev_entry("invalid")])),
            now=NOW + timedelta(hours=2),
        )
    with Session(database_engine) as db:
        assert db.get(CISAKnownExploitedVulnerability, "CVE-2024-12345") is not None


def test_osv_and_kev_enrichment_correlates_aliases_without_mutating_grype_finding(
    database_engine,
) -> None:
    factory = sessionmaker(bind=database_engine, autoflush=False, expire_on_commit=False)
    _, scan_id, finding_id = _create_completed_scan(factory)
    synchronize_cisa_kev_catalog(
        session_factory=factory,
        client=FakeKEVClient(_kev_payload([_kev_entry()])),
        now=datetime.now(timezone.utc),
    )
    osv = FakeOSVClient(
        references=[OSVVulnerabilityReference("OSV-2024-123", "2026-12-01T10:00:00Z")],
        documents={"OSV-2024-123": _osv_document()},
    )

    enrich_completed_vulnerability_scan(
        scan_id,
        session_factory=factory,
        osv_client=osv,  # type: ignore[arg-type]
    )
    enrich_completed_vulnerability_scan(
        scan_id,
        session_factory=factory,
        osv_client=osv,  # type: ignore[arg-type]
    )
    assert len(osv.queries) == 1

    with Session(database_engine) as db:
        finding = db.get(ScanVulnerabilityFinding, finding_id)
        intelligence = list(
            db.scalars(
                select(VulnerabilityFindingIntelligence).where(
                    VulnerabilityFindingIntelligence.finding_id == finding_id
                )
            )
        )
        by_provider = {item.provider: item for item in intelligence}
        assert finding is not None
        assert finding.severity == "HIGH"
        assert finding.cvss_score == 8.2
        assert by_provider[IntelligenceProvider.OSV].status == IntelligenceFindingStatus.MATCHED
        assert by_provider[IntelligenceProvider.OSV].matched_ids == ["OSV-2024-123"]
        assert by_provider[IntelligenceProvider.CISA_KEV].status == IntelligenceFindingStatus.MATCHED
        assert by_provider[IntelligenceProvider.CISA_KEV].matched_ids == ["CVE-2024-12345"]
        assert by_provider[IntelligenceProvider.CISA_KEV].evidence[
            "negative_result_is_not_proof_of_non_exploitation"
        ]


def test_ghsa_finding_correlates_to_cve_and_kev_through_osv_aliases(
    database_engine,
) -> None:
    factory = sessionmaker(bind=database_engine, autoflush=False, expire_on_commit=False)
    _, scan_id, finding_id = _create_completed_scan(
        factory,
        vulnerability_id="GHSA-ABCD-EFGH-IJKL",
    )
    synchronize_cisa_kev_catalog(
        session_factory=factory,
        client=FakeKEVClient(_kev_payload([_kev_entry()])),
    )
    enrich_completed_vulnerability_scan(
        scan_id,
        session_factory=factory,
        osv_client=FakeOSVClient(
            references=[
                OSVVulnerabilityReference("OSV-2024-123", "2026-12-01T10:00:00Z")
            ],
            documents={"OSV-2024-123": _osv_document()},
        ),  # type: ignore[arg-type]
    )
    with Session(database_engine) as db:
        kev = db.scalar(
            select(VulnerabilityFindingIntelligence).where(
                VulnerabilityFindingIntelligence.finding_id == finding_id,
                VulnerabilityFindingIntelligence.provider == IntelligenceProvider.CISA_KEV,
            )
        )
        assert kev is not None
        assert kev.status == IntelligenceFindingStatus.MATCHED
        assert kev.matched_ids == ["CVE-2024-12345"]
        assert kev.evidence["known_exploited"] is True


def test_empty_fresh_kev_catalog_means_not_listed_but_unavailable_means_no_claim(
    database_engine,
) -> None:
    factory = sessionmaker(bind=database_engine, autoflush=False, expire_on_commit=False)
    _, scan_id, finding_id = _create_completed_scan(factory)
    synchronize_cisa_kev_catalog(
        session_factory=factory,
        client=FakeKEVClient(_kev_payload([])),
    )
    empty_osv = FakeOSVClient()
    enrich_completed_vulnerability_scan(
        scan_id,
        session_factory=factory,
        osv_client=empty_osv,  # type: ignore[arg-type]
    )
    with Session(database_engine) as db:
        kev = db.scalar(
            select(VulnerabilityFindingIntelligence).where(
                VulnerabilityFindingIntelligence.finding_id == finding_id,
                VulnerabilityFindingIntelligence.provider == IntelligenceProvider.CISA_KEV,
            )
        )
        assert kev is not None
        assert kev.status == IntelligenceFindingStatus.NOT_LISTED

    # An expired catalog never turns absence into a negative exploitation claim.
    with Session(database_engine) as db:
        state = db.get(IntelligenceSyncState, IntelligenceProvider.CISA_KEV)
        assert state is not None
        state.last_success_at = datetime.now(timezone.utc) - timedelta(days=30)
        db.commit()
    enrich_completed_vulnerability_scan(
        scan_id,
        session_factory=factory,
        osv_client=empty_osv,  # type: ignore[arg-type]
    )
    with Session(database_engine) as db:
        kev = db.scalar(
            select(VulnerabilityFindingIntelligence).where(
                VulnerabilityFindingIntelligence.finding_id == finding_id,
                VulnerabilityFindingIntelligence.provider == IntelligenceProvider.CISA_KEV,
            )
        )
        assert kev is not None
        assert kev.status == IntelligenceFindingStatus.UNAVAILABLE


def test_refresh_outbox_schedules_dispatches_and_recovers_expired_leases(
    database_engine,
) -> None:
    factory = sessionmaker(bind=database_engine, autoflush=False, expire_on_commit=False)
    scheduled_at = datetime.now(timezone.utc) + timedelta(seconds=1)
    assert enqueue_due_scheduled_refreshes(factory, now=scheduled_at) == 2
    assert enqueue_due_scheduled_refreshes(factory, now=scheduled_at) == 0
    enqueued: list[uuid.UUID] = []
    assert dispatch_due_intelligence_refreshes(
        factory,
        enqueue=enqueued.append,
        now=scheduled_at,
    ) == 2
    with Session(database_engine) as db:
        request = db.get(IntelligenceRefreshRequest, enqueued[0])
        assert request is not None
        request.state = IntelligenceRefreshState.RUNNING
        request.attempt_count = 1
        request.lease_expires_at = scheduled_at
        db.commit()
    assert recover_abandoned_intelligence_refreshes(
        factory,
        now=scheduled_at + timedelta(minutes=10),
    ) == 1
    with Session(database_engine) as db:
        request = db.get(IntelligenceRefreshRequest, enqueued[0])
        assert request is not None
        assert request.state == IntelligenceRefreshState.RETRYING
        assert request.last_error_code == "worker_lost"
        unclaimed = db.get(IntelligenceRefreshRequest, enqueued[1])
        assert unclaimed is not None
        assert unclaimed.published_at is not None
    assert recover_abandoned_intelligence_refreshes(
        factory,
        now=scheduled_at + timedelta(hours=2),
    ) == 1
    with Session(database_engine) as db:
        unclaimed = db.get(IntelligenceRefreshRequest, enqueued[1])
        assert unclaimed is not None
        assert unclaimed.published_at is None


def test_refresh_worker_persists_retry_then_terminal_failure(
    database_engine,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    factory = sessionmaker(bind=database_engine, autoflush=False, expire_on_commit=False)

    def fail_sync(**_kwargs: object) -> bool:
        del _kwargs
        raise IntelligenceUnavailable

    monkeypatch.setattr(
        "app.services.intelligence_refresh.synchronize_cisa_kev_catalog",
        fail_sync,
    )
    with factory() as db:
        state = IntelligenceSyncState(provider=IntelligenceProvider.CISA_KEV)
        request = IntelligenceRefreshRequest(
            provider=IntelligenceProvider.CISA_KEV,
            request_source="MANUAL",
            state=IntelligenceRefreshState.QUEUED,
            attempt_count=0,
            max_attempts=2,
            available_at=datetime.now(timezone.utc) - timedelta(seconds=1),
            publish_attempts=0,
        )
        db.add_all([state, request])
        db.commit()
        request_id = request.id

    process_intelligence_refresh(request_id, session_factory=factory)
    with Session(database_engine) as db:
        request = db.get(IntelligenceRefreshRequest, request_id)
        assert request is not None
        assert request.state == IntelligenceRefreshState.RETRYING
        assert request.last_error_code == "intelligence_unavailable"
        request.available_at = datetime.now(timezone.utc) - timedelta(seconds=1)
        db.commit()

    process_intelligence_refresh(request_id, session_factory=factory)
    with Session(database_engine) as db:
        request = db.get(IntelligenceRefreshRequest, request_id)
        state = db.get(IntelligenceSyncState, IntelligenceProvider.CISA_KEV)
        assert request is not None
        assert request.state == IntelligenceRefreshState.FAILED
        assert request.attempt_count == 2
        assert state is not None
        assert state.next_sync_at is not None


def test_scheduled_osv_refresh_monitors_stored_sboms(
    database_engine,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    factory = sessionmaker(bind=database_engine, autoflush=False, expire_on_commit=False)
    with factory() as db:
        request = IntelligenceRefreshRequest(
            provider=IntelligenceProvider.OSV,
            request_source="SCHEDULED",
            state=IntelligenceRefreshState.QUEUED,
            attempt_count=0,
            max_attempts=3,
            available_at=datetime.now(timezone.utc) - timedelta(seconds=1),
            publish_attempts=0,
        )
        db.add(request)
        db.commit()
        request_id = request.id

    calls: list[str] = []
    monkeypatch.setattr(
        "app.services.intelligence_refresh.refresh_cached_osv_queries",
        lambda **_kwargs: set(),
    )
    monkeypatch.setattr(
        "app.services.intelligence_refresh.refresh_stored_sbom_queries",
        lambda **_kwargs: set(),
    )
    monkeypatch.setattr(
        "app.services.intelligence_refresh.monitor_stored_sboms",
        lambda **_kwargs: calls.append("stored_sboms") or (0, 0),
    )
    process_intelligence_refresh(request_id, session_factory=factory)

    with factory() as db:
        request = db.get(IntelligenceRefreshRequest, request_id)
        assert request is not None
        assert request.state == IntelligenceRefreshState.COMPLETED
    assert calls == ["stored_sboms"]


def test_manual_refresh_endpoint_requires_admin_and_is_tenant_scoped(
    client,
    database_engine,
) -> None:
    with Session(database_engine) as db:
        owner = User(
            email="intel-owner@example.test",
            password_hash=hash_password("test-password"),
        )
        viewer = User(
            email="intel-viewer@example.test",
            password_hash=hash_password("test-password"),
        )
        tenant = Tenant(name="Refresh tenant")
        other_tenant = Tenant(name="Other tenant")
        db.add_all([owner, viewer, tenant, other_tenant])
        db.flush()
        db.add_all(
            [
                Membership(tenant_id=tenant.id, user_id=owner.id, role=Role.OWNER),
                Membership(tenant_id=tenant.id, user_id=viewer.id, role=Role.VIEWER),
            ]
        )
        tenant_id = tenant.id
        other_tenant_id = other_tenant.id
        owner_token, _ = issue_access_token(owner.id)
        viewer_token, _ = issue_access_token(viewer.id)
        db.commit()

    base = f"/api/v1/tenants/{tenant_id}/security-intelligence/refresh"
    response = client.post(
        base,
        headers={"Authorization": f"Bearer {owner_token}"},
        json={"providers": ["OSV", "CISA_KEV"]},
    )
    assert response.status_code == 202
    assert {item["provider"] for item in response.json()["requests"]} == {"OSV", "CISA_KEV"}
    assert client.get(
        base,
        headers={"Authorization": f"Bearer {owner_token}"},
    ).status_code == 200
    assert client.post(
        base,
        headers={"Authorization": f"Bearer {viewer_token}"},
        json={"providers": ["OSV"]},
    ).status_code == 403
    assert client.post(
        f"/api/v1/tenants/{other_tenant_id}/security-intelligence/refresh",
        headers={"Authorization": f"Bearer {owner_token}"},
        json={"providers": ["OSV"]},
    ).status_code == 404


def test_manual_refresh_request_deduplicates_for_same_tenant(
    database_engine,
) -> None:
    factory = sessionmaker(bind=database_engine, autoflush=False, expire_on_commit=False)
    with factory() as db:
        user = User(email="refresh-dedupe@example.test", password_hash=hash_password("pw"))
        tenant = Tenant(name="Dedupe")
        db.add_all([user, tenant])
        db.flush()
        first = create_manual_refresh_requests(
            db,
            providers=["OSV"],
            tenant_id=tenant.id,
            user_id=user.id,
        )
        first_id = first[0].id
        db.commit()
        second = create_manual_refresh_requests(
            db,
            providers=["OSV"],
            tenant_id=tenant.id,
            user_id=user.id,
        )
        assert second[0].id == first_id


def test_osv_query_failure_is_persisted_as_unavailable_not_no_match(
    database_engine,
) -> None:
    factory = sessionmaker(bind=database_engine, autoflush=False, expire_on_commit=False)
    _, scan_id, finding_id = _create_completed_scan(factory)
    enrich_completed_vulnerability_scan(
        scan_id,
        session_factory=factory,
        osv_client=FakeOSVClient(fail_queries=True),  # type: ignore[arg-type]
    )
    with Session(database_engine) as db:
        result = db.scalar(
            select(VulnerabilityFindingIntelligence).where(
                VulnerabilityFindingIntelligence.finding_id == finding_id,
                VulnerabilityFindingIntelligence.provider == IntelligenceProvider.OSV,
            )
        )
        assert result is not None
        assert result.status == IntelligenceFindingStatus.UNAVAILABLE


def test_new_osv_vulnerability_updates_stored_sbom_without_rescanning(
    database_engine,
) -> None:
    factory = sessionmaker(bind=database_engine, autoflush=False, expire_on_commit=False)
    tenant_id, scan_id, old_finding_id = _create_completed_scan(factory)
    advisory = {
        "id": "OSV-2026-54321",
        "aliases": ["CVE-2026-12345"],
        "summary": "A newly published synthetic vulnerability.",
        "published": NOW.isoformat(),
        "modified": NOW.isoformat(),
        "affected": [
            {
                "package": {"ecosystem": "PyPI", "name": "requests"},
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [
                            {"introduced": "0"},
                            {"fixed": "2.32.0"},
                        ],
                    }
                ],
                "database_specific": {"severity": "HIGH"},
            }
        ],
        "references": [
            {"type": "WEB", "url": "https://osv.dev/vulnerability/OSV-2026-54321"}
        ],
    }
    osv = FakeOSVClient(
        references=[
            OSVVulnerabilityReference("OSV-2026-54321", NOW.isoformat())
        ],
        documents={"OSV-2026-54321": advisory},
    )
    synchronize_cisa_kev_catalog(
        session_factory=factory,
        client=FakeKEVClient(
            _kev_payload([_kev_entry("CVE-2026-12345")])
        ),
        now=NOW,
    )
    with factory() as db:
        db.delete(db.get(ScanVulnerabilityFinding, old_finding_id))
        scan = db.get(VulnerabilityScan, scan_id)
        assert scan is not None
        job = db.get(ScanJob, scan.scan_job_id)
        assert job is not None
        policy = SecurityPolicy(
            tenant_id=tenant_id,
            name="block-vulnerability-findings",
            latest_version=1,
        )
        db.add(policy)
        db.flush()
        policy_version = SecurityPolicyVersion(
            policy_id=policy.id,
            version=1,
            definition={
                "name": "block-vulnerability-findings",
                "rules": [
                    {
                        "id": "block-vulnerability",
                        "condition": {
                            "field": "finding_type",
                            "operator": "equals",
                            "value": "vulnerability",
                        },
                        "action": "BLOCK",
                    }
                ],
            },
        )
        db.add(policy_version)
        db.flush()
        db.add(
            SecurityPolicyDecision(
                tenant_id=tenant_id,
                repository_id=job.repository_id,
                scan_id=job.id,
                commit_sha=job.commit_sha,
                policy_id=policy.id,
                policy_version_id=policy_version.id,
                policy_version=1,
                decision="PASS",
                triggered_rules=[],
                rejected_evidence=[],
                relevant_findings=[],
                evaluated_at=NOW,
                evaluation_source="CI",
            )
        )
        db.commit()
        policy_id = policy.id

    failed = refresh_stored_sbom_queries(
        session_factory=factory,
        client=osv,  # type: ignore[arg-type]
        now=NOW,
    )
    assert failed == set()
    discovered, reevaluated = monitor_stored_sboms(
        session_factory=factory,
        now=NOW,
    )
    assert discovered == 1
    assert reevaluated == 1
    assert len(osv.queries) == 1
    assert osv.queries[0].package_name == "requests"
    assert osv.queries[0].version == "2.31.0"

    with factory() as db:
        findings = list(
            db.scalars(
                select(ScanVulnerabilityFinding).where(
                    ScanVulnerabilityFinding.vulnerability_scan_id == scan_id
                )
            )
        )
        assert len(findings) == 1
        assert findings[0].vulnerability_id == "CVE-2026-12345"
        assert findings[0].installed_version == "2.31.0"
        assert findings[0].status == VulnerabilityFindingStatus.NEW
        risk = db.scalar(
            select(VulnerabilityRiskAssessment).where(
                VulnerabilityRiskAssessment.finding_id == findings[0].id
            )
        )
        assert risk is not None
        assert risk.score > 0
        kev = db.scalar(
            select(VulnerabilityFindingIntelligence).where(
                VulnerabilityFindingIntelligence.finding_id == findings[0].id,
                VulnerabilityFindingIntelligence.provider == IntelligenceProvider.CISA_KEV,
            )
        )
        assert kev is not None
        assert kev.status == IntelligenceFindingStatus.MATCHED
        assert db.get(VulnerabilityScan, scan_id).state == VulnerabilityScanState.COMPLETED
        assert db.scalar(select(func.count()).select_from(ScanJob)) == 1
        assert db.scalar(select(func.count()).select_from(ScanSBOM)) == 1

        decisions = list(
            db.scalars(
                select(SecurityPolicyDecision)
                .where(SecurityPolicyDecision.policy_id == policy_id)
                .order_by(SecurityPolicyDecision.evaluated_at)
            )
        )
        assert [decision.decision for decision in decisions] == ["PASS", "BLOCK"]
        assert decisions[0].evaluation_source == "CI"
        assert decisions[1].evaluation_source == "INTELLIGENCE_UPDATE"
        assert db.scalar(
            select(func.count()).select_from(SecurityEvent).where(
                SecurityEvent.event_type == "VULNERABILITY_DISCOVERED",
                SecurityEvent.notification_state == "PENDING",
            )
        ) == 1
        assert db.scalar(
            select(func.count()).select_from(SecurityEvent).where(
                SecurityEvent.event_type == "POLICY_REEVALUATED",
            )
        ) == 1

    assert monitor_stored_sboms(session_factory=factory, now=NOW) == (0, 0)
    with factory() as db:
        assert db.scalar(
            select(func.count()).select_from(ScanVulnerabilityFinding).where(
                ScanVulnerabilityFinding.vulnerability_scan_id == scan_id
            )
        ) == 1
        assert db.scalar(
            select(func.count()).select_from(SecurityPolicyDecision).where(
                SecurityPolicyDecision.policy_id == policy_id
            )
        ) == 2


def test_updated_osv_advisory_appends_event_and_policy_decision(
    database_engine,
) -> None:
    factory = sessionmaker(bind=database_engine, autoflush=False, expire_on_commit=False)
    tenant_id, scan_id, _ = _create_completed_scan(factory)
    advisory = _osv_document()
    enrich_completed_vulnerability_scan(
        scan_id,
        session_factory=factory,
        osv_client=FakeOSVClient(
            references=[
                OSVVulnerabilityReference("OSV-2024-123", NOW.isoformat())
            ],
            documents={"OSV-2024-123": advisory},
        ),  # type: ignore[arg-type]
    )
    with factory() as db:
        scan = db.get(VulnerabilityScan, scan_id)
        assert scan is not None
        job = db.get(ScanJob, scan.scan_job_id)
        assert job is not None
        osv_vulnerability = db.get(OSVVulnerability, "OSV-2024-123")
        assert osv_vulnerability is not None
        original_modified_at = osv_vulnerability.modified_at
        osv_vulnerability.modified_at = NOW + timedelta(hours=1)
        policy = SecurityPolicy(
            tenant_id=tenant_id,
            name="block-vulnerability-findings",
            latest_version=1,
        )
        db.add(policy)
        db.flush()
        policy_version = SecurityPolicyVersion(
            policy_id=policy.id,
            version=1,
            definition={
                "name": "block-vulnerability-findings",
                "rules": [
                    {
                        "id": "block-vulnerability",
                        "condition": {
                            "field": "finding_type",
                            "operator": "equals",
                            "value": "vulnerability",
                        },
                        "action": "BLOCK",
                    }
                ],
            },
        )
        db.add(policy_version)
        db.flush()
        db.add(
            SecurityPolicyDecision(
                tenant_id=tenant_id,
                repository_id=job.repository_id,
                scan_id=job.id,
                commit_sha=job.commit_sha,
                policy_id=policy.id,
                policy_version_id=policy_version.id,
                policy_version=1,
                decision="PASS",
                triggered_rules=[],
                rejected_evidence=[],
                relevant_findings=[],
                evaluated_at=NOW,
                evaluation_source="CI",
            )
        )
        db.commit()
        policy_id = policy.id

    assert original_modified_at is not None
    discovered, reevaluated = monitor_stored_sboms(
        session_factory=factory,
        now=NOW,
    )

    assert (discovered, reevaluated) == (0, 1)
    with factory() as db:
        decisions = list(
            db.scalars(
                select(SecurityPolicyDecision)
                .where(SecurityPolicyDecision.policy_id == policy_id)
                .order_by(SecurityPolicyDecision.evaluated_at)
            )
        )
        assert [decision.decision for decision in decisions] == ["PASS", "BLOCK"]
        assert decisions[0].evaluation_source == "CI"
        assert decisions[1].evaluation_source == "INTELLIGENCE_UPDATE"
        event = db.scalar(
            select(SecurityEvent).where(
                SecurityEvent.event_type == "VULNERABILITY_INTELLIGENCE_UPDATED",
            )
        )
        assert event is not None
        assert event.payload["previous"]["intelligence"]["OSV"]["source_updated_at"]
        assert event.payload["current"]["intelligence"]["OSV"]["source_updated_at"]


def test_incomplete_osv_query_does_not_create_a_finding(
    database_engine,
) -> None:
    factory = sessionmaker(bind=database_engine, autoflush=False, expire_on_commit=False)
    _, scan_id, finding_id = _create_completed_scan(factory)
    with factory() as db:
        db.delete(db.get(ScanVulnerabilityFinding, finding_id))
        db.commit()

    failed = refresh_stored_sbom_queries(
        session_factory=factory,
        client=FakeOSVClient(fail_queries=True),  # type: ignore[arg-type]
        now=NOW,
    )
    assert failed
    assert monitor_stored_sboms(session_factory=factory, now=NOW) == (0, 0)
    with factory() as db:
        assert db.scalar(
            select(func.count()).select_from(ScanVulnerabilityFinding).where(
                ScanVulnerabilityFinding.vulnerability_scan_id == scan_id
            )
        ) == 0


def test_scan_analysis_refresh_row_uses_scan_as_idempotency_key(
    database_engine,
) -> None:
    # The migration/model uniqueness constraint protects retries from making duplicate work.
    factory = sessionmaker(bind=database_engine, autoflush=False, expire_on_commit=False)
    with factory() as db:
        tenant = Tenant(name="Outbox tenant")
        user = User(email="outbox@example.test", password_hash=hash_password("pw"))
        db.add_all([tenant, user])
        db.flush()
        repository = Repository(
            tenant_id=tenant.id,
            provider=RepositoryProvider.GITHUB,
            external_repository_id="outbox-repository",
            full_name="acme/outbox",
            clone_url="https://github.com/acme/outbox.git",
            default_branch="main",
            visibility=RepositoryVisibility.PRIVATE,
        )
        db.add(repository)
        db.flush()
        job = ScanJob(
            tenant_id=tenant.id,
            repository_id=repository.id,
            commit_sha="c" * 40,
            branch="main",
            source_event="push",
        )
        db.add(job)
        db.flush()
        sbom = ScanSBOM(
            tenant_id=tenant.id,
            repository_id=repository.id,
            scan_job_id=job.id,
            commit_sha=job.commit_sha,
            generated_at=NOW,
            format="CycloneDX",
            sha256="d" * 64,
            artifact_key="test-key",
            artifact_size_bytes=1,
            component_count=0,
            dependency_count=0,
            tool_name="syft",
            tool_version="1.57.2",
        )
        db.add(sbom)
        db.flush()
        scan = VulnerabilityScan(
            tenant_id=tenant.id,
            repository_id=repository.id,
            scan_job_id=job.id,
            sbom_id=sbom.id,
            state=VulnerabilityScanState.COMPLETED,
            started_at=NOW,
        )
        db.add(scan)
        db.flush()
        refresh = IntelligenceRefreshRequest(
            provider=IntelligenceProvider.OSV,
            request_source="SCAN",
            scan_id=scan.id,
            state=IntelligenceRefreshState.QUEUED,
            attempt_count=0,
            max_attempts=3,
            available_at=NOW,
            publish_attempts=0,
        )
        db.add(refresh)
        db.commit()
        scan_id = scan.id
        db.add(
            IntelligenceRefreshRequest(
                provider=IntelligenceProvider.OSV,
                request_source="SCAN",
                scan_id=scan_id,
                state=IntelligenceRefreshState.QUEUED,
                attempt_count=0,
                max_attempts=3,
                available_at=NOW,
                publish_attempts=0,
            )
        )
        with pytest.raises(IntegrityError):
            db.flush()
