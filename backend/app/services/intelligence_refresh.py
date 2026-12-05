import re
from datetime import datetime, timedelta, timezone
from typing import Callable
from uuid import UUID

from sqlalchemy import or_, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import get_settings
from app.core.logging import get_logger
from app.db.models import (
    IntelligenceProvider,
    IntelligenceRefreshRequest,
    IntelligenceRefreshState,
    IntelligenceSyncState,
)
from app.integrations.intelligence.http import IntelligenceUnavailable
from app.services.security_intelligence import (
    _sync_state,
    enrich_completed_vulnerability_scan,
    refresh_cached_osv_queries,
    synchronize_cisa_kev_catalog,
)
from app.services.vulnerability_monitoring import (
    monitor_stored_sboms,
    refresh_stored_sbom_queries,
)

logger = get_logger(__name__)
_ERROR_CODE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,99}$")
_ACTIVE_STATES = (
    IntelligenceRefreshState.QUEUED,
    IntelligenceRefreshState.RUNNING,
    IntelligenceRefreshState.RETRYING,
)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _retry_delay(attempt: int) -> int:
    settings = get_settings()
    return min(
        settings.intelligence_retry_base_seconds * (2 ** max(0, attempt - 1)),
        settings.intelligence_retry_max_seconds,
    )


def _new_request(
    *,
    provider: str,
    source: str,
    tenant_id: UUID | None = None,
    user_id: UUID | None = None,
    scan_id: UUID | None = None,
) -> IntelligenceRefreshRequest:
    settings = get_settings()
    return IntelligenceRefreshRequest(
        provider=provider,
        request_source=source,
        requested_by_tenant_id=tenant_id,
        requested_by_user_id=user_id,
        scan_id=scan_id,
        state=IntelligenceRefreshState.QUEUED,
        attempt_count=0,
        max_attempts=settings.intelligence_refresh_max_attempts,
        available_at=_utc_now(),
        publish_attempts=0,
    )


def create_manual_refresh_requests(
    db: Session,
    *,
    providers: list[str],
    tenant_id: UUID,
    user_id: UUID,
) -> list[IntelligenceRefreshRequest]:
    requests: list[IntelligenceRefreshRequest] = []
    for provider in providers:
        existing = db.scalar(
            select(IntelligenceRefreshRequest)
            .where(
                IntelligenceRefreshRequest.provider == provider,
                IntelligenceRefreshRequest.scan_id.is_(None),
                IntelligenceRefreshRequest.requested_by_tenant_id == tenant_id,
                IntelligenceRefreshRequest.request_source == "MANUAL",
                IntelligenceRefreshRequest.state.in_(_ACTIVE_STATES),
            )
            .order_by(IntelligenceRefreshRequest.created_at.desc())
            .with_for_update()
        )
        if existing is not None:
            requests.append(existing)
            continue
        request = _new_request(
            provider=provider,
            source="MANUAL",
            tenant_id=tenant_id,
            user_id=user_id,
        )
        db.add(request)
        db.flush()
        requests.append(request)
    return requests


def enqueue_due_scheduled_refreshes(
    session_factory: sessionmaker[Session],
    *,
    now: datetime | None = None,
) -> int:
    scheduled_at = now or _utc_now()
    created = 0
    with session_factory() as db:
        for provider in (IntelligenceProvider.OSV, IntelligenceProvider.CISA_KEV):
            sync_state = _sync_state(db, provider)
            next_sync = sync_state.next_sync_at
            if next_sync is not None:
                if next_sync.tzinfo is None:
                    next_sync = next_sync.replace(tzinfo=timezone.utc)
                if next_sync > scheduled_at:
                    continue
            existing = db.scalar(
                select(IntelligenceRefreshRequest.id)
                .where(
                    IntelligenceRefreshRequest.provider == provider,
                    IntelligenceRefreshRequest.scan_id.is_(None),
                    IntelligenceRefreshRequest.state.in_(_ACTIVE_STATES),
                )
                .limit(1)
            )
            if existing is not None:
                continue
            db.add(_new_request(provider=provider, source="SCHEDULED"))
            created += 1
        db.commit()
    return created


def dispatch_due_intelligence_refreshes(
    session_factory: sessionmaker[Session],
    *,
    enqueue: Callable[[UUID], None],
    limit: int | None = None,
    now: datetime | None = None,
) -> int:
    settings = get_settings()
    dispatch_time = now or _utc_now()
    batch_size = limit or settings.scan_outbox_batch_size
    stale_publish_time = dispatch_time - timedelta(
        seconds=settings.intelligence_refresh_lease_seconds
    )
    dispatched = 0
    with session_factory() as db:
        requests = list(
            db.scalars(
                select(IntelligenceRefreshRequest)
                .where(
                    IntelligenceRefreshRequest.state.in_(
                        (IntelligenceRefreshState.QUEUED, IntelligenceRefreshState.RETRYING)
                    ),
                    IntelligenceRefreshRequest.available_at <= dispatch_time,
                    or_(
                        IntelligenceRefreshRequest.published_at.is_(None),
                        IntelligenceRefreshRequest.published_at <= stale_publish_time,
                    ),
                )
                .order_by(
                    IntelligenceRefreshRequest.available_at,
                    IntelligenceRefreshRequest.created_at,
                    IntelligenceRefreshRequest.id,
                )
                .limit(batch_size)
                .with_for_update(skip_locked=True)
            )
        )
        for request in requests:
            try:
                enqueue(request.id)
            except Exception:
                request.publish_attempts += 1
                request.last_error_code = "intelligence_queue_dispatch_failed"
                request.published_at = None
                request.available_at = dispatch_time + timedelta(
                    seconds=_retry_delay(request.publish_attempts)
                )
                logger.warning(
                    "intelligence_refresh_dispatch_failed",
                    request_id=str(request.id),
                    provider=request.provider,
                    attempt=request.publish_attempts,
                )
            else:
                request.publish_attempts += 1
                request.last_error_code = None
                request.published_at = dispatch_time
                dispatched += 1
        db.commit()
    return dispatched


def recover_abandoned_intelligence_refreshes(
    session_factory: sessionmaker[Session],
    *,
    now: datetime | None = None,
) -> int:
    recovery_time = now or _utc_now()
    settings = get_settings()
    lease_cutoff = recovery_time - timedelta(
        seconds=settings.intelligence_refresh_lease_seconds
    )
    recovered = 0
    with session_factory() as db:
        expired = list(
            db.scalars(
                select(IntelligenceRefreshRequest)
                .where(
                    IntelligenceRefreshRequest.state == IntelligenceRefreshState.RUNNING,
                    IntelligenceRefreshRequest.lease_expires_at <= recovery_time,
                )
                .with_for_update(skip_locked=True)
            )
        )
        for request in expired:
            request.lease_expires_at = None
            request.published_at = None
            request.last_error_code = "worker_lost"
            if request.attempt_count >= request.max_attempts:
                request.state = IntelligenceRefreshState.FAILED
                request.completed_at = recovery_time
            else:
                request.state = IntelligenceRefreshState.RETRYING
                request.available_at = recovery_time + timedelta(
                    seconds=_retry_delay(request.attempt_count)
                )
            recovered += 1

        # A published message may have been lost before a worker claimed it.
        unclaimed = list(
            db.scalars(
                select(IntelligenceRefreshRequest)
                .where(
                    IntelligenceRefreshRequest.state.in_(
                        (IntelligenceRefreshState.QUEUED, IntelligenceRefreshState.RETRYING)
                    ),
                    IntelligenceRefreshRequest.published_at <= lease_cutoff,
                )
                .with_for_update(skip_locked=True)
            )
        )
        for request in unclaimed:
            request.published_at = None
            recovered += 1
        db.commit()
    return recovered


def process_intelligence_refresh(
    request_id: UUID,
    *,
    session_factory: sessionmaker[Session],
) -> None:
    now = _utc_now()
    settings = get_settings()
    with session_factory() as db:
        request = db.scalar(
            select(IntelligenceRefreshRequest)
            .where(IntelligenceRefreshRequest.id == request_id)
            .with_for_update()
        )
        if request is None or request.state not in (
            IntelligenceRefreshState.QUEUED,
            IntelligenceRefreshState.RETRYING,
        ):
            return
        available_at = request.available_at
        if available_at.tzinfo is None:
            available_at = available_at.replace(tzinfo=timezone.utc)
        if available_at > now:
            return
        request.state = IntelligenceRefreshState.RUNNING
        request.attempt_count += 1
        request.published_at = None
        request.lease_expires_at = now + timedelta(
            seconds=settings.intelligence_refresh_lease_seconds
        )
        attempt = request.attempt_count
        provider = request.provider
        source = request.request_source
        scan_id = request.scan_id
        db.commit()

    try:
        if source == "SCAN":
            if scan_id is None:
                raise ValueError("Scan enrichment request has no scan ID")
            enrich_completed_vulnerability_scan(
                scan_id,
                session_factory=session_factory,
            )
        elif provider == IntelligenceProvider.OSV:
            failures = refresh_cached_osv_queries(session_factory=session_factory)
            failures.update(
                refresh_stored_sbom_queries(session_factory=session_factory)
            )
            monitor_stored_sboms(session_factory=session_factory)
            if failures:
                raise IntelligenceUnavailable
        elif provider == IntelligenceProvider.CISA_KEV:
            synchronize_cisa_kev_catalog(session_factory=session_factory)
            monitor_stored_sboms(
                session_factory=session_factory,
                discover_osv_findings=False,
            )
        else:
            raise ValueError("Invalid intelligence refresh request")
    except Exception as error:
        error_code = getattr(error, "error_code", "intelligence_refresh_failed")
        if not isinstance(error_code, str) or not _ERROR_CODE.fullmatch(error_code):
            error_code = "intelligence_refresh_failed"
        if source != "SCAN":
            try:
                monitor_stored_sboms(
                    session_factory=session_factory,
                    discover_osv_findings=False,
                )
            except SQLAlchemyError:
                logger.error(
                    "intelligence_refresh_stale_enrichment_update_failed",
                    request_id=str(request_id),
                    provider=provider,
                )
        with session_factory() as db:
            request = db.scalar(
                select(IntelligenceRefreshRequest)
                .where(IntelligenceRefreshRequest.id == request_id)
                .with_for_update()
            )
            if request is None or request.state != IntelligenceRefreshState.RUNNING:
                return
            request.lease_expires_at = None
            request.last_error_code = error_code
            if attempt >= request.max_attempts:
                request.state = IntelligenceRefreshState.FAILED
                request.completed_at = _utc_now()
                if source != "SCAN":
                    sync_state = db.get(IntelligenceSyncState, provider)
                    if sync_state is not None:
                        interval_seconds = (
                            settings.intelligence_osv_sync_interval_seconds
                            if provider == IntelligenceProvider.OSV
                            else settings.intelligence_kev_sync_interval_seconds
                        )
                        sync_state.next_sync_at = _utc_now() + timedelta(
                            seconds=interval_seconds
                        )
            else:
                request.state = IntelligenceRefreshState.RETRYING
                request.available_at = _utc_now() + timedelta(
                    seconds=_retry_delay(attempt)
                )
            db.commit()
        logger.warning(
            "intelligence_refresh_failed",
            request_id=str(request_id),
            provider=provider,
            attempt=attempt,
            error_code=error_code,
            error_type=type(error).__name__,
        )
        return

    with session_factory() as db:
        request = db.scalar(
            select(IntelligenceRefreshRequest)
            .where(IntelligenceRefreshRequest.id == request_id)
            .with_for_update()
        )
        if request is None or request.state != IntelligenceRefreshState.RUNNING:
            return
        request.state = IntelligenceRefreshState.COMPLETED
        request.lease_expires_at = None
        request.last_error_code = None
        request.completed_at = _utc_now()
        db.commit()
