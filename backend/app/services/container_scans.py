import hashlib
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Callable
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import get_settings
from app.core.logging import get_logger
from app.db.models import (
    ContainerFinding,
    ContainerImage,
    ContainerImageStatus,
    ContainerRemediationStatus,
    ContainerScan,
    ContainerScanOutbox,
    ContainerScanState,
    Repository,
    RepositoryStatus,
)
from app.integrations.container_image_ref import (
    InvalidImageReference,
    parse_image_reference,
)
from app.integrations.container_registry import decrypt_registry_credentials
from app.scanners.adapters.trivy import TrivyAdapter
from app.services.scan_jobs import retry_delay, utc_now
from app.services.scan_workspaces import cleanup_scan_workspace, create_scan_workspace
from app.services.trivy_normalization import (
    NormalizedContainerFinding,
    normalize_trivy_output,
)

logger = get_logger(__name__)
_ERROR_CODE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,99}$")


class ContainerScanError(Exception):
    error_code = "container_scan_failed"


class ContainerScanPersistenceError(ContainerScanError):
    error_code = "container_scan_persistence_failed"


@dataclass(frozen=True)
class ContainerScanClaim:
    scan_id: UUID
    tenant_id: UUID
    repository_id: UUID
    image_id: UUID
    image_reference: str
    requested_digest: str | None
    encrypted_credentials: str | None
    attempt_count: int


def create_container_scan(
    db: Session,
    *,
    image: ContainerImage,
) -> ContainerScan:
    if image.status != ContainerImageStatus.ACTIVE:
        raise ContainerScanError("Container image is not active")
    settings = get_settings()
    scan = ContainerScan(
        tenant_id=image.tenant_id,
        repository_id=image.repository_id,
        image_id=image.id,
        requested_digest=image.digest,
        state=ContainerScanState.QUEUED,
        attempt_count=0,
        max_attempts=settings.container_scan_max_attempts,
    )
    db.add(scan)
    db.flush()
    db.add(ContainerScanOutbox(scan_id=scan.id, available_at=utc_now()))
    return scan


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def dispatch_due_container_outbox(
    session_factory: sessionmaker[Session],
    *,
    enqueue: Callable[[UUID], None],
    limit: int | None = None,
    now: datetime | None = None,
) -> int:
    settings = get_settings()
    dispatch_time = now or utc_now()
    batch_size = limit or settings.scan_outbox_batch_size
    dispatched = 0
    with session_factory() as db:
        messages = list(
            db.scalars(
                select(ContainerScanOutbox)
                .where(
                    ContainerScanOutbox.published_at.is_(None),
                    ContainerScanOutbox.available_at <= dispatch_time,
                )
                .order_by(ContainerScanOutbox.created_at, ContainerScanOutbox.id)
                .limit(batch_size)
                .with_for_update(skip_locked=True)
            )
        )
        for message in messages:
            try:
                enqueue(message.scan_id)
            except Exception:
                attempts = message.publish_attempts + 1
                message.publish_attempts = attempts
                message.last_error_code = "queue_dispatch_failed"
                message.available_at = dispatch_time + timedelta(
                    seconds=retry_delay(attempts)
                )
                logger.warning(
                    "container_scan_outbox_dispatch_failed",
                    outbox_id=str(message.id),
                    scan_id=str(message.scan_id),
                    attempt=attempts,
                )
            else:
                message.publish_attempts += 1
                message.last_error_code = None
                message.published_at = dispatch_time
                dispatched += 1
        db.commit()
    return dispatched


def _schedule_retry(
    db: Session,
    *,
    scan: ContainerScan,
    error_code: str,
    now: datetime,
) -> None:
    scan.lease_expires_at = None
    scan.last_error_code = error_code
    if scan.attempt_count >= scan.max_attempts:
        scan.state = ContainerScanState.FAILED
        scan.completed_at = now
        scan.next_attempt_at = None
        return
    delay = retry_delay(scan.attempt_count)
    next_attempt = now + timedelta(seconds=delay)
    scan.state = ContainerScanState.RETRYING
    scan.next_attempt_at = next_attempt
    db.add(ContainerScanOutbox(scan_id=scan.id, available_at=next_attempt))


def recover_abandoned_container_scans(
    session_factory: sessionmaker[Session],
    *,
    now: datetime | None = None,
) -> int:
    recovery_time = now or utc_now()
    recovered = 0
    with session_factory() as db:
        scans = list(
            db.scalars(
                select(ContainerScan)
                .where(
                    ContainerScan.state == ContainerScanState.RUNNING,
                    ContainerScan.lease_expires_at <= recovery_time,
                )
                .order_by(ContainerScan.lease_expires_at, ContainerScan.id)
                .with_for_update(skip_locked=True)
            )
        )
        for scan in scans:
            workspace_removed = cleanup_scan_workspace(scan.id, scan.attempt_count)
            if not workspace_removed:
                scan.state = ContainerScanState.FAILED
                scan.last_error_code = "workspace_cleanup_failed"
                scan.completed_at = recovery_time
                scan.lease_expires_at = None
            else:
                _schedule_retry(
                    db,
                    scan=scan,
                    error_code="worker_lost",
                    now=recovery_time,
                )
            recovered += 1
            logger.warning(
                "abandoned_container_scan_recovered",
                scan_id=str(scan.id),
                attempt=scan.attempt_count,
                state=scan.state.value,
            )
        db.commit()
    return recovered


def _claim_scan(
    scan_id: UUID,
    *,
    session_factory: sessionmaker[Session],
) -> ContainerScanClaim | None:
    settings = get_settings()
    now = utc_now()
    with session_factory() as db:
        record = db.execute(
            select(ContainerScan, ContainerImage, Repository)
            .join(ContainerImage, ContainerImage.id == ContainerScan.image_id)
            .join(Repository, Repository.id == ContainerImage.repository_id)
            .where(ContainerScan.id == scan_id)
            .with_for_update()
        ).first()
        if record is None:
            return None
        scan, image, repository = record
        if scan.state not in (ContainerScanState.QUEUED, ContainerScanState.RETRYING):
            return None
        if (
            scan.next_attempt_at is not None
            and _as_utc(scan.next_attempt_at) > now
        ):
            return None
        if (
            scan.tenant_id != image.tenant_id
            or scan.tenant_id != repository.tenant_id
            or scan.repository_id != image.repository_id
            or scan.repository_id != repository.id
            or image.status != ContainerImageStatus.ACTIVE
            or repository.status != RepositoryStatus.ACTIVE
        ):
            scan.state = ContainerScanState.FAILED
            scan.last_error_code = "container_scan_scope_invalid"
            scan.completed_at = now
            db.commit()
            return None
        try:
            parsed = parse_image_reference(image.reference, image.digest)
        except (InvalidImageReference, ValueError):
            scan.state = ContainerScanState.FAILED
            scan.last_error_code = "container_image_reference_invalid"
            scan.completed_at = now
            db.commit()
            return None
        scan.attempt_count += 1
        scan.state = ContainerScanState.RUNNING
        scan.started_at = scan.started_at or now
        scan.next_attempt_at = None
        scan.lease_expires_at = now + timedelta(
            seconds=(
                settings.scan_trivy_timeout_seconds
                + settings.scan_job_recovery_grace_seconds
            )
        )
        db.commit()
        return ContainerScanClaim(
            scan_id=scan.id,
            tenant_id=scan.tenant_id,
            repository_id=scan.repository_id,
            image_id=image.id,
            image_reference=parsed.scan_reference,
            requested_digest=scan.requested_digest,
            encrypted_credentials=image.encrypted_credentials,
            attempt_count=scan.attempt_count,
        )


def _persist_scan_result(
    claim: ContainerScanClaim,
    *,
    findings: list[NormalizedContainerFinding],
    report_sha256: str,
    report_size_bytes: int,
    tool_version: str | None,
    scanned_digest: str | None,
    session_factory: sessionmaker[Session],
) -> None:
    now = utc_now()
    try:
        with session_factory() as db:
            scan = db.scalar(
                select(ContainerScan)
                .where(
                    ContainerScan.id == claim.scan_id,
                    ContainerScan.tenant_id == claim.tenant_id,
                    ContainerScan.repository_id == claim.repository_id,
                    ContainerScan.image_id == claim.image_id,
                    ContainerScan.state == ContainerScanState.RUNNING,
                    ContainerScan.attempt_count == claim.attempt_count,
                )
                .with_for_update()
            )
            image = db.scalar(
                select(ContainerImage)
                .where(
                    ContainerImage.id == claim.image_id,
                    ContainerImage.tenant_id == claim.tenant_id,
                    ContainerImage.repository_id == claim.repository_id,
                    ContainerImage.status == ContainerImageStatus.ACTIVE,
                )
                .with_for_update()
            )
            if scan is None or image is None:
                raise ContainerScanPersistenceError
            if (
                claim.requested_digest is not None
                and scanned_digest is not None
                and claim.requested_digest != scanned_digest
            ):
                raise ContainerScanError("Trivy scanned a different image digest")

            db.add_all(
                [
                    ContainerFinding(
                        tenant_id=claim.tenant_id,
                        container_scan_id=scan.id,
                        fingerprint=item.fingerprint,
                        finding_type=item.finding_type,
                        vulnerability_id=item.vulnerability_id,
                        source=item.source,
                        component_name=item.component_name,
                        component_purl=item.component_purl,
                        installed_version=item.installed_version,
                        fixed_version=item.fixed_version,
                        package_type=item.package_type,
                        package_class=item.package_class,
                        target=item.target,
                        severity=item.severity,
                        severity_raw=item.severity_raw,
                        cvss_score=item.cvss_score,
                        cvss_vector=item.cvss_vector,
                        cvss_metadata=item.cvss_metadata,
                        published_at=item.published_at,
                        modified_at=item.modified_at,
                        title=item.title,
                        description=item.description,
                        references=item.references,
                        misconfiguration_type=item.misconfiguration_type,
                        resolution=item.resolution,
                        remediation_status=ContainerRemediationStatus.OPEN,
                    )
                    for item in findings
                ]
            )
            if scanned_digest is not None and image.digest is None:
                image.digest = scanned_digest
            scan.scanned_digest = scanned_digest or claim.requested_digest
            scan.report_sha256 = report_sha256
            scan.report_size_bytes = report_size_bytes
            scan.tool_version = tool_version
            scan.state = ContainerScanState.COMPLETED
            scan.last_error_code = None
            scan.lease_expires_at = None
            scan.completed_at = now
            db.commit()
    except SQLAlchemyError as error:
        raise ContainerScanPersistenceError from error


def _record_scan_failure(
    scan_id: UUID,
    *,
    error_code: str,
    session_factory: sessionmaker[Session],
) -> None:
    now = utc_now()
    safe_error_code = error_code if _ERROR_CODE.fullmatch(error_code) else "container_scan_failed"
    with session_factory() as db:
        scan = db.scalar(
            select(ContainerScan)
            .where(
                ContainerScan.id == scan_id,
                ContainerScan.state == ContainerScanState.RUNNING,
            )
            .with_for_update()
        )
        if scan is None:
            return
        _schedule_retry(db, scan=scan, error_code=safe_error_code, now=now)
        db.commit()


def process_container_scan(
    scan_id: UUID,
    *,
    session_factory: sessionmaker[Session],
    adapter: TrivyAdapter | None = None,
) -> None:
    try:
        claim = _claim_scan(scan_id, session_factory=session_factory)
    except SQLAlchemyError:
        logger.error("container_scan_claim_failed", scan_id=str(scan_id))
        return
    if claim is None:
        return

    workspace = None
    error: Exception | None = None
    try:
        workspace = create_scan_workspace(claim.scan_id, claim.attempt_count)
        username: str | None = None
        password: str | None = None
        if claim.encrypted_credentials is not None:
            username, password = decrypt_registry_credentials(claim.encrypted_credentials)
        raw_output = (adapter or TrivyAdapter()).scan(
            image_reference=claim.image_reference,
            workspace=workspace,
            username=username,
            password=password,
        )
        if len(raw_output) > get_settings().scan_trivy_max_output_bytes:
            raise ContainerScanError("Trivy report exceeded the output limit")
        normalized = normalize_trivy_output(raw_output)
        scanned_digest = normalized.scanned_digest or claim.requested_digest
        if scanned_digest is None:
            raise ContainerScanError("Trivy did not report an immutable image digest")
        if not cleanup_scan_workspace(claim.scan_id, claim.attempt_count):
            raise ContainerScanError("Container scan workspace cleanup failed")
        workspace = None
        _persist_scan_result(
            claim,
            findings=normalized.findings,
            report_sha256=hashlib.sha256(raw_output).hexdigest(),
            report_size_bytes=len(raw_output),
            tool_version=normalized.tool_version,
            scanned_digest=scanned_digest,
            session_factory=session_factory,
        )
        return
    except Exception as caught_error:
        error = caught_error
    finally:
        if workspace is not None and not cleanup_scan_workspace(
            claim.scan_id,
            claim.attempt_count,
        ):
            error = ContainerScanError("Container scan workspace cleanup failed")

    if error is not None:
        error_code = getattr(error, "error_code", "container_scan_failed")
        if not isinstance(error_code, str):
            error_code = "container_scan_failed"
        try:
            _record_scan_failure(
                claim.scan_id,
                error_code=error_code,
                session_factory=session_factory,
            )
        except SQLAlchemyError:
            logger.error("container_scan_failure_state_update_failed", scan_id=str(scan_id))
        logger.warning(
            "container_scan_attempt_failed",
            scan_id=str(scan_id),
            attempt=claim.attempt_count,
            error_code=error_code,
        )
