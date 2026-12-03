import re
from datetime import datetime, timezone
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.dependencies import get_current_user, require_tenant_roles
from app.db.models import (
    Membership,
    Repository,
    Role,
    ScanJob,
    SecretFinding,
    SecretFindingOccurrence,
    SecretFindingStatus,
    User,
)
from app.db.session import get_db
from app.repositories.audit import record_audit_event
from app.schemas.secret import (
    SecretFindingListResponse,
    SecretFindingOccurrenceResponse,
    SecretFindingResponse,
    SecretSuppressionRequest,
)

router = APIRouter(prefix="/api/v1/tenants/{tenant_id}", tags=["secret-findings"])
SECRET_ACCESS_ROLES = (Role.OWNER, Role.ADMIN, Role.SECURITY_ANALYST)
_PEM_BLOCK = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.IGNORECASE | re.DOTALL,
)
_LABELED_CREDENTIAL = re.compile(
    r"(?i)\b(?:bearer|token|password|secret|api[_-]?key)\b"
    r"(\s*[:=]\s*)(['\"]?)[A-Za-z0-9_./+=-]{8,}"
)
_KNOWN_TOKEN = re.compile(
    r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|\bgh[pousr]_[A-Za-z0-9_]{20,}\b"
)


def _sanitize_justification(value: str) -> str:
    sanitized = _PEM_BLOCK.sub("[REDACTED CREDENTIAL]", value)
    sanitized = _LABELED_CREDENTIAL.sub(
        lambda match: match.group(0)[: match.start(2) - match.start(0)]
        + "[REDACTED CREDENTIAL]",
        sanitized,
    )
    return _KNOWN_TOKEN.sub("[REDACTED CREDENTIAL]", sanitized)


def _occurrence_response(
    occurrence: SecretFindingOccurrence,
) -> SecretFindingOccurrenceResponse:
    return SecretFindingOccurrenceResponse(
        scan_job_id=occurrence.scan_job_id,
        commit_sha=occurrence.commit_sha,
        file_path=occurrence.file_path,
        line_number=occurrence.line_number,
        redacted_evidence=occurrence.redacted_evidence,
        detected_at=occurrence.detected_at,
    )


def _finding_responses(
    db: Session,
    findings: list[SecretFinding],
    *,
    scan_job_id: UUID | None = None,
) -> list[SecretFindingResponse]:
    occurrences_by_finding: dict[UUID, list[SecretFindingOccurrence]] = {}
    if findings:
        query = select(SecretFindingOccurrence).where(
            SecretFindingOccurrence.finding_id.in_([finding.id for finding in findings])
        )
        if scan_job_id is not None:
            query = query.where(SecretFindingOccurrence.scan_job_id == scan_job_id)
        for occurrence in db.scalars(
            query.order_by(
                SecretFindingOccurrence.detected_at,
                SecretFindingOccurrence.commit_sha,
                SecretFindingOccurrence.id,
            )
        ):
            occurrences_by_finding.setdefault(occurrence.finding_id, []).append(occurrence)
    return [
        SecretFindingResponse(
            id=finding.id,
            repository_id=finding.repository_id,
            scan_profile=finding.scan_profile,
            branch=finding.branch,
            finding_type=finding.finding_type,
            file_path=finding.file_path,
            line_number=finding.line_number,
            rule_id=finding.rule_id,
            redacted_evidence=finding.redacted_evidence,
            fingerprint=finding.fingerprint,
            status=finding.status,
            first_seen_at=finding.first_seen_at,
            last_seen_at=finding.last_seen_at,
            suppressed=finding.suppressed_at is not None,
            suppressed_at=finding.suppressed_at,
            suppression_justification=finding.suppression_justification,
            occurrences=[
                _occurrence_response(item)
                for item in occurrences_by_finding.get(finding.id, [])
            ],
        )
        for finding in findings
    ]


@router.get(
    "/scan-jobs/{scan_job_id}/secret-findings",
    response_model=SecretFindingListResponse,
)
def list_scan_secret_findings(
    tenant_id: UUID,
    scan_job_id: UUID,
    _: Annotated[
        Membership,
        Depends(require_tenant_roles(*SECRET_ACCESS_ROLES)),
    ],
    db: Annotated[Session, Depends(get_db)],
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> SecretFindingListResponse:
    job = db.scalar(
        select(ScanJob.id).where(
            ScanJob.id == scan_job_id,
            ScanJob.tenant_id == tenant_id,
        )
    )
    if job is None:
        raise HTTPException(status_code=404, detail="Scan job not found")
    base = (
        select(SecretFinding)
        .join(
            SecretFindingOccurrence,
            SecretFindingOccurrence.finding_id == SecretFinding.id,
        )
        .join(ScanJob, ScanJob.id == SecretFindingOccurrence.scan_job_id)
        .where(
            SecretFinding.tenant_id == tenant_id,
            SecretFindingOccurrence.scan_job_id == scan_job_id,
            ScanJob.tenant_id == tenant_id,
        )
    )
    total = db.scalar(
        select(func.count(func.distinct(SecretFinding.id)))
        .select_from(SecretFinding)
        .join(
            SecretFindingOccurrence,
            SecretFindingOccurrence.finding_id == SecretFinding.id,
        )
        .join(ScanJob, ScanJob.id == SecretFindingOccurrence.scan_job_id)
        .where(
            SecretFinding.tenant_id == tenant_id,
            SecretFindingOccurrence.scan_job_id == scan_job_id,
            ScanJob.tenant_id == tenant_id,
        )
    ) or 0
    findings = list(
        db.scalars(
            base.distinct()
            .order_by(SecretFinding.file_path, SecretFinding.line_number, SecretFinding.id)
            .offset(offset)
            .limit(limit)
        )
    )
    return SecretFindingListResponse(
        total=total,
        limit=limit,
        offset=offset,
        findings=_finding_responses(db, findings, scan_job_id=scan_job_id),
    )


@router.get(
    "/repositories/{repository_id}/secret-history",
    response_model=SecretFindingListResponse,
)
def list_repository_secret_history(
    tenant_id: UUID,
    repository_id: UUID,
    _: Annotated[
        Membership,
        Depends(require_tenant_roles(*SECRET_ACCESS_ROLES)),
    ],
    db: Annotated[Session, Depends(get_db)],
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
    finding_status: SecretFindingStatus | None = None,
) -> SecretFindingListResponse:
    repository = db.scalar(
        select(Repository.id).where(
            Repository.id == repository_id,
            Repository.tenant_id == tenant_id,
        )
    )
    if repository is None:
        raise HTTPException(status_code=404, detail="Repository not found")
    query = select(SecretFinding).where(
        SecretFinding.tenant_id == tenant_id,
        SecretFinding.repository_id == repository_id,
    )
    count_query = (
        select(func.count())
        .select_from(SecretFinding)
        .where(
            SecretFinding.tenant_id == tenant_id,
            SecretFinding.repository_id == repository_id,
        )
    )
    if finding_status is not None:
        query = query.where(SecretFinding.status == finding_status)
        count_query = count_query.where(SecretFinding.status == finding_status)
    total = db.scalar(count_query) or 0
    findings = list(
        db.scalars(
            query.order_by(
                SecretFinding.last_seen_at.desc(),
                SecretFinding.id,
            )
            .offset(offset)
            .limit(limit)
        )
    )
    return SecretFindingListResponse(
        total=total,
        limit=limit,
        offset=offset,
        findings=_finding_responses(db, findings),
    )


@router.get(
    "/secret-findings/{finding_id}",
    response_model=SecretFindingResponse,
)
def get_secret_finding_history(
    tenant_id: UUID,
    finding_id: UUID,
    _: Annotated[
        Membership,
        Depends(require_tenant_roles(*SECRET_ACCESS_ROLES)),
    ],
    db: Annotated[Session, Depends(get_db)],
) -> SecretFindingResponse:
    finding = db.scalar(
        select(SecretFinding).where(
            SecretFinding.id == finding_id,
            SecretFinding.tenant_id == tenant_id,
        )
    )
    if finding is None:
        raise HTTPException(status_code=404, detail="Secret finding not found")
    return _finding_responses(db, [finding])[0]


@router.post(
    "/secret-findings/{finding_id}/suppress",
    response_model=SecretFindingResponse,
)
def suppress_secret_finding(
    payload: SecretSuppressionRequest,
    tenant_id: UUID,
    finding_id: UUID,
    current_user: Annotated[User, Depends(get_current_user)],
    _: Annotated[
        Membership,
        Depends(require_tenant_roles(*SECRET_ACCESS_ROLES)),
    ],
    db: Annotated[Session, Depends(get_db)],
) -> SecretFindingResponse:
    finding = db.scalar(
        select(SecretFinding)
        .where(
            SecretFinding.id == finding_id,
            SecretFinding.tenant_id == tenant_id,
        )
        .with_for_update()
    )
    if finding is None:
        raise HTTPException(status_code=404, detail="Secret finding not found")

    justification = _sanitize_justification(payload.justification)
    now = datetime.now(timezone.utc)
    action = (
        "secret_finding.suppressed"
        if finding.suppressed_at is None
        else "secret_finding.suppression_updated"
    )
    if finding.suppressed_at is None:
        finding.suppressed_at = now
    finding.suppression_justification = justification
    finding.suppressed_by_user_id = current_user.id
    record_audit_event(
        db,
        tenant_id=tenant_id,
        actor_user_id=current_user.id,
        action=action,
        resource_type="secret_finding",
        resource_id=finding.id,
        event_metadata={"justification_recorded": True},
    )
    db.commit()
    return _finding_responses(db, [finding])[0]
