from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from app.api.ci_dependencies import require_ci_scopes
from app.core import config
from app.core.logging import get_logger
from app.db.models import (
    CIRepositoryCredential,
    Repository,
    RepositoryStatus,
    ScanJob,
    ScanJobState,
    SecurityPolicyDecision,
)
from app.db.session import get_db
from app.schemas.ci import (
    CIGateDecisionResponse,
    CIGateOutcome,
    CIScanStatusResponse,
    CIScanSubmissionMetadata,
    CIScanSubmissionResponse,
)
from app.schemas.policy import PolicyEvaluationRequest
from app.services.ci_submissions import (
    CIJobIncomplete,
    CIPolicyNotFound,
    CISubmissionConflict,
    CISubmissionPersistenceError,
    ci_outcome_for_decision,
    create_ci_policy_decision,
    create_ci_sbom_submission,
)
from app.services.sbom_validation import InvalidSBOM

router = APIRouter(prefix="/api/v1/ci", tags=["GitHub Actions CI"])
logger = get_logger(__name__)

_TERMINAL_STATES = {
    ScanJobState.COMPLETED,
    ScanJobState.FAILED,
    ScanJobState.CANCELLED,
}


async def _read_limited_sbom(request: Request, *, max_bytes: int) -> bytes:
    content_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if content_type not in {"application/json", "application/vnd.cyclonedx+json"}:
        raise HTTPException(
            status_code=415,
            detail="SBOM must use application/json or application/vnd.cyclonedx+json",
        )
    content_length = request.headers.get("content-length")
    if content_length is not None:
        try:
            declared_size = int(content_length)
        except ValueError as error:
            raise HTTPException(status_code=400, detail="Invalid Content-Length") from error
        if declared_size < 0:
            raise HTTPException(status_code=400, detail="Invalid Content-Length")
        if declared_size > max_bytes:
            raise HTTPException(status_code=413, detail="SBOM exceeds the configured size limit")

    content = bytearray()
    async for chunk in request.stream():
        if len(content) + len(chunk) > max_bytes:
            raise HTTPException(status_code=413, detail="SBOM exceeds the configured size limit")
        content.extend(chunk)
    if not content:
        raise HTTPException(status_code=400, detail="SBOM request body is empty")
    return bytes(content)


def _job_for_credential(
    db: Session,
    *,
    credential: CIRepositoryCredential,
    scan_id: UUID,
) -> ScanJob:
    job = db.scalar(
        select(ScanJob).where(
            ScanJob.id == scan_id,
            ScanJob.tenant_id == credential.tenant_id,
            ScanJob.repository_id == credential.repository_id,
        )
    )
    if job is None:
        raise HTTPException(status_code=404, detail="Scan submission not found")
    return job


def _status_response(job: ScanJob) -> CIScanStatusResponse:
    failed = job.state == ScanJobState.FAILED
    cancelled = job.state == ScanJobState.CANCELLED
    return CIScanStatusResponse(
        scan_id=job.id,
        repository_id=job.repository_id,
        commit_sha=job.commit_sha,
        status=job.state.value,
        terminal=job.state in _TERMINAL_STATES,
        completed_at=job.completed_at,
        error_code="analysis_failed" if failed else "cancelled" if cancelled else None,
    )


@router.post(
    "/repositories/{repository_id}/scan-submissions",
    response_model=CIScanSubmissionResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
async def submit_sbom_for_scan(
    request: Request,
    response: Response,
    repository_id: UUID,
    credential: Annotated[
        CIRepositoryCredential,
        Depends(require_ci_scopes("scan:submit")),
    ],
    db: Annotated[Session, Depends(get_db)],
    commit_sha: Annotated[str, Query(pattern=r"^[0-9a-fA-F]{40}$")],
    branch: Annotated[str, Query(min_length=1, max_length=255)],
    scan_profile: Annotated[
        str,
        Query(min_length=1, max_length=100, pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]*$"),
    ] = "ci-sbom",
) -> CIScanSubmissionResponse:
    if repository_id != credential.repository_id:
        raise HTTPException(status_code=404, detail="Repository not found")
    repository = db.scalar(
        select(Repository).where(
            Repository.id == credential.repository_id,
            Repository.tenant_id == credential.tenant_id,
            Repository.status == RepositoryStatus.ACTIVE,
        )
    )
    if repository is None:
        raise HTTPException(status_code=404, detail="Repository not found")
    metadata = CIScanSubmissionMetadata(
        commit_sha=commit_sha,
        branch=branch,
        scan_profile=scan_profile,
    )
    content = await _read_limited_sbom(
        request,
        max_bytes=config.get_settings().scan_max_sbom_size_bytes,
    )
    try:
        job, created = await run_in_threadpool(
            create_ci_sbom_submission,
            db,
            credential=credential,
            repository=repository,
            commit_sha=metadata.commit_sha,
            branch=metadata.branch,
            scan_profile=metadata.scan_profile,
            content=content,
        )
    except InvalidSBOM as error:
        raise HTTPException(status_code=422, detail="SBOM is invalid or unsupported") from error
    except CISubmissionConflict as error:
        raise HTTPException(
            status_code=409,
            detail="A different submission already exists for this repository, commit, and profile",
        ) from error
    except CISubmissionPersistenceError as error:
        raise HTTPException(status_code=503, detail="Unable to accept SBOM submission") from error
    except SQLAlchemyError as error:
        db.rollback()
        logger.error(
            "ci_sbom_submission_failed",
            repository_id=str(repository_id),
            error_type=type(error).__name__,
        )
        raise HTTPException(status_code=503, detail="Sentinel could not accept the submission") from error
    if not created:
        response.status_code = status.HTTP_200_OK
    return CIScanSubmissionResponse(
        scan_id=job.id,
        repository_id=job.repository_id,
        commit_sha=job.commit_sha,
        scan_profile=job.scan_profile,
        status=job.state.value,
        created=created,
    )


@router.get(
    "/scan-submissions/{scan_id}",
    response_model=CIScanStatusResponse,
)
def get_ci_scan_status(
    scan_id: UUID,
    credential: Annotated[
        CIRepositoryCredential,
        Depends(require_ci_scopes("scan:read")),
    ],
    db: Annotated[Session, Depends(get_db)],
) -> CIScanStatusResponse:
    return _status_response(
        _job_for_credential(db, credential=credential, scan_id=scan_id)
    )


@router.post(
    "/scan-submissions/{scan_id}/decision",
    response_model=CIGateDecisionResponse,
)
def get_ci_policy_decision(
    payload: PolicyEvaluationRequest,
    scan_id: UUID,
    credential: Annotated[
        CIRepositoryCredential,
        Depends(require_ci_scopes("decision:evaluate")),
    ],
    db: Annotated[Session, Depends(get_db)],
) -> CIGateDecisionResponse:
    job = _job_for_credential(db, credential=credential, scan_id=scan_id)
    if job.state in {ScanJobState.FAILED, ScanJobState.CANCELLED}:
        event = CIGateOutcome.ERROR
        return CIGateDecisionResponse(
            outcome=event,
            exit_code=20,
            reason_code="analysis_incomplete",
            scan_id=job.id,
            repository_id=job.repository_id,
            commit_sha=job.commit_sha,
            policy_id=payload.policy_id,
            policy_version=None,
            decision_id=None,
            triggered_rules=[],
            rejected_evidence=[],
            relevant_findings=[],
        )
    if job.state != ScanJobState.COMPLETED:
        raise HTTPException(status_code=409, detail="Scan analysis is not complete")
    try:
        decision: SecurityPolicyDecision = create_ci_policy_decision(
            db,
            credential=credential,
            job=job,
            policy_id=payload.policy_id,
            version_number=payload.version,
            container_scan_id=payload.container_scan_id,
        )
    except CIJobIncomplete as error:
        raise HTTPException(status_code=409, detail="Scan analysis is not complete") from error
    except CIPolicyNotFound as error:
        raise HTTPException(status_code=404, detail="Policy or container scan not found") from error
    except SQLAlchemyError as error:
        db.rollback()
        logger.error(
            "ci_policy_decision_failed",
            repository_id=str(credential.repository_id),
            scan_id=str(scan_id),
            error_type=type(error).__name__,
        )
        raise HTTPException(status_code=503, detail="Sentinel could not verify the policy decision") from error

    outcome, exit_code = ci_outcome_for_decision(decision.decision)
    return CIGateDecisionResponse(
        outcome=outcome,
        exit_code=exit_code,
        reason_code="policy_violation" if outcome == CIGateOutcome.BLOCK else "policy_evaluated",
        scan_id=job.id,
        repository_id=job.repository_id,
        commit_sha=job.commit_sha,
        policy_id=decision.policy_id,
        policy_version=decision.policy_version,
        decision_id=decision.id,
        triggered_rules=decision.triggered_rules,
        rejected_evidence=decision.rejected_evidence,
        relevant_findings=decision.relevant_findings,
    )
