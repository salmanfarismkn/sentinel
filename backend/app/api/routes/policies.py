from datetime import datetime, timezone
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from app.api.dependencies import ADMIN_ROLES, READ_ROLES, get_current_user, require_tenant_roles
from app.core.logging import get_logger
from app.db.models import (
    ContainerImage,
    ContainerScan,
    ContainerScanState,
    ContainerFinding,
    Membership,
    Repository,
    RepositoryStatus,
    ScanJob,
    ScanJobState,
    ScanDependencyChange,
    ScanSBOMComparison,
    ScanVulnerabilityFinding,
    SecretFinding,
    SecurityPolicy,
    SecurityPolicyDecision,
    SecurityPolicyException,
    SecurityPolicyVersion,
    User,
    VulnerabilityScan,
)
from app.db.session import get_db
from app.repositories.audit import record_audit_event
from app.schemas.policy import (
    PolicyAction,
    PolicyDecisionListResponse,
    PolicyDecisionResponse,
    PolicyDefinition,
    PolicyEvaluationRequest,
    PolicyExceptionCreateRequest,
    PolicyExceptionListResponse,
    PolicyExceptionResponse,
    PolicyListResponse,
    PolicyResponse,
    PolicyVersionResponse,
)
from app.services.policy_engine import collect_scan_facts, evaluate_policy

router = APIRouter(prefix="/api/v1/tenants/{tenant_id}", tags=["security-policies"])
logger = get_logger(__name__)


def _policy_response(policy: SecurityPolicy) -> PolicyResponse:
    return PolicyResponse(
        id=policy.id,
        tenant_id=policy.tenant_id,
        name=policy.name,
        latest_version=policy.latest_version,
        active=policy.active,
        created_at=policy.created_at,
        updated_at=policy.updated_at,
    )


def _version_response(version: SecurityPolicyVersion) -> PolicyVersionResponse:
    return PolicyVersionResponse(
        id=version.id,
        policy_id=version.policy_id,
        version=version.version,
        definition=PolicyDefinition.model_validate(version.definition),
        created_by_user_id=version.created_by_user_id,
        created_at=version.created_at,
    )


def _exception_response(
    exception: SecurityPolicyException,
) -> PolicyExceptionResponse:
    return PolicyExceptionResponse(
        id=exception.id,
        policy_id=exception.policy_id,
        rule_id=exception.rule_id,
        repository_id=exception.repository_id,
        finding_id=exception.finding_id,
        justification=exception.justification,
        expires_at=exception.expires_at,
        revoked_at=exception.revoked_at,
        created_by_user_id=exception.created_by_user_id,
        created_at=exception.created_at,
    )


def _decision_response(
    decision: SecurityPolicyDecision,
) -> PolicyDecisionResponse:
    return PolicyDecisionResponse(
        id=decision.id,
        tenant_id=decision.tenant_id,
        repository_id=decision.repository_id,
        scan_id=decision.scan_id,
        container_scan_id=decision.container_scan_id,
        commit_sha=decision.commit_sha,
        policy_id=decision.policy_id,
        policy_version=decision.policy_version,
        decision=PolicyAction(decision.decision),
        triggered_rules=decision.triggered_rules,
        rejected_evidence=decision.rejected_evidence,
        relevant_findings=decision.relevant_findings,
        evaluated_at=decision.evaluated_at,
        evaluation_source=decision.evaluation_source,
    )


def _get_policy(
    db: Session,
    *,
    tenant_id: UUID,
    policy_id: UUID,
) -> SecurityPolicy:
    policy = db.scalar(
        select(SecurityPolicy).where(
            SecurityPolicy.id == policy_id,
            SecurityPolicy.tenant_id == tenant_id,
        )
    )
    if policy is None:
        raise HTTPException(status_code=404, detail="Policy not found")
    return policy


@router.post(
    "/policies",
    response_model=PolicyResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_policy(
    payload: PolicyDefinition,
    tenant_id: UUID,
    current_user: Annotated[User, Depends(get_current_user)],
    _: Annotated[Membership, Depends(require_tenant_roles(*ADMIN_ROLES))],
    db: Annotated[Session, Depends(get_db)],
) -> PolicyResponse:
    policy = SecurityPolicy(
        tenant_id=tenant_id,
        name=payload.name,
        latest_version=1,
        created_by_user_id=current_user.id,
    )
    db.add(policy)
    try:
        db.flush()
        db.add(
            SecurityPolicyVersion(
                policy_id=policy.id,
                version=1,
                definition=payload.model_dump(mode="json"),
                created_by_user_id=current_user.id,
            )
        )
        record_audit_event(
            db,
            tenant_id=tenant_id,
            actor_user_id=current_user.id,
            action="security_policy.created",
            resource_type="security_policy",
            resource_id=policy.id,
            event_metadata={"version": 1, "rule_count": len(payload.rules)},
        )
        db.commit()
        db.refresh(policy)
    except IntegrityError as error:
        db.rollback()
        raise HTTPException(status_code=409, detail="A policy with this name already exists") from error
    except SQLAlchemyError as error:
        db.rollback()
        logger.error("security_policy_create_failed", tenant_id=str(tenant_id))
        raise HTTPException(status_code=503, detail="Unable to create policy") from error
    return _policy_response(policy)


@router.get("/policies", response_model=PolicyListResponse)
def list_policies(
    tenant_id: UUID,
    _: Annotated[Membership, Depends(require_tenant_roles(*READ_ROLES))],
    db: Annotated[Session, Depends(get_db)],
) -> PolicyListResponse:
    policies = list(
        db.scalars(
            select(SecurityPolicy)
            .where(SecurityPolicy.tenant_id == tenant_id)
            .order_by(SecurityPolicy.name, SecurityPolicy.id)
        )
    )
    return PolicyListResponse(policies=[_policy_response(item) for item in policies])


@router.get("/policies/{policy_id}", response_model=PolicyResponse)
def get_policy(
    tenant_id: UUID,
    policy_id: UUID,
    _: Annotated[Membership, Depends(require_tenant_roles(*READ_ROLES))],
    db: Annotated[Session, Depends(get_db)],
) -> PolicyResponse:
    return _policy_response(_get_policy(db, tenant_id=tenant_id, policy_id=policy_id))


@router.put("/policies/{policy_id}", response_model=PolicyVersionResponse)
def create_policy_version(
    payload: PolicyDefinition,
    tenant_id: UUID,
    policy_id: UUID,
    current_user: Annotated[User, Depends(get_current_user)],
    _: Annotated[Membership, Depends(require_tenant_roles(*ADMIN_ROLES))],
    db: Annotated[Session, Depends(get_db)],
) -> PolicyVersionResponse:
    policy = db.scalar(
        select(SecurityPolicy)
        .where(
            SecurityPolicy.id == policy_id,
            SecurityPolicy.tenant_id == tenant_id,
        )
        .with_for_update()
    )
    if policy is None:
        raise HTTPException(status_code=404, detail="Policy not found")
    if not policy.active:
        raise HTTPException(status_code=409, detail="Inactive policies cannot be changed")
    version_number = policy.latest_version + 1
    version = SecurityPolicyVersion(
        policy_id=policy.id,
        version=version_number,
        definition=payload.model_dump(mode="json"),
        created_by_user_id=current_user.id,
    )
    policy.name = payload.name
    policy.latest_version = version_number
    db.add(version)
    record_audit_event(
        db,
        tenant_id=tenant_id,
        actor_user_id=current_user.id,
        action="security_policy.version_created",
        resource_type="security_policy",
        resource_id=policy.id,
        event_metadata={"version": version_number, "rule_count": len(payload.rules)},
    )
    try:
        db.commit()
        db.refresh(version)
    except IntegrityError as error:
        db.rollback()
        raise HTTPException(status_code=409, detail="Policy version conflicts with an update") from error
    except SQLAlchemyError as error:
        db.rollback()
        logger.error("security_policy_version_create_failed", tenant_id=str(tenant_id))
        raise HTTPException(status_code=503, detail="Unable to create policy version") from error
    return _version_response(version)


@router.delete("/policies/{policy_id}", status_code=status.HTTP_204_NO_CONTENT)
def deactivate_policy(
    tenant_id: UUID,
    policy_id: UUID,
    current_user: Annotated[User, Depends(get_current_user)],
    _: Annotated[Membership, Depends(require_tenant_roles(*ADMIN_ROLES))],
    db: Annotated[Session, Depends(get_db)],
) -> Response:
    policy = _get_policy(db, tenant_id=tenant_id, policy_id=policy_id)
    if policy.active:
        policy.active = False
        record_audit_event(
            db,
            tenant_id=tenant_id,
            actor_user_id=current_user.id,
            action="security_policy.deactivated",
            resource_type="security_policy",
            resource_id=policy.id,
        )
        db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get(
    "/policies/{policy_id}/versions",
    response_model=list[PolicyVersionResponse],
)
def list_policy_versions(
    tenant_id: UUID,
    policy_id: UUID,
    _: Annotated[Membership, Depends(require_tenant_roles(*READ_ROLES))],
    db: Annotated[Session, Depends(get_db)],
) -> list[PolicyVersionResponse]:
    _get_policy(db, tenant_id=tenant_id, policy_id=policy_id)
    versions = list(
        db.scalars(
            select(SecurityPolicyVersion)
            .where(SecurityPolicyVersion.policy_id == policy_id)
            .order_by(SecurityPolicyVersion.version)
        )
    )
    return [_version_response(item) for item in versions]


@router.get(
    "/policies/{policy_id}/versions/{version_number}",
    response_model=PolicyVersionResponse,
)
def get_policy_version(
    tenant_id: UUID,
    policy_id: UUID,
    version_number: int,
    _: Annotated[Membership, Depends(require_tenant_roles(*READ_ROLES))],
    db: Annotated[Session, Depends(get_db)],
) -> PolicyVersionResponse:
    _get_policy(db, tenant_id=tenant_id, policy_id=policy_id)
    version = db.scalar(
        select(SecurityPolicyVersion).where(
            SecurityPolicyVersion.policy_id == policy_id,
            SecurityPolicyVersion.version == version_number,
        )
    )
    if version is None:
        raise HTTPException(status_code=404, detail="Policy version not found")
    return _version_response(version)


@router.post(
    "/policies/{policy_id}/exceptions",
    response_model=PolicyExceptionResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_policy_exception(
    payload: PolicyExceptionCreateRequest,
    tenant_id: UUID,
    policy_id: UUID,
    current_user: Annotated[User, Depends(get_current_user)],
    _: Annotated[Membership, Depends(require_tenant_roles(*ADMIN_ROLES))],
    db: Annotated[Session, Depends(get_db)],
) -> PolicyExceptionResponse:
    policy = _get_policy(db, tenant_id=tenant_id, policy_id=policy_id)
    if not policy.active:
        raise HTTPException(status_code=409, detail="Inactive policies cannot receive exceptions")
    version = db.scalar(
        select(SecurityPolicyVersion).where(
            SecurityPolicyVersion.policy_id == policy.id,
            SecurityPolicyVersion.version == policy.latest_version,
        )
    )
    if version is None:
        raise HTTPException(status_code=409, detail="Policy has no current version")
    rule_ids = {rule["id"] for rule in version.definition["rules"]}
    if payload.rule_id not in rule_ids:
        raise HTTPException(status_code=422, detail="Exception references an unknown policy rule")
    if payload.expires_at <= datetime.now(timezone.utc):
        raise HTTPException(status_code=422, detail="Exception expiry must be in the future")
    if payload.repository_id is not None:
        repository = db.scalar(
            select(Repository.id).where(
                Repository.id == payload.repository_id,
                Repository.tenant_id == tenant_id,
                Repository.status == RepositoryStatus.ACTIVE,
            )
        )
        if repository is None:
            raise HTTPException(status_code=404, detail="Repository not found")
    if payload.finding_id is not None:
        finding_id = payload.finding_id
        repository_filter = (
            [payload.repository_id]
            if payload.repository_id is not None
            else []
        )
        vulnerability_filters = [
            ScanVulnerabilityFinding.id == finding_id,
            VulnerabilityScan.tenant_id == tenant_id,
        ]
        secret_filters = [
            SecretFinding.id == finding_id,
            SecretFinding.tenant_id == tenant_id,
        ]
        container_filters = [
            ContainerFinding.id == finding_id,
            ContainerScan.tenant_id == tenant_id,
            ContainerImage.tenant_id == tenant_id,
            ContainerImage.repository_id == ContainerScan.repository_id,
        ]
        dependency_filters = [
            ScanDependencyChange.id == finding_id,
            ScanSBOMComparison.tenant_id == tenant_id,
        ]
        if repository_filter:
            repository_id = repository_filter[0]
            vulnerability_filters.append(VulnerabilityScan.repository_id == repository_id)
            secret_filters.append(SecretFinding.repository_id == repository_id)
            container_filters.append(ContainerScan.repository_id == repository_id)
            dependency_filters.append(ScanSBOMComparison.repository_id == repository_id)
        finding_exists = db.scalar(
            select(ScanVulnerabilityFinding.id)
            .join(
                VulnerabilityScan,
                VulnerabilityScan.id == ScanVulnerabilityFinding.vulnerability_scan_id,
            )
            .where(*vulnerability_filters)
        ) is not None
        if not finding_exists:
            finding_exists = db.scalar(
                select(SecretFinding.id).where(*secret_filters)
            ) is not None
        if not finding_exists:
            finding_exists = db.scalar(
                select(ContainerFinding.id)
                .join(ContainerScan, ContainerScan.id == ContainerFinding.container_scan_id)
                .join(ContainerImage, ContainerImage.id == ContainerScan.image_id)
                .where(*container_filters)
            ) is not None
        if not finding_exists:
            finding_exists = db.scalar(
                select(ScanDependencyChange.id)
                .join(
                    ScanSBOMComparison,
                    ScanSBOMComparison.id == ScanDependencyChange.comparison_id,
                )
                .where(*dependency_filters)
            ) is not None
        if not finding_exists:
            raise HTTPException(status_code=404, detail="Finding not found")
    exception = SecurityPolicyException(
        tenant_id=tenant_id,
        policy_id=policy.id,
        rule_id=payload.rule_id,
        repository_id=payload.repository_id,
        finding_id=payload.finding_id,
        justification=payload.justification.strip(),
        expires_at=payload.expires_at,
        created_by_user_id=current_user.id,
    )
    db.add(exception)
    record_audit_event(
        db,
        tenant_id=tenant_id,
        actor_user_id=current_user.id,
        action="security_policy.exception_created",
        resource_type="security_policy_exception",
        resource_id=exception.id,
        event_metadata={
            "policy_id": str(policy.id),
            "rule_id": exception.rule_id,
            "expires_at": exception.expires_at.isoformat(),
        },
    )
    db.commit()
    db.refresh(exception)
    return _exception_response(exception)


@router.get(
    "/policies/{policy_id}/exceptions",
    response_model=PolicyExceptionListResponse,
)
def list_policy_exceptions(
    tenant_id: UUID,
    policy_id: UUID,
    _: Annotated[Membership, Depends(require_tenant_roles(*READ_ROLES))],
    db: Annotated[Session, Depends(get_db)],
) -> PolicyExceptionListResponse:
    _get_policy(db, tenant_id=tenant_id, policy_id=policy_id)
    exceptions = list(
        db.scalars(
            select(SecurityPolicyException)
            .where(
                SecurityPolicyException.policy_id == policy_id,
                SecurityPolicyException.tenant_id == tenant_id,
            )
            .order_by(SecurityPolicyException.created_at.desc(), SecurityPolicyException.id)
        )
    )
    return PolicyExceptionListResponse(
        exceptions=[_exception_response(item) for item in exceptions]
    )


@router.post(
    "/policy-exceptions/{exception_id}/revoke",
    response_model=PolicyExceptionResponse,
)
def revoke_policy_exception(
    tenant_id: UUID,
    exception_id: UUID,
    current_user: Annotated[User, Depends(get_current_user)],
    _: Annotated[Membership, Depends(require_tenant_roles(*ADMIN_ROLES))],
    db: Annotated[Session, Depends(get_db)],
) -> PolicyExceptionResponse:
    exception = db.scalar(
        select(SecurityPolicyException)
        .where(
            SecurityPolicyException.id == exception_id,
            SecurityPolicyException.tenant_id == tenant_id,
        )
        .with_for_update()
    )
    if exception is None:
        raise HTTPException(status_code=404, detail="Policy exception not found")
    if exception.revoked_at is None:
        exception.revoked_at = datetime.now(timezone.utc)
        record_audit_event(
            db,
            tenant_id=tenant_id,
            actor_user_id=current_user.id,
            action="security_policy.exception_revoked",
            resource_type="security_policy_exception",
            resource_id=exception.id,
        )
        db.commit()
        db.refresh(exception)
    return _exception_response(exception)


@router.post(
    "/scan-jobs/{scan_id}/policy-decisions",
    response_model=PolicyDecisionResponse,
    status_code=status.HTTP_201_CREATED,
)
def evaluate_scan_policy(
    payload: PolicyEvaluationRequest,
    tenant_id: UUID,
    scan_id: UUID,
    current_user: Annotated[User, Depends(get_current_user)],
    _: Annotated[Membership, Depends(require_tenant_roles(*READ_ROLES))],
    db: Annotated[Session, Depends(get_db)],
) -> PolicyDecisionResponse:
    job = db.scalar(
        select(ScanJob).where(
            ScanJob.id == scan_id,
            ScanJob.tenant_id == tenant_id,
        )
    )
    if job is None:
        raise HTTPException(status_code=404, detail="Scan job not found")
    if job.state != ScanJobState.COMPLETED:
        raise HTTPException(status_code=409, detail="Policy evaluation requires a completed scan")
    policy = _get_policy(db, tenant_id=tenant_id, policy_id=payload.policy_id)
    if not policy.active:
        raise HTTPException(status_code=409, detail="Inactive policies cannot be evaluated")
    version_number = payload.version or policy.latest_version
    version = db.scalar(
        select(SecurityPolicyVersion).where(
            SecurityPolicyVersion.policy_id == policy.id,
            SecurityPolicyVersion.version == version_number,
        )
    )
    if version is None:
        raise HTTPException(status_code=404, detail="Policy version not found")

    container_scan = None
    if payload.container_scan_id is not None:
        container_scan = db.scalar(
            select(ContainerScan)
            .join(ContainerImage, ContainerImage.id == ContainerScan.image_id)
            .where(
                ContainerScan.id == payload.container_scan_id,
                ContainerScan.tenant_id == tenant_id,
                ContainerScan.repository_id == job.repository_id,
                ContainerImage.tenant_id == tenant_id,
                ContainerImage.repository_id == job.repository_id,
            )
        )
        if container_scan is None:
            raise HTTPException(status_code=404, detail="Container scan not found")
        if container_scan.state != ContainerScanState.COMPLETED:
            raise HTTPException(
                status_code=409,
                detail="Policy evaluation requires a completed container scan",
            )
    definition = PolicyDefinition.model_validate(version.definition)
    active_exceptions = list(
        db.scalars(
            select(SecurityPolicyException).where(
                SecurityPolicyException.tenant_id == tenant_id,
                SecurityPolicyException.policy_id == policy.id,
                SecurityPolicyException.revoked_at.is_(None),
                SecurityPolicyException.expires_at > datetime.now(timezone.utc),
            )
        )
    )
    result = evaluate_policy(
        definition,
        collect_scan_facts(db, job=job, container_scan=container_scan),
        exceptions=active_exceptions,
        repository_id=job.repository_id,
    )
    decision = SecurityPolicyDecision(
        tenant_id=tenant_id,
        repository_id=job.repository_id,
        scan_id=job.id,
        container_scan_id=container_scan.id if container_scan is not None else None,
        commit_sha=job.commit_sha,
        policy_id=policy.id,
        policy_version_id=version.id,
        policy_version=version.version,
        decision=result["decision"].value,
        triggered_rules=result["triggered_rules"],
        rejected_evidence=result["rejected_evidence"],
        relevant_findings=result["relevant_findings"],
        evaluated_at=result["evaluated_at"],
        evaluation_source="MANUAL",
        created_by_user_id=current_user.id,
    )
    db.add(decision)
    record_audit_event(
        db,
        tenant_id=tenant_id,
        actor_user_id=current_user.id,
        action="security_policy.evaluated",
        resource_type="security_policy_decision",
        resource_id=decision.id,
        event_metadata={
            "policy_id": str(policy.id),
            "policy_version": version.version,
            "scan_id": str(job.id),
            "container_scan_id": str(container_scan.id) if container_scan else None,
            "decision": decision.decision,
        },
    )
    try:
        db.commit()
        db.refresh(decision)
    except SQLAlchemyError as error:
        db.rollback()
        logger.error(
            "security_policy_evaluation_persist_failed",
            tenant_id=str(tenant_id),
            scan_id=str(scan_id),
        )
        raise HTTPException(status_code=503, detail="Unable to persist policy decision") from error
    return _decision_response(decision)


@router.get(
    "/repositories/{repository_id}/policy-decisions",
    response_model=PolicyDecisionListResponse,
)
def list_repository_policy_decisions(
    tenant_id: UUID,
    repository_id: UUID,
    _: Annotated[Membership, Depends(require_tenant_roles(*READ_ROLES))],
    db: Annotated[Session, Depends(get_db)],
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> PolicyDecisionListResponse:
    repository = db.scalar(
        select(Repository.id).where(
            Repository.id == repository_id,
            Repository.tenant_id == tenant_id,
        )
    )
    if repository is None:
        raise HTTPException(status_code=404, detail="Repository not found")
    filters = (
        SecurityPolicyDecision.tenant_id == tenant_id,
        SecurityPolicyDecision.repository_id == repository_id,
    )
    total = db.scalar(
        select(func.count()).select_from(SecurityPolicyDecision).where(*filters)
    ) or 0
    decisions = list(
        db.scalars(
            select(SecurityPolicyDecision)
            .where(*filters)
            .order_by(
                SecurityPolicyDecision.evaluated_at.desc(),
                SecurityPolicyDecision.id,
            )
            .offset(offset)
            .limit(limit)
        )
    )
    return PolicyDecisionListResponse(
        total=total,
        limit=limit,
        offset=offset,
        decisions=[_decision_response(item) for item in decisions],
    )
