from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.dependencies import (
    ADMIN_ROLES,
    READ_ROLES,
    get_current_user,
    require_tenant_roles,
)
from app.db.models import (
    ContainerFinding,
    ContainerImage,
    ContainerImageStatus,
    ContainerRemediationStatus,
    ContainerScan,
    Membership,
    Repository,
    RepositoryStatus,
    Role,
    User,
)
from app.db.session import get_db
from app.integrations.container_registry import (
    RegistryCredentialError,
    encrypt_registry_credentials,
)
from app.integrations.container_image_ref import parse_image_reference
from app.repositories.audit import record_audit_event
from app.schemas.container import (
    ContainerFindingListResponse,
    ContainerFindingResponse,
    ContainerImageCreateRequest,
    ContainerImageResponse,
    ContainerRemediationRequest,
    ContainerScanHistoryResponse,
    ContainerScanResponse,
)
from app.services.container_scans import create_container_scan

router = APIRouter(prefix="/api/v1/tenants/{tenant_id}", tags=["container-security"])
SCAN_ROLES = (Role.OWNER, Role.ADMIN, Role.SECURITY_ANALYST, Role.DEVELOPER)


def _image_response(image: ContainerImage) -> ContainerImageResponse:
    return ContainerImageResponse(
        id=image.id,
        repository_id=image.repository_id,
        reference=image.reference,
        digest=image.digest,
        registry_host=image.registry_host,
        status=image.status,
        has_registry_credentials=image.encrypted_credentials is not None,
        created_at=image.created_at,
        updated_at=image.updated_at,
    )


def _scan_response(db: Session, scan: ContainerScan) -> ContainerScanResponse:
    total = db.scalar(
        select(func.count()).select_from(ContainerFinding).where(
            ContainerFinding.container_scan_id == scan.id,
            ContainerFinding.tenant_id == scan.tenant_id,
        )
    ) or 0
    return ContainerScanResponse(
        id=scan.id,
        image_id=scan.image_id,
        repository_id=scan.repository_id,
        requested_digest=scan.requested_digest,
        scanned_digest=scan.scanned_digest,
        state=scan.state,
        attempt_count=scan.attempt_count,
        max_attempts=scan.max_attempts,
        tool_version=scan.tool_version,
        report_sha256=scan.report_sha256,
        report_size_bytes=scan.report_size_bytes,
        last_error_code=scan.last_error_code,
        created_at=scan.created_at,
        started_at=scan.started_at,
        completed_at=scan.completed_at,
        findings_total=total,
    )


def _finding_response(finding: ContainerFinding) -> ContainerFindingResponse:
    return ContainerFindingResponse(
        id=finding.id,
        container_scan_id=finding.container_scan_id,
        fingerprint=finding.fingerprint,
        finding_type=finding.finding_type,
        vulnerability_id=finding.vulnerability_id,
        source=finding.source,
        component_name=finding.component_name,
        component_purl=finding.component_purl,
        installed_version=finding.installed_version,
        fixed_version=finding.fixed_version,
        package_type=finding.package_type,
        package_class=finding.package_class,
        target=finding.target,
        severity=finding.severity,
        severity_raw=finding.severity_raw,
        cvss_score=finding.cvss_score,
        cvss_vector=finding.cvss_vector,
        cvss_metadata=finding.cvss_metadata,
        published_at=finding.published_at,
        modified_at=finding.modified_at,
        title=finding.title,
        description=finding.description,
        references=finding.references,
        misconfiguration_type=finding.misconfiguration_type,
        resolution=finding.resolution,
        remediation_status=finding.remediation_status,
        updated_by_user_id=finding.updated_by_user_id,
        created_at=finding.created_at,
        updated_at=finding.updated_at,
    )


def _owned_image(
    db: Session,
    *,
    tenant_id: UUID,
    image_id: UUID,
) -> ContainerImage:
    image = db.scalar(
        select(ContainerImage).where(
            ContainerImage.id == image_id,
            ContainerImage.tenant_id == tenant_id,
        )
    )
    if image is None:
        raise HTTPException(status_code=404, detail="Container image not found")
    return image


@router.post(
    "/repositories/{repository_id}/container-images",
    response_model=ContainerImageResponse,
    status_code=status.HTTP_201_CREATED,
)
def register_container_image(
    payload: ContainerImageCreateRequest,
    tenant_id: UUID,
    repository_id: UUID,
    current_user: Annotated[User, Depends(get_current_user)],
    _: Annotated[Membership, Depends(require_tenant_roles(*ADMIN_ROLES))],
    db: Annotated[Session, Depends(get_db)],
) -> ContainerImageResponse:
    repository = db.scalar(
        select(Repository).where(
            Repository.id == repository_id,
            Repository.tenant_id == tenant_id,
            Repository.status == RepositoryStatus.ACTIVE,
        )
    )
    if repository is None:
        raise HTTPException(status_code=404, detail="Repository not found")

    encrypted_credentials = None
    if payload.registry_username is not None and payload.registry_password is not None:
        try:
            encrypted_credentials = encrypt_registry_credentials(
                payload.registry_username.get_secret_value(),
                payload.registry_password.get_secret_value(),
            )
        except RegistryCredentialError as error:
            raise HTTPException(
                status_code=503,
                detail="Private registry credentials are not configured",
            ) from error

    image = ContainerImage(
        tenant_id=tenant_id,
        repository_id=repository.id,
        reference=payload.reference,
        digest=payload.digest,
        registry_host=parse_image_reference(
            payload.reference,
            payload.digest,
        ).registry_host,
        encrypted_credentials=encrypted_credentials,
        status=ContainerImageStatus.ACTIVE,
        created_by_user_id=current_user.id,
    )
    db.add(image)
    record_audit_event(
        db,
        tenant_id=tenant_id,
        actor_user_id=current_user.id,
        action="container_image.registered",
        resource_type="container_image",
        resource_id=image.id,
        event_metadata={
            "registry_host": image.registry_host,
            "digest_pinned": image.digest is not None,
            "credentials_configured": encrypted_credentials is not None,
        },
    )
    try:
        db.commit()
    except IntegrityError as error:
        db.rollback()
        raise HTTPException(
            status_code=409,
            detail="Container image is already registered for this repository",
        ) from error
    db.refresh(image)
    return _image_response(image)


@router.get(
    "/repositories/{repository_id}/container-images",
    response_model=list[ContainerImageResponse],
)
def list_container_images(
    tenant_id: UUID,
    repository_id: UUID,
    _: Annotated[Membership, Depends(require_tenant_roles(*READ_ROLES))],
    db: Annotated[Session, Depends(get_db)],
) -> list[ContainerImageResponse]:
    repository = db.scalar(
        select(Repository.id).where(
            Repository.id == repository_id,
            Repository.tenant_id == tenant_id,
        )
    )
    if repository is None:
        raise HTTPException(status_code=404, detail="Repository not found")
    images = db.scalars(
        select(ContainerImage)
        .where(
            ContainerImage.tenant_id == tenant_id,
            ContainerImage.repository_id == repository_id,
            ContainerImage.status == ContainerImageStatus.ACTIVE,
        )
        .order_by(ContainerImage.created_at.desc(), ContainerImage.id)
    )
    return [_image_response(image) for image in images]


@router.post(
    "/container-images/{image_id}/scans",
    response_model=ContainerScanResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
def request_container_scan(
    tenant_id: UUID,
    image_id: UUID,
    current_user: Annotated[User, Depends(get_current_user)],
    _: Annotated[Membership, Depends(require_tenant_roles(*SCAN_ROLES))],
    db: Annotated[Session, Depends(get_db)],
) -> ContainerScanResponse:
    image = _owned_image(db, tenant_id=tenant_id, image_id=image_id)
    if image.status != ContainerImageStatus.ACTIVE:
        raise HTTPException(status_code=409, detail="Container image is not active")
    scan = create_container_scan(db, image=image)
    record_audit_event(
        db,
        tenant_id=tenant_id,
        actor_user_id=current_user.id,
        action="container_scan.queued",
        resource_type="container_scan",
        resource_id=scan.id,
        event_metadata={
            "image_id": str(image.id),
            "requested_digest": scan.requested_digest,
        },
    )
    db.commit()
    db.refresh(scan)
    return _scan_response(db, scan)


@router.get(
    "/container-images/{image_id}/scans",
    response_model=ContainerScanHistoryResponse,
)
def container_scan_history(
    tenant_id: UUID,
    image_id: UUID,
    _: Annotated[Membership, Depends(require_tenant_roles(*READ_ROLES))],
    db: Annotated[Session, Depends(get_db)],
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> ContainerScanHistoryResponse:
    image = _owned_image(db, tenant_id=tenant_id, image_id=image_id)
    query = select(ContainerScan).where(
        ContainerScan.image_id == image.id,
        ContainerScan.tenant_id == tenant_id,
    )
    total = db.scalar(
        select(func.count()).select_from(ContainerScan).where(
            ContainerScan.image_id == image.id,
            ContainerScan.tenant_id == tenant_id,
        )
    ) or 0
    scans = list(
        db.scalars(
            query.order_by(ContainerScan.created_at.desc(), ContainerScan.id)
            .offset(offset)
            .limit(limit)
        )
    )
    return ContainerScanHistoryResponse(
        total=total,
        limit=limit,
        offset=offset,
        scans=[_scan_response(db, scan) for scan in scans],
    )


@router.get(
    "/container-scans/{scan_id}/findings",
    response_model=ContainerFindingListResponse,
)
def list_container_scan_findings(
    tenant_id: UUID,
    scan_id: UUID,
    _: Annotated[Membership, Depends(require_tenant_roles(*READ_ROLES))],
    db: Annotated[Session, Depends(get_db)],
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
    remediation_status: ContainerRemediationStatus | None = None,
) -> ContainerFindingListResponse:
    scan = db.scalar(
        select(ContainerScan).where(
            ContainerScan.id == scan_id,
            ContainerScan.tenant_id == tenant_id,
        )
    )
    if scan is None:
        raise HTTPException(status_code=404, detail="Container scan not found")
    query = select(ContainerFinding).where(
        ContainerFinding.container_scan_id == scan.id,
        ContainerFinding.tenant_id == tenant_id,
    )
    count_query = select(func.count()).select_from(ContainerFinding).where(
        ContainerFinding.container_scan_id == scan.id,
        ContainerFinding.tenant_id == tenant_id,
    )
    if remediation_status is not None:
        query = query.where(ContainerFinding.remediation_status == remediation_status)
        count_query = count_query.where(
            ContainerFinding.remediation_status == remediation_status
        )
    total = db.scalar(count_query) or 0
    findings = list(
        db.scalars(
            query.order_by(
                ContainerFinding.severity,
                ContainerFinding.vulnerability_id,
                ContainerFinding.component_name,
                ContainerFinding.id,
            )
            .offset(offset)
            .limit(limit)
        )
    )
    return ContainerFindingListResponse(
        scan=_scan_response(db, scan),
        total=total,
        limit=limit,
        offset=offset,
        findings=[_finding_response(finding) for finding in findings],
    )


@router.patch(
    "/container-findings/{finding_id}/remediation",
    response_model=ContainerFindingResponse,
)
def update_container_finding_remediation(
    payload: ContainerRemediationRequest,
    tenant_id: UUID,
    finding_id: UUID,
    current_user: Annotated[User, Depends(get_current_user)],
    _: Annotated[
        Membership,
        Depends(require_tenant_roles(Role.OWNER, Role.ADMIN, Role.SECURITY_ANALYST)),
    ],
    db: Annotated[Session, Depends(get_db)],
) -> ContainerFindingResponse:
    finding = db.scalar(
        select(ContainerFinding)
        .where(
            ContainerFinding.id == finding_id,
            ContainerFinding.tenant_id == tenant_id,
        )
        .with_for_update()
    )
    if finding is None:
        raise HTTPException(status_code=404, detail="Container finding not found")
    old_status = finding.remediation_status
    finding.remediation_status = payload.status
    finding.updated_by_user_id = current_user.id
    record_audit_event(
        db,
        tenant_id=tenant_id,
        actor_user_id=current_user.id,
        action="container_finding.remediation_updated",
        resource_type="container_finding",
        resource_id=finding.id,
        event_metadata={
            "previous_status": old_status.value,
            "status": payload.status.value,
            "justification_recorded": True,
        },
    )
    db.commit()
    db.refresh(finding)
    return _finding_response(finding)
