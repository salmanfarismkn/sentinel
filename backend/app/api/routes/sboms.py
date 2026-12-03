from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import FileResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.dependencies import READ_ROLES, require_tenant_roles
from app.core.logging import get_logger
from app.db.models import (
    Membership,
    ScanJob,
    ScanSBOM,
    ScanSBOMComponent,
    ScanSBOMDependency,
)
from app.db.session import get_db
from app.schemas.sbom import (
    ScanSBOMComponentListResponse,
    ScanSBOMComponentResponse,
    ScanSBOMDependencyListResponse,
    ScanSBOMDependencyResponse,
    ScanSBOMMetadataResponse,
)
from app.services.sbom_artifacts import ArtifactStorageError, resolve_sbom_artifact

router = APIRouter(prefix="/api/v1/tenants/{tenant_id}/scan-jobs", tags=["sboms"])
logger = get_logger(__name__)


def _get_sbom(db: Session, *, tenant_id: UUID, scan_job_id: UUID) -> ScanSBOM:
    job = db.scalar(
        select(ScanJob.id).where(
            ScanJob.id == scan_job_id,
            ScanJob.tenant_id == tenant_id,
        )
    )
    if job is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan job not found")
    sbom = db.scalar(select(ScanSBOM).where(ScanSBOM.scan_job_id == scan_job_id))
    if sbom is None or sbom.tenant_id != tenant_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="SBOM not found")
    return sbom


def _metadata_response(sbom: ScanSBOM) -> ScanSBOMMetadataResponse:
    return ScanSBOMMetadataResponse(
        id=sbom.id,
        scan_job_id=sbom.scan_job_id,
        repository_id=sbom.repository_id,
        commit_sha=sbom.commit_sha,
        generated_at=sbom.generated_at,
        format=sbom.format,
        sha256=sbom.sha256,
        artifact_size_bytes=sbom.artifact_size_bytes,
        component_count=sbom.component_count,
        dependency_count=sbom.dependency_count,
        tool_name=sbom.tool_name,
        tool_version=sbom.tool_version,
    )


@router.get("/{scan_job_id}/sbom")
def download_sbom(
    tenant_id: UUID,
    scan_job_id: UUID,
    _: Annotated[Membership, Depends(require_tenant_roles(*READ_ROLES))],
    db: Annotated[Session, Depends(get_db)],
) -> FileResponse:
    sbom = _get_sbom(db, tenant_id=tenant_id, scan_job_id=scan_job_id)
    try:
        artifact = resolve_sbom_artifact(sbom.artifact_key)
    except ArtifactStorageError as error:
        logger.error("sbom_artifact_unavailable", scan_job_id=str(scan_job_id))
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="SBOM artifact is unavailable",
        ) from error
    return FileResponse(
        artifact,
        media_type="application/vnd.cyclonedx+json",
        filename=f"{sbom.commit_sha}.cdx.json",
        headers={"ETag": f'"{sbom.sha256}"'},
    )


@router.get("/{scan_job_id}/sbom/components", response_model=ScanSBOMComponentListResponse)
def list_sbom_components(
    tenant_id: UUID,
    scan_job_id: UUID,
    _: Annotated[Membership, Depends(require_tenant_roles(*READ_ROLES))],
    db: Annotated[Session, Depends(get_db)],
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> ScanSBOMComponentListResponse:
    sbom = _get_sbom(db, tenant_id=tenant_id, scan_job_id=scan_job_id)
    query = select(ScanSBOMComponent).where(ScanSBOMComponent.scan_sbom_id == sbom.id)
    total = db.scalar(
        select(func.count()).select_from(ScanSBOMComponent).where(
            ScanSBOMComponent.scan_sbom_id == sbom.id
        )
    ) or 0
    components = list(
        db.scalars(
            query.order_by(ScanSBOMComponent.name, ScanSBOMComponent.purl, ScanSBOMComponent.id)
            .offset(offset)
            .limit(limit)
        )
    )
    return ScanSBOMComponentListResponse(
        sbom=_metadata_response(sbom),
        total=total,
        limit=limit,
        offset=offset,
        components=[
            ScanSBOMComponentResponse(
                id=component.id,
                bom_ref=component.bom_ref,
                name=component.name,
                version=component.version,
                type=component.type,
                purl=component.purl,
                supplier=component.supplier,
                licenses=component.licenses,
                hashes=component.hashes,
            )
            for component in components
        ],
    )


@router.get("/{scan_job_id}/sbom/dependencies", response_model=ScanSBOMDependencyListResponse)
def list_sbom_dependencies(
    tenant_id: UUID,
    scan_job_id: UUID,
    _: Annotated[Membership, Depends(require_tenant_roles(*READ_ROLES))],
    db: Annotated[Session, Depends(get_db)],
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> ScanSBOMDependencyListResponse:
    sbom = _get_sbom(db, tenant_id=tenant_id, scan_job_id=scan_job_id)
    total = db.scalar(
        select(func.count()).select_from(ScanSBOMDependency).where(
            ScanSBOMDependency.scan_sbom_id == sbom.id
        )
    ) or 0
    dependencies = list(
        db.scalars(
            select(ScanSBOMDependency)
            .where(ScanSBOMDependency.scan_sbom_id == sbom.id)
            .order_by(
                ScanSBOMDependency.source_ref,
                ScanSBOMDependency.target_ref,
                ScanSBOMDependency.id,
            )
            .offset(offset)
            .limit(limit)
        )
    )
    return ScanSBOMDependencyListResponse(
        sbom=_metadata_response(sbom),
        total=total,
        limit=limit,
        offset=offset,
        dependencies=[
            ScanSBOMDependencyResponse(
                source_ref=dependency.source_ref,
                target_ref=dependency.target_ref,
            )
            for dependency in dependencies
        ],
    )
