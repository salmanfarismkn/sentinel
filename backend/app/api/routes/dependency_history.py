from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session, aliased

from app.api.dependencies import READ_ROLES, require_tenant_roles
from app.db.models import (
    Membership,
    Repository,
    ScanDependencyChange,
    ScanSBOM,
    ScanSBOMComparison,
)
from app.db.session import get_db
from app.schemas.dependency_history import (
    DependencyChangeResponse,
    DependencyComparisonSummary,
    RepositoryDependencyHistoryResponse,
)

router = APIRouter(prefix="/api/v1/tenants/{tenant_id}/repositories", tags=["dependency-history"])


@router.get(
    "/{repository_id}/dependency-history",
    response_model=RepositoryDependencyHistoryResponse,
)
def get_repository_dependency_history(
    tenant_id: UUID,
    repository_id: UUID,
    _: Annotated[Membership, Depends(require_tenant_roles(*READ_ROLES))],
    db: Annotated[Session, Depends(get_db)],
    branch: Annotated[str | None, Query(min_length=1, max_length=255)] = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> RepositoryDependencyHistoryResponse:
    repository = db.scalar(
        select(Repository.id).where(
            Repository.id == repository_id,
            Repository.tenant_id == tenant_id,
        )
    )
    if repository is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Repository not found",
        )

    previous_sbom = aliased(ScanSBOM)
    current_sbom = aliased(ScanSBOM)
    base = (
        select(ScanDependencyChange, ScanSBOMComparison, previous_sbom, current_sbom)
        .join(
            ScanSBOMComparison,
            ScanSBOMComparison.id == ScanDependencyChange.comparison_id,
        )
        .join(previous_sbom, previous_sbom.id == ScanSBOMComparison.previous_sbom_id)
        .join(current_sbom, current_sbom.id == ScanSBOMComparison.current_sbom_id)
        .where(
            ScanSBOMComparison.tenant_id == tenant_id,
            ScanSBOMComparison.repository_id == repository_id,
        )
    )
    change_count = (
        select(func.count(ScanDependencyChange.id))
        .where(ScanDependencyChange.comparison_id == ScanSBOMComparison.id)
        .scalar_subquery()
    )
    summary_query = (
        select(ScanSBOMComparison, previous_sbom, current_sbom, change_count)
        .join(previous_sbom, previous_sbom.id == ScanSBOMComparison.previous_sbom_id)
        .join(current_sbom, current_sbom.id == ScanSBOMComparison.current_sbom_id)
        .where(
            ScanSBOMComparison.tenant_id == tenant_id,
            ScanSBOMComparison.repository_id == repository_id,
        )
    )
    comparison_count_query = (
        select(func.count())
        .select_from(ScanSBOMComparison)
        .where(
            ScanSBOMComparison.tenant_id == tenant_id,
            ScanSBOMComparison.repository_id == repository_id,
        )
    )
    count_query = (
        select(func.count())
        .select_from(ScanDependencyChange)
        .join(
            ScanSBOMComparison,
            ScanSBOMComparison.id == ScanDependencyChange.comparison_id,
        )
        .where(
            ScanSBOMComparison.tenant_id == tenant_id,
            ScanSBOMComparison.repository_id == repository_id,
        )
    )
    if branch is not None:
        base = base.where(ScanSBOMComparison.branch == branch)
        summary_query = summary_query.where(ScanSBOMComparison.branch == branch)
        comparison_count_query = comparison_count_query.where(
            ScanSBOMComparison.branch == branch
        )
        count_query = count_query.where(ScanSBOMComparison.branch == branch)
    total = db.scalar(count_query) or 0
    comparison_total = db.scalar(comparison_count_query) or 0
    summaries = db.execute(
        summary_query.order_by(
            ScanSBOMComparison.created_at.desc(),
            ScanSBOMComparison.id,
        )
        .offset(offset)
        .limit(limit)
    ).all()
    rows = db.execute(
        base.order_by(
            ScanSBOMComparison.created_at.desc(),
            ScanDependencyChange.id,
        )
        .offset(offset)
        .limit(limit)
    ).all()
    return RepositoryDependencyHistoryResponse(
        repository_id=repository_id,
        total=total,
        comparison_total=comparison_total,
        limit=limit,
        offset=offset,
        comparisons=[
            DependencyComparisonSummary(
                id=comparison.id,
                branch=comparison.branch,
                scan_profile=comparison.scan_profile,
                previous_commit_sha=previous.commit_sha,
                current_commit_sha=current.commit_sha,
                recorded_at=comparison.created_at,
                change_count=count,
            )
            for comparison, previous, current, count in summaries
        ],
        changes=[
            DependencyChangeResponse(
                id=change.id,
                comparison_id=comparison.id,
                branch=comparison.branch,
                previous_commit_sha=previous.commit_sha,
                current_commit_sha=current.commit_sha,
                scan_profile=comparison.scan_profile,
                recorded_at=comparison.created_at,
                change_kind=change.change_kind,
                classification=change.classification,
                component_identity=change.component_identity,
                component_name=change.component_name,
                ecosystem=change.ecosystem,
                old_purl=change.old_purl,
                new_purl=change.new_purl,
                old_version=change.old_version,
                new_version=change.new_version,
                old_supplier=change.old_supplier,
                new_supplier=change.new_supplier,
                old_hashes=change.old_hashes,
                new_hashes=change.new_hashes,
                old_direct=change.old_direct,
                new_direct=change.new_direct,
                relationship_source=change.relationship_source,
                relationship_target=change.relationship_target,
                anomaly_indicators=change.anomaly_indicators,
            )
            for change, comparison, previous, current in rows
        ],
    )
