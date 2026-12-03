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
    ScanVulnerabilityFinding,
    VulnerabilityFindingStatus,
    VulnerabilityFindingIntelligence,
    VulnerabilityRiskAssessment,
    VulnerabilityScan,
)
from app.db.session import get_db
from app.schemas.vulnerability import (
    VulnerabilityFindingListResponse,
    VulnerabilityFindingResponse,
    VulnerabilityIntelligenceResponse,
    VulnerabilityRiskResponse,
    VulnerabilityScanResponse,
)
from app.services.sbom_artifacts import ArtifactStorageError, resolve_grype_artifact

router = APIRouter(
    prefix="/api/v1/tenants/{tenant_id}/scan-jobs",
    tags=["vulnerabilities"],
)
logger = get_logger(__name__)


def _get_scan(db: Session, *, tenant_id: UUID, scan_job_id: UUID) -> VulnerabilityScan:
    job = db.scalar(
        select(ScanJob.id).where(
            ScanJob.id == scan_job_id,
            ScanJob.tenant_id == tenant_id,
        )
    )
    if job is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan job not found")
    scan = db.scalar(
        select(VulnerabilityScan).where(
            VulnerabilityScan.scan_job_id == scan_job_id,
            VulnerabilityScan.tenant_id == tenant_id,
        )
    )
    if scan is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Vulnerability scan not found",
        )
    return scan


def _scan_response(db: Session, scan: VulnerabilityScan) -> VulnerabilityScanResponse:
    findings_total = db.scalar(
        select(func.count()).select_from(ScanVulnerabilityFinding).where(
            ScanVulnerabilityFinding.vulnerability_scan_id == scan.id
        )
    ) or 0
    return VulnerabilityScanResponse(
        id=scan.id,
        scan_job_id=scan.scan_job_id,
        repository_id=scan.repository_id,
        sbom_id=scan.sbom_id,
        state=scan.state,
        tool_name=scan.tool_name,
        tool_version=scan.tool_version,
        raw_output_sha256=scan.raw_output_sha256,
        raw_output_size_bytes=scan.raw_output_size_bytes,
        last_error_code=scan.last_error_code,
        started_at=scan.started_at,
        completed_at=scan.completed_at,
        findings_total=findings_total,
    )


@router.get(
    "/{scan_job_id}/vulnerabilities",
    response_model=VulnerabilityFindingListResponse,
)
def list_vulnerability_findings(
    tenant_id: UUID,
    scan_job_id: UUID,
    _: Annotated[Membership, Depends(require_tenant_roles(*READ_ROLES))],
    db: Annotated[Session, Depends(get_db)],
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
    finding_status: VulnerabilityFindingStatus | None = None,
) -> VulnerabilityFindingListResponse:
    scan = _get_scan(db, tenant_id=tenant_id, scan_job_id=scan_job_id)
    query = select(ScanVulnerabilityFinding).where(
        ScanVulnerabilityFinding.vulnerability_scan_id == scan.id
    )
    count_query = select(func.count()).select_from(ScanVulnerabilityFinding).where(
        ScanVulnerabilityFinding.vulnerability_scan_id == scan.id
    )
    if finding_status is not None:
        query = query.where(ScanVulnerabilityFinding.status == finding_status)
        count_query = count_query.where(ScanVulnerabilityFinding.status == finding_status)
    total = db.scalar(count_query) or 0
    findings = list(
        db.scalars(
            query.order_by(
                ScanVulnerabilityFinding.vulnerability_id,
                ScanVulnerabilityFinding.component_purl,
                ScanVulnerabilityFinding.id,
            )
            .offset(offset)
            .limit(limit)
        )
    )
    intelligence_by_finding: dict[UUID, list[VulnerabilityFindingIntelligence]] = {}
    risk_by_finding: dict[UUID, VulnerabilityRiskAssessment] = {}
    if findings:
        finding_ids = [finding.id for finding in findings]
        for item in db.scalars(
            select(VulnerabilityFindingIntelligence).where(
                VulnerabilityFindingIntelligence.finding_id.in_(finding_ids)
            )
        ):
            intelligence_by_finding.setdefault(item.finding_id, []).append(item)
        risk_by_finding = {
            item.finding_id: item
            for item in db.scalars(
                select(VulnerabilityRiskAssessment).where(
                    VulnerabilityRiskAssessment.finding_id.in_(finding_ids)
                )
            )
        }
    return VulnerabilityFindingListResponse(
        scan=_scan_response(db, scan),
        total=total,
        limit=limit,
        offset=offset,
        findings=[
            VulnerabilityFindingResponse(
                id=finding.id,
                component_id=finding.component_id,
                vulnerability_id=finding.vulnerability_id,
                source=finding.source,
                component_purl=finding.component_purl,
                installed_version=finding.installed_version,
                affected_range=finding.affected_range,
                affected_ranges=finding.affected_ranges,
                fixed_version=finding.fixed_version,
                fixed_versions=finding.fixed_versions,
                severity=finding.severity,
                severity_raw=finding.severity_raw,
                cvss_score=finding.cvss_score,
                cvss_vector=finding.cvss_vector,
                cvss_metadata=finding.cvss_metadata,
                published_at=finding.published_at,
                modified_at=finding.modified_at,
                references=finding.references,
                intelligence_conflicts=finding.intelligence_conflicts,
                status=finding.status,
                closed_in_scan_id=finding.closed_in_scan_id,
                intelligence=[
                    VulnerabilityIntelligenceResponse(
                        provider=item.provider,
                        status=item.status,
                        matched_ids=item.matched_ids,
                        evidence=item.evidence,
                        source_url=item.source_url,
                        catalog_version=item.catalog_version,
                        source_updated_at=item.source_updated_at,
                        checked_at=item.checked_at,
                        stale=item.stale,
                    )
                    for item in intelligence_by_finding.get(finding.id, [])
                ],
                risk=(
                    VulnerabilityRiskResponse(
                        score=risk_by_finding[finding.id].score,
                        band=risk_by_finding[finding.id].band,
                        model_version=risk_by_finding[finding.id].model_version,
                        original_cvss_severity=(
                            risk_by_finding[finding.id].original_cvss_severity
                        ),
                        factors=risk_by_finding[finding.id].factors,
                        missing_inputs=risk_by_finding[finding.id].missing_inputs,
                        vex_resolution=risk_by_finding[finding.id].vex_resolution,
                        input_evidence=risk_by_finding[finding.id].input_evidence,
                        explanation=risk_by_finding[finding.id].explanation,
                        calculated_at=risk_by_finding[finding.id].calculated_at,
                    )
                    if finding.id in risk_by_finding
                    else None
                ),
            )
            for finding in findings
        ],
    )


@router.get("/{scan_job_id}/vulnerabilities/raw")
def download_vulnerability_scan_output(
    tenant_id: UUID,
    scan_job_id: UUID,
    _: Annotated[Membership, Depends(require_tenant_roles(*READ_ROLES))],
    db: Annotated[Session, Depends(get_db)],
) -> FileResponse:
    scan = _get_scan(db, tenant_id=tenant_id, scan_job_id=scan_job_id)
    if scan.raw_output_key is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Raw vulnerability scan output is not available",
        )
    try:
        artifact = resolve_grype_artifact(scan.raw_output_key)
    except ArtifactStorageError as error:
        logger.error(
            "grype_artifact_unavailable",
            scan_job_id=str(scan_job_id),
        )
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Raw vulnerability scan output is unavailable",
        ) from error
    return FileResponse(
        artifact,
        media_type="application/json",
        filename=f"{scan_job_id}.grype.json",
        headers={"ETag": f'"{scan.raw_output_sha256}"'} if scan.raw_output_sha256 else {},
    )
