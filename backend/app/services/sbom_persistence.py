import hashlib
from uuid import UUID

from sqlalchemy.orm import Session

from app.db.models import ScanSBOM, ScanSBOMComponent, ScanSBOMDependency
from app.services.sbom_validation import NormalizedSBOM


def add_sbom_records(
    db: Session,
    *,
    tenant_id: UUID,
    repository_id: UUID,
    scan_job_id: UUID,
    commit_sha: str,
    content_size_bytes: int,
    sha256: str,
    artifact_key: str,
    normalized: NormalizedSBOM,
) -> ScanSBOM:
    sbom = ScanSBOM(
        tenant_id=tenant_id,
        repository_id=repository_id,
        scan_job_id=scan_job_id,
        commit_sha=commit_sha,
        generated_at=normalized.generated_at,
        format="CycloneDX",
        sha256=sha256,
        artifact_key=artifact_key,
        artifact_size_bytes=content_size_bytes,
        component_count=len(normalized.components),
        dependency_count=len(normalized.dependencies),
        tool_name="syft",
        tool_version=normalized.tool_version,
    )
    db.add(sbom)
    db.flush()
    db.add_all(
        [
            ScanSBOMComponent(
                scan_sbom_id=sbom.id,
                component_key=component.component_key,
                bom_ref=component.bom_ref,
                name=component.name,
                version=component.version,
                type=component.type,
                purl=component.purl,
                scope=component.scope,
                supplier=component.supplier,
                licenses=component.licenses,
                hashes=component.hashes,
            )
            for component in normalized.components
        ]
    )
    db.add_all(
        [
            ScanSBOMDependency(
                scan_sbom_id=sbom.id,
                source_key=hashlib.sha256(source_ref.encode("utf-8")).hexdigest(),
                target_key=hashlib.sha256(target_ref.encode("utf-8")).hexdigest(),
                source_ref=source_ref,
                target_ref=target_ref,
            )
            for source_ref, target_ref in normalized.dependencies
        ]
    )
    return sbom
