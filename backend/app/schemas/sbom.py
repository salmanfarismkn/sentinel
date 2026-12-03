from datetime import datetime
from uuid import UUID

from pydantic import Field

from app.schemas.common import APIModel


class ScanSBOMMetadataResponse(APIModel):
    id: UUID
    scan_job_id: UUID
    repository_id: UUID
    commit_sha: str
    generated_at: datetime
    format: str
    sha256: str
    artifact_size_bytes: int
    component_count: int
    dependency_count: int
    tool_name: str
    tool_version: str


class ScanSBOMComponentResponse(APIModel):
    id: UUID
    bom_ref: str | None
    name: str
    version: str | None
    type: str
    purl: str | None
    supplier: str | None
    licenses: list[str]
    hashes: list[dict[str, str]]


class ScanSBOMDependencyResponse(APIModel):
    source_ref: str
    target_ref: str


class ScanSBOMComponentListResponse(APIModel):
    sbom: ScanSBOMMetadataResponse
    total: int
    limit: int
    offset: int
    components: list[ScanSBOMComponentResponse] = Field(default_factory=list)


class ScanSBOMDependencyListResponse(APIModel):
    sbom: ScanSBOMMetadataResponse
    total: int
    limit: int
    offset: int
    dependencies: list[ScanSBOMDependencyResponse] = Field(default_factory=list)
