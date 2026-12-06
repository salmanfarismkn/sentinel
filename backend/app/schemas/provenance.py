from datetime import datetime
from typing import Annotated, Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, StringConstraints


WorkflowIdentity = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=512)]


class ProvenanceVerificationRequest(BaseModel):
    workflow_identity: WorkflowIdentity


class ProvenanceVerificationResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    scan_job_id: UUID
    scan_sbom_id: UUID
    artifact_sha256: str
    repository_full_name: str
    commit_sha: str
    workflow_identity: str
    predicate_type: str | None
    status: Literal["VERIFIED", "REJECTED", "ERROR"]
    error_code: str | None
    verifier: str
    verifier_version: str
    evidence: dict[str, Any]
    checked_at: datetime
    created_at: datetime


class ProvenanceVerificationListResponse(BaseModel):
    scan_job_id: UUID
    total: int
    limit: int
    offset: int
    verifications: list[ProvenanceVerificationResponse]
