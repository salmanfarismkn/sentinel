from datetime import datetime
from uuid import UUID

from pydantic import Field, field_validator

from app.db.models.secret import SecretFindingStatus
from app.schemas.common import APIModel


class SecretFindingOccurrenceResponse(APIModel):
    scan_job_id: UUID
    commit_sha: str
    file_path: str
    line_number: int
    redacted_evidence: str
    detected_at: datetime


class SecretFindingResponse(APIModel):
    id: UUID
    repository_id: UUID
    scan_profile: str
    branch: str
    finding_type: str
    file_path: str
    line_number: int
    rule_id: str
    redacted_evidence: str
    fingerprint: str
    status: SecretFindingStatus
    first_seen_at: datetime
    last_seen_at: datetime
    suppressed: bool
    suppressed_at: datetime | None
    suppression_justification: str | None
    occurrences: list[SecretFindingOccurrenceResponse] = Field(default_factory=list)


class SecretFindingListResponse(APIModel):
    total: int
    limit: int
    offset: int
    findings: list[SecretFindingResponse] = Field(default_factory=list)


class SecretSuppressionRequest(APIModel):
    justification: str = Field(min_length=8, max_length=2000)

    @field_validator("justification")
    @classmethod
    def validate_justification(cls, value: str) -> str:
        normalized = value.strip()
        if not normalized:
            raise ValueError("A suppression justification is required")
        return normalized
