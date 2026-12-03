from datetime import datetime
from uuid import UUID

from pydantic import Field, field_validator

from app.db.models import ScanJobStageState, ScanJobState
from app.schemas.common import APIModel


class ScanJobCreateRequest(APIModel):
    commit_sha: str = Field(pattern=r"^[0-9a-fA-F]{40}$")
    branch: str = Field(min_length=1, max_length=255)
    scan_profile: str = Field(default="default", min_length=1, max_length=100)

    @field_validator("commit_sha")
    @classmethod
    def normalize_sha(cls, value: str) -> str:
        return value.lower()

    @field_validator("branch", "scan_profile")
    @classmethod
    def validate_text_values(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("Value cannot be blank")
        return value


class ScanJobStageResponse(APIModel):
    id: UUID
    attempt_number: int
    stage_name: str
    state: ScanJobStageState
    started_at: datetime
    completed_at: datetime | None
    duration_ms: int | None
    error_code: str | None


class ScanJobResponse(APIModel):
    id: UUID
    tenant_id: UUID
    repository_id: UUID
    commit_sha: str
    branch: str
    scan_profile: str
    source_event: str
    state: ScanJobState
    attempt_count: int
    max_attempts: int
    last_error_code: str | None
    created_at: datetime
    queued_at: datetime | None
    started_at: datetime | None
    next_attempt_at: datetime | None
    completed_at: datetime | None
    stages: list[ScanJobStageResponse] = Field(default_factory=list)
