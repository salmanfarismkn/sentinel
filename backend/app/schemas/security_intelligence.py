from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import Field

from app.schemas.common import APIModel


IntelligenceProviderName = Literal["OSV", "CISA_KEV"]
IntelligenceRequestStateName = Literal[
    "QUEUED",
    "RUNNING",
    "RETRYING",
    "COMPLETED",
    "FAILED",
]


class IntelligenceRefreshCreateRequest(APIModel):
    providers: list[IntelligenceProviderName] = Field(
        default_factory=lambda: ["OSV", "CISA_KEV"],
        min_length=1,
        max_length=2,
    )


class IntelligenceRefreshResponse(APIModel):
    id: UUID
    provider: IntelligenceProviderName
    request_source: Literal["MANUAL", "SCHEDULED", "SCAN"]
    state: IntelligenceRequestStateName
    attempt_count: int
    last_error_code: str | None
    created_at: datetime
    completed_at: datetime | None


class IntelligenceRefreshListResponse(APIModel):
    requests: list[IntelligenceRefreshResponse] = Field(default_factory=list)
