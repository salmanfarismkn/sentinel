from datetime import datetime
from enum import Enum
from uuid import UUID

from pydantic import Field, field_validator, model_validator

from app.schemas.common import APIModel


class CIScope(str, Enum):
    SCAN_SUBMIT = "scan:submit"
    SCAN_READ = "scan:read"
    DECISION_EVALUATE = "decision:evaluate"


DEFAULT_CI_SCOPES = [
    CIScope.SCAN_SUBMIT,
    CIScope.SCAN_READ,
    CIScope.DECISION_EVALUATE,
]


class CIRepositoryCredentialCreateRequest(APIModel):
    name: str = Field(min_length=1, max_length=120)
    scopes: list[CIScope] = Field(default_factory=lambda: list(DEFAULT_CI_SCOPES), min_length=1)
    expires_at: datetime | None = None

    @field_validator("name")
    @classmethod
    def normalize_name(cls, value: str) -> str:
        normalized = value.strip()
        if not normalized:
            raise ValueError("Credential name must not be blank")
        return normalized

    @model_validator(mode="after")
    def validate_credential(self) -> "CIRepositoryCredentialCreateRequest":
        if len(set(self.scopes)) != len(self.scopes):
            raise ValueError("Credential scopes must be unique")
        if self.expires_at is not None and (
            self.expires_at.tzinfo is None or self.expires_at.utcoffset() is None
        ):
            raise ValueError("expires_at must include a timezone")
        return self


class CIRepositoryCredentialResponse(APIModel):
    id: UUID
    repository_id: UUID
    name: str
    scopes: list[CIScope]
    expires_at: datetime | None
    revoked_at: datetime | None
    created_at: datetime


class CIRepositoryCredentialCreatedResponse(CIRepositoryCredentialResponse):
    token: str


class CIRepositoryCredentialListResponse(APIModel):
    credentials: list[CIRepositoryCredentialResponse]


class CIScanSubmissionResponse(APIModel):
    scan_id: UUID
    repository_id: UUID
    commit_sha: str
    scan_profile: str
    status: str
    created: bool


class CIScanSubmissionMetadata(APIModel):
    commit_sha: str = Field(pattern=r"^[0-9a-fA-F]{40}$")
    branch: str = Field(min_length=1, max_length=255)
    scan_profile: str = Field(default="ci-sbom", min_length=1, max_length=100)

    @field_validator("commit_sha")
    @classmethod
    def normalize_sha(cls, value: str) -> str:
        return value.lower()

    @field_validator("branch", "scan_profile")
    @classmethod
    def normalize_text(cls, value: str) -> str:
        normalized = value.strip()
        if not normalized:
            raise ValueError("Value cannot be blank")
        return normalized


class CIScanStatusResponse(APIModel):
    scan_id: UUID
    repository_id: UUID
    commit_sha: str
    status: str
    terminal: bool
    completed_at: datetime | None
    error_code: str | None = None


class CIGateOutcome(str, Enum):
    PASS = "PASS"
    WARN = "WARN"
    BLOCK = "BLOCK"
    ERROR = "ERROR"


class CIGateDecisionResponse(APIModel):
    outcome: CIGateOutcome
    exit_code: int = Field(ge=0)
    reason_code: str
    scan_id: UUID
    repository_id: UUID
    commit_sha: str
    policy_id: UUID
    policy_version: int | None
    decision_id: UUID | None
    triggered_rules: list[dict[str, object]]
    rejected_evidence: list[dict[str, object]]
    relevant_findings: list[dict[str, object]]
