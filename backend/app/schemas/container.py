from datetime import datetime
from uuid import UUID

from pydantic import Field, SecretStr, field_validator, model_validator

from app.db.models.container import (
    ContainerImageStatus,
    ContainerRemediationStatus,
    ContainerScanState,
)
from app.integrations.container_image_ref import (
    InvalidImageReference,
    parse_image_reference,
)
from app.schemas.common import APIModel


class ContainerImageCreateRequest(APIModel):
    reference: str = Field(min_length=1, max_length=512)
    digest: str | None = Field(default=None, max_length=71)
    registry_username: SecretStr | None = Field(default=None, max_length=256)
    registry_password: SecretStr | None = Field(default=None, max_length=4096)

    @model_validator(mode="after")
    def credentials_are_paired(self) -> "ContainerImageCreateRequest":
        if (self.registry_username is None) != (self.registry_password is None):
            raise ValueError("Both registry username and password are required")
        try:
            parsed = parse_image_reference(self.reference, self.digest)
        except InvalidImageReference as error:
            raise ValueError("Invalid container image reference or digest") from error
        self.reference = parsed.reference
        self.digest = parsed.digest
        return self


class ContainerImageResponse(APIModel):
    id: UUID
    repository_id: UUID
    reference: str
    digest: str | None
    registry_host: str
    status: ContainerImageStatus
    has_registry_credentials: bool
    created_at: datetime
    updated_at: datetime


class ContainerScanResponse(APIModel):
    id: UUID
    image_id: UUID
    repository_id: UUID
    requested_digest: str | None
    scanned_digest: str | None
    state: ContainerScanState
    attempt_count: int
    max_attempts: int
    tool_version: str | None
    report_sha256: str | None
    report_size_bytes: int | None
    last_error_code: str | None
    created_at: datetime
    started_at: datetime | None
    completed_at: datetime | None
    findings_total: int


class ContainerFindingResponse(APIModel):
    id: UUID
    container_scan_id: UUID
    fingerprint: str
    finding_type: str
    vulnerability_id: str
    source: str | None
    component_name: str | None
    component_purl: str | None
    installed_version: str | None
    fixed_version: str | None
    package_type: str | None
    package_class: str | None
    target: str | None
    severity: str | None
    severity_raw: str | None
    cvss_score: float | None
    cvss_vector: str | None
    cvss_metadata: list[dict[str, str | float | None]]
    published_at: datetime | None
    modified_at: datetime | None
    title: str | None
    description: str | None
    references: list[str]
    misconfiguration_type: str | None
    resolution: str | None
    remediation_status: ContainerRemediationStatus
    updated_by_user_id: UUID | None
    created_at: datetime
    updated_at: datetime


class ContainerFindingListResponse(APIModel):
    scan: ContainerScanResponse
    total: int
    limit: int
    offset: int
    findings: list[ContainerFindingResponse]


class ContainerScanHistoryResponse(APIModel):
    total: int
    limit: int
    offset: int
    scans: list[ContainerScanResponse]


class ContainerRemediationRequest(APIModel):
    status: ContainerRemediationStatus
    justification: str = Field(min_length=8, max_length=2000)

    @field_validator("justification")
    @classmethod
    def justification_not_blank(cls, value: str) -> str:
        normalized = value.strip()
        if not normalized:
            raise ValueError("A remediation justification is required")
        return normalized
