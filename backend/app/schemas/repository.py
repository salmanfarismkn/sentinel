from datetime import datetime
from typing import Any
from urllib.parse import urlsplit
from uuid import UUID

from pydantic import ConfigDict, Field, field_validator, model_validator

from app.db.models.repository import RepositoryProvider, RepositoryStatus, RepositoryVisibility
from app.schemas.common import APIModel


def validate_clone_url(value: str) -> str:
    value = value.strip()
    parsed = urlsplit(value)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("clone_url must be an HTTPS URL without embedded credentials")
    return value


class RepositoryCreateRequest(APIModel):
    provider: RepositoryProvider
    external_repository_id: str = Field(min_length=1, max_length=255)
    full_name: str = Field(min_length=1, max_length=255)
    clone_url: str = Field(min_length=1, max_length=2048)
    default_branch: str = Field(min_length=1, max_length=255)
    visibility: RepositoryVisibility

    @field_validator("external_repository_id", "full_name", "default_branch")
    @classmethod
    def trim_required_values(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("Value cannot be blank")
        return value

    @field_validator("clone_url")
    @classmethod
    def validate_url(cls, value: str) -> str:
        return validate_clone_url(value)


class RepositoryUpdateRequest(APIModel):
    full_name: str | None = Field(default=None, min_length=1, max_length=255)
    clone_url: str | None = Field(default=None, min_length=1, max_length=2048)
    default_branch: str | None = Field(default=None, min_length=1, max_length=255)
    visibility: RepositoryVisibility | None = None

    @model_validator(mode="after")
    def validate_patch(self) -> "RepositoryUpdateRequest":
        if not self.model_fields_set:
            raise ValueError("At least one repository field must be provided")
        if any(getattr(self, field) is None for field in self.model_fields_set):
            raise ValueError("Repository fields cannot be null")
        for field in ("full_name", "default_branch"):
            value = getattr(self, field)
            if value is not None and not value.strip():
                raise ValueError(f"{field} cannot be blank")
        if self.clone_url is not None:
            validate_clone_url(self.clone_url)
        return self

    model_config = ConfigDict(extra="forbid")


class RepositoryResponse(APIModel):
    model_config = ConfigDict(from_attributes=True, extra="forbid")

    id: UUID
    tenant_id: UUID
    provider: RepositoryProvider
    external_repository_id: str
    full_name: str
    clone_url: str
    default_branch: str
    visibility: RepositoryVisibility
    status: RepositoryStatus
    created_at: datetime
    updated_at: datetime


class AuditEventResponse(APIModel):
    model_config = ConfigDict(from_attributes=True, extra="forbid")

    id: UUID
    tenant_id: UUID | None
    actor_user_id: UUID | None
    action: str
    resource_type: str
    resource_id: str | None
    event_metadata: dict[str, Any]
    created_at: datetime
