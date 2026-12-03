from datetime import datetime
from uuid import UUID

from pydantic import EmailStr, Field, field_validator

from app.db.models.identity import Role
from app.schemas.common import APIModel


class TenantCreateRequest(APIModel):
    name: str = Field(min_length=1, max_length=120)

    @field_validator("name")
    @classmethod
    def trim_name(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("Tenant name cannot be blank")
        return value


class TenantResponse(APIModel):
    id: UUID
    name: str
    created_at: datetime


class MembershipCreateRequest(APIModel):
    email: EmailStr
    role: Role

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: EmailStr) -> str:
        return str(value).strip().lower()


class MembershipUpdateRequest(APIModel):
    role: Role


class MembershipResponse(APIModel):
    id: UUID
    tenant_id: UUID
    user_id: UUID
    email: EmailStr
    role: Role
    created_at: datetime
