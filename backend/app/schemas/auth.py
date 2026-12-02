from pydantic import EmailStr, Field, field_validator
from uuid import UUID

from app.schemas.common import APIModel


class UserRegisterRequest(APIModel):
    email: EmailStr
    password: str = Field(min_length=12, max_length=128)

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: EmailStr) -> str:
        return str(value).strip().lower()


class UserResponse(APIModel):
    id: UUID
    email: EmailStr


class TokenRequest(APIModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: EmailStr) -> str:
        return str(value).strip().lower()


class TokenResponse(APIModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
