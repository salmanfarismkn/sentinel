from collections.abc import Mapping
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from app.db.models import RepositoryVisibility
from app.schemas.repository import validate_clone_url


class GitHubRepositoryMetadata(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: int = Field(gt=0)
    full_name: str = Field(min_length=1, max_length=255)
    clone_url: str = Field(min_length=1, max_length=2048)
    default_branch: str = Field(min_length=1, max_length=255)
    visibility: str | None = None
    private: bool

    @field_validator("clone_url")
    @classmethod
    def require_https_clone_url(cls, value: str) -> str:
        return validate_clone_url(value)

    def normalized_visibility(self) -> RepositoryVisibility:
        value = self.visibility or ("private" if self.private else "public")
        try:
            return RepositoryVisibility(value)
        except ValueError as error:
            raise ValueError("Unsupported GitHub repository visibility") from error


def parse_repository_metadata(data: Mapping[str, Any]) -> GitHubRepositoryMetadata:
    try:
        return GitHubRepositoryMetadata.model_validate(data)
    except ValidationError as error:
        raise ValueError("GitHub returned invalid repository metadata") from error
