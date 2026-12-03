from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, SecretStr


class GitHubWebhookRepository(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: int = Field(gt=0)


class GitHubPushEvent(BaseModel):
    model_config = ConfigDict(extra="ignore")

    ref: str
    after: str
    deleted: bool = False
    repository: GitHubWebhookRepository


class GitHubPullRequestHead(BaseModel):
    model_config = ConfigDict(extra="ignore")

    sha: str
    ref: str


class GitHubPullRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")

    number: int = Field(gt=0)
    head: GitHubPullRequestHead


class GitHubPullRequestEvent(BaseModel):
    model_config = ConfigDict(extra="ignore")

    action: str
    repository: GitHubWebhookRepository
    pull_request: GitHubPullRequest


class GitHubTokenRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    token: SecretStr = Field(min_length=1, max_length=512, repr=False)


class GitHubIntegrationResponse(BaseModel):
    connected: Literal[True]
    github_login: str


class GitHubWebhookResponse(BaseModel):
    delivery_id: str
    accepted: bool
    duplicate: bool
    scan_job_id: str | None = None
    scan_job_ids: list[str] = Field(default_factory=list)
