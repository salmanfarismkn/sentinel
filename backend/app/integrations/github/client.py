from collections.abc import Mapping
from typing import Any
from urllib.parse import quote

import httpx

from app.core import config
from app.integrations.github.credentials import GitHubTokenProvider


class GitHubAPIError(Exception):
    def __init__(
        self,
        *,
        status_code: int,
        rate_limited: bool = False,
        retry_after: str | None = None,
    ) -> None:
        self.status_code = status_code
        self.rate_limited = rate_limited
        self.retry_after = retry_after
        super().__init__("GitHub API request failed")


class GitHubAPIClient:
    def __init__(
        self,
        token_provider: GitHubTokenProvider,
        *,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._token_provider = token_provider
        self._client = httpx.Client(
            base_url=config.get_settings().github_api_url.rstrip("/"),
            headers={
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "Sentinel",
            },
            timeout=httpx.Timeout(10.0, connect=3.0),
            transport=transport,
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "GitHubAPIClient":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def get_authenticated_user(self) -> Mapping[str, Any]:
        data = self._get_json("/user")
        if not isinstance(data.get("id"), int) or not isinstance(data.get("login"), str):
            raise GitHubAPIError(status_code=502)
        return data

    def get_repository(self, owner: str, repository: str) -> Mapping[str, Any]:
        path = f"/repos/{quote(owner, safe='')}/{quote(repository, safe='')}"
        return self._get_json(path)

    def _get_json(self, path: str) -> Mapping[str, Any]:
        try:
            response = self._client.get(
                path,
                headers={"Authorization": f"Bearer {self._token_provider.get_token()}"},
            )
        except httpx.RequestError as error:
            raise GitHubAPIError(status_code=0) from error

        if response.status_code >= 400:
            retry_after = response.headers.get("Retry-After")
            remaining = response.headers.get("X-RateLimit-Remaining")
            rate_limited = response.status_code == 429 or (
                response.status_code == 403 and (remaining == "0" or retry_after is not None)
            )
            raise GitHubAPIError(
                status_code=response.status_code,
                rate_limited=rate_limited,
                retry_after=retry_after,
            )
        try:
            data = response.json()
        except ValueError as error:
            raise GitHubAPIError(status_code=502) from error
        if not isinstance(data, dict):
            raise GitHubAPIError(status_code=502)
        return data
