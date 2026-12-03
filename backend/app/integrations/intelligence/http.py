from collections.abc import Callable, Mapping
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import time

import httpx

from app.core.config import get_settings


class IntelligenceClientError(Exception):
    error_code = "intelligence_client_error"


class IntelligenceUnavailable(IntelligenceClientError):
    error_code = "intelligence_unavailable"


class IntelligenceInvalidResponse(IntelligenceClientError):
    error_code = "intelligence_invalid_response"


class IntelligenceHTTPClient:
    def __init__(
        self,
        *,
        client: httpx.Client | None = None,
        timeout_seconds: int | None = None,
        max_retries: int | None = None,
        max_response_bytes: int | None = None,
        sleeper: Callable[[float], None] = time.sleep,
    ) -> None:
        settings = get_settings()
        self._client = client or httpx.Client(
            timeout=timeout_seconds or settings.intelligence_http_timeout_seconds,
            follow_redirects=False,
            headers={"User-Agent": "Sentinel-Security-Intelligence/1.0"},
        )
        self._owns_client = client is None
        self._max_retries = max_retries or settings.intelligence_http_max_retries
        self._max_response_bytes = (
            max_response_bytes or settings.intelligence_max_response_bytes
        )
        self._retry_base_seconds = settings.intelligence_retry_base_seconds
        self._retry_max_seconds = settings.intelligence_retry_max_seconds
        self._sleeper = sleeper

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def __enter__(self) -> "IntelligenceHTTPClient":
        return self

    def __exit__(self, *_args: object) -> None:
        del _args
        self.close()

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        json_body: object | None = None,
        allow_not_modified: bool = False,
    ) -> httpx.Response:
        for attempt in range(1, self._max_retries + 1):
            try:
                response = self._client.request(
                    method,
                    url,
                    headers=headers,
                    json=json_body,
                )
            except httpx.HTTPError as error:
                if attempt >= self._max_retries:
                    raise IntelligenceUnavailable from error
                self._sleeper(self._backoff(attempt))
                continue

            if allow_not_modified and response.status_code == 304:
                return response
            if response.status_code == 429 or 500 <= response.status_code <= 599:
                if attempt >= self._max_retries:
                    raise IntelligenceUnavailable
                self._sleeper(
                    self._retry_after(response.headers, attempt)
                )
                continue
            if response.status_code >= 400:
                raise IntelligenceUnavailable
            if len(response.content) > self._max_response_bytes:
                raise IntelligenceInvalidResponse
            return response
        raise IntelligenceUnavailable

    def _backoff(self, attempt: int) -> float:
        return min(
            self._retry_base_seconds * (2 ** (attempt - 1)),
            self._retry_max_seconds,
        )

    def _retry_after(self, headers: Mapping[str, str], attempt: int) -> float:
        value = headers.get("Retry-After")
        if value is not None:
            try:
                return min(max(float(value), 0.0), self._retry_max_seconds)
            except ValueError:
                try:
                    retry_time = parsedate_to_datetime(value)
                    if retry_time.tzinfo is None:
                        retry_time = retry_time.replace(tzinfo=timezone.utc)
                    seconds = (retry_time - datetime.now(timezone.utc)).total_seconds()
                    return min(max(seconds, 0.0), self._retry_max_seconds)
                except (TypeError, ValueError, OverflowError):
                    pass
        return self._backoff(attempt)
