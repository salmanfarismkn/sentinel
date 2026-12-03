from dataclasses import dataclass
import json
from typing import Any

from app.core.config import get_settings
from app.integrations.intelligence.http import (
    IntelligenceHTTPClient,
    IntelligenceInvalidResponse,
)

CISA_KEV_SOURCE_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)


@dataclass(frozen=True)
class KEVCatalogResponse:
    not_modified: bool
    payload: dict[str, Any] | None
    etag: str | None
    last_modified: str | None


class CISAKEVClient:
    def __init__(
        self,
        *,
        http: IntelligenceHTTPClient | None = None,
        catalog_url: str | None = None,
    ) -> None:
        self._http = http or IntelligenceHTTPClient()
        self._owns_http = http is None
        self._catalog_url = catalog_url or get_settings().cisa_kev_catalog_url

    def close(self) -> None:
        if self._owns_http:
            self._http.close()

    def __enter__(self) -> "CISAKEVClient":
        return self

    def __exit__(self, *_args: object) -> None:
        del _args
        self.close()

    def fetch_catalog(
        self,
        *,
        etag: str | None = None,
        last_modified: str | None = None,
    ) -> KEVCatalogResponse:
        headers: dict[str, str] = {"Accept": "application/json"}
        if etag:
            headers["If-None-Match"] = etag
        if last_modified:
            headers["If-Modified-Since"] = last_modified
        response = self._http.request(
            "GET",
            self._catalog_url,
            headers=headers,
            allow_not_modified=True,
        )
        response_etag = response.headers.get("ETag") or etag
        response_last_modified = response.headers.get("Last-Modified") or last_modified
        if response.status_code == 304:
            return KEVCatalogResponse(
                not_modified=True,
                payload=None,
                etag=response_etag,
                last_modified=response_last_modified,
            )
        try:
            payload = json.loads(response.content)
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise IntelligenceInvalidResponse from error
        if not isinstance(payload, dict) or not all(
            isinstance(key, str) for key in payload
        ):
            raise IntelligenceInvalidResponse
        return KEVCatalogResponse(
            not_modified=False,
            payload=payload,
            etag=response_etag,
            last_modified=response_last_modified,
        )
