from dataclasses import dataclass
import hashlib
import json
from typing import Any
from urllib.parse import quote

from app.core.config import get_settings
from app.integrations.intelligence.http import (
    IntelligenceHTTPClient,
    IntelligenceInvalidResponse,
)

OSV_SOURCE_URL = "https://osv.dev"


@dataclass(frozen=True)
class OSVPackageQuery:
    ecosystem: str
    package_name: str
    version: str

    @property
    def cache_key(self) -> str:
        identity = json.dumps(
            [self.ecosystem.casefold(), self.package_name, self.version],
            ensure_ascii=True,
            separators=(",", ":"),
        )
        return hashlib.sha256(identity.encode("utf-8")).hexdigest()

    def as_query(self) -> dict[str, object]:
        return {
            "package": {
                "ecosystem": self.ecosystem,
                "name": self.package_name,
            },
            "version": self.version,
        }


@dataclass(frozen=True)
class OSVVulnerabilityReference:
    vulnerability_id: str
    modified: str | None


class OSVClient:
    def __init__(
        self,
        *,
        http: IntelligenceHTTPClient | None = None,
        api_url: str | None = None,
        max_pages_per_query: int = 20,
    ) -> None:
        self._http = http or IntelligenceHTTPClient()
        self._owns_http = http is None
        self._api_url = (api_url or get_settings().osv_api_url).rstrip("/")
        self._max_pages_per_query = max_pages_per_query

    def close(self) -> None:
        if self._owns_http:
            self._http.close()

    def __enter__(self) -> "OSVClient":
        return self

    def __exit__(self, *_args: object) -> None:
        del _args
        self.close()

    def query_batch(
        self,
        queries: list[OSVPackageQuery],
    ) -> list[list[OSVVulnerabilityReference]]:
        if not queries:
            return []
        results: list[list[OSVVulnerabilityReference]] = [
            [] for _ in queries
        ]
        seen_ids: list[set[str]] = [set() for _ in queries]
        pending: list[tuple[int, str | None]] = [
            (index, None) for index in range(len(queries))
        ]
        pages = [0 for _ in queries]
        while pending:
            request_items: list[dict[str, object]] = []
            for index, page_token in pending:
                item = queries[index].as_query()
                if page_token is not None:
                    item["page_token"] = page_token
                request_items.append(item)
            response = self._http.request(
                "POST",
                f"{self._api_url}/v1/querybatch",
                json_body={"queries": request_items},
            )
            payload = _response_mapping(response.content)
            batch_results = payload.get("results")
            if not isinstance(batch_results, list) or len(batch_results) != len(pending):
                raise IntelligenceInvalidResponse
            next_pending: list[tuple[int, str | None]] = []
            for (query_index, _), result_value in zip(
                pending,
                batch_results,
                strict=True,
            ):
                result = _mapping(result_value)
                vulnerabilities = result.get("vulns", [])
                if not isinstance(vulnerabilities, list):
                    raise IntelligenceInvalidResponse
                for vuln_value in vulnerabilities:
                    vuln = _mapping(vuln_value)
                    vulnerability_id = vuln.get("id")
                    modified = vuln.get("modified")
                    if (
                        not isinstance(vulnerability_id, str)
                        or not vulnerability_id
                        or len(vulnerability_id) > 128
                        or (modified is not None and not isinstance(modified, str))
                    ):
                        raise IntelligenceInvalidResponse
                    reference = OSVVulnerabilityReference(
                        vulnerability_id=vulnerability_id,
                        modified=modified,
                    )
                    if reference.vulnerability_id not in seen_ids[query_index]:
                        results[query_index].append(reference)
                        seen_ids[query_index].add(reference.vulnerability_id)
                page_token = result.get("next_page_token")
                if page_token is not None:
                    if not isinstance(page_token, str) or not page_token or len(page_token) > 1024:
                        raise IntelligenceInvalidResponse
                    pages[query_index] += 1
                    if pages[query_index] >= self._max_pages_per_query:
                        raise IntelligenceInvalidResponse
                    next_pending.append((query_index, page_token))
            pending = next_pending
        return results

    def get_vulnerability(self, vulnerability_id: str) -> dict[str, Any]:
        response = self._http.request(
            "GET",
            f"{self._api_url}/v1/vulns/{quote(vulnerability_id, safe='')}",
        )
        payload = _response_mapping(response.content)
        response_id = payload.get("id")
        if (
            not isinstance(response_id, str)
            or response_id.casefold() != vulnerability_id.casefold()
        ):
            raise IntelligenceInvalidResponse
        aliases = payload.get("aliases", [])
        if not isinstance(aliases, list) or any(
            not isinstance(alias, str) or not alias or len(alias) > 128
            for alias in aliases
        ):
            raise IntelligenceInvalidResponse
        affected = payload.get("affected", [])
        if not isinstance(affected, list) or any(
            not isinstance(item, dict) for item in affected
        ):
            raise IntelligenceInvalidResponse
        references = payload.get("references", [])
        if not isinstance(references, list):
            raise IntelligenceInvalidResponse
        for reference in references:
            if not isinstance(reference, dict) or not isinstance(reference.get("url"), str):
                raise IntelligenceInvalidResponse
        for field in ("published", "modified"):
            if payload.get(field) is not None and not isinstance(payload[field], str):
                raise IntelligenceInvalidResponse
        if payload.get("summary") is not None and not isinstance(payload["summary"], str):
            raise IntelligenceInvalidResponse
        return payload


def _mapping(value: object) -> dict[str, Any]:
    if isinstance(value, dict) and all(isinstance(key, str) for key in value):
        return value
    raise IntelligenceInvalidResponse


def _response_mapping(content: bytes) -> dict[str, Any]:
    try:
        return _mapping(json.loads(content))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise IntelligenceInvalidResponse from error
