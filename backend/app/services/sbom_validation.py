import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Mapping


_SPEC_VERSION = re.compile(r"^\d+\.\d+$")


class InvalidSBOM(Exception):
    error_code = "invalid_sbom"


@dataclass
class NormalizedComponent:
    component_key: str
    bom_ref: str | None
    name: str
    version: str | None
    type: str
    purl: str | None
    supplier: str | None
    licenses: list[str] = field(default_factory=list)
    hashes: list[dict[str, str]] = field(default_factory=list)
    scope: str | None = None


@dataclass(frozen=True)
class NormalizedSBOM:
    generated_at: datetime
    tool_version: str
    components: list[NormalizedComponent]
    dependencies: list[tuple[str, str]]


def _required_text(value: Any, *, limit: int) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        raise InvalidSBOM
    return value.strip()


def _optional_text(value: Any, *, limit: int) -> str | None:
    if value is None:
        return None
    return _required_text(value, limit=limit)


def _license_names(value: Any) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise InvalidSBOM
    names: set[str] = set()
    for item in value:
        if not isinstance(item, dict):
            raise InvalidSBOM
        expression = item.get("expression")
        license_data = item.get("license")
        if expression is not None:
            names.add(_required_text(expression, limit=2048))
        elif isinstance(license_data, dict):
            name = license_data.get("id") or license_data.get("name")
            if name is None:
                raise InvalidSBOM
            names.add(_required_text(name, limit=2048))
        else:
            raise InvalidSBOM
    return sorted(names)


def _hashes(value: Any) -> list[dict[str, str]]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise InvalidSBOM
    normalized: set[tuple[str, str]] = set()
    for item in value:
        if not isinstance(item, dict):
            raise InvalidSBOM
        algorithm = _required_text(item.get("alg"), limit=32)
        digest = _required_text(item.get("content"), limit=512)
        normalized.add((algorithm, digest))
    return [{"algorithm": algorithm, "value": digest} for algorithm, digest in sorted(normalized)]


def _supplier(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, str):
        return _optional_text(value, limit=1024)
    if not isinstance(value, dict):
        raise InvalidSBOM
    name = value.get("name")
    return _optional_text(name, limit=1024)


def _component(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise InvalidSBOM
    bom_ref = _optional_text(value.get("bom-ref"), limit=2048)
    purl = _optional_text(value.get("purl"), limit=2048)
    if purl is not None and len(purl.encode("utf-8")) > 2000:
        raise InvalidSBOM
    return {
        "bom_ref": bom_ref,
        "name": _required_text(value.get("name"), limit=1024),
        "version": _optional_text(value.get("version"), limit=1024),
        "type": _required_text(value.get("type"), limit=64),
        "purl": purl,
        "scope": _optional_text(value.get("scope"), limit=32),
        "supplier": _supplier(value.get("supplier")),
        "licenses": _license_names(value.get("licenses")),
        "hashes": _hashes(value.get("hashes")),
    }


def _component_key(component: Mapping[str, Any]) -> str:
    if component["purl"] is not None:
        identity = {"purl": component["purl"]}
    else:
        identity = {
            "type": component["type"],
            "name": component["name"],
            "version": component["version"],
            "supplier": component["supplier"],
        }
    return hashlib.sha256(
        json.dumps(identity, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def _timestamp(metadata: Mapping[str, Any]) -> datetime:
    value = metadata.get("timestamp")
    if not isinstance(value, str):
        raise InvalidSBOM
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise InvalidSBOM from error
    if parsed.tzinfo is None:
        raise InvalidSBOM
    return parsed.astimezone(timezone.utc)


def _syft_version(metadata: Mapping[str, Any]) -> str:
    tools = metadata.get("tools")
    if isinstance(tools, dict):
        tools = tools.get("components")
    if not isinstance(tools, list):
        raise InvalidSBOM
    for tool in tools:
        if isinstance(tool, dict) and tool.get("name") == "syft":
            return _required_text(tool.get("version"), limit=64)
    raise InvalidSBOM


def normalize_sbom(
    content: bytes,
    *,
    max_components: int = 250_000,
    max_dependencies: int = 500_000,
) -> NormalizedSBOM:
    try:
        document = json.loads(content)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as error:
        raise InvalidSBOM from error
    if not isinstance(document, dict):
        raise InvalidSBOM
    if (
        document.get("bomFormat") != "CycloneDX"
        or not isinstance(document.get("specVersion"), str)
        or not _SPEC_VERSION.fullmatch(document["specVersion"])
    ):
        raise InvalidSBOM

    metadata = document.get("metadata")
    if not isinstance(metadata, dict):
        raise InvalidSBOM
    components_data = document.get("components", [])
    dependencies_data = document.get("dependencies", [])
    if (
        not isinstance(components_data, list)
        or not isinstance(dependencies_data, list)
        or len(components_data) > max_components
        or len(dependencies_data) > max_dependencies
    ):
        raise InvalidSBOM

    components_by_key: dict[str, NormalizedComponent] = {}
    refs_to_keys: dict[str, str] = {}
    for raw_component in components_data:
        component = _component(raw_component)
        key = _component_key(component)
        normalized = components_by_key.get(key)
        if normalized is None:
            normalized = NormalizedComponent(
                component_key=key,
                bom_ref=component["bom_ref"],
                name=component["name"],
                version=component["version"],
                type=component["type"],
                purl=component["purl"],
                supplier=component["supplier"],
                licenses=component["licenses"],
                hashes=component["hashes"],
                scope=component["scope"],
            )
            components_by_key[key] = normalized
        else:
            normalized.licenses = sorted(set(normalized.licenses) | set(component["licenses"]))
            if normalized.bom_ref is None:
                normalized.bom_ref = component["bom_ref"]
            if normalized.supplier is None:
                normalized.supplier = component["supplier"]
            if normalized.scope is None:
                normalized.scope = component["scope"]
            elif (
                component["scope"] is not None
                and normalized.scope.casefold() != component["scope"].casefold()
            ):
                normalized.scope = "unknown"
            hashes = {
                (item["algorithm"], item["value"])
                for item in normalized.hashes + component["hashes"]
            }
            normalized.hashes = [
                {"algorithm": algorithm, "value": digest}
                for algorithm, digest in sorted(hashes)
            ]
        reference = component["bom_ref"]
        if reference is not None:
            existing_key = refs_to_keys.get(reference)
            if existing_key is not None and existing_key != key:
                raise InvalidSBOM
            refs_to_keys[reference] = key

    root_component = metadata.get("component")
    root_ref: str | None = None
    if root_component is not None:
        root = _component(root_component)
        root_ref = root["bom_ref"]
        if root_ref is not None and root_ref in refs_to_keys:
            raise InvalidSBOM

    allowed_references = set(refs_to_keys)
    if root_ref is not None:
        allowed_references.add(root_ref)

    edges: set[tuple[str, str]] = set()
    for dependency in dependencies_data:
        if not isinstance(dependency, dict):
            raise InvalidSBOM
        source_ref = _required_text(dependency.get("ref"), limit=2048)
        targets = dependency.get("dependsOn", [])
        if not isinstance(targets, list) or source_ref not in allowed_references:
            raise InvalidSBOM
        for target in targets:
            target_ref = _required_text(target, limit=2048)
            if target_ref not in allowed_references:
                raise InvalidSBOM
            source_key = refs_to_keys.get(source_ref)
            target_key = refs_to_keys.get(target_ref)
            canonical_source = (
                components_by_key[source_key].bom_ref
                if source_key is not None
                else root_ref
            )
            canonical_target = (
                components_by_key[target_key].bom_ref
                if target_key is not None
                else root_ref
            )
            if canonical_source is None or canonical_target is None:
                raise InvalidSBOM
            edges.add((canonical_source, canonical_target))

    return NormalizedSBOM(
        generated_at=_timestamp(metadata),
        tool_version=_syft_version(metadata),
        components=sorted(components_by_key.values(), key=lambda item: item.component_key),
        dependencies=sorted(edges),
    )
