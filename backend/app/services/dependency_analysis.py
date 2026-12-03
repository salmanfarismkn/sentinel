import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any, Mapping
from urllib.parse import parse_qsl, unquote
from uuid import UUID

from packaging.version import InvalidVersion, Version
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.db.models import (
    DependencyChangeClassification,
    Repository,
    ScanDependencyChange,
    ScanJob,
    ScanSBOM,
    ScanSBOMComparison,
    ScanSBOMComponent,
    ScanSBOMDependency,
)

_PACKAGE_TYPES = {
    "application",
    "container",
    "framework",
    "library",
    "operating-system",
}
_SOURCE_QUALIFIERS = {"download_url", "registry", "repository_url"}
_SEMVER_ECOSYSTEMS = {"cargo", "composer", "golang", "npm", "nuget"}
_SEMVER = re.compile(
    r"^v?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$"
)


@dataclass(frozen=True)
class _Purl:
    ecosystem: str
    identity: str
    full_identity: str
    name_identity: str
    source_qualifiers: dict[str, str]


@dataclass(frozen=True)
class _Component:
    id: str
    component_key: str
    bom_ref: str | None
    name: str
    version: str | None
    type: str
    purl: str | None
    supplier: str | None
    hashes: list[dict[str, str]]
    purl_data: _Purl | None

    @property
    def is_package(self) -> bool:
        return self.purl is not None or self.type.casefold() in _PACKAGE_TYPES


@dataclass
class DependencyChangeRecord:
    change_kind: str
    classification: DependencyChangeClassification
    component_identity: str
    component_name: str
    ecosystem: str | None = None
    old_purl: str | None = None
    new_purl: str | None = None
    old_version: str | None = None
    new_version: str | None = None
    old_supplier: str | None = None
    new_supplier: str | None = None
    old_hashes: list[dict[str, str]] | None = None
    new_hashes: list[dict[str, str]] | None = None
    old_direct: bool | None = None
    new_direct: bool | None = None
    relationship_source: str | None = None
    relationship_target: str | None = None
    anomaly_indicators: list[dict[str, str]] = field(default_factory=list)


def _purl_identity(purl: str | None) -> _Purl | None:
    if not isinstance(purl, str) or not purl.startswith("pkg:"):
        return None
    try:
        path_and_query, _, _ = purl[4:].partition("#")
        path, separator, query = path_and_query.partition("?")
        raw_parts = path.split("/")
        ecosystem = unquote(raw_parts[0]).casefold()
        if not ecosystem or len(raw_parts) < 2:
            return None
        raw_name = raw_parts[-1]
        raw_namespace = raw_parts[1:-1]
        raw_version: str | None = None
        if "@" in raw_name:
            raw_name, raw_version = raw_name.rsplit("@", 1)
            raw_version = unquote(raw_version)
        name = unquote(raw_name)
        namespace = [unquote(part) for part in raw_namespace]
        if not name or any(not part for part in namespace):
            return None

        if ecosystem in {"npm", "nuget", "gem", "composer"}:
            name = name.casefold()
            namespace = [part.casefold() for part in namespace]
        elif ecosystem == "pypi":
            name = re.sub(r"[-_.]+", "-", name).casefold()
            namespace = [part.casefold() for part in namespace]
        elif ecosystem == "cargo":
            name = name.casefold()

        qualifiers = sorted(
            (key.casefold(), value)
            for key, value in parse_qsl(query, keep_blank_values=True)
        ) if separator else []
        non_location_qualifiers = [
            item for item in qualifiers if item[0] not in _SOURCE_QUALIFIERS
        ]
        identity_data = {
            "type": ecosystem,
            "namespace": namespace,
            "name": name,
            "qualifiers": non_location_qualifiers,
        }
        name_data = {"type": ecosystem, "name": name}
        full_data = {**identity_data, "version": raw_version}
        source_qualifiers = {
            key: value for key, value in qualifiers if key in _SOURCE_QUALIFIERS
        }
        return _Purl(
            ecosystem=ecosystem,
            identity=json.dumps(identity_data, sort_keys=True, separators=(",", ":")),
            full_identity=json.dumps(full_data, sort_keys=True, separators=(",", ":")),
            name_identity=json.dumps(name_data, sort_keys=True, separators=(",", ":")),
            source_qualifiers=source_qualifiers,
        )
    except (UnicodeDecodeError, ValueError):
        return None


def _component(value: Any) -> _Component:
    purl = value.purl
    return _Component(
        id=str(value.id),
        component_key=value.component_key,
        bom_ref=value.bom_ref,
        name=value.name,
        version=value.version,
        type=value.type,
        purl=purl,
        supplier=value.supplier,
        hashes=value.hashes or [],
        purl_data=_purl_identity(purl),
    )


def _fallback_identity(component: _Component) -> str | None:
    if component.purl_data is not None:
        digest = hashlib.sha256(component.purl_data.identity.encode("utf-8")).hexdigest()
        return f"purl:{digest}"
    if component.purl is not None:
        return None
    if component.supplier is None:
        return None
    identity = {
        "type": component.type.casefold(),
        "name": component.name,
        "supplier": component.supplier.casefold(),
    }
    digest = hashlib.sha256(
        json.dumps(identity, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return f"fallback:{digest}"


def _name_identity(component: _Component) -> str | None:
    if component.purl_data is not None:
        return component.purl_data.name_identity
    if component.purl is not None:
        return None
    return json.dumps(
        {"type": component.type.casefold(), "name": component.name},
        sort_keys=True,
        separators=(",", ":"),
    )


def _classify_version(ecosystem: str | None, old: str, new: str) -> int | None:
    if ecosystem == "pypi":
        try:
            left, right = Version(old), Version(new)
        except InvalidVersion:
            return None
        return (right > left) - (right < left)

    if ecosystem in _SEMVER_ECOSYSTEMS:
        left_match, right_match = _SEMVER.fullmatch(old), _SEMVER.fullmatch(new)
        if left_match is None or right_match is None:
            return None
        left_core = tuple(int(left_match.group(index)) for index in range(1, 4))
        right_core = tuple(int(right_match.group(index)) for index in range(1, 4))
        if left_core != right_core:
            return (right_core > left_core) - (right_core < left_core)
        left_pre, right_pre = left_match.group(4), right_match.group(4)
        if left_pre is None or right_pre is None:
            return 0 if left_pre is right_pre else (1 if right_pre is None else -1)
        left_parts, right_parts = left_pre.split("."), right_pre.split(".")
        for left_part, right_part in zip(left_parts, right_parts):
            if left_part == right_part:
                continue
            left_numeric, right_numeric = left_part.isdigit(), right_part.isdigit()
            if left_numeric and right_numeric:
                return (int(right_part) > int(left_part)) - (int(right_part) < int(left_part))
            if left_numeric != right_numeric:
                return -1 if left_numeric else 1
            return (right_part > left_part) - (right_part < left_part)
        return (len(right_parts) > len(left_parts)) - (len(right_parts) < len(left_parts))

    if ecosystem == "maven" and re.fullmatch(r"\d+(?:\.\d+)*", old) and re.fullmatch(
        r"\d+(?:\.\d+)*", new
    ):
        left = tuple(int(part) for part in old.split("."))
        right = tuple(int(part) for part in new.split("."))
        width = max(len(left), len(right))
        left += (0,) * (width - len(left))
        right += (0,) * (width - len(right))
        return (right > left) - (right < left)
    return None


def _is_prerelease(ecosystem: str | None, version: str) -> bool:
    if ecosystem == "pypi":
        try:
            return Version(version).is_prerelease
        except InvalidVersion:
            return False
    match = _SEMVER.fullmatch(version)
    return bool(match and match.group(4) is not None)


def _hashes_changed(old: list[dict[str, str]], new: list[dict[str, str]]) -> bool:
    old_by_algorithm = {item["algorithm"].casefold(): item["value"].casefold() for item in old}
    new_by_algorithm = {item["algorithm"].casefold(): item["value"].casefold() for item in new}
    common = old_by_algorithm.keys() & new_by_algorithm.keys()
    return any(old_by_algorithm[algorithm] != new_by_algorithm[algorithm] for algorithm in common)


def _hashes_match(old: list[dict[str, str]], new: list[dict[str, str]]) -> bool:
    old_by_algorithm = {item["algorithm"].casefold(): item["value"].casefold() for item in old}
    new_by_algorithm = {item["algorithm"].casefold(): item["value"].casefold() for item in new}
    common = old_by_algorithm.keys() & new_by_algorithm.keys()
    return bool(common) and all(
        old_by_algorithm[algorithm] == new_by_algorithm[algorithm] for algorithm in common
    )


def _directness(
    components: list[_Component],
    dependencies: list[Any],
    all_component_refs: set[str],
) -> dict[str, bool]:
    by_ref = {component.bom_ref: component for component in components if component.bom_ref}
    children: dict[str, list[str]] = {}
    roots: list[str] = []
    for edge in dependencies:
        source, target = edge.source_ref, edge.target_ref
        children.setdefault(source, []).append(target)
        if source not in all_component_refs:
            roots.append(target)

    directness: dict[str, bool] = {}
    stack = [(reference, False) for reference in roots]
    visited: set[tuple[str, bool]] = set()
    while stack:
        reference, package_seen = stack.pop()
        state = (reference, package_seen)
        if state in visited:
            continue
        visited.add(state)
        component = by_ref.get(reference)
        next_package_seen = package_seen
        if component is not None and component.is_package:
            directness[component.id] = directness.get(component.id, False) or not package_seen
            next_package_seen = True
        stack.extend((child, next_package_seen) for child in children.get(reference, []))
    return directness


def _indicator(code: str, detail: str) -> dict[str, str]:
    return {"code": code, "detail": detail}


def _record(
    kind: str,
    classification: DependencyChangeClassification,
    *,
    old: _Component | None = None,
    new: _Component | None = None,
    identity: str | None = None,
    directness: tuple[bool | None, bool | None] = (None, None),
    indicators: list[dict[str, str]] | None = None,
    source_identity: str | None = None,
    target_identity: str | None = None,
) -> DependencyChangeRecord:
    component = new or old
    assert component is not None
    return DependencyChangeRecord(
        change_kind=kind,
        classification=classification,
        component_identity=identity or _fallback_identity(component) or f"unknown:{component.component_key}",
        component_name=component.name,
        ecosystem=(
            (new or old).purl_data.ecosystem
            if (new or old).purl_data is not None
            else None
        ),
        old_purl=old.purl if old else None,
        new_purl=new.purl if new else None,
        old_version=old.version if old else None,
        new_version=new.version if new else None,
        old_supplier=old.supplier if old else None,
        new_supplier=new.supplier if new else None,
        old_hashes=old.hashes if old else None,
        new_hashes=new.hashes if new else None,
        old_direct=directness[0],
        new_direct=directness[1],
        relationship_source=source_identity,
        relationship_target=target_identity,
        anomaly_indicators=indicators or [],
    )


def _pair_components(
    old_components: list[_Component],
    new_components: list[_Component],
) -> tuple[
    list[tuple[_Component, _Component, str]],
    list[_Component],
    list[_Component],
    list[tuple[_Component, _Component]],
    set[str],
]:
    old_remaining = {component.id: component for component in old_components}
    new_remaining = {component.id: component for component in new_components}
    matches: list[tuple[_Component, _Component, str]] = []
    ambiguous_ids: set[str] = set()

    def group_by_identity(components: list[_Component]) -> dict[str, list[_Component]]:
        groups: dict[str, list[_Component]] = {}
        for component in components:
            identity = _fallback_identity(component)
            if identity is not None:
                groups.setdefault(identity, []).append(component)
        return groups

    old_groups, new_groups = group_by_identity(old_components), group_by_identity(new_components)
    for identity in old_groups.keys() & new_groups.keys():
        old_group, new_group = old_groups[identity], new_groups[identity]
        old_versions: dict[str | None, list[_Component]] = {}
        new_versions: dict[str | None, list[_Component]] = {}
        for component in old_group:
            old_versions.setdefault(component.version, []).append(component)
        for component in new_group:
            new_versions.setdefault(component.version, []).append(component)
        for version in old_versions.keys() & new_versions.keys():
            if len(old_versions[version]) == len(new_versions[version]) == 1:
                old_component, new_component = old_versions[version][0], new_versions[version][0]
                matches.append((old_component, new_component, identity))
                old_remaining.pop(old_component.id)
                new_remaining.pop(new_component.id)
        old_left = [item for item in old_group if item.id in old_remaining]
        new_left = [item for item in new_group if item.id in new_remaining]
        if len(old_left) == len(new_left) == 1:
            old_component, new_component = old_left[0], new_left[0]
            matches.append((old_component, new_component, identity))
            old_remaining.pop(old_component.id)
            new_remaining.pop(new_component.id)
        elif old_left and new_left:
            ambiguous_ids.update(item.id for item in old_left + new_left)

    old_names: dict[str, list[_Component]] = {}
    new_names: dict[str, list[_Component]] = {}
    for component in old_remaining.values():
        name_identity = _name_identity(component)
        if name_identity is not None and component.purl_data is None:
            old_names.setdefault(name_identity, []).append(component)
    for component in new_remaining.values():
        name_identity = _name_identity(component)
        if name_identity is not None and component.purl_data is None:
            new_names.setdefault(name_identity, []).append(component)
    for name_identity in old_names.keys() & new_names.keys():
        old_group, new_group = old_names[name_identity], new_names[name_identity]
        if len(old_group) == len(new_group) == 1:
            old_component, new_component = old_group[0], new_group[0]
            if (
                old_component.supplier is not None
                and new_component.supplier is not None
                and old_component.version is not None
                and old_component.version == new_component.version
                and (
                    old_component.supplier.casefold() == new_component.supplier.casefold()
                    or _hashes_match(old_component.hashes, new_component.hashes)
                )
            ):
                identity = f"fallback-name:{name_identity}"
                matches.append((old_component, new_component, identity))
                old_remaining.pop(old_component.id)
                new_remaining.pop(new_component.id)
            else:
                ambiguous_ids.update((old_component.id, new_component.id))

    old_purl_names: dict[str, list[_Component]] = {}
    new_purl_names: dict[str, list[_Component]] = {}
    for component in old_remaining.values():
        if component.purl_data is not None:
            old_purl_names.setdefault(component.purl_data.name_identity, []).append(component)
    for component in new_remaining.values():
        if component.purl_data is not None:
            new_purl_names.setdefault(component.purl_data.name_identity, []).append(component)
    identity_changes: list[tuple[_Component, _Component]] = []
    for name_identity in old_purl_names.keys() & new_purl_names.keys():
        old_group, new_group = old_purl_names[name_identity], new_purl_names[name_identity]
        if len(old_group) == len(new_group) == 1:
            old_component, new_component = old_group[0], new_group[0]
            corroborated = (
                (
                    old_component.version is not None
                    and old_component.version == new_component.version
                )
                or (
                    old_component.supplier is not None
                    and new_component.supplier is not None
                    and old_component.supplier.casefold() == new_component.supplier.casefold()
                )
                or _hashes_match(old_component.hashes, new_component.hashes)
            )
            if (
                old_component.purl_data.identity != new_component.purl_data.identity
                and corroborated
            ):
                identity_changes.append((old_component, new_component))
                old_remaining.pop(old_component.id)
                new_remaining.pop(new_component.id)
            elif old_component.purl_data.identity != new_component.purl_data.identity:
                ambiguous_ids.update((old_component.id, new_component.id))

    return (
        matches,
        list(old_remaining.values()),
        list(new_remaining.values()),
        identity_changes,
        ambiguous_ids,
    )


def compare_dependencies(
    *,
    previous_components: list[Any],
    previous_dependencies: list[Any],
    current_components: list[Any],
    current_dependencies: list[Any],
    known_malicious_purls: Mapping[str, str] | None = None,
) -> list[DependencyChangeRecord]:
    """Compare two SBOMs without treating a version change as a malware verdict."""
    old_all_components = [_component(row) for row in previous_components]
    new_all_components = [_component(row) for row in current_components]
    old_components = [component for component in old_all_components if component.is_package]
    new_components = [component for component in new_all_components if component.is_package]
    old_directness = _directness(
        old_components,
        previous_dependencies,
        {component.bom_ref for component in old_all_components if component.bom_ref},
    )
    new_directness = _directness(
        new_components,
        current_dependencies,
        {component.bom_ref for component in new_all_components if component.bom_ref},
    )
    matches, removed, added, identity_changes, ambiguous_ids = _pair_components(
        old_components, new_components
    )
    records: list[DependencyChangeRecord] = []
    old_identity_by_id: dict[str, str] = {}
    new_identity_by_id: dict[str, str] = {}

    for old, new, identity in matches:
        old_identity_by_id[old.id] = identity
        new_identity_by_id[new.id] = identity
        if old.version != new.version:
            if old.version is None or new.version is None:
                records.append(
                    _record(
                        "insufficient_metadata",
                        DependencyChangeClassification.INSUFFICIENT_METADATA,
                        old=old,
                        new=new,
                        identity=identity,
                        directness=(old_directness.get(old.id), new_directness.get(new.id)),
                    )
                )
            else:
                comparison = _classify_version(
                    (new.purl_data or old.purl_data).ecosystem
                    if (new.purl_data or old.purl_data)
                    else None,
                    old.version,
                    new.version,
                )
                kind = (
                    "version_upgrade"
                    if comparison == 1
                    else "version_downgrade"
                    if comparison == -1
                    else "version_changed"
                )
                indicators = []
                if comparison == -1:
                    indicators.append(
                        _indicator(
                            "version_downgrade",
                            "The new version sorts below the previous version for this ecosystem; this is a review signal, not a malware verdict.",
                        )
                    )
                ecosystem = (
                    (new.purl_data or old.purl_data).ecosystem
                    if (new.purl_data or old.purl_data)
                    else None
                )
                if _is_prerelease(ecosystem, new.version) and not _is_prerelease(
                    ecosystem, old.version
                ):
                    indicators.append(
                        _indicator(
                            "new_prerelease_version",
                            "The new version is a prerelease while the previous version was a release.",
                        )
                    )
                records.append(
                    _record(
                        kind,
                        DependencyChangeClassification.VERSION_CHANGE,
                        old=old,
                        new=new,
                        identity=identity,
                        directness=(old_directness.get(old.id), new_directness.get(new.id)),
                        indicators=indicators,
                    )
                )

        if old.supplier and new.supplier and old.supplier.casefold() != new.supplier.casefold():
            records.append(
                _record(
                    "supplier_changed",
                    DependencyChangeClassification.UNEXPECTED_CHANGE,
                    old=old,
                    new=new,
                    identity=identity,
                    directness=(old_directness.get(old.id), new_directness.get(new.id)),
                    indicators=[
                        _indicator(
                            "package_supplier_changed",
                            "Supplier metadata differs between the two SBOMs; supplier fields may be incomplete or scanner-derived.",
                        )
                    ],
                )
            )

        if _hashes_changed(old.hashes, new.hashes):
            records.append(
                _record(
                    "component_hash_changed",
                    DependencyChangeClassification.UNEXPECTED_CHANGE,
                    old=old,
                    new=new,
                    identity=identity,
                    directness=(old_directness.get(old.id), new_directness.get(new.id)),
                    indicators=[
                        _indicator(
                            "same_identity_hash_changed",
                            "A shared hash algorithm has a different digest for the matched package identity.",
                        )
                    ],
                )
            )

        old_sources = old.purl_data.source_qualifiers if old.purl_data else {}
        new_sources = new.purl_data.source_qualifiers if new.purl_data else {}
        if any(
            old_sources[key] != new_sources[key]
            for key in old_sources.keys() & new_sources.keys()
        ):
            records.append(
                _record(
                    "source_registry_changed",
                    DependencyChangeClassification.UNEXPECTED_CHANGE,
                    old=old,
                    new=new,
                    identity=identity,
                    directness=(old_directness.get(old.id), new_directness.get(new.id)),
                    indicators=[
                        _indicator(
                            "package_source_changed",
                            "Source-location qualifiers in both PURLs differ; verify the registry or repository change.",
                        )
                    ],
                )
            )

        old_direct, new_direct = old_directness.get(old.id), new_directness.get(new.id)
        if old_direct is not None and new_direct is not None and old_direct != new_direct:
            records.append(
                _record(
                    "dependency_scope_changed",
                    DependencyChangeClassification.UNEXPECTED_CHANGE,
                    old=old,
                    new=new,
                    identity=identity,
                    directness=(old_direct, new_direct),
                    indicators=[
                        _indicator(
                            "dependency_scope_changed",
                            "The dependency changed between direct and transitive reachability in the SBOM graph.",
                        )
                    ],
                )
            )

    for old, new in identity_changes:
        identity = f"identity-change:{_fallback_identity(old)}->{_fallback_identity(new)}"
        old_identity_by_id[old.id] = identity
        new_identity_by_id[new.id] = identity
        records.append(
            _record(
                "identity_changed",
                DependencyChangeClassification.UNEXPECTED_CHANGE,
                old=old,
                new=new,
                identity=identity,
                directness=(old_directness.get(old.id), new_directness.get(new.id)),
                indicators=[
                    _indicator(
                        "package_identity_changed",
                        "A unique package name in the same ecosystem now has a different namespace or identity; confirm this is the intended package.",
                    )
                ],
            )
        )

    for component in removed:
        identity = _fallback_identity(component)
        old_identity_by_id[component.id] = identity or f"unknown:{component.component_key}"
        complete = identity is not None and (
            component.purl is None or component.purl_data is not None
        ) and component.id not in ambiguous_ids
        records.append(
            _record(
                "dependency_removed" if complete else "insufficient_metadata",
                DependencyChangeClassification.NORMAL
                if complete
                else DependencyChangeClassification.INSUFFICIENT_METADATA,
                old=component,
                identity=old_identity_by_id[component.id],
                directness=(old_directness.get(component.id), None),
            )
        )

    for component in added:
        identity = _fallback_identity(component)
        new_identity_by_id[component.id] = identity or f"unknown:{component.component_key}"
        complete = identity is not None and (
            component.purl is None or component.purl_data is not None
        ) and component.id not in ambiguous_ids
        is_direct = new_directness.get(component.id)
        kind = (
            "direct_dependency_added"
            if is_direct is True
            else "transitive_dependency_added"
            if is_direct is False
            else "dependency_added"
        )
        records.append(
            _record(
                kind if complete else "insufficient_metadata",
                DependencyChangeClassification.NEW_DEPENDENCY
                if complete
                else DependencyChangeClassification.INSUFFICIENT_METADATA,
                new=component,
                identity=new_identity_by_id[component.id],
                directness=(None, is_direct),
                indicators=[
                    _indicator(
                        "unexpected_dependency_addition",
                        "This package is new relative to the prior SBOM and is surfaced for review; dependency additions are not malware verdicts.",
                    )
                ]
                if complete
                else [],
            )
        )

    def relationship_edges(
        components: list[_Component],
        dependencies: list[Any],
        identities: dict[str, str],
        directness: dict[str, bool],
    ) -> set[tuple[str, str]]:
        by_ref = {
            component.bom_ref: component
            for component in components
            if component.bom_ref and component.is_package
        }
        result: set[tuple[str, str]] = set()
        for dependency in dependencies:
            source, target = by_ref.get(dependency.source_ref), by_ref.get(dependency.target_ref)
            if source is not None and target is not None:
                source_identity = identities.get(source.id)
                target_identity = identities.get(target.id)
                if source_identity and target_identity:
                    result.add((source_identity, target_identity))
        result.update(
            ("$root", identities[component.id])
            for component in components
            if directness.get(component.id) is True and component.id in identities
        )
        return result

    old_edges = relationship_edges(
        old_components, previous_dependencies, old_identity_by_id, old_directness
    )
    new_edges = relationship_edges(
        new_components, current_dependencies, new_identity_by_id, new_directness
    )
    shared_identities = set(old_identity_by_id.values()) & set(new_identity_by_id.values())
    old_edges = {
        edge
        for edge in old_edges
        if edge[1] in shared_identities
        and (edge[0] == "$root" or edge[0] in shared_identities)
    }
    new_edges = {
        edge
        for edge in new_edges
        if edge[1] in shared_identities
        and (edge[0] == "$root" or edge[0] in shared_identities)
    }
    for change_kind, changed_edges in (
        ("relationship_removed", old_edges - new_edges),
        ("relationship_added", new_edges - old_edges),
    ):
        for source_identity, target_identity in sorted(changed_edges):
            target_component = next(
                (
                    component
                    for component in new_components
                    if new_identity_by_id.get(component.id) == target_identity
                ),
                None,
            ) or next(
                (
                    component
                    for component in old_components
                    if old_identity_by_id.get(component.id) == target_identity
                ),
                None,
            )
            if target_component is not None:
                records.append(
                    _record(
                        change_kind,
                        DependencyChangeClassification.UNEXPECTED_CHANGE,
                        old=target_component if change_kind == "relationship_removed" else None,
                        new=target_component if change_kind == "relationship_added" else None,
                        identity=target_identity,
                        source_identity=source_identity,
                        target_identity=target_identity,
                        indicators=[
                            _indicator(
                                "dependency_relationship_changed",
                                "A package-to-package dependency edge differs between the two SBOM graphs.",
                            )
                        ],
                    )
                )

    if known_malicious_purls:
        known = {key.casefold(): value for key, value in known_malicious_purls.items()}
        for component in new_components:
            if component.purl is None:
                continue
            canonical_full = (
                component.purl_data.full_identity.casefold()
                if component.purl_data
                else component.purl.casefold()
            )
            evidence = known.get(canonical_full) or known.get(component.purl.casefold())
            if evidence:
                identity = new_identity_by_id.get(component.id) or _fallback_identity(component)
                records.append(
                    _record(
                        "intelligence_match",
                        DependencyChangeClassification.UNEXPECTED_CHANGE,
                        new=component,
                        identity=identity,
                        directness=(None, new_directness.get(component.id)),
                        indicators=[
                            _indicator(
                                "known_malicious_intelligence_match",
                                f"Matched package intelligence evidence: {evidence}. This indicator is separate from a confirmed malware finding.",
                            )
                        ],
                    )
                )

    return sorted(
        records,
        key=lambda record: (
            record.component_identity,
            record.change_kind,
            record.relationship_source or "",
            record.relationship_target or "",
        ),
    )


def _comparison_components(
    db: Session,
    sbom_id: UUID,
) -> tuple[list[ScanSBOMComponent], list[ScanSBOMDependency]]:
    components = list(
        db.scalars(
            select(ScanSBOMComponent)
            .where(ScanSBOMComponent.scan_sbom_id == sbom_id)
            .order_by(ScanSBOMComponent.id)
        )
    )
    dependencies = list(
        db.scalars(
            select(ScanSBOMDependency)
            .where(ScanSBOMDependency.scan_sbom_id == sbom_id)
            .order_by(ScanSBOMDependency.id)
        )
    )
    return components, dependencies


def create_dependency_comparison(
    current_sbom_id: UUID,
    *,
    session_factory: Any,
    known_malicious_purls: Mapping[str, str] | None = None,
) -> None:
    """Persist comparisons to adjacent scanned commits, repairing out-of-order scans."""
    with session_factory() as db:
        current = db.get(ScanSBOM, current_sbom_id)
        if current is None:
            return
        current_job = db.get(ScanJob, current.scan_job_id)
        if current_job is None:
            return
        repository = db.scalar(
            select(Repository)
            .where(Repository.id == current.repository_id)
            .with_for_update()
        )
        if repository is None:
            return
        sequence = db.execute(
            select(ScanSBOM, ScanJob)
            .join(ScanJob, ScanJob.id == ScanSBOM.scan_job_id)
            .where(
                ScanSBOM.repository_id == current.repository_id,
                ScanJob.branch == current_job.branch,
                ScanJob.scan_profile == current_job.scan_profile,
            )
            .order_by(ScanJob.created_at, ScanJob.id)
        ).all()
        position = next(
            (index for index, (sbom, _) in enumerate(sequence) if sbom.id == current.id),
            None,
        )
        if position is None:
            return
        neighbors: list[tuple[ScanSBOM, ScanSBOM] | None] = []
        if position > 0:
            neighbors.append((sequence[position - 1][0], current))
        else:
            neighbors.append(None)
        if position + 1 < len(sequence):
            neighbors.append((current, sequence[position + 1][0]))

        def persist_pair(previous: ScanSBOM, latest: ScanSBOM, job: ScanJob) -> None:
            old_components, old_dependencies = _comparison_components(db, previous.id)
            new_components, new_dependencies = _comparison_components(db, latest.id)
            changes = compare_dependencies(
                previous_components=old_components,
                previous_dependencies=old_dependencies,
                current_components=new_components,
                current_dependencies=new_dependencies,
                known_malicious_purls=known_malicious_purls,
            )
            comparison = ScanSBOMComparison(
                tenant_id=latest.tenant_id,
                repository_id=latest.repository_id,
                previous_sbom_id=previous.id,
                current_sbom_id=latest.id,
                branch=job.branch,
                scan_profile=job.scan_profile,
            )
            db.add(comparison)
            db.flush()
            db.add_all(
                [
                    ScanDependencyChange(
                        comparison_id=comparison.id,
                        **change.__dict__,
                    )
                    for change in changes
                ]
            )

        def ensure_pair(pair: tuple[ScanSBOM, ScanSBOM] | None) -> None:
            if pair is None:
                target_id = current.id
                expected_previous_id = None
            else:
                previous, latest = pair
                target_id = latest.id
                expected_previous_id = previous.id
            existing = db.scalar(
                select(ScanSBOMComparison).where(
                    ScanSBOMComparison.current_sbom_id == target_id
                )
            )
            if existing is not None and existing.previous_sbom_id == expected_previous_id:
                return
            if existing is not None:
                db.execute(
                    delete(ScanDependencyChange).where(
                        ScanDependencyChange.comparison_id == existing.id
                    )
                )
                db.delete(existing)
                db.flush()
            if pair is not None:
                previous, latest = pair
                job = db.get(ScanJob, latest.scan_job_id)
                if job is not None:
                    persist_pair(previous, latest, job)

        for pair in neighbors:
            ensure_pair(pair)
        db.commit()

