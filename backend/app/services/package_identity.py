import json
import re
from dataclasses import dataclass
from urllib.parse import parse_qsl, unquote


_SOURCE_QUALIFIERS = {"download_url", "registry", "repository_url"}


@dataclass(frozen=True)
class PackageURLIdentity:
    ecosystem: str
    name: str
    namespace: tuple[str, ...]
    identity: str
    full_identity: str
    match_identity: str
    name_identity: str
    version: str | None
    source_qualifiers: dict[str, str]


def parse_package_url(purl: str | None) -> PackageURLIdentity | None:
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
        version: str | None = None
        if "@" in raw_name:
            raw_name, raw_version = raw_name.rsplit("@", 1)
            version = unquote(raw_version)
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
        identity_qualifiers = [
            item for item in qualifiers if item[0] not in _SOURCE_QUALIFIERS
        ]
        identity_data = {
            "type": ecosystem,
            "namespace": namespace,
            "name": name,
            "qualifiers": identity_qualifiers,
        }
        name_data = {"type": ecosystem, "name": name}
        full_data = {**identity_data, "version": version}
        match_data = {
            "type": ecosystem,
            "namespace": namespace,
            "name": name,
            "version": version,
            "qualifiers": qualifiers,
        }
        source_qualifiers = {
            key: value for key, value in qualifiers if key in _SOURCE_QUALIFIERS
        }
        return PackageURLIdentity(
            ecosystem=ecosystem,
            name=name,
            namespace=tuple(namespace),
            identity=json.dumps(identity_data, sort_keys=True, separators=(",", ":")),
            full_identity=json.dumps(full_data, sort_keys=True, separators=(",", ":")),
            match_identity=json.dumps(match_data, sort_keys=True, separators=(",", ":")),
            name_identity=json.dumps(name_data, sort_keys=True, separators=(",", ":")),
            version=version,
            source_qualifiers=source_qualifiers,
        )
    except (UnicodeDecodeError, ValueError):
        return None
