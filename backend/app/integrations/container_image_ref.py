import re
from dataclasses import dataclass

_DIGEST = re.compile(r"^sha256:([0-9a-fA-F]{64})$")
_TAG = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$")
_REGISTRY = re.compile(r"^[A-Za-z0-9.-]+(?::[0-9]{1,5})?$")
_PATH_PART = re.compile(r"^[a-z0-9]+(?:[._-][a-z0-9]+)*$")


class InvalidImageReference(ValueError):
    pass


@dataclass(frozen=True)
class ParsedImageReference:
    reference: str
    digest: str | None
    registry_host: str

    @property
    def scan_reference(self) -> str:
        if self.digest is None:
            return self.reference
        return f"{self.reference}@{self.digest}"


def parse_image_reference(
    reference: str,
    digest: str | None = None,
) -> ParsedImageReference:
    if (
        not reference
        or len(reference) > 512
        or any(character.isspace() or ord(character) < 32 for character in reference)
        or reference.startswith("-")
        or "://" in reference
    ):
        raise InvalidImageReference

    base_reference = reference
    inline_digest: str | None = None
    if "@" in reference:
        if reference.count("@") != 1:
            raise InvalidImageReference
        base_reference, raw_digest = reference.rsplit("@", 1)
        match = _DIGEST.fullmatch(raw_digest)
        if match is None:
            raise InvalidImageReference
        inline_digest = f"sha256:{match.group(1).lower()}"

    normalized_digest = digest
    if normalized_digest is not None:
        digest_match = _DIGEST.fullmatch(normalized_digest)
        if digest_match is None:
            raise InvalidImageReference
        normalized_digest = f"sha256:{digest_match.group(1).lower()}"
        if inline_digest is not None and inline_digest != normalized_digest:
            raise InvalidImageReference
    else:
        normalized_digest = inline_digest

    slash_parts = base_reference.split("/")
    if any(not part for part in slash_parts):
        raise InvalidImageReference
    last_part = slash_parts[-1]
    if ":" in last_part:
        image_name, tag = last_part.rsplit(":", 1)
        if not _TAG.fullmatch(tag):
            raise InvalidImageReference
        slash_parts[-1] = image_name
        if not image_name:
            raise InvalidImageReference

    registry_host = "index.docker.io"
    if len(slash_parts) > 1 and (
        "." in slash_parts[0] or ":" in slash_parts[0] or slash_parts[0] == "localhost"
    ):
        registry_host = slash_parts.pop(0)
        if not _REGISTRY.fullmatch(registry_host):
            raise InvalidImageReference
        port = registry_host.rpartition(":")[2]
        if ":" in registry_host and not 1 <= int(port) <= 65535:
            raise InvalidImageReference

    if not slash_parts or any(not _PATH_PART.fullmatch(part) for part in slash_parts):
        raise InvalidImageReference

    return ParsedImageReference(
        reference=base_reference,
        digest=normalized_digest,
        registry_host=registry_host,
    )
