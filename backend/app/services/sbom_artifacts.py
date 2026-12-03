import hashlib
import os
import re
import tempfile
from pathlib import Path, PurePosixPath
from uuid import UUID

from app.core.config import get_settings

_HASH = re.compile(r"^[0-9a-f]{64}$")


class ArtifactStorageError(Exception):
    pass


def _root(*, create: bool) -> Path:
    configured = get_settings().sbom_artifact_dir
    root = (
        Path(configured)
        if configured
        else Path(tempfile.gettempdir()) / "sentinel-sbom-artifacts"
    )
    if root.is_symlink():
        raise ArtifactStorageError
    if create:
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not root.exists() or not root.is_dir() or root.is_symlink():
        raise ArtifactStorageError
    resolved = root.resolve(strict=True)
    if create and os.name != "nt":
        os.chmod(resolved, 0o700)
    return resolved


def _artifact_path(root: Path, key: str, *, create_parents: bool) -> Path:
    path = PurePosixPath(key)
    if (
        path.is_absolute()
        or len(path.parts) != 4
        or any(part in {"", ".", ".."} for part in path.parts)
        or not _HASH.fullmatch(path.name.removesuffix(".cdx.json"))
    ):
        raise ArtifactStorageError
    tenant_id, repository_id, scan_job_id = path.parts[:3]
    try:
        if any(str(UUID(value)) != value for value in (tenant_id, repository_id, scan_job_id)):
            raise ValueError
    except ValueError as error:
        raise ArtifactStorageError from error

    current = root
    for part in path.parts[:3]:
        current = current / part
        if current.is_symlink():
            raise ArtifactStorageError
        if create_parents:
            current.mkdir(mode=0o700, exist_ok=True)
        if current.exists() and not current.resolve(strict=True).is_relative_to(root):
            raise ArtifactStorageError
    return current / path.name


def store_sbom_artifact(
    *,
    tenant_id: UUID,
    repository_id: UUID,
    scan_job_id: UUID,
    content: bytes,
) -> tuple[str, str, bool]:
    sha256 = hashlib.sha256(content).hexdigest()
    key = f"{tenant_id}/{repository_id}/{scan_job_id}/{sha256}.cdx.json"
    root = _root(create=True)
    destination = _artifact_path(root, key, create_parents=True)
    if destination.is_symlink():
        raise ArtifactStorageError
    if destination.exists():
        if not destination.is_file() or hashlib.sha256(destination.read_bytes()).hexdigest() != sha256:
            raise ArtifactStorageError
        return key, sha256, False

    temporary_path: str | None = None
    try:
        with tempfile.NamedTemporaryFile(dir=destination.parent, delete=False) as temporary:
            temporary_path = temporary.name
            if os.name != "nt":
                os.chmod(temporary_path, 0o600)
            temporary.write(content)
            temporary.flush()
            os.fsync(temporary.fileno())
        os.replace(temporary_path, destination)
    except OSError as error:
        raise ArtifactStorageError from error
    finally:
        if temporary_path is not None and os.path.exists(temporary_path):
            os.unlink(temporary_path)
    return key, sha256, True


def resolve_sbom_artifact(key: str) -> Path:
    root = _root(create=False)
    path = _artifact_path(root, key, create_parents=False)
    if path.is_symlink() or not path.is_file():
        raise ArtifactStorageError
    return path


def delete_sbom_artifact(key: str) -> None:
    try:
        path = _artifact_path(_root(create=False), key, create_parents=False)
        if path.is_symlink():
            raise ArtifactStorageError
        path.unlink(missing_ok=True)
    except FileNotFoundError:
        return
