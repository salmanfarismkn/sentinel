import re
import tarfile
from pathlib import Path
from typing import BinaryIO, Iterator
from uuid import UUID

import httpx

from app.core.config import get_settings

_WORKSPACE_NAME = re.compile(
    r"^(?P<job>[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})-(?P<attempt>[1-9][0-9]*)$",
    re.IGNORECASE,
)
_ERROR_CODE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,99}$")
_MAX_CHUNK_BYTES = 64 * 1024
_MAX_OUTPUT_BYTES = 104_857_600


class ScannerRunnerError(Exception):
    def __init__(self, error_code: str):
        self.error_code = error_code if _ERROR_CODE.fullmatch(error_code) else "scanner_runner_failed"
        super().__init__(self.error_code)


def workspace_identity(workspace: Path) -> tuple[UUID, int]:
    match = _WORKSPACE_NAME.fullmatch(workspace.name)
    if match is None:
        raise ScannerRunnerError("scanner_runner_invalid_workspace")
    attempt = int(match.group("attempt"))
    if attempt > 10:
        raise ScannerRunnerError("scanner_runner_invalid_workspace")
    return UUID(match.group("job")), attempt


def _chunks(stream: BinaryIO) -> Iterator[bytes]:
    while True:
        chunk = stream.read(_MAX_CHUNK_BYTES)
        if not chunk:
            return
        yield chunk


def _safe_archive_filter(member: tarfile.TarInfo, root: Path) -> tarfile.TarInfo:
    if member.issym() or member.islnk() or not (member.isdir() or member.isfile()):
        raise ScannerRunnerError("scanner_archive_invalid")
    if member.name == "repository":
        source = root
    elif member.name.startswith("repository/"):
        source = root.joinpath(*member.name.split("/")[1:])
    else:
        raise ScannerRunnerError("scanner_archive_invalid")
    try:
        if source.is_symlink() or (
            source.is_file() and source.stat(follow_symlinks=False).st_nlink > 1
        ):
            raise ScannerRunnerError("scanner_archive_invalid")
    except OSError as error:
        raise ScannerRunnerError("scanner_archive_invalid") from error
    member.uid = 0
    member.gid = 0
    member.uname = ""
    member.gname = ""
    member.mode = 0o755 if member.isdir() else 0o644
    return member


def create_repository_archive(repository_path: Path, workspace: Path) -> Path:
    if repository_path.is_symlink() or not repository_path.is_dir():
        raise ScannerRunnerError("scanner_archive_invalid")
    archive_path = workspace / "scanner-input.tar"
    try:
        with tarfile.open(archive_path, mode="w") as archive:
            archive.add(
                repository_path,
                arcname="repository",
                recursive=True,
                filter=lambda member: _safe_archive_filter(member, repository_path),
            )
        if archive_path.stat().st_size > get_settings().scanner_runner_max_input_bytes:
            raise ScannerRunnerError("scanner_input_too_large")
        return archive_path
    except ScannerRunnerError:
        archive_path.unlink(missing_ok=True)
        raise
    except (OSError, tarfile.TarError) as error:
        archive_path.unlink(missing_ok=True)
        raise ScannerRunnerError("scanner_archive_invalid") from error


def execute(
    *,
    operation: str,
    stage: str,
    workspace: Path,
    input_path: Path | None = None,
    archive: bool = False,
    include_history: bool = False,
    image_reference: str | None = None,
    max_output_bytes: int,
) -> bytes:
    settings = get_settings()
    if not settings.scanner_runner_url or not settings.scanner_runner_token:
        raise ScannerRunnerError("scanner_runner_unavailable")
    job_id, attempt = workspace_identity(workspace)
    headers = {
        "Authorization": f"Bearer {settings.scanner_runner_token.get_secret_value()}",
        "Accept": "application/octet-stream",
        "X-Scanner-Stage": stage,
        "X-Scanner-Attempt": str(attempt),
    }
    params = {"job_id": str(job_id)}
    if archive:
        headers["X-Scanner-Input-Format"] = "tar"
    if include_history:
        headers["X-Scanner-Include-History"] = "true"
    if image_reference is not None:
        headers["X-Scanner-Image-Reference"] = image_reference

    url = f"{settings.scanner_runner_url.rstrip('/')}/v1/execute/{operation}"
    try:
        with httpx.Client(timeout=settings.scanner_runner_timeout_seconds) as client:
            if input_path is None:
                response_context = client.stream(
                    "POST", url, params=params, headers=headers, content=b""
                )
            else:
                if input_path.is_symlink() or not input_path.is_file():
                    raise ScannerRunnerError("scanner_input_invalid")
                if input_path.stat().st_size > settings.scanner_runner_max_input_bytes:
                    raise ScannerRunnerError("scanner_input_too_large")
                with input_path.open("rb") as input_stream:
                    response_context = client.stream(
                        "POST",
                        url,
                        params=params,
                        headers=headers,
                        content=_chunks(input_stream),
                    )
                    with response_context as response:
                        return _read_response(response, max_output_bytes)
            with response_context as response:
                return _read_response(response, max_output_bytes)
    except ScannerRunnerError:
        raise
    except (httpx.HTTPError, OSError) as error:
        raise ScannerRunnerError("scanner_runner_unavailable") from error


def _read_response(response: httpx.Response, max_output_bytes: int) -> bytes:
    if response.status_code != 200:
        try:
            payload = response.json()
            detail = payload.get("detail", {})
            code = detail.get("code", "scanner_runner_failed")
        except (ValueError, AttributeError):
            code = "scanner_runner_failed"
        raise ScannerRunnerError(code)
    output = bytearray()
    output_limit = min(max_output_bytes, _MAX_OUTPUT_BYTES)
    for chunk in response.iter_bytes(chunk_size=_MAX_CHUNK_BYTES):
        if len(output) + len(chunk) > output_limit:
            raise ScannerRunnerError("scanner_output_too_large")
        output.extend(chunk)
    return bytes(output)
