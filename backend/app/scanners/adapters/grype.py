import os
from pathlib import Path
from typing import Callable

from app.core.config import get_settings
from app.scanners.process import (
    ProcessExecutionError,
    ProcessSizeLimitError,
    ProcessTimeoutError,
    ProcessUnavailableError,
    run_process,
)

ProcessRunner = Callable[..., str | None]


class GrypeExecutionError(Exception):
    error_code = "grype_execution_failed"


class GrypeTimeout(GrypeExecutionError):
    error_code = "grype_timeout"


class GrypeUnavailable(GrypeExecutionError):
    error_code = "grype_unavailable"


class GrypeOutputTooLarge(GrypeExecutionError):
    error_code = "grype_output_too_large"


class GrypeInvalidSBOM(GrypeExecutionError):
    error_code = "grype_invalid_sbom"


class GrypeAdapter:
    def __init__(
        self,
        *,
        executable: str | None = None,
        timeout_seconds: int | None = None,
        max_output_bytes: int | None = None,
        process_runner: ProcessRunner | None = None,
    ) -> None:
        settings = get_settings()
        self._executable = executable or settings.grype_executable
        self._timeout_seconds = timeout_seconds or settings.scan_grype_timeout_seconds
        self._max_output_bytes = max_output_bytes or settings.scan_max_grype_output_bytes
        self._run = process_runner or run_process

    def scan(
        self,
        *,
        sbom_path: Path,
        output_path: Path,
        workspace: Path,
    ) -> bytes:
        if sbom_path.is_symlink() or not sbom_path.is_file():
            raise GrypeInvalidSBOM
        if output_path.is_symlink() or output_path.exists():
            raise GrypeExecutionError
        try:
            workspace_root = workspace.resolve(strict=True)
            output_parent = output_path.parent.resolve(strict=True)
            if output_parent != workspace_root:
                raise GrypeExecutionError
            validated_sbom = sbom_path.resolve(strict=True)
        except OSError as error:
            raise GrypeInvalidSBOM from error

        environment = {
            "PATH": os.environ.get("PATH", ""),
            "HOME": str(workspace_root),
            "TMPDIR": str(workspace_root),
            "LANG": "C.UTF-8",
            "GRYPE_CHECK_FOR_APP_UPDATE": "false",
        }
        settings = get_settings()
        if settings.grype_db_cache_dir:
            environment["GRYPE_DB_CACHE_DIR"] = settings.grype_db_cache_dir
        if os.name == "nt":
            environment["SystemRoot"] = os.environ.get("SystemRoot", "")

        try:
            self._run(
                [
                    self._executable,
                    f"sbom:{validated_sbom}",
                    "--output",
                    "json",
                    "--file",
                    str(output_path),
                    "--by-cve",
                    "--quiet",
                ],
                cwd=workspace_root,
                env=environment,
                timeout_seconds=self._timeout_seconds,
                size_limited_path=output_path,
                max_size_bytes=self._max_output_bytes,
            )
        except ProcessTimeoutError as error:
            raise GrypeTimeout from error
        except ProcessSizeLimitError as error:
            raise GrypeOutputTooLarge from error
        except ProcessUnavailableError as error:
            raise GrypeUnavailable from error
        except ProcessExecutionError as error:
            raise GrypeExecutionError from error

        try:
            if output_path.is_symlink() or not output_path.is_file():
                raise GrypeExecutionError
            if output_path.stat().st_size > self._max_output_bytes:
                raise GrypeOutputTooLarge
            return output_path.read_bytes()
        except OSError as error:
            raise GrypeExecutionError from error
