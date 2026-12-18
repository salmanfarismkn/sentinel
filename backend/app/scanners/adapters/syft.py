import os
from pathlib import Path
from typing import Callable, Mapping

from app.core.config import get_settings
from app.scanners.runner_client import (
    ScannerRunnerError,
    create_repository_archive,
    execute as execute_on_runner,
)
from app.scanners.process import (
    ProcessExecutionError,
    ProcessSizeLimitError,
    ProcessTimeoutError,
    ProcessUnavailableError,
    run_process,
)

ProcessRunner = Callable[..., str | None]


class SyftExecutionError(Exception):
    error_code = "syft_execution_failed"


class SyftTimeout(SyftExecutionError):
    error_code = "syft_timeout"


class SyftUnavailable(SyftExecutionError):
    error_code = "syft_unavailable"


class SBOMTooLarge(SyftExecutionError):
    error_code = "sbom_too_large"


def _syft_environment(workspace: Path) -> Mapping[str, str]:
    environment = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(workspace),
        "TMPDIR": str(workspace),
        "LANG": "C.UTF-8",
    }
    if os.name == "nt":
        environment = {
            **environment,
            "SystemRoot": os.environ.get("SystemRoot", ""),
        }
    return environment


class SyftAdapter:
    def __init__(
        self,
        *,
        executable: str | None = None,
        timeout_seconds: int | None = None,
        max_sbom_size_bytes: int | None = None,
        parallelism: int | None = None,
        process_runner: ProcessRunner | None = None,
    ) -> None:
        settings = get_settings()
        self._executable = executable or settings.syft_executable
        self._timeout_seconds = timeout_seconds or settings.scan_syft_timeout_seconds
        self._max_sbom_size_bytes = max_sbom_size_bytes or settings.scan_max_sbom_size_bytes
        self._parallelism = parallelism or settings.scan_tool_parallelism
        self._use_runner = (
            process_runner is None and settings.scanner_execution_mode == "runner"
        )
        self._run = process_runner or run_process

    def generate(self, *, repository_path: Path, output_path: Path) -> bytes:
        workspace = output_path.parent
        if self._use_runner:
            archive_path: Path | None = None
            try:
                archive_path = create_repository_archive(repository_path, workspace)
                return execute_on_runner(
                    operation="syft",
                    stage="sbom",
                    workspace=workspace,
                    input_path=archive_path,
                    archive=True,
                    max_output_bytes=self._max_sbom_size_bytes,
                )
            except ScannerRunnerError as error:
                if error.error_code == "scanner_runner_unavailable":
                    raise SyftUnavailable from error
                if error.error_code in (
                    "sbom_too_large",
                    "scanner_output_too_large",
                ):
                    raise SBOMTooLarge from error
                raise SyftExecutionError from error
            finally:
                if archive_path is not None:
                    archive_path.unlink(missing_ok=True)

        try:
            self._run(
                [
                    self._executable,
                    "scan",
                    "dir:.",
                    "--output",
                    f"cyclonedx-json={output_path}",
                    "--quiet",
                    "--parallelism",
                    str(self._parallelism),
                ],
                cwd=repository_path,
                env=_syft_environment(workspace),
                timeout_seconds=self._timeout_seconds,
                size_limited_path=output_path,
                max_size_bytes=self._max_sbom_size_bytes,
            )
        except ProcessTimeoutError as error:
            raise SyftTimeout from error
        except ProcessSizeLimitError as error:
            raise SBOMTooLarge from error
        except ProcessUnavailableError as error:
            raise SyftUnavailable from error
        except ProcessExecutionError as error:
            raise SyftExecutionError from error

        try:
            if output_path.is_symlink() or not output_path.is_file():
                raise SyftExecutionError
            if output_path.stat().st_size > self._max_sbom_size_bytes:
                raise SBOMTooLarge
            return output_path.read_bytes()
        except OSError as error:
            raise SyftExecutionError from error
