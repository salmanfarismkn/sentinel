import os
from pathlib import Path
from typing import Callable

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


class GitleaksExecutionError(Exception):
    error_code = "gitleaks_execution_failed"


class GitleaksTimeout(GitleaksExecutionError):
    error_code = "gitleaks_timeout"


class GitleaksUnavailable(GitleaksExecutionError):
    error_code = "gitleaks_unavailable"


class GitleaksOutputTooLarge(GitleaksExecutionError):
    error_code = "gitleaks_output_too_large"


class GitleaksInvalidRepository(GitleaksExecutionError):
    error_code = "gitleaks_invalid_repository"


class GitleaksAdapter:
    def __init__(
        self,
        *,
        executable: str | None = None,
        timeout_seconds: int | None = None,
        max_output_bytes: int | None = None,
        process_runner: ProcessRunner | None = None,
    ) -> None:
        settings = get_settings()
        self._executable = executable or settings.gitleaks_executable
        self._timeout_seconds = (
            timeout_seconds or settings.scan_gitleaks_timeout_seconds
        )
        self._max_output_bytes = (
            max_output_bytes or settings.scan_max_gitleaks_output_bytes
        )
        self._use_runner = (
            process_runner is None and settings.scanner_execution_mode == "runner"
        )
        self._run = process_runner or run_process

    def scan(
        self,
        *,
        repository_path: Path,
        output_path: Path,
        workspace: Path,
        include_history: bool = False,
    ) -> bytes:
        if repository_path.is_symlink() or not repository_path.is_dir():
            raise GitleaksInvalidRepository
        if output_path.is_symlink() or output_path.exists():
            raise GitleaksExecutionError
        try:
            workspace_root = workspace.resolve(strict=True)
            repository_root = repository_path.resolve(strict=True)
            output_parent = output_path.parent.resolve(strict=True)
            if (
                output_parent != workspace_root
                or not repository_root.is_relative_to(workspace_root)
            ):
                raise GitleaksInvalidRepository
        except OSError as error:
            raise GitleaksInvalidRepository from error

        if self._use_runner:
            archive_path: Path | None = None
            try:
                archive_path = create_repository_archive(repository_root, workspace_root)
                return execute_on_runner(
                    operation="gitleaks",
                    stage="secrets",
                    workspace=workspace_root,
                    input_path=archive_path,
                    archive=True,
                    include_history=include_history,
                    max_output_bytes=self._max_output_bytes,
                )
            except ScannerRunnerError as error:
                if error.error_code == "scanner_runner_unavailable":
                    raise GitleaksUnavailable from error
                if error.error_code in ("gitleaks_timeout", "scanner_timeout"):
                    raise GitleaksTimeout from error
                if error.error_code in (
                    "gitleaks_output_too_large",
                    "scanner_output_too_large",
                ):
                    raise GitleaksOutputTooLarge from error
                if error.error_code in (
                    "gitleaks_invalid_repository",
                    "scanner_archive_invalid",
                    "scanner_input_too_large",
                ):
                    raise GitleaksInvalidRepository from error
                raise GitleaksExecutionError from error
            finally:
                if archive_path is not None:
                    archive_path.unlink(missing_ok=True)

        null_device = "NUL" if os.name == "nt" else os.devnull
        environment = {
            "PATH": os.environ.get("PATH", ""),
            "HOME": str(workspace_root),
            "TMPDIR": str(workspace_root),
            "LANG": "C.UTF-8",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": null_device,
            "GIT_CONFIG_COUNT": "5",
            "GIT_CONFIG_KEY_0": "core.hooksPath",
            "GIT_CONFIG_VALUE_0": null_device,
            "GIT_CONFIG_KEY_1": "core.pager",
            "GIT_CONFIG_VALUE_1": "cat",
            "GIT_CONFIG_KEY_2": "diff.external",
            "GIT_CONFIG_VALUE_2": "",
            "GIT_CONFIG_KEY_3": "credential.helper",
            "GIT_CONFIG_VALUE_3": "",
            "GIT_CONFIG_KEY_4": "protocol.ext.allow",
            "GIT_CONFIG_VALUE_4": "never",
            "GIT_ALLOW_PROTOCOL": "file",
            "GIT_PAGER": "cat",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_OPTIONAL_LOCKS": "0",
        }
        if os.name == "nt":
            environment["SystemRoot"] = os.environ.get("SystemRoot", "")

        mode = "git" if include_history else "dir"
        try:
            self._run(
                [
                    self._executable,
                    mode,
                    "--report-format",
                    "json",
                    "--report-path",
                    str(output_path),
                    "--redact",
                    "100",
                    "--exit-code",
                    "0",
                    "--",
                    str(repository_root),
                ],
                cwd=workspace_root,
                env=environment,
                timeout_seconds=self._timeout_seconds,
                size_limited_path=output_path,
                max_size_bytes=self._max_output_bytes,
            )
            if output_path.is_symlink() or not output_path.is_file():
                raise GitleaksExecutionError
            if output_path.stat().st_size > self._max_output_bytes:
                raise GitleaksOutputTooLarge
            return output_path.read_bytes()
        except ProcessTimeoutError as error:
            raise GitleaksTimeout from error
        except ProcessSizeLimitError as error:
            raise GitleaksOutputTooLarge from error
        except ProcessUnavailableError as error:
            raise GitleaksUnavailable from error
        except ProcessExecutionError as error:
            raise GitleaksExecutionError from error
        except OSError as error:
            raise GitleaksExecutionError from error
        finally:
            try:
                if output_path.is_symlink() or output_path.exists():
                    output_path.unlink()
            except OSError as error:
                raise GitleaksExecutionError from error
