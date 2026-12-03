import base64
import json
import os
import shutil
import tempfile
from pathlib import Path
from typing import Callable

from app.core.config import get_settings
from app.integrations.container_image_ref import (
    InvalidImageReference,
    parse_image_reference,
)
from app.scanners.process import (
    ProcessExecutionError,
    ProcessSizeLimitError,
    ProcessTimeoutError,
    ProcessUnavailableError,
    run_process,
)

ProcessRunner = Callable[..., str | None]


class TrivyExecutionError(Exception):
    error_code = "trivy_execution_failed"


class TrivyTimeout(TrivyExecutionError):
    error_code = "trivy_timeout"


class TrivyUnavailable(TrivyExecutionError):
    error_code = "trivy_unavailable"


class TrivyOutputTooLarge(TrivyExecutionError):
    error_code = "trivy_output_too_large"


class TrivyInvalidImage(TrivyExecutionError):
    error_code = "trivy_invalid_image"


class TrivyAdapter:
    def __init__(
        self,
        *,
        executable: str | None = None,
        timeout_seconds: int | None = None,
        max_output_bytes: int | None = None,
        max_image_size_bytes: int | None = None,
        process_runner: ProcessRunner | None = None,
    ) -> None:
        settings = get_settings()
        self._executable = executable or settings.trivy_executable
        self._timeout_seconds = timeout_seconds or settings.scan_trivy_timeout_seconds
        self._max_output_bytes = (
            max_output_bytes or settings.scan_trivy_max_output_bytes
        )
        self._max_image_size_bytes = (
            max_image_size_bytes or settings.scan_trivy_max_image_size_bytes
        )
        self._run = process_runner or run_process

    def scan(
        self,
        *,
        image_reference: str,
        workspace: Path,
        username: str | None = None,
        password: str | None = None,
    ) -> bytes:
        try:
            parsed_reference = parse_image_reference(image_reference)
            workspace_root = workspace.resolve(strict=True)
            if workspace.is_symlink() or not workspace.is_dir():
                raise TrivyInvalidImage
        except (InvalidImageReference, OSError) as error:
            raise TrivyInvalidImage from error
        if (username is None) != (password is None):
            raise TrivyInvalidImage

        report_path = workspace_root / "trivy-report.json"
        cache_path = workspace_root / "trivy-cache"
        if report_path.exists() or report_path.is_symlink() or cache_path.is_symlink():
            raise TrivyInvalidImage
        config_path: Path | None = None
        environment = {
            "PATH": os.environ.get("PATH", ""),
            "HOME": str(workspace_root),
            "TMPDIR": str(workspace_root),
            "LANG": "C.UTF-8",
            "DOCKER_CONFIG": str(workspace_root),
            "TRIVY_CACHE_DIR": str(cache_path),
        }
        if os.name == "nt":
            environment["SystemRoot"] = os.environ.get("SystemRoot", "")

        try:
            if username is not None and password is not None:
                config_directory = Path(
                    tempfile.mkdtemp(prefix="registry-auth-", dir=workspace_root)
                )
                if os.name != "nt":
                    os.chmod(config_directory, 0o700)
                encoded = base64.b64encode(
                    f"{username}:{password}".encode("utf-8")
                ).decode("ascii")
                config_path = config_directory / "config.json"
                config_path.write_text(
                    json.dumps(
                        {
                            "auths": {
                                parsed_reference.registry_host: {"auth": encoded}
                            }
                        },
                        separators=(",", ":"),
                    ),
                    encoding="utf-8",
                )
                if os.name != "nt":
                    os.chmod(config_path, 0o600)
                environment["DOCKER_CONFIG"] = str(config_directory)

            arguments = [
                self._executable,
                "image",
                "--format",
                "json",
                "--output",
                str(report_path),
                "--scanners",
                "vuln,misconfig",
                "--image-src",
                "remote",
                "--timeout",
                f"{self._timeout_seconds}s",
                "--cache-dir",
                str(cache_path),
                "--",
                parsed_reference.scan_reference,
            ]
            self._run(
                arguments,
                cwd=workspace_root,
                env=environment,
                timeout_seconds=self._timeout_seconds,
                size_limited_path=workspace_root,
                max_size_bytes=self._max_image_size_bytes,
            )
            if report_path.is_symlink() or not report_path.is_file():
                raise TrivyExecutionError
            if report_path.stat().st_size > self._max_output_bytes:
                raise TrivyOutputTooLarge
            return report_path.read_bytes()
        except ProcessTimeoutError as error:
            raise TrivyTimeout from error
        except ProcessSizeLimitError as error:
            raise TrivyOutputTooLarge from error
        except ProcessUnavailableError as error:
            raise TrivyUnavailable from error
        except ProcessExecutionError as error:
            raise TrivyExecutionError from error
        except OSError as error:
            raise TrivyExecutionError from error
        finally:
            try:
                if report_path.is_symlink() or report_path.exists():
                    report_path.unlink()
                if cache_path.is_symlink():
                    cache_path.unlink()
                elif cache_path.exists():
                    shutil.rmtree(cache_path)
                if config_path is not None:
                    config_directory = config_path.parent
                    if config_path.is_symlink() or config_path.exists():
                        config_path.unlink()
                    if config_directory.exists():
                        config_directory.rmdir()
            except OSError as error:
                raise TrivyExecutionError from error
