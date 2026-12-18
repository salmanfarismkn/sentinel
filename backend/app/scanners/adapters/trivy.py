import base64
import ipaddress
import json
import os
import shutil
import socket
import tempfile
from pathlib import Path
from typing import Callable

from app.core.config import get_settings
from app.integrations.container_image_ref import (
    InvalidImageReference,
    parse_image_reference,
)
from app.scanners.runner_client import (
    ScannerRunnerError,
    execute as execute_on_runner,
)
from app.scanners.process import (
    ProcessExecutionError,
    ProcessSizeLimitError,
    ProcessTimeoutError,
    ProcessUnavailableError,
    _directory_size,
    run_process,
)

ProcessRunner = Callable[..., str | None]


class TrivyExecutionError(Exception):
    error_code = "trivy_execution_failed"


class TrivyTimeout(TrivyExecutionError):
    error_code = "trivy_timeout"


class TrivyUnavailable(TrivyExecutionError):
    error_code = "trivy_unavailable"


class TrivyEgressUnavailable(TrivyUnavailable):
    error_code = "trivy_egress_not_configured"


class TrivyOutputTooLarge(TrivyExecutionError):
    error_code = "trivy_output_too_large"


class TrivyImageTooLarge(TrivyExecutionError):
    error_code = "trivy_image_too_large"


class TrivyInvalidImage(TrivyExecutionError):
    error_code = "trivy_invalid_image"


class TrivyRegistryCredentialsUnsupported(TrivyExecutionError):
    error_code = "trivy_registry_credentials_unsupported"


def _validate_registry_destination(registry_host: str) -> None:
    normalized_registry_host = registry_host.casefold().rstrip(".")
    allowed_hosts = {
        host.casefold().rstrip(".")
        for host in get_settings().container_registry_allowed_hosts
    }
    if normalized_registry_host not in allowed_hosts:
        raise TrivyInvalidImage

    host = (
        normalized_registry_host.rpartition(":")[0]
        if ":" in normalized_registry_host
        else normalized_registry_host
    )
    try:
        try:
            addresses = {ipaddress.ip_address(host)}
        except ValueError:
            addresses = {
                ipaddress.ip_address(record[4][0])
                for record in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
            }
    except (OSError, ValueError, IndexError) as error:
        raise TrivyInvalidImage from error
    if not addresses or any(not address.is_global for address in addresses):
        raise TrivyInvalidImage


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
        self._use_runner = (
            process_runner is None and settings.scanner_execution_mode == "runner"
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
        _validate_registry_destination(parsed_reference.registry_host)

        if self._use_runner:
            if username is not None or password is not None:
                raise TrivyRegistryCredentialsUnsupported
            try:
                return execute_on_runner(
                    operation="trivy",
                    stage="container",
                    workspace=workspace_root,
                    image_reference=parsed_reference.scan_reference,
                    max_output_bytes=self._max_output_bytes,
                )
            except ScannerRunnerError as error:
                if error.error_code == "scanner_runner_unavailable":
                    raise TrivyUnavailable from error
                if error.error_code == "scanner_egress_not_configured":
                    raise TrivyEgressUnavailable from error
                if error.error_code in ("trivy_timeout", "scanner_timeout"):
                    raise TrivyTimeout from error
                if error.error_code in (
                    "trivy_output_too_large",
                    "scanner_output_too_large",
                ):
                    raise TrivyOutputTooLarge from error
                if error.error_code == "trivy_image_too_large":
                    raise TrivyImageTooLarge from error
                if error.error_code in ("trivy_invalid_image", "scanner_image_invalid"):
                    raise TrivyInvalidImage from error
                raise TrivyExecutionError from error

        report_path = workspace_root / "trivy-report.json"
        cache_path = workspace_root / "trivy-cache"
        if report_path.exists() or report_path.is_symlink() or cache_path.is_symlink():
            raise TrivyInvalidImage
        config_directory: Path | None = None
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
                os.chmod(config_directory, 0o700)
                encoded = base64.b64encode(
                    f"{username}:{password}".encode("utf-8")
                ).decode("ascii")
                registry_key = parsed_reference.registry_host
                if registry_key == "index.docker.io":
                    registry_key = "https://index.docker.io/v1/"
                config_path = config_directory / "config.json"
                config_path.write_text(
                    json.dumps(
                        {
                            "auths": {
                                registry_key: {"auth": encoded}
                            }
                        },
                        separators=(",", ":"),
                    ),
                    encoding="utf-8",
                )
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
            if _directory_size(workspace_root) > self._max_image_size_bytes:
                raise TrivyImageTooLarge
            return report_path.read_bytes()
        except ProcessTimeoutError as error:
            raise TrivyTimeout from error
        except ProcessSizeLimitError as error:
            raise TrivyImageTooLarge from error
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
                    if config_path.is_symlink() or config_path.exists():
                        config_path.unlink()
                if config_directory is not None:
                    if config_directory.is_symlink():
                        config_directory.unlink()
                    elif config_directory.exists():
                        shutil.rmtree(config_directory)
            except OSError as error:
                raise TrivyExecutionError from error
