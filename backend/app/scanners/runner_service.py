import hmac
import os
import re
import shutil
import stat
import subprocess
import tarfile
import threading
import time
from contextlib import asynccontextmanager
from enum import Enum
from functools import partial
from pathlib import Path, PurePosixPath
from typing import AsyncIterator, Sequence
from urllib.parse import urlsplit
from uuid import UUID, uuid4

from fastapi import FastAPI, Header, Request
from fastapi.responses import Response
from starlette.concurrency import run_in_threadpool

from app.core.config import Settings, get_settings
from app.integrations.container_image_ref import (
    InvalidImageReference,
    parse_image_reference,
)
from app.scanners.adapters.grype import GrypeAdapter
from app.scanners.adapters.trivy import (
    TrivyInvalidImage,
    _validate_registry_destination,
)
from app.scanners.process import (
    ProcessExecutionError,
    ProcessSizeLimitError,
    ProcessTimeoutError,
    ProcessUnavailableError,
    run_process,
)

_STAGE_BY_OPERATION = {
    "syft": "sbom",
    "grype": "vulnerabilities",
    "gitleaks": "secrets",
    "trivy": "container",
}
_IMAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,255}$")
_NETWORK_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$")
_TOKEN_RE = re.compile(r"^[A-Za-z0-9._~-]{32,512}$")
_MAX_ARCHIVE_ENTRIES = 100_000
_MAX_DOCKER_OUTPUT_BYTES = 4096
_IO_CHUNK = 64 * 1024
_EXECUTION_SLOTS = threading.BoundedSemaphore(1)


class Operation(str, Enum):
    syft = "syft"
    grype = "grype"
    gitleaks = "gitleaks"
    trivy = "trivy"


class RunnerFailure(Exception):
    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


class DockerCommandError(Exception):
    pass


def _scanner_code(operation: Operation, reason: str) -> str:
    return {
        "timeout": {
            Operation.syft: "syft_timeout",
            Operation.grype: "grype_timeout",
            Operation.gitleaks: "gitleaks_timeout",
            Operation.trivy: "trivy_timeout",
        },
        "unavailable": {
            Operation.syft: "syft_unavailable",
            Operation.grype: "grype_unavailable",
            Operation.gitleaks: "gitleaks_unavailable",
            Operation.trivy: "trivy_unavailable",
        },
        "output_too_large": {
            Operation.syft: "sbom_too_large",
            Operation.grype: "grype_output_too_large",
            Operation.gitleaks: "gitleaks_output_too_large",
            Operation.trivy: "trivy_output_too_large",
        },
        "input_invalid": {
            Operation.syft: "syft_execution_failed",
            Operation.grype: "grype_invalid_sbom",
            Operation.gitleaks: "gitleaks_invalid_repository",
            Operation.trivy: "trivy_invalid_image",
        },
        "image_too_large": {
            Operation.syft: "syft_execution_failed",
            Operation.grype: "grype_execution_failed",
            Operation.gitleaks: "gitleaks_execution_failed",
            Operation.trivy: "trivy_image_too_large",
        },
    }[reason][operation]


def _docker_command(
    settings: Settings,
    arguments: Sequence[str],
    *,
    timeout_seconds: int,
    capture_output: bool = True,
) -> str:
    try:
        completed = subprocess.run(
            [settings.scanner_runner_docker_bin, *arguments],
            env=_docker_environment(settings),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE if capture_output else subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout_seconds,
            check=False,
            close_fds=True,
        )
    except subprocess.TimeoutExpired as error:
        raise ProcessTimeoutError from error
    except FileNotFoundError as error:
        raise ProcessUnavailableError from error
    except OSError as error:
        raise ProcessExecutionError from error
    output = completed.stdout or b""
    if len(output) > _MAX_DOCKER_OUTPUT_BYTES:
        raise ProcessExecutionError
    if completed.returncode != 0:
        raise DockerCommandError
    return output.decode("utf-8", errors="replace").strip()


def _docker_environment(settings: Settings) -> dict[str, str]:
    docker_host = settings.scanner_runner_docker_host
    if not docker_host or not docker_host.startswith("unix:///"):
        raise ProcessExecutionError
    return {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", "/tmp"),
        "DOCKER_HOST": docker_host,
    }


def _output_tree_size(path: Path) -> int:
    total = 0
    for root, directories, files in os.walk(path, followlinks=False):
        root_path = Path(root)
        directories[:] = [
            name for name in directories if not (root_path / name).is_symlink()
        ]
        for name in files:
            item = root_path / name
            try:
                if not item.is_symlink() and item.is_file():
                    total += item.stat(follow_symlinks=False).st_size
            except OSError:
                continue
    return total


def _start_container_bounded(
    settings: Settings,
    *,
    name: str,
    timeout_seconds: int,
    output_directory: Path,
    max_output_bytes: int,
) -> None:
    try:
        process = subprocess.Popen(
            [settings.scanner_runner_docker_bin, "start", "--attach", name],
            env=_docker_environment(settings),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            close_fds=True,
        )
    except FileNotFoundError as error:
        raise ProcessUnavailableError from error
    except OSError as error:
        raise ProcessExecutionError from error
    deadline = time.monotonic() + timeout_seconds
    try:
        while process.poll() is None:
            if _output_tree_size(output_directory) > max_output_bytes:
                raise ProcessSizeLimitError
            if time.monotonic() >= deadline:
                raise ProcessTimeoutError
            time.sleep(0.1)
        if process.returncode != 0:
            raise DockerCommandError
    except BaseException:
        if process.poll() is None:
            process.kill()
        process.wait()
        raise


def _safe_staging_root(settings: Settings) -> Path:
    configured = Path(settings.scanner_runner_staging_dir)
    if (
        not configured.is_absolute()
        or "," in str(configured)
        or "\n" in str(configured)
        or "\r" in str(configured)
    ):
        raise RunnerFailure("scanner_runner_configuration_invalid")
    current = configured
    while current != current.parent:
        if current.is_symlink():
            raise RunnerFailure("scanner_runner_configuration_invalid")
        current = current.parent
    configured.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        root_stat = configured.lstat()
    except OSError as error:
        raise RunnerFailure("scanner_runner_configuration_invalid") from error
    if not stat.S_ISDIR(root_stat.st_mode):
        raise RunnerFailure("scanner_runner_configuration_invalid")
    if os.name != "nt" and stat.S_IMODE(configured.stat().st_mode) & 0o077:
        raise RunnerFailure("scanner_runner_configuration_invalid")
    return configured.resolve(strict=True)


def _validate_runner_config(settings: Settings) -> None:
    if (
        settings.scanner_runner_token is None
        or not _TOKEN_RE.fullmatch(settings.scanner_runner_token.get_secret_value())
        or settings.scanner_runner_scanner_image is None
        or not re.fullmatch(
            r"[A-Za-z0-9][A-Za-z0-9._:/-]*@sha256:[0-9a-f]{64}",
            settings.scanner_runner_scanner_image,
        )
        or settings.scanner_runner_docker_host is None
        or not settings.scanner_runner_docker_host.startswith("unix:///")
    ):
        raise RunnerFailure("scanner_runner_configuration_invalid")
    try:
        security_options = _docker_command(
            settings,
            ["info", "--format", "{{json .SecurityOptions}}"],
            timeout_seconds=10,
        )
    except (
        DockerCommandError,
        ProcessExecutionError,
        ProcessUnavailableError,
        ProcessTimeoutError,
    ) as error:
        raise RunnerFailure("scanner_runner_configuration_invalid") from error
    if "name=rootless" not in security_options.casefold():
        raise RunnerFailure("scanner_runner_rootless_required")
    _check_scanner_egress(settings)


async def _write_bounded_body(request: Request, destination: Path, maximum: int) -> int:
    size = 0
    with destination.open("xb") as stream:
        async for chunk in request.stream():
            size += len(chunk)
            if size > maximum:
                raise RunnerFailure("scanner_input_too_large")
            stream.write(chunk)
    return size


def _extract_archive(
    archive_path: Path,
    destination: Path,
    *,
    max_bytes: int,
) -> Path:
    destination.mkdir(mode=0o700)
    total_bytes = 0
    seen: set[str] = set()
    try:
        with tarfile.open(archive_path, mode="r:") as archive:
            for entry_count, member in enumerate(archive, start=1):
                if entry_count > _MAX_ARCHIVE_ENTRIES:
                    raise RunnerFailure("scanner_input_too_large")
                raw_name = member.name
                relative = PurePosixPath(raw_name)
                raw_parts = raw_name.rstrip("/").split("/")
                normalized_name = "/".join(relative.parts)
                if (
                    not raw_name
                    or "\\" in raw_name
                    or "\x00" in raw_name
                    or raw_name.startswith("/")
                    or not relative.parts
                    or any(part in ("", ".", "..") for part in raw_parts)
                    or relative.parts[0] != "repository"
                    or normalized_name in seen
                ):
                    raise RunnerFailure("scanner_archive_invalid")
                seen.add(normalized_name)
                if member.type == tarfile.DIRTYPE:
                    is_directory = True
                elif member.type in (tarfile.REGTYPE, tarfile.AREGTYPE):
                    is_directory = False
                else:
                    raise RunnerFailure("scanner_archive_invalid")
                if member.size < 0:
                    raise RunnerFailure("scanner_archive_invalid")
                total_bytes += member.size
                if total_bytes > max_bytes:
                    raise RunnerFailure("scanner_input_too_large")

                target = destination.joinpath(*relative.parts)
                if not target.resolve(strict=False).is_relative_to(destination.resolve()):
                    raise RunnerFailure("scanner_archive_invalid")
                if is_directory:
                    target.mkdir(mode=0o755, parents=True, exist_ok=True)
                    continue
                target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
                source = archive.extractfile(member)
                if source is None:
                    raise RunnerFailure("scanner_archive_invalid")
                written = 0
                with source, target.open("xb") as output:
                    while True:
                        chunk = source.read(_IO_CHUNK)
                        if not chunk:
                            break
                        written += len(chunk)
                        if written > member.size or written > max_bytes:
                            raise RunnerFailure("scanner_archive_invalid")
                        output.write(chunk)
                if written != member.size:
                    raise RunnerFailure("scanner_archive_invalid")
                target.chmod(0o444)
        repository = destination / "repository"
        if not repository.is_dir() or repository.is_symlink():
            raise RunnerFailure("scanner_archive_invalid")
        for root, directories, _ in os.walk(destination, followlinks=False):
            root_path = Path(root)
            for name in directories:
                (root_path / name).chmod(0o555)
        destination.chmod(0o555)
        return repository
    except RunnerFailure:
        raise
    except (OSError, tarfile.TarError, ValueError) as error:
        raise RunnerFailure("scanner_archive_invalid") from error


def _check_scanner_egress(settings: Settings) -> tuple[str, str]:
    network = settings.scanner_runner_egress_network
    proxy = settings.scanner_runner_egress_proxy_url
    if (
        not network
        or not _NETWORK_RE.fullmatch(network)
        or not proxy
    ):
        raise RunnerFailure("scanner_egress_not_configured")
    try:
        parsed_proxy = urlsplit(proxy)
        if (
            parsed_proxy.scheme != "http"
            or parsed_proxy.hostname != "egress-proxy"
            or parsed_proxy.port != 3128
            or parsed_proxy.username is not None
            or parsed_proxy.password is not None
            or parsed_proxy.path
            or parsed_proxy.query
            or parsed_proxy.fragment
        ):
            raise ValueError
    except ValueError as error:
        raise RunnerFailure("scanner_egress_not_configured") from error
    try:
        internal = _docker_command(
            settings,
            ["network", "inspect", "--format={{.Driver}}:{{.Internal}}", network],
            timeout_seconds=10,
        )
    except (
        DockerCommandError,
        ProcessExecutionError,
        ProcessUnavailableError,
        ProcessTimeoutError,
    ) as error:
        raise RunnerFailure("scanner_egress_not_configured") from error
    if internal.casefold() != "bridge:true":
        raise RunnerFailure("scanner_egress_not_configured")
    return network, proxy


def _run_grype_database_process(
    arguments: Sequence[str],
    *,
    settings: Settings,
    cache_directory: Path,
    cwd: Path,
    env: dict[str, str],
    timeout_seconds: int,
    capture_limit_bytes: int = 0,
) -> str | None:
    if (
        len(arguments) < 3
        or arguments[0] != "grype"
        or arguments[1] != "db"
        or arguments[2] not in {"check", "status", "update"}
        or env.get("GRYPE_DB_CACHE_DIR") != str(cache_directory)
    ):
        raise ProcessExecutionError

    network, proxy = _check_scanner_egress(settings)
    container_name = f"sentinel-grype-db-{uuid4().hex}"
    docker_arguments = [
        "run",
        "--rm",
        "--name",
        container_name,
        "--label",
        "com.sentinel.scanner=true",
        "--network",
        network,
        "--user",
        "65532:65532",
        "--read-only",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges:true",
        "--cpus",
        "1.0",
        "--memory",
        "536870912",
        "--pids-limit",
        "64",
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,nodev,size=64m",
        "--mount",
        f"type=bind,source={cache_directory},target=/var/cache/grype",
        "--env",
        "HOME=/tmp",
        "--env",
        "GRYPE_DB_CACHE_DIR=/var/cache/grype",
        "--env",
        "GRYPE_DB_AUTO_UPDATE=false",
        "--env",
        "GRYPE_CHECK_FOR_APP_UPDATE=false",
        "--env",
        f"HTTP_PROXY={proxy}",
        "--env",
        f"HTTPS_PROXY={proxy}",
        "--env",
        f"http_proxy={proxy}",
        "--env",
        f"https_proxy={proxy}",
        "--env",
        "NO_PROXY=",
        "--entrypoint",
        "grype",
        settings.scanner_runner_scanner_image or "",
        *arguments[1:],
    ]
    try:
        return run_process(
            [settings.scanner_runner_docker_bin, *docker_arguments],
            cwd=cwd,
            env=_docker_environment(settings),
            timeout_seconds=timeout_seconds,
            capture_limit_bytes=capture_limit_bytes,
        )
    except (
        ProcessExecutionError,
        ProcessSizeLimitError,
        ProcessTimeoutError,
        ProcessUnavailableError,
    ) as error:
        try:
            _docker_command(
                settings,
                ["rm", "--force", container_name],
                timeout_seconds=15,
            )
        except DockerCommandError:
            pass
        except (
            ProcessExecutionError,
            ProcessUnavailableError,
            ProcessTimeoutError,
        ) as cleanup_error:
            raise ProcessExecutionError from cleanup_error
        raise error


def _grype_database(settings: Settings, staging_root: Path) -> Path:
    database_state = staging_root / "grype-db-state"
    database = database_state / "cache"
    if database_state.is_symlink() or database.is_symlink():
        raise RunnerFailure("grype_database_initialization_failed")
    database.mkdir(mode=0o777, parents=True, exist_ok=True)
    database.chmod(0o777)
    adapter = GrypeAdapter(
        executable="grype",
        timeout_seconds=settings.scan_grype_timeout_seconds,
        process_runner=lambda arguments, **kwargs: _run_grype_database_process(
            arguments,
            settings=settings,
            cache_directory=database,
            **kwargs,
        ),
    )
    adapter._db_cache_dir = database_state
    environment = adapter._environment(database_state)
    environment["GRYPE_DB_CACHE_DIR"] = str(database)
    try:
        adapter._prepare_database(
            cwd=database_state,
            environment=environment,
        )
        (database_state / ".sentinel-grype-db.lock").chmod(0o600)
    except ProcessTimeoutError as error:
        raise RunnerFailure("grype_database_initialization_timeout") from error
    except Exception as error:
        if hasattr(error, "error_code"):
            code = getattr(error, "error_code")
            if isinstance(code, str) and code.startswith("grype_database_"):
                raise RunnerFailure(code) from error
        raise RunnerFailure("grype_database_initialization_failed") from error
    for root, directories, files in os.walk(database, followlinks=False):
        root_path = Path(root)
        if any((root_path / name).is_symlink() for name in directories + files):
            raise RunnerFailure("grype_database_initialization_failed")
    return database.resolve(strict=True)


def _cleanup_output_directory(settings: Settings, output_directory: Path) -> None:
    image = settings.scanner_runner_scanner_image
    if image is None:
        raise RunnerFailure("scanner_runner_configuration_invalid")
    cleanup_code = (
        "import os,shutil\n"
        "def repair(func,path,exc):\n"
        " os.chmod(path,0o700,follow_symlinks=False)\n"
        " func(path)\n"
        "root='/output'\n"
        "for name in os.listdir(root):\n"
        " path=os.path.join(root,name)\n"
        " if os.path.islink(path): os.unlink(path)\n"
        " elif os.path.isdir(path): shutil.rmtree(path,onerror=repair)\n"
        " else: os.unlink(path)\n"
    )
    try:
        _docker_command(
            settings,
            [
                "run",
                "--rm",
                "--name",
                f"sentinel-scan-cleanup-{uuid4().hex}",
                "--label",
                "com.sentinel.scanner=true",
                "--network",
                "none",
                "--user",
                "65532:65532",
                "--read-only",
                "--cap-drop",
                "ALL",
                "--security-opt",
                "no-new-privileges:true",
                "--memory",
                "256m",
                "--pids-limit",
                "32",
                "--tmpfs",
                "/tmp:rw,noexec,nosuid,nodev,size=16m",
                "--mount",
                f"type=bind,source={output_directory},target=/output",
                "--entrypoint",
                "python",
                image,
                "-c",
                cleanup_code,
            ],
            timeout_seconds=30,
            capture_output=False,
        )
    except (
        DockerCommandError,
        ProcessExecutionError,
        ProcessUnavailableError,
        ProcessTimeoutError,
    ) as error:
        raise RunnerFailure("scanner_cleanup_failed") from error


def _remove_orphaned_scanners(settings: Settings) -> None:
    try:
        output = _docker_command(
            settings,
            ["ps", "--all", "--quiet", "--filter", "label=com.sentinel.scanner=true"],
            timeout_seconds=15,
        )
    except (
        DockerCommandError,
        ProcessExecutionError,
        ProcessUnavailableError,
        ProcessTimeoutError,
    ) as error:
        raise RunnerFailure("scanner_runner_configuration_invalid") from error
    identifiers = [line.strip() for line in output.splitlines() if line.strip()]
    if any(not re.fullmatch(r"[a-f0-9]{12,64}", identifier) for identifier in identifiers):
        raise RunnerFailure("scanner_runner_configuration_invalid")
    if identifiers:
        try:
            _docker_command(
                settings,
                ["rm", "--force", *identifiers],
                timeout_seconds=30,
                capture_output=False,
            )
        except (
            DockerCommandError,
            ProcessExecutionError,
            ProcessUnavailableError,
            ProcessTimeoutError,
        ) as error:
            raise RunnerFailure("scanner_cleanup_failed") from error


def _remove_orphaned_workspaces(settings: Settings, staging_root: Path) -> None:
    for job_directory in staging_root.iterdir():
        if job_directory.name == "grype-db-state" or job_directory.is_symlink():
            continue
        try:
            UUID(job_directory.name)
        except ValueError:
            continue
        if not job_directory.is_dir():
            continue
        for root, directories, _files in os.walk(
            job_directory,
            topdown=True,
            followlinks=False,
        ):
            root_path = Path(root)
            if "output" in directories:
                output_directory = root_path / "output"
                if not output_directory.is_symlink():
                    _cleanup_output_directory(settings, output_directory)
            directories[:] = [
                name
                for name in directories
                if not (root_path / name).is_symlink()
            ]
            root_path.chmod(0o700)
            for name in directories:
                (root_path / name).chmod(0o700)
        shutil.rmtree(job_directory)


@asynccontextmanager
async def _runner_lifespan(_app: FastAPI) -> AsyncIterator[None]:
    settings = get_settings()
    _validate_runner_config(settings)
    staging_root = _safe_staging_root(settings)
    _remove_orphaned_scanners(settings)
    _remove_orphaned_workspaces(settings, staging_root)
    yield


def _scanner_command(
    operation: Operation,
    *,
    repository: Path | None,
    include_history: bool,
    image_reference: str | None,
    trivy_timeout_seconds: int = 900,
) -> list[str]:
    if operation == Operation.syft and repository is not None:
        return [
            "syft", "scan", "dir:/input/repository",
            "--output", "cyclonedx-json=/output/result.json",
            "--quiet", "--parallelism", "2",
        ]
    if operation == Operation.gitleaks and repository is not None:
        mode = "git" if include_history else "dir"
        return [
            "gitleaks", mode,
            "--report-format", "json",
            "--report-path", "/output/result.json",
            "--redact", "100",
            "--exit-code", "0",
            "--", "/input/repository",
        ]
    if operation == Operation.grype:
        return [
            "grype", "sbom:/input/sbom.json",
            "--output", "json",
            "--file", "/output/result.json",
            "--by-cve", "--quiet",
        ]
    if operation == Operation.trivy and image_reference is not None:
        return [
            "trivy", "image",
            "--format", "json",
            "--output", "/output/result.json",
            "--scanners", "vuln,misconfig",
            "--image-src", "remote",
            "--timeout", f"{trivy_timeout_seconds}s",
            "--cache-dir", "/tmp/trivy-cache",
            "--", image_reference,
        ]
    raise RunnerFailure("scanner_protocol_invalid")


def _container_arguments(
    settings: Settings,
    *,
    name: str,
    operation: Operation,
    input_directory: Path,
    output_directory: Path,
    command: Sequence[str],
    grype_database: Path | None = None,
    trivy_network: tuple[str, str] | None = None,
) -> list[str]:
    image = settings.scanner_runner_scanner_image
    if image is None:
        raise RunnerFailure("scanner_runner_configuration_invalid")
    args = [
        "create",
        "--name", name,
        "--label", "com.sentinel.scanner=true",
        "--network", "none" if trivy_network is None else trivy_network[0],
        "--user", "65532:65532",
        "--read-only",
        "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges:true",
        "--cpus", "1.0",
        "--memory", "1073741824",
        "--pids-limit", "128",
        "--tmpfs",
        (
            "/tmp:rw,noexec,nosuid,nodev,size=512m"
            if operation == Operation.trivy
            else "/tmp:rw,noexec,nosuid,nodev,size=64m"
        ),
        "--mount", f"type=bind,source={input_directory},target=/input,readonly",
        "--mount", f"type=bind,source={output_directory},target=/output",
        "--env", "HOME=/tmp",
        "--env", "TMPDIR=/tmp",
        "--env", "LANG=C.UTF-8",
    ]
    if grype_database is not None:
        args.extend(
            ["--mount", f"type=bind,source={grype_database},target=/var/cache/grype,readonly"]
        )
        args.extend(
            [
                "--env", "GRYPE_DB_CACHE_DIR=/var/cache/grype",
                "--env", "GRYPE_DB_AUTO_UPDATE=false",
                "--env", "GRYPE_CHECK_FOR_APP_UPDATE=false",
            ]
        )
    if operation == Operation.gitleaks:
        args.extend(
            [
                "--env", "GIT_CONFIG_NOSYSTEM=1",
                "--env", "GIT_CONFIG_GLOBAL=/dev/null",
                "--env", "GIT_CONFIG_COUNT=5",
                "--env", "GIT_CONFIG_KEY_0=core.hooksPath",
                "--env", "GIT_CONFIG_VALUE_0=/dev/null",
                "--env", "GIT_CONFIG_KEY_1=core.pager",
                "--env", "GIT_CONFIG_VALUE_1=cat",
                "--env", "GIT_CONFIG_KEY_2=diff.external",
                "--env", "GIT_CONFIG_VALUE_2=",
                "--env", "GIT_CONFIG_KEY_3=credential.helper",
                "--env", "GIT_CONFIG_VALUE_3=",
                "--env", "GIT_CONFIG_KEY_4=protocol.ext.allow",
                "--env", "GIT_CONFIG_VALUE_4=never",
                "--env", "GIT_ALLOW_PROTOCOL=file",
                "--env", "GIT_PAGER=cat",
                "--env", "GIT_TERMINAL_PROMPT=0",
                "--env", "GIT_OPTIONAL_LOCKS=0",
            ]
        )
    if trivy_network is not None:
        proxy = trivy_network[1]
        args.extend(
            [
                "--env", f"HTTP_PROXY={proxy}",
                "--env", f"HTTPS_PROXY={proxy}",
                "--env", f"http_proxy={proxy}",
                "--env", f"https_proxy={proxy}",
                "--env", "NO_PROXY=",
                "--env", "no_proxy=",
                "--env", "ALL_PROXY=",
                "--env", "all_proxy=",
            ]
        )
    args.extend(["--entrypoint", command[0], image, *command[1:]])
    return args


def _run_scanner(
    operation: Operation,
    *,
    settings: Settings,
    staging_root: Path,
    workspace: Path,
    input_file: Path,
    output_directory: Path,
    include_history: bool,
    image_reference: str | None,
) -> bytes:
    timeout_seconds = {
        Operation.syft: settings.scan_syft_timeout_seconds,
        Operation.grype: settings.scan_grype_timeout_seconds,
        Operation.gitleaks: settings.scan_gitleaks_timeout_seconds,
        Operation.trivy: settings.scan_trivy_timeout_seconds,
    }[operation]
    limits = {
        Operation.syft: min(
            settings.scan_max_sbom_size_bytes,
            settings.scanner_runner_max_output_bytes,
        ),
        Operation.grype: min(
            settings.scan_max_grype_output_bytes,
            settings.scanner_runner_max_output_bytes,
        ),
        Operation.gitleaks: min(
            settings.scan_max_gitleaks_output_bytes,
            settings.scanner_runner_max_output_bytes,
        ),
        Operation.trivy: min(
            settings.scan_trivy_max_output_bytes,
            settings.scanner_runner_max_output_bytes,
        ),
    }
    container_name = f"sentinel-scan-{uuid4().hex}"
    command: list[str]
    repository: Path | None = None
    database: Path | None = None
    egress: tuple[str, str] | None = None
    if operation in (Operation.syft, Operation.gitleaks):
        repository = _extract_archive(
            input_file,
            workspace / "input",
            max_bytes=min(
                settings.scan_max_repository_size_bytes,
                settings.scanner_runner_max_input_bytes,
            ),
        )
    elif operation == Operation.grype:
        input_directory = workspace / "input"
        input_directory.mkdir(mode=0o700)
        sbom_path = input_directory / "sbom.json"
        shutil.copyfile(input_file, sbom_path)
        sbom_path.chmod(0o444)
        input_directory.chmod(0o555)
        if sbom_path.stat().st_size > settings.scan_max_sbom_size_bytes:
            raise RunnerFailure("grype_invalid_sbom")
        database = _grype_database(settings, staging_root)
    elif operation == Operation.trivy:
        if image_reference is None:
            raise RunnerFailure("trivy_invalid_image")
        try:
            parsed = parse_image_reference(image_reference)
            _validate_registry_destination(parsed.registry_host)
        except (InvalidImageReference, TrivyInvalidImage) as error:
            raise RunnerFailure("trivy_invalid_image") from error
        image_reference = parsed.scan_reference
        egress = _check_scanner_egress(settings)
        (workspace / "input").mkdir(mode=0o700)
    command = _scanner_command(
        operation,
        repository=repository,
        include_history=include_history,
        image_reference=image_reference,
        trivy_timeout_seconds=settings.scan_trivy_timeout_seconds,
    )
    input_directory = workspace / "input"
    input_directory.chmod(0o555)
    output_directory.chmod(0o777)
    scanner_args = _container_arguments(
        settings,
        name=container_name,
        operation=operation,
        input_directory=input_directory,
        output_directory=output_directory,
        command=command,
        grype_database=database,
        trivy_network=egress,
    )
    create_attempted = False
    created = False
    try:
        try:
            create_attempted = True
            _docker_command(settings, scanner_args, timeout_seconds=15)
            created = True
            output_limit = (
                min(
                    settings.scan_trivy_max_image_size_bytes,
                    settings.scanner_runner_max_input_bytes,
                )
                if operation == Operation.trivy
                else limits[operation]
            )
            _start_container_bounded(
                settings,
                name=container_name,
                timeout_seconds=timeout_seconds,
                output_directory=output_directory,
                max_output_bytes=output_limit,
            )
        except ProcessTimeoutError as error:
            raise RunnerFailure(_scanner_code(operation, "timeout")) from error
        except ProcessUnavailableError as error:
            if not created:
                create_attempted = False
            raise RunnerFailure(_scanner_code(operation, "unavailable")) from error
        except ProcessSizeLimitError as error:
            reason = "image_too_large" if operation == Operation.trivy else "output_too_large"
            raise RunnerFailure(_scanner_code(operation, reason)) from error
        except (DockerCommandError, ProcessExecutionError) as error:
            raise RunnerFailure(f"{operation.value}_execution_failed") from error
        result_path = output_directory / "result.json"
        try:
            if result_path.is_symlink() or not result_path.is_file():
                raise RunnerFailure(f"{operation.value}_execution_failed")
            if result_path.stat().st_size > limits[operation]:
                raise RunnerFailure(_scanner_code(operation, "output_too_large"))
            if operation == Operation.trivy:
                total_size = sum(
                    item.stat().st_size
                    for item in output_directory.rglob("*")
                    if item.is_file() and not item.is_symlink()
                )
                if total_size > min(
                    settings.scan_trivy_max_image_size_bytes,
                    settings.scanner_runner_max_input_bytes,
                ):
                    raise RunnerFailure("trivy_image_too_large")
            with result_path.open("rb") as result:
                output = result.read(limits[operation] + 1)
            if len(output) > limits[operation]:
                raise RunnerFailure(_scanner_code(operation, "output_too_large"))
            return output
        except OSError as error:
            raise RunnerFailure(f"{operation.value}_execution_failed") from error
    finally:
        if create_attempted:
            try:
                _docker_command(
                    settings,
                    ["rm", "--force", container_name],
                    timeout_seconds=15,
                )
            except (
                DockerCommandError,
                ProcessTimeoutError,
                ProcessUnavailableError,
                ProcessExecutionError,
            ) as error:
                if created or not isinstance(error, DockerCommandError):
                    raise RunnerFailure("scanner_cleanup_failed") from error
            finally:
                _cleanup_output_directory(settings, output_directory)


async def _execute_request(
    request: Request,
    *,
    operation: Operation,
    job_id: UUID,
    authorization: str | None,
    stage: str | None,
    attempt_header: str | None,
    input_format: str | None,
    include_history: str | None,
    image_reference: str | None,
) -> bytes:
    settings = get_settings()
    if settings.scanner_runner_token is None:
        raise RunnerFailure("scanner_runner_configuration_invalid")
    expected_token = settings.scanner_runner_token.get_secret_value()
    if (
        authorization is None
        or not authorization.startswith("Bearer ")
        or not authorization[7:].isascii()
        or not hmac.compare_digest(authorization[7:], expected_token)
    ):
        raise RunnerFailure("scanner_runner_unauthorized")
    if stage != _STAGE_BY_OPERATION[operation.value]:
        raise RunnerFailure("scanner_protocol_invalid")
    try:
        attempt = int(attempt_header or "")
    except ValueError as error:
        raise RunnerFailure("scanner_protocol_invalid") from error
    if attempt < 1 or attempt > max(
        settings.scan_job_max_attempts,
        settings.container_scan_max_attempts,
    ):
        raise RunnerFailure("scanner_protocol_invalid")
    if operation == Operation.gitleaks:
        if include_history not in (None, "true", "false"):
            raise RunnerFailure("scanner_protocol_invalid")
    elif include_history is not None:
        raise RunnerFailure("scanner_protocol_invalid")
    if operation == Operation.trivy:
        if input_format is not None or image_reference is None:
            raise RunnerFailure("scanner_protocol_invalid")
        try:
            parse_image_reference(image_reference)
        except InvalidImageReference as error:
            raise RunnerFailure("trivy_invalid_image") from error
    elif image_reference is not None:
        raise RunnerFailure("scanner_protocol_invalid")

    requires_archive = operation in (Operation.syft, Operation.gitleaks)
    requires_body = operation in (Operation.syft, Operation.gitleaks, Operation.grype)
    if requires_archive and input_format != "tar":
        raise RunnerFailure("scanner_protocol_invalid")
    if not requires_archive and input_format is not None:
        raise RunnerFailure("scanner_protocol_invalid")

    _validate_runner_config(settings)
    staging_root = _safe_staging_root(settings)
    job_directory = staging_root / str(job_id) / str(attempt) / _STAGE_BY_OPERATION[operation.value]
    job_directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    workspace = job_directory / uuid4().hex
    workspace.mkdir(mode=0o700)
    input_path = workspace / "input.tar" if requires_archive else workspace / "input.data"
    output_directory = workspace / "output"
    try:
        output_directory.mkdir(mode=0o700)
        received = await _write_bounded_body(
            request,
            input_path,
            settings.scanner_runner_max_input_bytes,
        )
        if requires_body and received == 0:
            raise RunnerFailure("scanner_input_invalid")
        if not requires_body and received != 0:
            raise RunnerFailure("scanner_protocol_invalid")
        if not _EXECUTION_SLOTS.acquire(blocking=False):
            raise RunnerFailure("scanner_runner_busy")
        try:
            return await run_in_threadpool(
                partial(
                    _run_scanner,
                    operation,
                    settings=settings,
                    staging_root=staging_root,
                    workspace=workspace,
                    input_file=input_path,
                    output_directory=output_directory,
                    include_history=include_history == "true",
                    image_reference=image_reference,
                )
            )
        finally:
            _EXECUTION_SLOTS.release()
    finally:
        try:
            for root, directories, _files in os.walk(
                workspace,
                topdown=True,
                followlinks=False,
            ):
                root_path = Path(root)
                for name in directories:
                    item = root_path / name
                    if not item.is_symlink():
                        item.chmod(0o700)
            workspace.chmod(0o700)
            shutil.rmtree(workspace)
            parent = job_directory
            while parent != staging_root:
                if parent.exists() and not any(parent.iterdir()):
                    parent.rmdir()
                    parent = parent.parent
                else:
                    break
        except OSError as error:
            raise RunnerFailure("scanner_cleanup_failed") from error


def create_app() -> FastAPI:
    app = FastAPI(
        title="Sentinel Scanner Runner",
        docs_url=None,
        redoc_url=None,
        lifespan=_runner_lifespan,
    )

    @app.get("/health/live")
    async def liveness() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/health/ready", response_model=None)
    async def readiness() -> Response | dict[str, str]:
        try:
            _validate_runner_config(get_settings())
        except RunnerFailure:
            return Response(
                content='{"status":"not_ready"}',
                status_code=503,
                media_type="application/json",
            )
        return {"status": "ready"}

    @app.post("/v1/execute/{operation}")
    async def execute_operation(
        request: Request,
        operation: Operation,
        job_id: UUID,
        authorization: str | None = Header(default=None, alias="Authorization"),
        stage: str | None = Header(default=None, alias="X-Scanner-Stage"),
        attempt_header: str | None = Header(default=None, alias="X-Scanner-Attempt"),
        input_format: str | None = Header(
            default=None,
            alias="X-Scanner-Input-Format",
        ),
        include_history: str | None = Header(
            default=None,
            alias="X-Scanner-Include-History",
        ),
        image_reference: str | None = Header(
            default=None,
            alias="X-Scanner-Image-Reference",
        ),
    ) -> Response:
        try:
            output = await _execute_request(
                request,
                operation=operation,
                job_id=job_id,
                authorization=authorization,
                stage=stage,
                attempt_header=attempt_header,
                input_format=input_format,
                include_history=include_history,
                image_reference=image_reference,
            )
        except RunnerFailure as error:
            status = 401 if error.code == "scanner_runner_unauthorized" else 400
            return Response(
                content=f'{{"detail":{{"code":"{error.code}"}}}}',
                status_code=status,
                media_type="application/json",
            )
        except Exception:
            return Response(
                content='{"detail":{"code":"scanner_runner_failed"}}',
                status_code=500,
                media_type="application/json",
            )
        return Response(content=output, media_type="application/octet-stream")

    return app


app = create_app()
