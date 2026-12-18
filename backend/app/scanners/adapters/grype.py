import errno
import json
import os
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Callable, Generator

from app.core.config import get_settings
from app.core.logging import get_logger
from app.scanners.runner_client import (
    ScannerRunnerError,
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
logger = get_logger(__name__)
_CACHE_LOCKS: dict[str, threading.Lock] = {}
_CACHE_LOCKS_GUARD = threading.Lock()


@contextmanager
def _lock_grype_cache(
    cache_dir: Path, *, deadline: float
) -> Generator[None, None, None]:
    lock_path = cache_dir / ".sentinel-grype-db.lock"
    lock_key = str(lock_path.resolve())
    with _CACHE_LOCKS_GUARD:
        thread_lock = _CACHE_LOCKS.setdefault(lock_key, threading.Lock())

    remaining = deadline - time.monotonic()
    if remaining <= 0 or not thread_lock.acquire(timeout=remaining):
        raise GrypeDatabaseInitializationTimeout

    lock_file = None
    locked = False
    try:
        lock_file = lock_path.open("a+b")
        if os.name == "nt":
            lock_file.seek(0, os.SEEK_END)
            if lock_file.tell() == 0:
                lock_file.write(b"\0")
                lock_file.flush()

        while True:
            try:
                if os.name == "nt":
                    import msvcrt

                    lock_file.seek(0)
                    msvcrt.locking(lock_file.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                locked = True
                break
            except OSError as error:
                if error.errno not in (errno.EACCES, errno.EAGAIN, errno.EDEADLK):
                    raise GrypeDatabaseInitializationError from error
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise GrypeDatabaseInitializationTimeout from error
                time.sleep(min(0.1, remaining))

        yield
    except GrypeDatabaseInitializationError:
        raise
    except OSError as error:
        raise GrypeDatabaseInitializationError from error
    finally:
        try:
            if lock_file is not None:
                if locked:
                    try:
                        if os.name == "nt":
                            import msvcrt

                            lock_file.seek(0)
                            msvcrt.locking(lock_file.fileno(), msvcrt.LK_UNLCK, 1)
                        else:
                            import fcntl

                            fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
                    finally:
                        lock_file.close()
                else:
                    lock_file.close()
        finally:
            thread_lock.release()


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


class GrypeDatabaseInitializationError(GrypeExecutionError):
    error_code = "grype_database_initialization_failed"


class GrypeDatabaseInitializationTimeout(GrypeDatabaseInitializationError):
    error_code = "grype_database_initialization_timeout"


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
        self._db_init_timeout_seconds = settings.grype_db_init_timeout_seconds
        self._db_init_max_attempts = settings.grype_db_init_max_attempts
        self._db_retry_delay_seconds = settings.grype_db_retry_delay_seconds
        configured_cache_dir = (
            settings.grype_db_cache_dir or os.environ.get("GRYPE_DB_CACHE_DIR")
        )
        if configured_cache_dir:
            self._db_cache_dir = Path(configured_cache_dir).expanduser()
        else:
            home = Path(os.environ.get("HOME") or Path.home())
            self._db_cache_dir = home / ".cache" / "grype"
        self._use_runner = (
            process_runner is None and settings.scanner_execution_mode == "runner"
        )
        self._run = process_runner or run_process

    def _environment(self, workspace_root: Path) -> dict[str, str]:
        environment = {
            "PATH": os.environ.get("PATH", ""),
            "HOME": str(workspace_root),
            "TMPDIR": str(workspace_root),
            "LANG": "C.UTF-8",
            "GRYPE_CHECK_FOR_APP_UPDATE": "false",
            "GRYPE_DB_CACHE_DIR": str(self._db_cache_dir),
            "GRYPE_DB_AUTO_UPDATE": "false",
        }
        for name in (
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "NO_PROXY",
            "http_proxy",
            "https_proxy",
            "no_proxy",
            "SSL_CERT_FILE",
            "SSL_CERT_DIR",
        ):
            value = os.environ.get(name)
            if value:
                environment[name] = value
        if os.name == "nt":
            environment["SystemRoot"] = os.environ.get("SystemRoot", "")
        return environment

    def _run_database_command(
        self,
        command: list[str],
        *,
        cwd: Path,
        environment: dict[str, str],
        deadline: float,
        capture_limit_bytes: int = 0,
    ) -> str | None:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise GrypeDatabaseInitializationTimeout
        try:
            return self._run(
                [self._executable, *command],
                cwd=cwd,
                env=environment,
                timeout_seconds=max(1, int(remaining)),
                capture_limit_bytes=capture_limit_bytes,
            )
        except ProcessTimeoutError as error:
            raise GrypeDatabaseInitializationTimeout from error
        except (
            ProcessExecutionError,
            ProcessSizeLimitError,
            ProcessUnavailableError,
        ) as error:
            raise GrypeDatabaseInitializationError from error

    def _database_is_valid(
        self,
        *,
        cwd: Path,
        environment: dict[str, str],
        deadline: float,
    ) -> bool:
        try:
            output = self._run_database_command(
                ["db", "status", "--output", "json"],
                cwd=cwd,
                environment=environment,
                deadline=deadline,
                capture_limit_bytes=16_384,
            )
        except GrypeDatabaseInitializationError as error:
            if isinstance(error.__cause__, ProcessExecutionError):
                return False
            raise
        try:
            status = json.loads(output or "")
        except (json.JSONDecodeError, TypeError) as error:
            raise GrypeDatabaseInitializationError from error
        if not isinstance(status, dict) or not isinstance(status.get("valid"), bool):
            raise GrypeDatabaseInitializationError
        return status["valid"]

    def _update_database(
        self,
        *,
        cwd: Path,
        environment: dict[str, str],
        deadline: float,
    ) -> None:
        last_error: GrypeDatabaseInitializationError | None = None
        for attempt in range(1, self._db_init_max_attempts + 1):
            try:
                self._run_database_command(
                    ["db", "update"],
                    cwd=cwd,
                    environment=environment,
                    deadline=deadline,
                )
                if not self._database_is_valid(
                    cwd=cwd,
                    environment=environment,
                    deadline=deadline,
                ):
                    raise GrypeDatabaseInitializationError
                return
            except GrypeDatabaseInitializationError as error:
                last_error = error
                logger.warning(
                    "grype_database_update_attempt_failed",
                    attempt=attempt,
                    error_type=type(error).__name__,
                )
                if attempt == self._db_init_max_attempts:
                    raise
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise GrypeDatabaseInitializationTimeout from error
                time.sleep(min(self._db_retry_delay_seconds, remaining))
        if last_error is not None:
            raise last_error

    def _check_database_update(
        self,
        *,
        cwd: Path,
        environment: dict[str, str],
        deadline: float,
    ) -> bool:
        last_error: GrypeDatabaseInitializationError | None = None
        for attempt in range(1, self._db_init_max_attempts + 1):
            try:
                output = self._run_database_command(
                    ["db", "check", "--output", "json"],
                    cwd=cwd,
                    environment=environment,
                    deadline=deadline,
                    capture_limit_bytes=16_384,
                )
                try:
                    result = json.loads(output or "")
                except json.JSONDecodeError as error:
                    raise GrypeDatabaseInitializationError from error
                if (
                    not isinstance(result, dict)
                    or not isinstance(result.get("updateAvailable"), bool)
                ):
                    raise GrypeDatabaseInitializationError
                return result["updateAvailable"]
            except GrypeDatabaseInitializationError as error:
                last_error = error
                logger.warning(
                    "grype_database_check_attempt_failed",
                    attempt=attempt,
                    error_type=type(error).__name__,
                )
                if attempt == self._db_init_max_attempts:
                    raise
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise GrypeDatabaseInitializationTimeout from error
                time.sleep(min(self._db_retry_delay_seconds, remaining))
        if last_error is not None:
            raise last_error
        raise GrypeDatabaseInitializationError

    def _prepare_database(self, *, cwd: Path, environment: dict[str, str]) -> None:
        try:
            self._db_cache_dir.mkdir(parents=True, exist_ok=True)
        except OSError as error:
            raise GrypeDatabaseInitializationError from error

        deadline = time.monotonic() + self._db_init_timeout_seconds
        try:
            with _lock_grype_cache(self._db_cache_dir, deadline=deadline):
                if not self._database_is_valid(
                    cwd=cwd,
                    environment=environment,
                    deadline=deadline,
                ):
                    self._update_database(
                        cwd=cwd,
                        environment=environment,
                        deadline=deadline,
                    )

                if self._check_database_update(
                    cwd=cwd,
                    environment=environment,
                    deadline=deadline,
                ):
                    self._update_database(
                        cwd=cwd,
                        environment=environment,
                        deadline=deadline,
                    )
        except GrypeDatabaseInitializationError:
            raise

    def scan(
        self,
        *,
        sbom_path: Path,
        output_path: Path,
        workspace: Path,
    ) -> bytes:
        if self._use_runner:
            if sbom_path.is_symlink() or not sbom_path.is_file():
                raise GrypeInvalidSBOM
            if output_path.is_symlink() or output_path.exists():
                raise GrypeExecutionError
            try:
                workspace_root = workspace.resolve(strict=True)
                output_parent = output_path.parent.resolve(strict=True)
                validated_sbom = sbom_path.resolve(strict=True)
                if output_parent != workspace_root:
                    raise GrypeExecutionError
                if validated_sbom.stat().st_size > get_settings().scanner_runner_max_input_bytes:
                    raise GrypeInvalidSBOM
            except OSError as error:
                raise GrypeInvalidSBOM from error
            try:
                return execute_on_runner(
                    operation="grype",
                    stage="vulnerabilities",
                    workspace=workspace_root,
                    input_path=validated_sbom,
                    max_output_bytes=self._max_output_bytes,
                )
            except ScannerRunnerError as error:
                if error.error_code == "scanner_runner_unavailable":
                    raise GrypeUnavailable from error
                if error.error_code == "grype_database_initialization_timeout":
                    raise GrypeDatabaseInitializationTimeout from error
                if error.error_code == "grype_database_initialization_failed":
                    raise GrypeDatabaseInitializationError from error
                if error.error_code in ("grype_timeout", "scanner_timeout"):
                    raise GrypeTimeout from error
                if error.error_code in (
                    "grype_output_too_large",
                    "scanner_output_too_large",
                ):
                    raise GrypeOutputTooLarge from error
                if error.error_code in (
                    "grype_invalid_sbom",
                    "scanner_input_invalid",
                    "scanner_input_too_large",
                ):
                    raise GrypeInvalidSBOM from error
                raise GrypeExecutionError from error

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

        environment = self._environment(workspace_root)

        try:
            self._prepare_database(cwd=workspace_root, environment=environment)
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
