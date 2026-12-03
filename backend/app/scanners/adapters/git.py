import base64
import os
import re
from pathlib import Path
from typing import Callable

from app.core.config import get_settings
from app.scanners.process import (
    ProcessExecutionError,
    ProcessSizeLimitError,
    ProcessTimeoutError,
    ProcessUnavailableError,
    _directory_size,
    run_process,
)

_COMMIT_SHA = re.compile(r"^[0-9a-f]{40}$")
_REPOSITORY_PART = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
ProcessRunner = Callable[..., str | None]


class RepositoryCheckoutError(Exception):
    error_code = "repository_checkout_failed"


class RepositoryCheckoutTimeout(RepositoryCheckoutError):
    error_code = "repository_checkout_timeout"


class RepositoryTooLarge(RepositoryCheckoutError):
    error_code = "repository_too_large"


class GitUnavailable(RepositoryCheckoutError):
    error_code = "git_unavailable"


def _validate_repository_name(full_name: str) -> tuple[str, str]:
    parts = full_name.split("/")
    if (
        len(parts) != 2
        or any(part in {".", ".."} or not _REPOSITORY_PART.fullmatch(part) for part in parts)
    ):
        raise RepositoryCheckoutError
    return parts[0], parts[1]


def _git_environment(workspace: Path, token: str) -> dict[str, str]:
    encoded_credentials = base64.b64encode(f"x-access-token:{token}".encode("utf-8")).decode(
        "ascii"
    )
    null_device = "NUL" if os.name == "nt" else os.devnull
    environment = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(workspace),
        "TMPDIR": str(workspace),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": null_device,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_LFS_SKIP_SMUDGE": "1",
        "GIT_ALLOW_PROTOCOL": "https",
        "GIT_CONFIG_COUNT": "5",
        "GIT_CONFIG_KEY_0": "credential.helper",
        "GIT_CONFIG_VALUE_0": "",
        "GIT_CONFIG_KEY_1": "core.hooksPath",
        "GIT_CONFIG_VALUE_1": null_device,
        "GIT_CONFIG_KEY_2": "protocol.file.allow",
        "GIT_CONFIG_VALUE_2": "never",
        "GIT_CONFIG_KEY_3": "protocol.ext.allow",
        "GIT_CONFIG_VALUE_3": "never",
        "GIT_CONFIG_KEY_4": "http.https://github.com/.extraheader",
        "GIT_CONFIG_VALUE_4": f"AUTHORIZATION: basic {encoded_credentials}",
    }
    if os.name == "nt":
        environment["SystemRoot"] = os.environ.get("SystemRoot", "")
    return environment


class GitCheckoutAdapter:
    def __init__(
        self,
        *,
        executable: str | None = None,
        timeout_seconds: int | None = None,
        max_repository_size_bytes: int | None = None,
        process_runner: ProcessRunner | None = None,
    ) -> None:
        settings = get_settings()
        self._executable = executable or settings.git_executable
        self._timeout_seconds = timeout_seconds or settings.scan_git_timeout_seconds
        self._max_repository_size_bytes = (
            max_repository_size_bytes or settings.scan_max_repository_size_bytes
        )
        self._run = process_runner or run_process

    def checkout(
        self,
        *,
        full_name: str,
        commit_sha: str,
        token: str,
        workspace: Path,
        include_history: bool = False,
    ) -> Path:
        owner, repository = _validate_repository_name(full_name)
        if not _COMMIT_SHA.fullmatch(commit_sha):
            raise RepositoryCheckoutError

        checkout_path = workspace / "repository"
        repository_url = f"https://github.com/{owner}/{repository}.git"
        environment = _git_environment(workspace, token)
        clone_arguments = [
            self._executable,
            "clone",
            "--no-checkout",
            "--single-branch",
            "--no-tags",
            "--",
            repository_url,
            str(checkout_path),
        ]
        fetch_arguments = [
            self._executable,
            "-C",
            str(checkout_path),
            "fetch",
        ]
        if not include_history:
            clone_arguments.insert(3, "--depth=1")
            clone_arguments.insert(4, "--filter=blob:none")
            fetch_arguments.append("--depth=1")
        fetch_arguments.extend(["origin", commit_sha])
        try:
            self._run(
                clone_arguments,
                cwd=workspace,
                env=environment,
                timeout_seconds=self._timeout_seconds,
                size_limited_path=checkout_path,
                max_size_bytes=self._max_repository_size_bytes,
            )
            self._run(
                fetch_arguments,
                cwd=workspace,
                env=environment,
                timeout_seconds=self._timeout_seconds,
                size_limited_path=checkout_path,
                max_size_bytes=self._max_repository_size_bytes,
            )
            self._run(
                [
                    self._executable,
                    "-C",
                    str(checkout_path),
                    "checkout",
                    "--detach",
                    "--force",
                    commit_sha,
                ],
                cwd=workspace,
                env=environment,
                timeout_seconds=self._timeout_seconds,
                size_limited_path=checkout_path,
                max_size_bytes=self._max_repository_size_bytes,
            )
            actual_sha = self._run(
                [
                    self._executable,
                    "-C",
                    str(checkout_path),
                    "rev-parse",
                    "--verify",
                    "HEAD",
                ],
                cwd=workspace,
                env=environment,
                timeout_seconds=self._timeout_seconds,
                capture_limit_bytes=64,
            )
        except ProcessTimeoutError as error:
            raise RepositoryCheckoutTimeout from error
        except ProcessSizeLimitError as error:
            raise RepositoryTooLarge from error
        except ProcessUnavailableError as error:
            raise GitUnavailable from error
        except ProcessExecutionError as error:
            raise RepositoryCheckoutError from error

        if actual_sha != commit_sha:
            raise RepositoryCheckoutError
        self._validate_checkout_tree(checkout_path)
        if _directory_size(checkout_path) > self._max_repository_size_bytes:
            raise RepositoryTooLarge
        return checkout_path

    @staticmethod
    def _validate_checkout_tree(checkout_path: Path) -> None:
        root = checkout_path.resolve(strict=True)
        if checkout_path.is_symlink() or not checkout_path.is_dir():
            raise RepositoryCheckoutError
        for current, directories, files in os.walk(checkout_path, followlinks=False):
            current_path = Path(current)
            if not current_path.resolve(strict=True).is_relative_to(root):
                raise RepositoryCheckoutError
            for name in directories + files:
                entry = current_path / name
                if entry.is_symlink():
                    raise RepositoryCheckoutError
                if not entry.resolve(strict=True).is_relative_to(root):
                    raise RepositoryCheckoutError
                if not entry.is_dir() and not entry.is_file():
                    raise RepositoryCheckoutError
