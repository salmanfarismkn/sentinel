import os
import signal
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Mapping, Sequence


class ProcessTimeoutError(Exception):
    pass


class ProcessExecutionError(Exception):
    pass


class ProcessUnavailableError(Exception):
    pass


class ProcessSizeLimitError(Exception):
    pass


def _directory_size(path: Path) -> int:
    if path.is_file():
        return path.stat(follow_symlinks=False).st_size
    total = 0
    for root, directories, files in os.walk(path, followlinks=False):
        for name in directories + files:
            item = Path(root) / name
            try:
                if item.is_symlink():
                    continue
                if item.is_file():
                    total += item.stat(follow_symlinks=False).st_size
            except OSError:
                continue
    return total


def _terminate_process(process: subprocess.Popen[bytes]) -> None:
    if process.poll() is not None:
        return
    try:
        if os.name == "nt":
            process.kill()
        else:
            os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    finally:
        process.wait()


def run_process(
    arguments: Sequence[str],
    *,
    cwd: Path,
    env: Mapping[str, str],
    timeout_seconds: int,
    size_limited_path: Path | None = None,
    max_size_bytes: int | None = None,
    capture_limit_bytes: int = 0,
) -> str | None:
    output_file = tempfile.TemporaryFile() if capture_limit_bytes else None
    try:
        try:
            process = subprocess.Popen(
                list(arguments),
                cwd=cwd,
                env=dict(env),
                stdin=subprocess.DEVNULL,
                stdout=output_file if output_file is not None else subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                close_fds=True,
                start_new_session=os.name != "nt",
                creationflags=(
                    subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
                ),
            )
        except FileNotFoundError as error:
            raise ProcessUnavailableError from error
        except OSError as error:
            raise ProcessExecutionError from error

        deadline = time.monotonic() + timeout_seconds
        try:
            while process.poll() is None:
                if (
                    size_limited_path is not None
                    and max_size_bytes is not None
                    and size_limited_path.exists()
                    and _directory_size(size_limited_path) > max_size_bytes
                ):
                    raise ProcessSizeLimitError
                if time.monotonic() >= deadline:
                    raise ProcessTimeoutError
                time.sleep(0.25)
        except BaseException:
            _terminate_process(process)
            raise

        if process.returncode != 0:
            raise ProcessExecutionError
        if output_file is None:
            return None

        output_file.seek(0, os.SEEK_END)
        if output_file.tell() > capture_limit_bytes:
            raise ProcessExecutionError
        output_file.seek(0)
        return output_file.read(capture_limit_bytes + 1).decode("ascii").strip()
    finally:
        if output_file is not None:
            output_file.close()
