import os
import shutil
import stat
import tempfile
from pathlib import Path
from uuid import UUID

from app.core.config import get_settings
from app.core.logging import get_logger

logger = get_logger(__name__)


class WorkspaceCleanupError(Exception):
    error_code = "workspace_cleanup_failed"


def _workspace_root(*, create: bool) -> Path:
    configured = get_settings().scan_workspace_dir
    root = Path(configured) if configured else Path(tempfile.gettempdir()) / "sentinel-scan-workspaces"
    if root.is_symlink():
        raise OSError("Scan workspace root must not be a symlink")
    if create:
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not root.exists():
        return root
    if not root.is_dir() or root.is_symlink():
        raise OSError("Scan workspace root is not a private directory")
    if os.name != "nt" and stat.S_IMODE(root.stat().st_mode) & 0o077:
        raise OSError("Scan workspace root permissions must be restricted to its owner")
    return root.resolve(strict=True)


def create_scan_workspace(scan_job_id: UUID, attempt_number: int) -> Path:
    if attempt_number > 1 and not cleanup_scan_workspace(scan_job_id, attempt_number - 1):
        raise WorkspaceCleanupError
    root = _workspace_root(create=True)
    workspace = root / f"{scan_job_id}-{attempt_number}"
    workspace.mkdir(mode=0o700)
    try:
        if os.name != "nt":
            os.chmod(workspace, 0o700)
    except OSError:
        shutil.rmtree(workspace)
        raise
    return workspace


def cleanup_scan_workspace(scan_job_id: UUID, attempt_number: int) -> bool:
    try:
        root = _workspace_root(create=False)
        if not root.exists():
            return True
        workspace = root / f"{scan_job_id}-{attempt_number}"
        if workspace.is_symlink():
            workspace.unlink()
        elif workspace.exists():
            shutil.rmtree(workspace)
        return True
    except OSError:
        logger.error(
            "scan_workspace_cleanup_failed",
            scan_job_id=str(scan_job_id),
            attempt=attempt_number,
        )
        return False
