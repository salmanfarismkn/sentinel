import shutil
import uuid
from pathlib import Path

import pytest

from app.core.config import get_settings
from app.scanners.adapters.gitleaks import GitleaksAdapter
from app.scanners.process import run_process
from app.services.secret_normalization import normalize_gitleaks_output


def test_installed_gitleaks_detects_only_redacted_synthetic_fixture(
    tmp_path: Path,
) -> None:
    executable = get_settings().gitleaks_executable
    if not Path(executable).is_file() and shutil.which(executable) is None:
        pytest.skip("Gitleaks is not installed")

    synthetic_token = "ghp_0123456789abcdef0123456789abcdef0123"
    repository_path = tmp_path / "fixture"
    repository_path.mkdir()
    (repository_path / ".env").write_text(
        f"GITHUB_TOKEN={synthetic_token}\n",
        encoding="utf-8",
    )
    content = GitleaksAdapter(timeout_seconds=120, process_runner=run_process).scan(
        repository_path=repository_path,
        output_path=tmp_path / "gitleaks.json",
        workspace=tmp_path,
    )

    assert synthetic_token.encode() not in content
    findings = normalize_gitleaks_output(
        content,
        repository_id=uuid.uuid4(),
        default_commit_sha="c" * 40,
    )
    assert findings
    assert all(finding.redacted_evidence for finding in findings)
    assert synthetic_token not in repr(findings)
    assert not (tmp_path / "gitleaks.json").exists()
