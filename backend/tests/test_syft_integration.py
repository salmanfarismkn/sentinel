import shutil
from pathlib import Path

import pytest

from app.core.config import get_settings
from app.scanners.adapters.syft import SyftAdapter
from app.scanners.process import run_process
from app.services.sbom_validation import normalize_sbom


def test_installed_syft_generates_a_cyclonedx_sbom(tmp_path: Path) -> None:
    executable = get_settings().syft_executable
    if not Path(executable).is_file() and shutil.which(executable) is None:
        pytest.skip("Syft is not installed")

    repository_path = tmp_path / "fixture"
    repository_path.mkdir()
    (repository_path / "requirements.txt").write_text(
        "requests==2.32.3\n",
        encoding="utf-8",
    )
    content = SyftAdapter(timeout_seconds=120, process_runner=run_process).generate(
        repository_path=repository_path,
        output_path=tmp_path / "fixture.cdx.json",
    )

    normalized = normalize_sbom(content)
    assert normalized.tool_version
    assert any(component.purl == "pkg:pypi/requests@2.32.3" for component in normalized.components)
