"""The Python blocks of docs/python.md and of the README are type-checked,
the counterpart of `cargo xtask doc-examples` for the Rust documentation:
an example that no longer matches the package fails here."""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
PAGES = [ROOT / "docs" / "python.md", ROOT / "bindings" / "python" / "README.md"]
BLOCK = re.compile(r"^```python\n(.*?)^```", re.MULTILINE | re.DOTALL)


def blocks() -> list[tuple[str, str]]:
    found = []
    for page in PAGES:
        for number, match in enumerate(BLOCK.finditer(page.read_text(encoding="utf-8")), 1):
            found.append((f"{page.name}-{number}", match.group(1)))
    return found


def test_there_are_blocks() -> None:
    assert len(blocks()) >= 10


@pytest.mark.parametrize(("name", "code"), blocks(), ids=[name for name, _ in blocks()])
def test_block_compiles(name: str, code: str) -> None:
    compile(code, name, "exec")


def test_blocks_type_check(tmp_path: Path) -> None:
    mypy = shutil.which("mypy") or str(Path(sys.executable).parent / "mypy")
    if not Path(mypy).exists():
        pytest.skip("mypy is not installed")
    for name, code in blocks():
        (tmp_path / f"{name.replace('.', '_').replace('-', '_')}.py").write_text(code)
    result = subprocess.run(
        [mypy, "--no-error-summary", "--ignore-missing-imports", str(tmp_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
