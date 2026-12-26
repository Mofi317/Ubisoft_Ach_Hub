"""Run_Hub.bat must start the code of its folder, or else the newest package, never simply the first one."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="batch file")

_BAT = Path(__file__).resolve().parent.parent / "Run_Hub.bat"
_SYSTEM32 = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
_WITHOUT_PYTHON = [str(_SYSTEM32), str(_SYSTEM32 / "WindowsPowerShell" / "v1.0")]


def _hub_folder(tmp_path: Path, *packages: str, source: bool = True) -> Path:
    folder = tmp_path / "Hub folder"  # with a space, like many real ones
    folder.mkdir()
    shutil.copy(_BAT, folder)
    if source:
        (folder / "main.py").write_text("", encoding="utf-8")
    for name in packages:
        package = folder / "dist" / name
        package.mkdir(parents=True)
        (package / "Ubisoft_Ach_Hub.exe").write_bytes(b"")
    return folder


def _which(folder: Path, path: list[str]) -> tuple[int, str]:
    env = {**os.environ, "PATH": os.pathsep.join(path)}
    done = subprocess.run(
        [str(_SYSTEM32 / "cmd.exe"), "/d", "/c", r".\Run_Hub.bat", "--which"],
        cwd=folder, env=env, capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL,
    )
    return done.returncode, done.stdout.strip()


def test_code_of_the_folder_comes_before_old_packages(tmp_path: Path) -> None:
    folder = _hub_folder(tmp_path, "Ubisoft_Ach_Hub_v1.1.0_Full_AIO", "Ubisoft_Ach_Hub_v1.2.0_Public")
    code, out = _which(folder, [str(Path(sys.executable).parent), *_WITHOUT_PYTHON])
    assert code == 0
    assert out.startswith("source: python")


@pytest.mark.parametrize(
    ("packages", "expected"),
    [
        (["v1.1.0_Full_AIO", "v1.2.0_Full_AIO", "v1.3.3_Public"], "v1.3.3_Public"),
        (["v1.9.0_Public", "v1.10.0_Public"], "v1.10.0_Public"),
        (["v1.1.1_Public", "v1.1.1-beta.1_Public"], "v1.1.1_Public"),
        (["v1.2.0_Public", "v1.2.0_Full_AIO"], "v1.2.0_Full_AIO"),
    ],
)
def test_newest_package_without_python(tmp_path: Path, packages: list[str], expected: str) -> None:
    folder = _hub_folder(tmp_path, *(f"Ubisoft_Ach_Hub_{name}" for name in packages))
    code, out = _which(folder, _WITHOUT_PYTHON)
    assert (code, out) == (0, rf"package: dist\Ubisoft_Ach_Hub_{expected}\Ubisoft_Ach_Hub.exe")


def test_package_without_exe_is_skipped(tmp_path: Path) -> None:
    folder = _hub_folder(tmp_path, "Ubisoft_Ach_Hub_v1.2.0_Public", source=False)
    (folder / "dist" / "Ubisoft_Ach_Hub_v1.3.3_Public").mkdir()
    code, out = _which(folder, _WITHOUT_PYTHON)
    assert (code, out) == (0, r"package: dist\Ubisoft_Ach_Hub_v1.2.0_Public\Ubisoft_Ach_Hub.exe")


def test_nothing_to_start_is_an_error(tmp_path: Path) -> None:
    code, out = _which(_hub_folder(tmp_path), _WITHOUT_PYTHON)
    assert code == 1
    assert "pip install -r requirements.txt" in out
