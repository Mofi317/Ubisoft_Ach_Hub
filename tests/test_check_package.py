"""tools/check_package.py: only a package with the live-tested DLLs may be published."""

from __future__ import annotations

import hashlib
import importlib.util
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
BUILDING = (ROOT / "native_proxy" / "BUILDING.md").read_text(encoding="utf-8")
SHIPPED = {"ach_core32.dll", "ach_core64.dll", "uplay_r1_proxy32.dll", "uplay_r1_proxy64.dll", "uplay_r1_sideload32.dll",
           "uplay_r1_sideload64.dll", "uplay_r2_proxy32.dll", "uplay_r2_proxy64.dll"}

spec = importlib.util.spec_from_file_location("check_package", ROOT / "tools" / "check_package.py")
assert spec and spec.loader
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)


def test_building_md_lists_the_eight_dlls_that_ship() -> None:
    hashes = check.reference_hashes(BUILDING)
    assert set(hashes) == SHIPPED
    msvc = BUILDING.split("**MSVC R1 proxies")[1].split("**ach_core:**")[0]
    assert not [name for name, value in hashes.items() if value in msvc]  # same names, but not the DLLs that ship


@pytest.mark.parametrize("text", ["", BUILDING + BUILDING], ids=["no table", "a DLL listed twice"])
def test_an_unclear_reference_is_an_error(text: str) -> None:
    with pytest.raises(ValueError):
        check.reference_hashes(text)


def _run(tmp_path: Path, dlls: dict[str, bytes]) -> int:
    with zipfile.ZipFile(tmp_path / "package.zip", "w") as package:
        for name, content in dlls.items():
            package.writestr(f"Hub/runtime/proxy/{name}", content)
        package.writestr("Hub/_internal/python3.dll", b"not one of ours")
    rows = "".join(f"| `{n}` | 1 | `{hashlib.sha256(n.encode()).hexdigest()}` |\n" for n in ("a.dll", "b.dll"))
    (tmp_path / "BUILDING.md").write_text(rows, encoding="utf-8")
    return check.main(["check", str(tmp_path / "package.zip"), str(tmp_path / "BUILDING.md")])


@pytest.mark.parametrize("dlls, code, message", [
    ({"a.dll": b"a.dll", "b.dll": b"b.dll"}, 0, "All 2 DLLs"),
    ({"a.dll": b"a.dll", "b.dll": b"other compiler"}, 3, "b.dll: "),
    ({"a.dll": b"a.dll"}, 3, "b.dll: missing"),
    ({"a.dll": b"a.dll", "b.dll": b"b.dll", "c.dll": b"c.dll"}, 3, "c.dll: not listed"),
])
def test_every_difference_is_found(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], dlls: dict[str, bytes], code: int, message: str
) -> None:
    assert _run(tmp_path, dlls) == code and message in capsys.readouterr().out


def test_a_damaged_zip_is_an_error_and_not_a_difference(tmp_path: Path) -> None:
    (tmp_path / "package.zip").write_bytes(b"damaged")
    assert check.main(["check", str(tmp_path / "package.zip")]) == 1
