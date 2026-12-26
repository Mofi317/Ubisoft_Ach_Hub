"""Check that a Public ZIP holds the live-tested DLLs, whose hashes are listed in native_proxy/BUILDING.md.

Usage: python tools/check_package.py <ZIP> [path to BUILDING.md]

Another compiler version makes other DLLs from the same source. They pass the native tests, but nobody has used them in a
game, so they must not reach a release. CI (tools/draft_release.sh) and the maintainer use this check before publishing.

Exit code: 0 = the tested DLLs, 3 = other DLLs, anything else = the check itself failed.
"""

from __future__ import annotations

import hashlib
import re
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OTHER_DLLS = 3
NOT_SHIPPED = "**MSVC R1 proxies"  # an alternative build with the same file names as the MinGW one


def reference_hashes(building: str) -> dict[str, str]:
    """`{DLL name: SHA-256}` of the DLLs that ship, from the tables in BUILDING.md."""
    hashes: dict[str, str] = {}
    table = ""
    for line in building.splitlines():
        if line.startswith("**"):
            table = line
        row = re.match(r"\| `([^`]+\.dll)` \| [\d,]+ \| `([0-9a-f]{64})` \|", line)
        if not row or table.startswith(NOT_SHIPPED):
            continue
        if row[1] in hashes:
            raise ValueError(f"BUILDING.md lists {row[1]} twice")
        hashes[row[1]] = row[2]
    if not hashes:
        raise ValueError("BUILDING.md has no table with reference hashes")
    return hashes


def package_hashes(path: Path) -> dict[str, str]:
    """`{name: SHA-256}` of the DLLs in `runtime/proxy` and of every other program file in `runtime`, with its path."""
    with zipfile.ZipFile(path) as package:
        return {
            name.rsplit("/", 1)[1] if "/runtime/proxy/" in name else name.split("/runtime/", 1)[1]: hashlib.sha256(package.read(name)).hexdigest()
            for name in package.namelist()
            if "/runtime/" in name and name.lower().endswith((".dll", ".exe", ".asi"))
        }


def differences(found: dict[str, str], expected: dict[str, str]) -> list[str]:
    problems = [f"{name}: missing" for name in expected if name not in found]
    problems += [f"{name}: not listed in BUILDING.md" for name in found if name not in expected]
    problems += [
        f"{name}: {found[name][:12]}, tested {expected[name][:12]}"
        for name in expected
        if name in found and found[name] != expected[name]
    ]
    return sorted(problems)


def main(argv: list[str]) -> int:
    if len(argv) not in (2, 3):
        print(__doc__)
        return 2
    building = Path(argv[2]) if len(argv) == 3 else ROOT / "native_proxy" / "BUILDING.md"
    try:
        expected = reference_hashes(building.read_text(encoding="utf-8"))
        problems = differences(package_hashes(Path(argv[1])), expected)
    except (OSError, ValueError, zipfile.BadZipFile) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    if problems:
        print("These DLLs are not the tested ones:")
        print("\n".join(f"  {problem}" for problem in problems))
        return OTHER_DLLS
    print(f"All {len(expected)} DLLs are the tested ones.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
