"""tools/draft_release.sh, run with a fake `gh` that keeps its releases in a folder."""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path
from typing import List, Optional

import pytest

from core.version import __version__

ROOT = Path(__file__).resolve().parents[1]
TAG = f"v{__version__}"
ZIP = f"Ubisoft_Ach_Hub_{TAG}_Public.zip"

FAKE_GH = r"""#!/usr/bin/env bash
set -eu
echo "$*" >> "$STORE/calls.txt"
command="$2"; tag="$3"; shift 3
folder="$STORE/$tag"
need() { for option in "$@"; do case " $given " in *" $option "*) ;; *) echo "missing $option" >&2; exit 9 ;; esac; done; }
given="$*"
case "$command" in
  view)
    if [ -d "$folder" ] && [ "$given" = "--json assets --jq .assets | length" ]; then
      find "$folder" -type f ! -name isDraft | wc -l | tr -d ' '; exit 0
    fi
    need "--json isDraft" "--jq .isDraft"
    if [ -f "$STORE/broken" ]; then echo "error connecting to api.github.com" >&2; exit 1; fi
    if [ ! -d "$folder" ]; then echo "release not found" >&2; exit 1; fi
    cat "$folder/isDraft" ;;
  delete) need --yes; rm -r "$folder" ;;
  download)
    need "--pattern SHA256SUMS.txt"
    if [ ! -f "$folder/SHA256SUMS.txt" ]; then echo "no assets match the file pattern" >&2; exit 1; fi
    while [ "$1" != "--dir" ]; do shift; done
    mkdir -p "$2"; cp "$folder/SHA256SUMS.txt" "$2/" ;;
  create)
    need --draft --verify-tag --title --notes-file
    if [ -d "$folder" ]; then echo "a release with the same tag name already exists" >&2; exit 1; fi
    mkdir -p "$folder"; echo true > "$folder/isDraft"
    for file in "$@"; do if [ -f "$file" ]; then cp "$file" "$folder/"; fi; done ;;
esac
"""


def _bash() -> Optional[str]:
    if sys.platform != "win32":
        return shutil.which("bash")
    git = shutil.which("git")  # not the bash.exe in System32, which starts WSL
    folders = [Path(git).parents[1]] if git else []
    folders += [Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Git"]
    return next((str(f / "bin" / "bash.exe") for f in folders if (f / "bin" / "bash.exe").is_file()), None)


pytestmark = pytest.mark.skipif(_bash() is None, reason="needs bash (Git for Windows)")


def _zip(path: Path, dll: bytes) -> bytes:
    """A package whose ach_core32.dll has the content `dll`; the same content gives the same ZIP."""
    with zipfile.ZipFile(path, "w") as package:
        for name in ("ach_core32.dll", "uplay_r1_proxy32.dll"):
            content = dll if name == "ach_core32.dll" else b"proxy"
            package.writestr(zipfile.ZipInfo(f"Ubisoft_Ach_Hub_{TAG}_Public/runtime/proxy/{name}"), content)
    return path.read_bytes()


def _reference(dll: bytes) -> str:
    def row(name: str, content: bytes) -> str:
        return f"| `{name}` | 1,234 | `{hashlib.sha256(content).hexdigest()}` |\n"

    return ("**MinGW-w64:** GCC\n\n" + row("uplay_r1_proxy32.dll", b"proxy")
            + "\n**MSVC R1 proxies:** toolset\n\n" + row("uplay_r1_proxy32.dll", b"alternative build")
            + "\n**ach_core:** toolset\n\n" + row("ach_core32.dll", dll))


class Release:
    def __init__(self, tmp: Path) -> None:
        self.package, self.store, tools = tmp / "package", tmp / "store", tmp / "bin"
        for folder in (self.package, self.store, tools):
            folder.mkdir()
        (tools / "gh").write_text(FAKE_GH, encoding="utf-8", newline="\n")
        (tools / "gh").chmod(0o755)
        self.env = {**os.environ, "STORE": self.store.as_posix(), "PYTHON": Path(sys.executable).as_posix()}
        self.tools, self.building = tools.as_posix(), tmp / "BUILDING.md"
        self.building.write_text(_reference(b"tested DLL"), encoding="utf-8")
        self.build(b"tested DLL")

    def build(self, dll: bytes) -> None:
        content = _zip(self.package / ZIP, dll)
        (self.package / "SHA256SUMS.txt").write_bytes(f"{hashlib.sha256(content).hexdigest()}  {ZIP}\n".encode())

    def existing(self, *, draft: bool, content: Optional[bytes]) -> Path:
        folder = self.store / TAG
        folder.mkdir()
        (folder / "isDraft").write_bytes(b"true\n" if draft else b"false\n")
        if content is not None:
            (folder / ZIP).write_bytes(content)
            (folder / "SHA256SUMS.txt").write_bytes(f"{hashlib.sha256(content).hexdigest()}  {ZIP}\n".encode())
        return folder

    def run(self, tag: str = TAG) -> "subprocess.CompletedProcess[str]":
        script = 'PATH="$(cd "$1" && pwd):$PATH"; exec bash tools/draft_release.sh "$2" "$3" "$4"'
        return subprocess.run(
            [str(_bash()), "-c", script, "test", self.tools, tag, self.package.as_posix(),
             self.building.as_posix()],
            cwd=ROOT, env=self.env, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60)

    def calls(self) -> List[str]:
        log = self.store / "calls.txt"
        return [line.split()[1] for line in log.read_text(encoding="utf-8").splitlines()] if log.is_file() else []


@pytest.fixture
def release(tmp_path: Path) -> Release:
    return Release(tmp_path)


def _draft_is_new(release: Release) -> bool:
    folder = release.store / TAG
    same = all((folder / name).read_bytes() == (release.package / name).read_bytes() for name in (ZIP, "SHA256SUMS.txt"))
    return same and (folder / "notes.md").is_file()


def test_a_new_tag_gets_a_complete_draft(release: Release) -> None:
    done = release.run()
    assert done.returncode == 0, done.stderr
    assert release.calls() == ["view", "create"] and _draft_is_new(release)


@pytest.mark.parametrize("content", [b"build of the old commit", None], ids=["the tag was moved", "the upload failed"])
def test_an_old_or_incomplete_draft_is_replaced(release: Release, content: Optional[bytes]) -> None:
    release.existing(draft=True, content=content)
    done = release.run()
    assert done.returncode == 0, done.stderr
    assert release.calls() == ["view", "delete", "create"] and _draft_is_new(release)
    assert "--cleanup-tag" not in (release.store / "calls.txt").read_text(encoding="utf-8")


def test_untested_dlls_never_reach_the_draft(release: Release) -> None:
    release.build(b"DLL of a newer compiler")
    done = release.run()
    folder = release.store / TAG
    assert done.returncode == 0 and "::warning::" in done.stdout and "ach_core32.dll" in done.stdout, done.stderr
    assert sorted(p.name for p in folder.iterdir()) == ["isDraft", "notes.md"]


def test_untested_dlls_never_replace_files_in_a_draft(release: Release) -> None:
    folder = release.existing(draft=True, content=b"tested package, added by hand")
    before = sorted(p.name for p in folder.iterdir())
    release.build(b"DLL of a newer compiler")
    done = release.run()
    assert done.returncode == 1 and "::error::" in done.stdout
    assert release.calls() == ["view", "view"] and sorted(p.name for p in folder.iterdir()) == before


def test_a_draft_without_files_is_replaced_by_a_new_text(release: Release) -> None:
    release.existing(draft=True, content=None)
    release.build(b"DLL of a newer compiler")
    assert release.run().returncode == 0
    assert release.calls() == ["view", "view", "delete", "create"]


@pytest.mark.parametrize("same, code", [(True, 0), (False, 1), (None, 1)])
def test_a_published_release_is_never_touched(release: Release, same: Optional[bool], code: int) -> None:
    package = (release.package / ZIP).read_bytes()
    folder = release.existing(draft=False, content=None if same is None else package if same else b"other build")
    before = sorted(p.name for p in folder.iterdir())
    done = release.run()
    assert done.returncode == code and ("::error::" in done.stdout) == (code == 1)
    assert release.calls() == ["view", "download"] and sorted(p.name for p in folder.iterdir()) == before


def test_problems_stop_the_job_before_anything_is_created(release: Release) -> None:
    (release.store / "broken").touch()
    assert release.run().returncode != 0 and release.calls() == ["view"]  # no answer is not "no release"
    (release.store / "calls.txt").unlink()
    assert release.run("v0.0.1").returncode != 0
    (release.package / ZIP).write_bytes(b"damaged download")
    assert release.run().returncode != 0
    (release.package / "SHA256SUMS.txt").write_bytes(b"")
    assert release.run().returncode != 0
    release.build(b"tested DLL")
    release.building.write_text("no table", encoding="utf-8")
    assert release.run().returncode != 0  # a check that does not work is not "other DLLs"
    assert release.calls() == []
