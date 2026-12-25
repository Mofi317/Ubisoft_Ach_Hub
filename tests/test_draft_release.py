"""tools/draft_release.sh, run with a fake `gh` that keeps its releases in a folder."""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import sys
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


class Release:
    def __init__(self, tmp: Path) -> None:
        self.package, self.store, tools = tmp / "package", tmp / "store", tmp / "bin"
        for folder in (self.package, self.store, tools):
            folder.mkdir()
        (tools / "gh").write_text(FAKE_GH, encoding="utf-8", newline="\n")
        (tools / "gh").chmod(0o755)
        self.env = {**os.environ, "STORE": self.store.as_posix(), "PYTHON": Path(sys.executable).as_posix()}
        self.tools = tools.as_posix()
        self.build(b"new build")

    def build(self, content: bytes) -> None:
        (self.package / ZIP).write_bytes(content)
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
        script = 'PATH="$(cd "$1" && pwd):$PATH"; exec bash tools/draft_release.sh "$2" "$3"'
        return subprocess.run(
            [str(_bash()), "-c", script, "test", self.tools, tag, self.package.as_posix()],
            cwd=ROOT, env=self.env, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60)

    def calls(self) -> List[str]:
        log = self.store / "calls.txt"
        return [line.split()[1] for line in log.read_text(encoding="utf-8").splitlines()] if log.is_file() else []


@pytest.fixture
def release(tmp_path: Path) -> Release:
    return Release(tmp_path)


def _draft_is_new(release: Release) -> bool:
    folder = release.store / TAG
    return (folder / ZIP).read_bytes() == b"new build" and (folder / "SHA256SUMS.txt").is_file() and (folder / "notes.md").is_file()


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


@pytest.mark.parametrize("content, code", [(b"new build", 0), (b"other build", 1), (None, 1)])
def test_a_published_release_is_never_touched(release: Release, content: Optional[bytes], code: int) -> None:
    folder = release.existing(draft=False, content=content)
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
    assert release.calls() == []
