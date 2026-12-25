"""Write the text of a GitHub release from CHANGELOG.md.

Usage: python tools/release_notes.py v1.3.1 notes.md

Fails if the tag does not match core/version.py or the changelog has no text for it, so that a wrong tag
never becomes a release. CI uses it for the draft release (.github/workflows/ci.yml).
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPO_URL = "https://github.com/Mofi317/Ubisoft_Ach_Hub"


def changelog_section(changelog: str, version: str) -> str:
    """The text below `## [version]`, up to the next version."""
    match = re.search(rf"^## \[{re.escape(version)}\][^\n]*\n(.*?)(?=^## \[|\Z)", changelog, re.MULTILINE | re.DOTALL)
    text = match.group(1).strip() if match else ""
    if not text:
        raise ValueError(f"CHANGELOG.md has no text for version {version}")
    return text


def release_notes(tag: str, version: str, changelog: str) -> str:
    if tag != f"v{version}":
        raise ValueError(f"Tag '{tag}' does not match version {version} in core/version.py")
    zip_name = f"Ubisoft_Ach_Hub_v{version}_Public.zip"
    # Links to files of the repository need the full address on the release page.
    text = re.sub(r"\]\((?!https?://|#)([^)]+)\)", rf"]({REPO_URL}/blob/{tag}/\1)", changelog_section(changelog, version))
    return f"""## What's new in v{version}

{text}

### Download
- **`{zip_name}`**: extract the whole folder and run `Ubisoft_Ach_Hub.exe`.
- **`SHA256SUMS.txt`**: compare with `Get-FileHash .\\{zip_name} -Algorithm SHA256`.

Windows Defender can flag DLLs like these because they hook into a game. Add an exclusion for the Hub folder and the game folder only if you trust the source.
"""


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print(__doc__)
        return 2
    sys.path.insert(0, str(ROOT))
    from core.version import __version__

    try:
        text = release_notes(argv[1], __version__, (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"))
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    Path(argv[2]).write_text(text, encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
