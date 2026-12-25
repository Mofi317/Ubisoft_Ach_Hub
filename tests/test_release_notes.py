"""The text of a release comes from CHANGELOG.md, and only for the version that is really being released."""

from __future__ import annotations

from pathlib import Path

import pytest

from core.version import __version__
from tools.release_notes import changelog_section, main, release_notes

CHANGELOG = """# Changelog

## [2.0.1] - 2027-01-02

### Fixed
- One fix, see [the guide](native_proxy/BUILDING.md) and [the site](https://example.com/a).

## [2.0.0] - 2027-01-01
- Older text.
"""


def test_only_the_section_of_the_version_is_used() -> None:
    text = release_notes("v2.0.1", "2.0.1", CHANGELOG)
    assert "One fix" in text and "Older text" not in text
    assert "(https://github.com/Mofi317/Ubisoft_Ach_Hub/blob/v2.0.1/native_proxy/BUILDING.md)" in text
    assert "(https://example.com/a)" in text and "Ubisoft_Ach_Hub_v2.0.1_Public.zip" in text
    assert changelog_section(CHANGELOG, "2.0.0") == "- Older text."


@pytest.mark.parametrize("tag, version", [("v2.0.0", "2.0.1"), ("2.0.1", "2.0.1"), ("v2.0.2", "2.0.2"), ("v2.0", "2.0")])
def test_wrong_tag_or_missing_text_is_refused(tag: str, version: str) -> None:
    with pytest.raises(ValueError):
        release_notes(tag, version, CHANGELOG)


def test_the_current_version_has_release_notes(tmp_path: Path) -> None:
    out = tmp_path / "notes.md"
    assert main(["release_notes.py", f"v{__version__}", str(out)]) == 0
    assert f"## What's new in v{__version__}" in out.read_text(encoding="utf-8")
    assert main(["release_notes.py", "v0.0.1", str(tmp_path / "no.md")]) == 1 and not (tmp_path / "no.md").exists()
