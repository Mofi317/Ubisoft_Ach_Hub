"""Reads what is still intact in a damaged achievements.json.

A file is damaged by a power failure, a full disk, or a slip while editing it by hand. The Hub and ach_core leave such a
file alone, so nothing is lost, but no unlock is saved either until it is repaired.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

_ENTRY_START = re.compile(r'"((?:[^"\\]|\\.)*)"\s*:\s*\{')
_EARNED = re.compile(r'"earned"\s*:\s*(true|false)\b')
_EARNED_TIME = re.compile(r'"earned_time"\s*:\s*(\d+)')
_TEXTS = {name: re.compile(rf'"{name}"\s*:\s*("(?:[^"\\]|\\.)*")') for name in ("displayName", "description")}


@dataclass(frozen=True)
class RepairPlan:
    """What a repair would write. Nothing is changed until `GSESavesWriter.apply_repair` gets it."""

    path: Path
    original: bytes
    damaged: bool
    entries: Dict[str, Any] = field(default_factory=dict)

    @property
    def earned(self) -> int:
        return sum(1 for entry in self.entries.values() if isinstance(entry, dict) and entry.get("earned") is True)


def decode_text(raw: bytes) -> str:
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", errors="replace")
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return raw.decode("utf-8", errors="replace").lstrip("\ufeff")


def _object_end(text: str, start: int) -> int:
    """Index behind the `}` that closes the `{` at `start`, or -1."""
    depth, quoted, i = 0, False, start
    while i < len(text):
        char = text[i]
        if quoted:
            if char == "\\":
                i += 1
            elif char == '"':
                quoted = False
        elif char == '"':
            quoted = True
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return -1


def without_trailing_commas(text: str) -> str:
    return re.sub(r'("(?:[^"\\]|\\.)*")|,(?=\s*[}\]])', lambda m: m.group(1) or "", text)


def _settle(old: Any, new: Any) -> Any:
    """Two values for one name. A repair must never unlock anything by mistake, so "locked" wins."""
    if isinstance(old, dict) and isinstance(new, dict) and old.get("earned") is True and new.get("earned") is not True:
        return new
    return old


def _unique(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    data: Dict[str, Any] = {}
    for name, value in pairs:
        data[name] = _settle(data[name], value) if name in data else value
    return data


def _load_object(text: str) -> Optional[Dict[str, Any]]:
    try:
        data = json.loads(without_trailing_commas(text), object_pairs_hook=_unique)
    except (ValueError, RecursionError):
        return None
    return data if isinstance(data, dict) else None


def _broken_entry(text: str) -> Optional[Dict[str, Any]]:
    """An entry that is cut off or garbled, but still says clearly that it was earned."""
    state = _EARNED.search(text)  # only the first one: what follows may belong to the next entry
    if state is None or state.group(1) != "true":
        return None
    when = _EARNED_TIME.search(text)
    entry: Dict[str, Any] = {"earned": True, "earned_time": int(when.group(1)) if when else 0}
    for name, pattern in _TEXTS.items():
        match = pattern.search(text)
        if match:
            try:
                entry[name] = json.loads(match.group(1))
            except ValueError:
                pass
    return entry


def _split_swallowed(key: str, entry: Dict[str, Any]) -> List[Tuple[str, Dict[str, Any]]]:
    """If the `}` of an entry is missing, the entries behind it look like a part of it. Take them out again."""
    own = {k: v for k, v in entry.items() if not (isinstance(v, dict) and "earned" in v)}
    found = [(key, own)] if "earned" in own else []
    for name, value in entry.items():
        if name not in own:
            found += _split_swallowed(name, value)
    return found


def salvage_entries(raw: bytes) -> Tuple[bool, Dict[str, Any]]:
    """Return (damaged, entries). An empty or missing file is not damaged, it just has no entries."""
    text = decode_text(raw).replace("\x00", "")
    if not raw.strip():
        return False, {}
    try:
        data = json.loads(raw.decode("utf-8-sig"))
        if isinstance(data, dict):
            return False, data
    except (ValueError, RecursionError):  # includes UnicodeDecodeError
        pass
    whole = _load_object(text)
    if whole is not None and not any("earned" in v and len(_split_swallowed("", v)) > 1 for v in whole.values() if isinstance(v, dict)):
        return True, whole

    entries: Dict[str, Any] = {}

    def keep(name: str, found: Dict[str, Any]) -> None:
        if name and name.isprintable():
            entries[name] = _settle(entries[name], found) if name in entries else found

    pos = 0
    while match := _ENTRY_START.search(text, pos):
        start = match.end() - 1
        pos = match.end()
        end = _object_end(text, start)
        entry = _load_object(text[start:end]) if end > 0 else None
        if entry is not None and "earned" not in entry:
            continue  # not an achievement: a wrapper or an object inside an entry
        if entry is not None:
            pos = end
        else:
            following = _ENTRY_START.search(text, pos)
            entry = _broken_entry(text[start : following.start() if following else len(text)])
        try:
            key = json.loads(f'"{match.group(1)}"').strip()
        except ValueError:
            continue
        for name, found in _split_swallowed(key, entry) if entry is not None else []:
            keep(name, found)
    return True, entries


def move_misnamed(entries: Dict[str, Any], titles: Dict[str, str]) -> Dict[str, Any]:
    """Put entries back whose name lost a character: "Ach_54" that became "Ach_5" still has the title of 54.

    `titles` is the game's list {name: title}. Titles that several achievements share say nothing and are ignored.
    """
    shared = {title for title in titles.values() if list(titles.values()).count(title) > 1}
    by_title = {title: name for name, title in titles.items() if title and title not in shared}
    fixed: Dict[str, Any] = {}
    for name, entry in entries.items():
        right = by_title.get(entry.get("displayName"), name) if isinstance(entry, dict) else name
        fixed[right] = _settle(fixed[right], entry) if right in fixed else entry
    return fixed
