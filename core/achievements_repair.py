"""Reads what is still intact in a damaged achievements.json.

A file is damaged by a power failure, a full disk, or a slip while editing it by hand. The Hub and ach_core leave such a
file alone, so nothing is lost, but no unlock is saved either until it is repaired.

The rule: an entry counts only as far as it can be read without a gap from its own `{`. Whatever follows the first damage
may belong to another achievement. An entry whose own "earned" was not read before that is `doubtful`: it is reported,
never guessed, because a repair must not unlock anything by mistake.
"""

from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Collection, Dict, List, Mapping, Optional, Tuple

MAX_REPAIR_BYTES = 8 * 1024 * 1024
_MAX_DEPTH = 32  # deeper values are dropped, as in ach_core_json.h

_SPACE = r"[ \t\r\n]*"
_STRING = r'"(?:[^"\\\x00-\x08\x0a-\x1f]|\\[^\x00-\x1f])*"'
_TOKEN = re.compile(rf"{_SPACE}(?:(?P<string>{_STRING})|(?P<mark>[{{}}\[\]:,])|(?P<word>[\w.+-]+))")
# A quote behind a backslash never starts a name. Without this check, a long row of \" would be scanned again and again.
_ENTRY_START = re.compile(rf"(?<!\\)(?P<string>{_STRING}){_SPACE}:{_SPACE}\{{")

_END = re.compile(rf"{_SPACE}\Z")

_QUOTED = re.compile(r'("?)([^\s"\\{}:,\x00]+)("?)')  # a word, a quote on one side is enough

_INVALID = object()  # looks like a value, but is damaged


def is_earned(entry: Any) -> bool:
    """The same rule as `IsTruthy` in ach_core/ach_core_json.h."""
    value = entry.get("earned", False) if isinstance(entry, dict) else False
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes")
    return value != 0 if isinstance(value, (bool, int, float)) else False


@dataclass(frozen=True)
class Salvage:
    damaged: bool
    entries: Dict[str, Any] = field(default_factory=dict)
    doubtful: Tuple[str, ...] = ()  # achievements whose state cannot be read any more


@dataclass(frozen=True)
class RepairPlan:
    """What a repair would write to one file. Nothing is changed until `GSESavesWriter.apply_repair` gets it."""

    path: Path
    original: bytes
    entries: Dict[str, Any]
    doubtful: Tuple[str, ...] = ()

    @property
    def earned(self) -> List[str]:
        return [name for name, entry in self.entries.items() if is_earned(entry)]


def decode_text(raw: bytes) -> str:
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", errors="replace")
    return raw.decode("utf-8", errors="replace").lstrip("\ufeff")


def _refuse_constant(name: str) -> Any:
    raise ValueError(f"{name} is not JSON")


def _string_value(token: str) -> Any:
    try:
        return json.loads(token, strict=False)
    except ValueError:  # an unknown escape such as \_
        return _INVALID


def _word_value(token: str) -> Any:
    try:
        value = json.loads(token, parse_constant=_refuse_constant)
    except ValueError:  # includes numbers with thousands of digits
        return _INVALID
    return _INVALID if isinstance(value, float) and not math.isfinite(value) else value


def _settle(old: Any, new: Any) -> Any:
    """Two values for one name. A repair must never unlock anything by mistake, so "locked" wins."""
    return new if is_earned(old) and not is_earned(new) else old


class _Level:
    """An object or a list that is not closed yet."""

    __slots__ = ("token", "name", "label", "data", "key", "last", "first_child")

    def __init__(self, token: Optional[str], data: Any) -> None:
        self.token = token  # its name as it stands in the file, None for the root and inside a list
        name = _string_value(token) if token is not None else None
        name = name.strip() if isinstance(name, str) else ""
        self.name = name if name.isprintable() and "\ufffd" not in name else ""
        self.label = self.name or (token or "").strip('"')
        self.data = data
        self.key: Optional[str] = None  # text of the key whose value is being read
        self.last: Optional[str] = None  # key of the value that was read last, if it is a number or a text
        self.first_child: Optional[int] = None  # index in `_Reader.found`


class _Reader:
    """Reads the text once from start to end. After damage it goes on with the next text that starts an entry."""

    def __init__(self, known: Collection[str]) -> None:
        self.known = known
        self.found: List[Optional[Tuple[str, Dict[str, Any]]]] = []
        self.others: Dict[str, Any] = {}  # top-level values that are not objects
        self.doubtful: List[str] = []

    def _store(self, level: _Level, value: Any) -> None:
        level.last = None
        if isinstance(level.data, list):
            level.data.append(value)
            return
        key = _string_value(level.key or '""')
        level.key = None
        if key not in level.data:  # if two entries ran together, the first value belongs to the name
            level.data[key] = value
            if isinstance(value, (str, int, float)) and not isinstance(value, bool):
                level.last = key

    def _close(self, stack: List[_Level], *, complete: bool, certain: bool) -> None:
        level = stack.pop()
        parent = stack[-1]
        top = len(stack) == 1
        if level.token is None or isinstance(level.data, list):
            if complete and len(stack) <= _MAX_DEPTH:
                self._store(parent, level.data)
            return
        if "earned" in level.data:
            parent.key = None
            if not level.name:  # the name itself is damaged
                title = level.data.get("displayName")
                self.doubtful.append(title if isinstance(title, str) and title else level.label)
            elif not top and self.known and level.name not in self.known:
                self.doubtful.append(level.name)  # a part of an entry ("progress") that lost its `}`, not an achievement
            else:
                if parent.first_child is None:
                    parent.first_child = len(self.found)
                self.found.append((level.name, level.data))
            return
        if level.first_child is not None and not self.known:
            # "earned" is missing here, but the first object inside has one. Either that is the next entry, or it is a part of
            # this one that lost its `}` and now holds the state of this one. Without the names of the game nobody can tell.
            child = self.found[level.first_child]
            self.found[level.first_child] = None
            self.doubtful.append(child[0] if child is not None else "")
        if not top and complete and level.first_child is None and len(stack) <= _MAX_DEPTH:
            self._store(parent, level.data)
            return
        parent.key = None
        if top and (certain or not (complete or self.known)):  # after damage, "progress" looks like an entry too
            self.doubtful.append(level.label)

    def read(self, text: str, *, from_start: bool) -> None:
        root = _Level(None, {})
        stack = [root]
        certain = from_start  # False after damage: then it is not known how deep an object was
        state = "root" if from_start else "lost"
        pos = 0
        string_at = -1  # start of the token before this one, if that was a string

        while True:
            if state == "lost":
                while len(stack) > 1:
                    self._close(stack, complete=False, certain=certain)
                if certain:
                    self.others, root.data, certain = root.data, {}, False
                start = _ENTRY_START.search(text, pos)
                if start is None:
                    break
                root.key = start.group("string")
                stack.append(_Level(root.key, {}))
                pos, string_at, state = start.end(), -1, "key"
                continue

            level = stack[-1]
            token = _TOKEN.match(text, pos)
            if token is None and _END.match(text, pos):
                if pos == len(text) and level.last is not None and not isinstance(level.data[level.last], str):
                    del level.data[level.last]  # a number that ends with the text may have had more digits
                while len(stack) > 1:
                    self._close(stack, complete=False, certain=certain)
                break

            kind = token.lastgroup if token is not None else None
            part = token.group(kind) if token is not None and kind else ""
            in_list = isinstance(level.data, list)
            following = "lost"
            value: Any = _INVALID
            if kind == "string":
                value = _string_value(part)
                if state == "key" and value is not _INVALID:
                    level.key, following = part, "colon"
            elif kind == "word":
                value = _word_value(part)
            elif part == ":" and state == "colon":
                following = "value"
            elif part == "," and state == "comma":
                level.last = None
                following = "item" if in_list else "key"
            elif part in ("{", "[") and state in ("value", "item"):
                stack.append(_Level(None if in_list else level.key, {} if part == "{" else []))
                following = "key" if part == "{" else "item"
            elif part == "{" and state == "root":
                following = "key"
            elif part == "}" and state in ("key", "comma") and not in_list:  # "key": a comma too many is harmless
                level.last = None
                if len(stack) > 1:
                    self._close(stack, complete=True, certain=certain)
                    following = "comma"
                else:
                    following = "end"
            elif part == "]" and state in ("item", "comma") and in_list:
                self._close(stack, complete=True, certain=certain)
                following = "comma"
            if state in ("value", "item") and value is not _INVALID:
                self._store(level, value)
                following = "comma"

            if following == "lost":
                # The last text or number may be wrong as well: a quote that is missing moves the end of a text.
                if level.last is not None:
                    del level.data[level.last]
                if string_at >= 0:
                    pos = string_at + 1  # its closing quote may be the opening quote of the next name
            else:
                assert token is not None
                string_at = token.start("string") if kind == "string" else -1
                pos = token.end()
            state = following

        if certain:
            self.others = root.data


def salvage_entries(raw: bytes, known: Collection[str] = ()) -> Salvage:
    """Read every entry that is certain. `known` are all achievement names that the game can have, or nothing.

    An empty or missing file is not damaged, it just has no entries.
    """
    try:
        text = raw.decode("utf-8-sig")
        if not text.strip():
            return Salvage(False)
        data = json.loads(text, parse_constant=_refuse_constant)
        if isinstance(data, dict):
            return Salvage(False, data)
    except (ValueError, RecursionError):  # includes UnicodeDecodeError
        pass

    known = frozenset(known)
    reader = _Reader(known)
    text = decode_text(raw)
    # A power failure leaves blocks of zeros. What stands before and behind such a block does not belong together.
    for index, part in enumerate(re.split("\x00+", text)):
        reader.read(part, from_start=index == 0)
    entries: Dict[str, Any] = dict(reader.others)
    for item in reader.found:
        if item is not None:
            name, entry = item
            entries[name] = _settle(entries[name], entry) if name in entries else entry
    # A name that is still in the file without an entry was too damaged to be read, so the user must hear about it.
    left = (word for before, word, after in _QUOTED.findall(text) if (before or after) and word in known) if known else ()
    return Salvage(True, entries, tuple(dict.fromkeys(n for n in (*reader.doubtful, *left) if n and n not in entries)))


def without_foreign_titles(found: Salvage, titles: Mapping[str, Collection[str]]) -> Salvage:
    """Take out unlocks that carry the title of another achievement: two entries ran together, or the name is damaged.

    `titles` is {name: its titles} of the game. Names that are not in it are left alone.
    """
    if not found.damaged:
        return found
    every_title = {title for own in titles.values() for title in own}
    wrong = [
        name
        for name, entry in found.entries.items()
        if name in titles
        and is_earned(entry)
        and isinstance(entry.get("displayName"), str)
        and entry["displayName"] in every_title
        and entry["displayName"] not in titles[name]
    ]
    entries = {name: entry for name, entry in found.entries.items() if name not in wrong}
    return Salvage(True, entries, tuple(dict.fromkeys((*found.doubtful, *wrong))))
