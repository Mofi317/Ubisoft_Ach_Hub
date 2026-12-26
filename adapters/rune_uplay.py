"""Read-only RUNE Ubisoft Connect `achievements.cfg` KeyValues watcher adapter.

Monitors (strictly read-only):
    <Documents>\\RUNE\\Ubisoft Connect\\achievements\\<userId>\\<uplayId>\\achievements.cfg

KeyValues format (verified against Achievement Watcher Next `runeUplay.js`):
    "achievements"
    {
        "7"
        {
            "earned" "1"
            "time"   "1750000000"
        }
    }

Resolves `<Documents>` via `HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\User Shell Folders`
(`Personal`, expanded with `os.path.expandvars`, strictly `winreg.KEY_READ`) so redirected/OneDrive
Documents folders work reliably.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from core.game_ids import game_uplay_ids
from core.gse_writer import GSESavesWriter, WriteResult, normalize_unix_timestamp
from core.mapper import get_achievement_metadata, load_custom_mappings_for_game, map_achievement_id
from core.watch_runtime import UnlockEventGuard, wait_for_file_stable

from .base import BaseAdapter, LogCallback

try:
    import winreg  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover
    winreg = None  # type: ignore[assignment]

MAX_FILE_BYTES = 2 * 1024 * 1024  # 2 MiB
MAX_TOKENS = 100_000
MAX_DEPTH = 16
MAX_USERS = 200
MAX_PRODUCTS = 2000


@dataclass(frozen=True)
class RuneParseResult:
    """Parsed outcome of a RUNE `achievements.cfg` file."""

    valid: bool
    achievements: Dict[str, Tuple[bool, int]]  # canonical_id -> (earned, earned_time_sec)
    error: Optional[str] = None
    in_use: bool = False  # it could not be opened, which says nothing about its content


def resolve_documents_dir() -> Path:
    """Resolve the user's Windows Documents directory (read-only via User Shell Folders)."""
    if winreg is not None:
        try:
            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
                0,
                winreg.KEY_READ,
            ) as key:
                val, _vtype = winreg.QueryValueEx(key, "Personal")
                if isinstance(val, str) and val.strip():
                    expanded = os.path.expandvars(val.strip())
                    if expanded:
                        return Path(expanded)
        except OSError:
            pass
    return Path.home() / "Documents"


def default_rune_uplay_root() -> Path:
    return resolve_documents_dir() / "RUNE" / "Ubisoft Connect" / "achievements"


def _tokenize_keyvalues(text: str) -> List[str]:
    """Bounded tokenizer for Valve-style KeyValues text."""
    tokens: List[str] = []
    n = len(text)
    i = 0

    while i < n:
        ch = text[i]
        if ch in " \t\r\n":
            i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            # Line comment
            nl = text.find("\n", i + 2)
            i = n if nl == -1 else nl + 1
            continue
        if ch in "{}":
            tokens.append(ch)
            i += 1
        elif ch == '"':
            i += 1
            chars: List[str] = []
            closed = False
            while i < n:
                c = text[i]
                if c == "\\" and i + 1 < n:
                    nxt = text[i + 1]
                    if nxt == "n":
                        chars.append("\n")
                    elif nxt == "t":
                        chars.append("\t")
                    elif nxt == "r":
                        chars.append("\r")
                    else:
                        chars.append(nxt)
                    i += 2
                    continue
                if c == '"':
                    i += 1
                    closed = True
                    break
                chars.append(c)
                i += 1
            if not closed:
                raise ValueError("Unterminated quoted string in KeyValues file")
            tokens.append("".join(chars))
        else:
            start = i
            while i < n and text[i] not in ' \t\r\n{}"':
                i += 1
            tokens.append(text[start:i])

        if len(tokens) > MAX_TOKENS:
            raise ValueError(f"KeyValues token limit exceeded (> {MAX_TOKENS})")
    return tokens


def parse_keyvalues(text: str) -> Dict[str, Any]:
    """Parse bounded Valve-style KeyValues text into nested Python dicts."""
    if len(text.encode("utf-8", errors="ignore")) > MAX_FILE_BYTES:
        raise ValueError(f"KeyValues text exceeds {MAX_FILE_BYTES} bytes")

    tokens = _tokenize_keyvalues(text)
    idx = 0
    total = len(tokens)

    def _parse_block(depth: int, expect_closing_brace: bool) -> Dict[str, Any]:
        nonlocal idx
        if depth > MAX_DEPTH:
            raise ValueError(f"KeyValues nesting depth exceeded (> {MAX_DEPTH})")
        obj: Dict[str, Any] = {}
        while idx < total:
            tok = tokens[idx]
            if tok == "}":
                if not expect_closing_brace:
                    raise ValueError("Unexpected '}' at top level")
                idx += 1
                return obj
            if tok == "{":
                raise ValueError("Unexpected '{' without key")
            key = tok
            idx += 1
            if idx >= total:
                raise ValueError(f"Missing value for key '{key}'")
            nxt = tokens[idx]
            if nxt == "{":
                idx += 1
                val = _parse_block(depth + 1, expect_closing_brace=True)
            elif nxt == "}":
                raise ValueError(f"Missing value before '}}' for key '{key}'")
            else:
                val = nxt
                idx += 1
            obj[key] = val
        if expect_closing_brace:
            raise ValueError("Missing closing '}' in KeyValues block")
        return obj

    return _parse_block(depth=0, expect_closing_brace=False)


def _canonical_id(raw_key: str) -> str:
    key = str(raw_key or "").strip()
    if key.isdigit():
        return str(int(key))
    return key


def _is_truthy_earned(val: Any) -> bool:
    if isinstance(val, bool):
        return val
    if isinstance(val, (int, float)):
        return val != 0
    return str(val or "").strip().lower() in ("1", "true", "yes")


def parse_rune_achievements_cfg(text: str) -> RuneParseResult:
    """Parse RUNE Ubisoft Connect `achievements.cfg` text safely without throwing."""
    try:
        doc = parse_keyvalues(text)
    except ValueError as exc:
        return RuneParseResult(valid=False, achievements={}, error=str(exc))

    # Locate top-level "achievements" block (case-insensitive)
    ach_block: Optional[Dict[str, Any]] = None
    for k, v in doc.items():
        if k.lower() == "achievements" and isinstance(v, dict):
            ach_block = v
            break
    if ach_block is None:
        # Fallback: if root already maps numeric IDs to dicts with "earned"
        if any(isinstance(v, dict) and any(sk.lower() == "earned" for sk in v) for v in doc.values()):
            ach_block = doc
        else:
            return RuneParseResult(valid=True, achievements={})

    merged: Dict[str, Tuple[bool, int]] = {}
    for raw_id, entry in ach_block.items():
        if not isinstance(entry, dict):
            continue
        lower_entry = {str(k).lower(): v for k, v in entry.items()}
        earned = _is_truthy_earned(lower_entry.get("earned", lower_entry.get("achieved", False)))
        raw_ts = (
            lower_entry.get("time")
            or lower_entry.get("earned_time")
            or lower_entry.get("unlocktime")
            or 0
        )
        ts = normalize_unix_timestamp(raw_ts, fallback=0) if earned else 0
        cid = _canonical_id(raw_id)
        if not cid:
            continue
        if cid in merged:
            prev_earned, prev_ts = merged[cid]
            new_earned = prev_earned or earned
            times = [t for t in (prev_ts if prev_earned else 0, ts if earned else 0) if t > 0]
            merged[cid] = (new_earned, min(times) if (new_earned and times) else 0)
        else:
            merged[cid] = (earned, ts)

    return RuneParseResult(valid=True, achievements=merged)


def read_rune_achievements_cfg_file(path: Path) -> RuneParseResult:
    """Read and parse a RUNE `achievements.cfg` file strictly read-only."""
    target = Path(path)
    if not target.is_file():
        return RuneParseResult(valid=False, achievements={}, error="File does not exist")
    try:
        size = target.stat().st_size
        if size > MAX_FILE_BYTES:
            return RuneParseResult(
                valid=False,
                achievements={},
                error=f"File exceeds {MAX_FILE_BYTES} bytes ({size})",
            )
        text = target.read_text(encoding="utf-8-sig", errors="replace")
    except OSError as exc:
        return RuneParseResult(valid=False, achievements={}, error=str(exc), in_use=True)
    return parse_rune_achievements_cfg(text)


def merge_rune_user_files(paths: Sequence[Path], in_use: Optional[List[Path]] = None) -> Dict[str, Tuple[bool, int]]:
    """Merge multiple `<userId>/<uplayId>/achievements.cfg` files keeping earliest positive earned_time.

    Files that could not be opened are added to `in_use`.
    """
    merged: Dict[str, Tuple[bool, int]] = {}
    for path in paths:
        parsed = read_rune_achievements_cfg_file(path)
        if parsed.in_use and in_use is not None:
            in_use.append(path)
        if not parsed.valid:
            continue
        for cid, (earned, ts) in parsed.achievements.items():
            if not earned:
                continue
            if cid not in merged:
                merged[cid] = (True, ts)
            else:
                _, prev_ts = merged[cid]
                times = [t for t in (prev_ts, ts) if t > 0]
                merged[cid] = (True, min(times) if times else 0)
    return merged


class RuneUplayAdapter(BaseAdapter):
    """Read-only watcher for RUNE Ubisoft Connect `achievements.cfg` saves."""

    adapter_id = "rune_uplay"
    display_name = "RUNE Ubisoft Connect (achievements.cfg)"
    supported_gen = "RUNE"

    def __init__(
        self,
        rune_root: Optional[Path] = None,
        mappings_dir: Optional[Path] = None,
        on_log: Optional[LogCallback] = None,
        stability_check: bool = True,
    ) -> None:
        super().__init__(mappings_dir=mappings_dir, on_log=on_log)
        self.rune_root = Path(rune_root) if rune_root else default_rune_uplay_root()
        self.stability_check = bool(stability_check)
        self._fingerprints: Dict[Path, Tuple[int, int]] = {}
        self._seen: Set[Tuple[str, str]] = set()
        self._event_guard = UnlockEventGuard()

    def reset(self) -> None:
        self._fingerprints.clear()
        self._seen.clear()
        self._event_guard = UnlockEventGuard()

    def _discover_cfg_files(self, uplay_ids: Sequence[str]) -> Dict[str, List[Path]]:
        """Find all `<userId>/<uplayId>/achievements.cfg` paths grouped by `uplayId`."""
        by_uid: Dict[str, List[Path]] = {}
        if not self.rune_root.is_dir():
            return by_uid
        wanted = {str(uid).strip() for uid in uplay_ids if str(uid).strip()}
        if not wanted:
            return by_uid

        try:
            user_dirs = sorted(p for p in self.rune_root.iterdir() if p.is_dir())[:MAX_USERS]
        except OSError:
            return by_uid

        seen_products = 0
        for user_dir in user_dirs:
            for uid in sorted(wanted):
                seen_products += 1
                if seen_products > MAX_PRODUCTS:
                    return by_uid
                cfg_path = user_dir / uid / "achievements.cfg"
                if cfg_path.is_file():
                    by_uid.setdefault(uid, []).append(cfg_path)
        return by_uid

    def _scan_rune(
        self,
        game: Dict[str, Any],
        writer: GSESavesWriter,
        *,
        use_dedup: bool,
    ) -> List[WriteResult]:
        results: List[WriteResult] = []
        steam_appid = str(game.get("steam_appid", "")).strip()
        uplay_ids = game_uplay_ids(game)
        if not steam_appid or not uplay_ids:
            return results

        custom_map = load_custom_mappings_for_game(game, self.mappings_dir)
        by_uid = self._discover_cfg_files(uplay_ids)

        for uid, paths in by_uid.items():
            changed_any = not use_dedup
            for p in paths:
                try:
                    st = p.stat()
                except OSError:
                    continue
                fp = (st.st_mtime_ns, st.st_size)
                if self._fingerprints.get(p) != fp:
                    if use_dedup and self.stability_check:
                        if not wait_for_file_stable(p, interval_ms=50, max_wait_ms=500):
                            continue
                    self._fingerprints[p] = fp
                    changed_any = True

            if not changed_any:
                continue

            relocked = self._relock_times(writer, steam_appid)
            in_use: List[Path] = [] if relocked is not None else list(paths)
            merged = merge_rune_user_files(paths, in_use) if relocked is not None else {}
            for p in in_use:  # read it again with the next poll
                self._fingerprints.pop(p, None)
                self._warn_once(f"in_use:{p}", f"[RUNE_Uplay] '{p}' is in use; trying again.")
            relocked = relocked or {}
            if not merged:
                continue

            if use_dedup:
                guard_res = self._event_guard.evaluate(f"rune:{uid}", set(merged.keys()))
                if guard_res.seeded_silently:
                    for cid in merged:
                        self._seen.add((uid, cid))
                    self.log(
                        f"[RUNE_Uplay] Seeded {len(merged)} pre-existing unlock(s) for Uplay {uid} silently."
                    )
                    continue

            for cid, (earned, earned_ts) in sorted(merged.items()):
                if not earned:
                    continue
                dedup_key = (uid, cid)
                if use_dedup and dedup_key in self._seen:
                    continue
                self._seen.add(dedup_key)

                api_key = map_achievement_id(cid, game, custom_map=custom_map)
                if not api_key:
                    continue
                changed = max((int(self._fingerprints[p][0] // 10**9) for p in paths if p in self._fingerprints), default=0)
                if self._is_relocked(relocked, api_key, earned_ts if earned_ts > 0 else changed):
                    self._seen.discard(dedup_key)  # it may be earned again
                    continue
                name, desc = get_achievement_metadata(cid, game)
                res = self._safe_record_unlock(
                    writer,
                    steam_appid=steam_appid,
                    api_key=api_key,
                    earned_time=earned_ts if earned_ts > 0 else None,
                    display_name=name,
                    description=desc,
                )
                if res is None:
                    self._seen.discard(dedup_key)
                    for p in paths:
                        self._fingerprints.pop(p, None)
                    continue
                results.append(res)
                if res.status in ("written", "dry_run"):
                    self.log(f"[RUNE_Uplay] {uid}/{cid} -> {res.api_key} ({res.status})")
        return results

    def sync_existing(
        self,
        game: Dict[str, Any],
        writer: GSESavesWriter,
        game_dir: Optional[Path] = None,
    ) -> List[WriteResult]:
        return self._scan_rune(game, writer, use_dedup=False)

    def poll_once(
        self,
        game: Dict[str, Any],
        writer: GSESavesWriter,
        game_dir: Optional[Path] = None,
    ) -> List[WriteResult]:
        return self._scan_rune(game, writer, use_dedup=True)
