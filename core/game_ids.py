"""Runtime-safe normalization of Ubisoft `uplay_ids` / Steam AppIDs from `games_db.json` entries.

Bundled entries always carry `"uplay_ids": ["273", "437"]`, but user-edited or community
entries may store a comma string (`"273, 437"`), a bare int (`273`), `null`, or a legacy
singular `"uplay_id"`. Adapters use each id as a folder / registry path segment, so every
id is reduced to strict ASCII digits (which also blocks path traversal such as `..\\x`).
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Tuple

_DIGITS_RE = re.compile(r"[0-9]{1,10}")
_SPLIT_RE = re.compile(r"[\s,;|]+")


def _tokens(raw: Any) -> List[str]:
    if raw is None or isinstance(raw, bool):
        return []
    if isinstance(raw, int):
        return [str(raw)] if raw > 0 else []
    if isinstance(raw, str):
        return [tok for tok in _SPLIT_RE.split(raw.strip()) if tok]
    if isinstance(raw, (list, tuple, set, frozenset)):
        out: List[str] = []
        for item in raw:
            if isinstance(item, (list, tuple, set, frozenset, dict)):
                continue
            out.extend(_tokens(item))
        return out
    return []


def normalize_uplay_ids(raw: Any) -> List[str]:
    """Return de-duplicated strict-digit Uplay ids from any list/str/int shape (order kept)."""
    seen: List[str] = []
    for tok in _tokens(raw):
        tok = tok.strip()
        if not _DIGITS_RE.fullmatch(tok):
            continue
        if not tok.strip("0") or tok in seen:
            continue
        seen.append(tok)
    return seen


def game_uplay_ids(game: Any) -> List[str]:
    """Return the validated Uplay ids for a game dict (`uplay_ids`, then legacy `uplay_id`)."""
    if not isinstance(game, dict):
        return []
    ids = normalize_uplay_ids(game.get("uplay_ids"))
    for legacy in normalize_uplay_ids(game.get("uplay_id")):
        if legacy not in ids:
            ids.append(legacy)
    return ids


def game_steam_appid(game: Any) -> str:
    """Return the game's Steam AppID as strict digits, or '' if missing/invalid."""
    if not isinstance(game, dict):
        return ""
    raw = game.get("steam_appid")
    if isinstance(raw, bool) or raw is None:
        return ""
    val = str(raw).strip()
    return val if _DIGITS_RE.fullmatch(val) and val.strip("0") else ""


def sanitize_game_entry(game: Dict[str, Any]) -> Tuple[Dict[str, Any], List[str]]:
    """Return a copy of `game` with `uplay_ids` normalized to a list, plus human-readable warnings.

    Never drops the game: a game without Uplay ids can still be watched by ach_core (the
    runtime ProductId comes from the hook), only the per-id save/registry adapters skip it.
    """
    fixed = dict(game)
    label = str(game.get("slug") or game.get("name") or "unknown")
    warnings: List[str] = []
    raw = game.get("uplay_ids")
    ids = game_uplay_ids(game)
    if raw != ids:
        if not ids:
            warnings.append(
                f"Game '{label}' has no valid uplay_ids ({raw!r}); "
                "Uplay save/registry adapters will skip it."
            )
        else:
            warnings.append(f"Game '{label}' uplay_ids {raw!r} normalized to {ids}.")
    if "uplay_ids" in game or ids:
        fixed["uplay_ids"] = ids
    if "steam_appid" in game and not game_steam_appid(game):
        warnings.append(
            f"Game '{label}' has an invalid steam_appid ({game.get('steam_appid')!r}); "
            "GSE Saves writes for it will be skipped."
        )
    return fixed, warnings
