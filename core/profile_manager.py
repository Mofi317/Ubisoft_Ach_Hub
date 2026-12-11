"""Universal Ubisoft game profile manager (built-in catalog + custom profiles + schema import)."""

from __future__ import annotations

import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from core.detector import DetectionResult
from core.mapper import normalize_numeric_id

_SLUG_CLEAN_RE = re.compile(r"[^a-z0-9_]+")


def slugify(text: str) -> str:
    """Convert a display name or executable stem into a clean lowercase slug."""
    cleaned = _SLUG_CLEAN_RE.sub("_", text.strip().lower()).strip("_")
    return cleaned or "custom_game"


def _atomic_write_json(path: Path, payload: Any) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".profiles_", suffix=".tmp", dir=str(target.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        os.replace(tmp_path, target)
    except Exception:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise
    return target


def normalize_profile(raw: Dict[str, Any]) -> Dict[str, Any]:
    """Validate and normalize a Ubisoft game profile dictionary."""
    name = str(raw.get("name", "")).strip()
    if not name:
        raise ValueError("Game profile requires a non-empty 'name'.")

    slug = slugify(str(raw.get("slug") or name))
    generation = str(raw.get("generation", "R1")).strip().upper()
    if generation not in ("R1", "R2", "ORBIT"):
        raise ValueError(f"Unsupported generation '{generation}'. Must be R1, R2, or ORBIT.")

    arch = str(raw.get("arch", "x64")).strip().lower()
    if arch not in ("x86", "x64"):
        raise ValueError(f"Unsupported arch '{arch}'. Must be x86 or x64.")

    raw_ids = raw.get("uplay_ids", [])
    if isinstance(raw_ids, str):
        uplay_ids = [tok.strip() for tok in raw_ids.split(",") if tok.strip()]
    elif isinstance(raw_ids, (list, tuple)):
        uplay_ids = [str(tok).strip() for tok in raw_ids if str(tok).strip()]
    else:
        uplay_ids = []

    steam_appid = str(raw.get("steam_appid", "")).strip()
    if not steam_appid:
        raise ValueError("Game profile requires a non-empty 'steam_appid'.")

    exe = str(raw.get("exe", "")).strip()
    key_prefix = str(raw.get("key_prefix", ""))
    zero_pad = max(0, int(raw.get("zero_pad", 0) or 0))

    achievements = raw.get("achievements")
    ach_dict: Optional[Dict[str, Dict[str, str]]] = None
    if isinstance(achievements, dict) and achievements:
        ach_dict = {}
        for k, v in achievements.items():
            if isinstance(v, dict):
                ach_dict[str(k).strip()] = {
                    "api": str(v.get("api", k)).strip(),
                    "name": str(v.get("name", f"Achievement {k}")).strip(),
                    "desc": str(v.get("desc", "")).strip(),
                }

    count_raw = int(raw.get("achievement_count", 0) or 0)
    achievement_count = max(count_raw, len(ach_dict) if ach_dict else 0)

    profile: Dict[str, Any] = {
        "slug": slug,
        "name": name,
        "generation": generation,
        "arch": arch,
        "exe": exe,
        "uplay_ids": uplay_ids,
        "steam_appid": steam_appid,
        "key_prefix": key_prefix,
        "zero_pad": zero_pad,
        "achievement_count": achievement_count,
        "notes": str(raw.get("notes", "")).strip(),
    }
    if ach_dict:
        profile["achievements"] = ach_dict
    return profile


def parse_schema_achievements(schema_path: Path, key_prefix: str = "") -> Dict[str, Dict[str, str]]:
    """Parse achievements from Steam/GSE JSON schema files (dict or list formats).

    Supports:
      - Dict keyed by numeric ID or API name:
        {"1": {"displayName": "...", "description": "..."}, ...}
      - Steam/GSE list format:
        [{"name": "ACBF_Ach_1", "displayName": "...", "description": "..."}, ...]
    """
    data = json.loads(Path(schema_path).read_text(encoding="utf-8"))
    parsed: Dict[str, Dict[str, str]] = {}

    if isinstance(data, list):
        for idx, item in enumerate(data, start=1):
            if not isinstance(item, dict):
                continue
            api = str(item.get("name") or item.get("api") or idx).strip()
            num = normalize_numeric_id(api, key_prefix=key_prefix)
            slot = str(num) if num is not None else str(idx)
            parsed[slot] = {
                "api": api,
                "name": str(item.get("displayName") or item.get("title") or api).strip(),
                "desc": str(item.get("description") or item.get("desc") or "").strip(),
            }
        return parsed

    if isinstance(data, dict):
        # Support nested Steam GetSchemaForGame shape if present
        if "game" in data and isinstance(data["game"], dict):
            avail = data["game"].get("availableGameStats", {})
            if isinstance(avail, dict) and isinstance(avail.get("achievements"), list):
                for idx, item in enumerate(avail["achievements"], start=1):
                    if not isinstance(item, dict):
                        continue
                    api = str(item.get("name") or idx).strip()
                    num = normalize_numeric_id(api, key_prefix=key_prefix)
                    slot = str(num) if num is not None else str(idx)
                    parsed[slot] = {
                        "api": api,
                        "name": str(item.get("displayName") or api).strip(),
                        "desc": str(item.get("description") or "").strip(),
                    }
                return parsed

        for idx, (raw_key, entry) in enumerate(data.items(), start=1):
            if not isinstance(entry, dict):
                continue
            num = normalize_numeric_id(raw_key, key_prefix=key_prefix)
            slot = str(num) if num is not None else str(idx)
            api = str(entry.get("api") or (f"{key_prefix}{raw_key}" if key_prefix and raw_key.isdigit() else raw_key)).strip()
            parsed[slot] = {
                "api": api,
                "name": str(entry.get("displayName") or entry.get("name") or f"Achievement {slot}").strip(),
                "desc": str(entry.get("description") or entry.get("desc") or "").strip(),
            }
        return parsed

    raise ValueError("Unsupported JSON schema format (expected JSON object or list).")


class ProfileManager:
    """Combines built-in games_db.json with user-defined custom_games.json profiles."""

    def __init__(self, builtin_db_path: Path, custom_db_path: Path) -> None:
        self.builtin_db_path = Path(builtin_db_path)
        self.custom_db_path = Path(custom_db_path)

    def _load_builtin(self) -> Dict[str, Any]:
        return json.loads(self.builtin_db_path.read_text(encoding="utf-8"))

    def _load_custom_list(self) -> List[Dict[str, Any]]:
        if not self.custom_db_path.is_file():
            return []
        try:
            data = json.loads(self.custom_db_path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and isinstance(data.get("games"), list):
                return list(data["games"])
            if isinstance(data, list):
                return list(data)
            return []
        except (OSError, ValueError):
            return []

    def _save_custom_list(self, custom_games: Sequence[Dict[str, Any]]) -> Path:
        payload = {
            "schema_version": 3,
            "description": "Custom user-defined Ubisoft game profiles for Universal Ubisoft Achievements Hub.",
            "games": list(custom_games),
        }
        return _atomic_write_json(self.custom_db_path, payload)

    def list_games(self) -> List[Dict[str, Any]]:
        """Return merged list of built-in + custom profiles (custom overrides matching slugs)."""
        builtin_games = list(self._load_builtin().get("games", []))
        custom_games = self._load_custom_list()
        custom_by_slug = {str(g.get("slug", "")): g for g in custom_games if g.get("slug")}

        merged: List[Dict[str, Any]] = []
        seen = set()
        for game in builtin_games:
            slug = str(game.get("slug", ""))
            if slug in custom_by_slug:
                item = dict(custom_by_slug[slug])
                item["_source"] = "custom_override"
                merged.append(item)
            else:
                item = dict(game)
                item["_source"] = "builtin"
                merged.append(item)
            seen.add(slug)

        for game in custom_games:
            slug = str(game.get("slug", ""))
            if slug and slug not in seen:
                item = dict(game)
                item["_source"] = "custom"
                merged.append(item)
                seen.add(slug)

        return merged

    def as_games_db(self) -> Dict[str, Any]:
        """Return a games_db dict compatible with core.detector.scan_game_folder."""
        return {"schema_version": 3, "games": self.list_games()}

    def get_game(self, slug: str) -> Optional[Dict[str, Any]]:
        target = slug.strip().lower()
        for game in self.list_games():
            if str(game.get("slug", "")).lower() == target:
                return game
        return None

    def search_games(self, query: str) -> List[Dict[str, Any]]:
        q = query.strip().lower()
        if not q:
            return self.list_games()
        results: List[Dict[str, Any]] = []
        for g in self.list_games():
            haystack = " ".join(
                [
                    str(g.get("name", "")),
                    str(g.get("slug", "")),
                    str(g.get("exe", "")),
                    str(g.get("steam_appid", "")),
                    " ".join(g.get("uplay_ids", [])),
                    str(g.get("generation", "")),
                ]
            ).lower()
            if q in haystack:
                results.append(g)
        return results

    def add_or_update_profile(self, raw_profile: Dict[str, Any]) -> Dict[str, Any]:
        """Validate and persist a custom game profile (or override a built-in profile)."""
        profile = normalize_profile(raw_profile)
        custom_games = self._load_custom_list()
        updated = False
        for idx, existing in enumerate(custom_games):
            if str(existing.get("slug", "")).lower() == profile["slug"]:
                custom_games[idx] = profile
                updated = True
                break
        if not updated:
            custom_games.append(profile)
        self._save_custom_list(custom_games)
        return profile

    def delete_custom_profile(self, slug: str) -> bool:
        """Delete a custom profile (or revert a custom override back to its built-in profile)."""
        target = slug.strip().lower()
        custom_games = self._load_custom_list()
        kept = [g for g in custom_games if str(g.get("slug", "")).lower() != target]
        if len(kept) == len(custom_games):
            return False
        self._save_custom_list(kept)
        return True

    def create_fallback_profile_from_scan(
        self,
        scan_result: DetectionResult,
        steam_appid: str,
        uplay_ids: Sequence[str],
        name: Optional[str] = None,
        key_prefix: str = "",
        zero_pad: int = 0,
        achievement_count: int = 0,
    ) -> Dict[str, Any]:
        """Create and save a universal fallback profile from an unlisted game folder scan."""
        exe_name = scan_result.matched_exe.name if scan_result.matched_exe else ""
        inferred_name = (name or (scan_result.matched_exe.stem if scan_result.matched_exe else scan_result.game_dir.name)).strip()
        profile = {
            "slug": slugify(inferred_name),
            "name": inferred_name,
            "generation": scan_result.uplay_gen or "R1",
            "arch": scan_result.arch or "x64",
            "exe": exe_name,
            "uplay_ids": [str(x).strip() for x in uplay_ids if str(x).strip()],
            "steam_appid": str(steam_appid).strip(),
            "key_prefix": key_prefix,
            "zero_pad": zero_pad,
            "achievement_count": achievement_count,
            "notes": f"Universal fallback profile created from '{scan_result.game_dir.name}'.",
        }
        return self.add_or_update_profile(profile)

    def import_schema_into_profile(self, slug: str, schema_path: Path) -> Dict[str, Any]:
        """Import achievement names/descriptions/API keys from a JSON schema into a profile."""
        existing = self.get_game(slug)
        if existing is None:
            raise KeyError(f"Unknown game profile slug: {slug}")
        clean = {k: v for k, v in existing.items() if not k.startswith("_")}
        parsed = parse_schema_achievements(Path(schema_path), key_prefix=str(clean.get("key_prefix", "")))
        if not parsed:
            raise ValueError(f"No achievements found in schema file: {schema_path}")
        clean["achievements"] = parsed
        clean["achievement_count"] = max(int(clean.get("achievement_count", 0) or 0), len(parsed))
        return self.add_or_update_profile(clean)

    def export_custom_profiles(self, export_path: Path) -> Path:
        return _atomic_write_json(
            Path(export_path),
            {
                "schema_version": 3,
                "games": self._load_custom_list(),
            },
        )

    def import_custom_profiles(self, import_path: Path) -> int:
        data = json.loads(Path(import_path).read_text(encoding="utf-8"))
        games = data.get("games", []) if isinstance(data, dict) else data
        if not isinstance(games, list):
            raise ValueError("Imported profile JSON must contain a 'games' list.")
        count = 0
        for raw in games:
            if isinstance(raw, dict):
                self.add_or_update_profile(raw)
                count += 1
        return count
