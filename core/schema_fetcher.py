"""Universal Achievement Schema Fetcher (Steam API/Keyless, Ubisoft Cache, Local INI/JSON).

Strictly read-only with respect to game directories and Ubisoft Connect cache files.
Provides a safe atomic helper to save newly fetched/imported game profiles into games_db.json.
"""

from __future__ import annotations

import configparser
import html
import json
import os
import re
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from core.config import DEFAULT_UBISOFT_CACHE_PATH
from core.mapper import normalize_numeric_id
from core.ubisoft_cache import (
    UbisoftArchiveError,
    parse_ubisoft_configurations,
    read_ubisoft_archive_in_memory,
    resolve_configurations_metadata_for_spec,
)

HttpGetFunc = Callable[[str, float], str]

_MAP_SECTIONS = ("Achievements", "Map", "AchievementMap")
_ACH_NAMED_KEY_RE = re.compile(r"^(?:Achievement|ACH)_(\d+)$", re.IGNORECASE)
_SLUG_RE = re.compile(r"[^a-z0-9_]+")
_HTML_TAG_RE = re.compile(r"<[^>]+>")
_STEAM_COMM_ROW_RE = re.compile(
    r'<div[^>]*class="[^"]*achieveTxt[^"]*"[^>]*>.*?'
    r"<h3[^>]*>(.*?)</h3>\s*<h5[^>]*>(.*?)</h5>",
    re.IGNORECASE | re.DOTALL,
)
_UBI_CACHE_TEXT_PAIR_RE = re.compile(r"(?:^|[\x00-\x1f])(\d{1,4})[\x00-\x1f:|\t]+([A-Za-z][A-Za-z0-9 '\"!?,.:;()\-]{2,80})")


@dataclass(frozen=True)
class FetchedSchema:
    """Normalized achievement schema returned by any fetcher/importer source."""

    source: str  # "steam_api" | "steam_public" | "ubisoft_cache" | "local_ini" | "local_json"
    game_name: str
    steam_appid: str = ""
    uplay_id: str = ""
    achievements: Dict[str, Dict[str, str]] = field(default_factory=dict)
    notes: List[str] = field(default_factory=list)


def _default_http_get(url: str, timeout: float = 10.0) -> str:
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "UniversalUbisoftAchievementsHub/1.0 (+https://store.steampowered.com)",
            "Accept-Language": "en-US,en;q=0.9",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        charset = resp.headers.get_content_charset() or "utf-8"
        return resp.read().decode(charset, errors="replace")


# --- Source 1: Steam Fetch (API key or Keyless Community/Store fallback) ---


def _uplay_ids_from_names(names: Sequence[str]) -> Tuple[List[str], bool]:
    """Uplay IDs for a list of Steam names: the number at the end, `FarCry4_Ach_7` -> `7`.

    IDs have gaps, so the position in the list is wrong for most games. It is only used if the names have no unique
    numbers; then the second value is False.
    """
    found = [re.search(r"([0-9]+)$", name) for name in names]
    ids = [str(int(match.group(1))) for match in found if match]
    if len(set(ids)) == len(names):
        return ids, True
    return [str(position) for position in range(1, len(names) + 1)], False


def parse_steam_api_schema(payload: Dict[str, Any], steam_appid: str = "") -> FetchedSchema:
    """Parse ISteamUserStats/GetSchemaForGame/v2 JSON response into a FetchedSchema."""
    game_obj = payload.get("game")
    if not isinstance(game_obj, dict):
        raise ValueError("Steam GetSchemaForGame response missing 'game' object.")

    game_name = str(game_obj.get("gameName") or f"Steam App {steam_appid}").strip()
    stats = game_obj.get("availableGameStats") or {}
    raw_list = stats.get("achievements") if isinstance(stats, dict) else None
    if not isinstance(raw_list, list) or not raw_list:
        raise ValueError("No achievements found in Steam GetSchemaForGame response.")

    achievements: Dict[str, Dict[str, str]] = {}
    items = [item for item in raw_list if isinstance(item, dict)]
    names = [str(item.get("name") or idx).strip() for idx, item in enumerate(items, start=1)]
    ids, from_names = _uplay_ids_from_names(names)
    for uplay_id, api_name, item in zip(ids, names, items):
        disp = str(item.get("displayName") or api_name).strip()
        desc = str(item.get("description") or "").strip()
        achievements[uplay_id] = {"api": api_name, "name": disp, "desc": desc}

    notes = [f"Fetched {len(achievements)} achievements via Steam Web API (GetSchemaForGame)."]
    if not from_names:
        notes.append("The Steam names have no unique numbers, so the position in the list is used as Uplay ID. Check a few of them.")
    return FetchedSchema(
        source="steam_api",
        game_name=game_name,
        steam_appid=str(steam_appid).strip(),
        achievements=achievements,
        notes=notes,
    )


def _extract_steam_ssr_achievements(html_text: str) -> List[Dict[str, Any]]:
    """Extract embedded achievement objects from modern Steam Community React SSR HTML."""
    for marker in (r'\"achievements\":[', '"achievements":['):
        pos = 0
        while True:
            idx = html_text.find(marker, pos)
            if idx == -1:
                break
            arr_start = idx + len(marker) - 1  # points to '['
            escaped = marker.startswith(r"\"")
            # Walk forward respecting string quotes to find matching ']'
            depth = 0
            in_str = False
            i = arr_start
            n = len(html_text)
            arr_end = -1
            while i < n:
                ch = html_text[i]
                if escaped:
                    if html_text[i : i + 2] == r'\"':
                        # Check whether the quote itself is escaped (\\\" inside a string)
                        bs = 0
                        k = i - 1
                        while k >= arr_start and html_text[k] == "\\":
                            bs += 1
                            k -= 1
                        if bs % 2 == 0:
                            in_str = not in_str
                        i += 2
                        continue
                else:
                    if ch == '"':
                        bs = 0
                        k = i - 1
                        while k >= arr_start and html_text[k] == "\\":
                            bs += 1
                            k -= 1
                        if bs % 2 == 0:
                            in_str = not in_str
                        i += 1
                        continue
                if not in_str:
                    if ch == "[":
                        depth += 1
                    elif ch == "]":
                        depth -= 1
                        if depth == 0:
                            arr_end = i + 1
                            break
                i += 1

            if arr_end > arr_start:
                raw_slice = html_text[arr_start:arr_end]
                if escaped:
                    # Unescape one JSON-string layer cleanly
                    try:
                        raw_slice = json.loads(f'"{raw_slice}"')
                    except json.JSONDecodeError:
                        raw_slice = raw_slice.replace(r'\"', '"').replace(r"\\", "\\")
                try:
                    parsed = json.loads(raw_slice)
                    if (
                        isinstance(parsed, list)
                        and parsed
                        and isinstance(parsed[0], dict)
                        and "api_name" in parsed[0]
                    ):
                        return parsed
                except json.JSONDecodeError:
                    pass
            pos = idx + len(marker)
    return []


def parse_steam_community_html(html_text: str, steam_appid: str = "", fallback_name: str = "") -> FetchedSchema:
    """Parse public Steam community achievement stats HTML page (keyless SSR JSON + legacy HTML fallback)."""
    title_match = re.search(r"<title>(.*?)</title>", html_text, re.IGNORECASE | re.DOTALL)
    game_name = fallback_name.strip()
    if not game_name and title_match:
        raw_title = html.unescape(_HTML_TAG_RE.sub("", title_match.group(1))).strip()
        raw_title = re.sub(r"^Steam Community\s*::\s*", "", raw_title, flags=re.IGNORECASE)
        raw_title = re.sub(r"\s*::\s*Achievements$", "", raw_title, flags=re.IGNORECASE).strip()
        if raw_title:
            game_name = raw_title
    if not game_name:
        game_name = f"Steam App {steam_appid}"

    # 1. Modern Steam SSR embedded JSON (exposes exact api_name, name, and description keyless!)
    ssr_items = _extract_steam_ssr_achievements(html_text)
    if ssr_items:
        achievements: Dict[str, Dict[str, str]] = {}
        ids, _from_names = _uplay_ids_from_names([str(item.get("api_name", "") or "").strip() for item in ssr_items])
        for idx, item in enumerate(ssr_items, start=1):
            api = str(item.get("api_name", "") or idx).strip()
            name_clean = str(item.get("name", "") or api).replace("\xa0", " ").strip()
            desc_clean = str(item.get("description", "") or "").replace("\xa0", " ").strip()
            achievements[ids[idx - 1]] = {
                "api": api,
                "name": name_clean,
                "desc": desc_clean,
            }

        return FetchedSchema(
            source="steam_public",
            game_name=game_name,
            steam_appid=str(steam_appid).strip(),
            achievements=achievements,
            notes=[
                f"Fetched {len(achievements)} achievements with exact Steam API names via keyless Steam SSR.",
            ],
        )

    # 2. Legacy Steam Community HTML rows fallback
    achievements = {}
    for idx, match in enumerate(_STEAM_COMM_ROW_RE.finditer(html_text), start=1):
        name_clean = html.unescape(_HTML_TAG_RE.sub("", match.group(1))).strip()
        desc_clean = html.unescape(_HTML_TAG_RE.sub("", match.group(2))).strip()
        if not name_clean:
            continue
        achievements[str(idx)] = {
            "api": str(idx),
            "name": name_clean,
            "desc": desc_clean,
        }

    if not achievements:
        raise ValueError(
            f"No public achievements found on Steam Community page for AppID {steam_appid}."
        )

    return FetchedSchema(
        source="steam_public",
        game_name=game_name,
        steam_appid=str(steam_appid).strip(),
        achievements=achievements,
        notes=[
            f"Fetched {len(achievements)} achievements via keyless Steam Community fallback.",
            "Keyless public Steam pages do not expose internal API key strings; set Key Prefix or refine via INI if needed.",
        ],
    )


def fetch_from_steam(
    steam_appid: str,
    api_key: str = "",
    timeout: float = 10.0,
    http_get: Optional[HttpGetFunc] = None,
) -> FetchedSchema:
    """Fetch achievement schema by SteamAppId using optional API key or keyless public fallback."""
    appid = str(steam_appid).strip()
    if not appid.isdigit():
        raise ValueError(f"Invalid Steam AppID '{steam_appid}' (must be numeric).")

    getter = http_get or _default_http_get
    notes: List[str] = []

    key_clean = api_key.strip()
    if key_clean:
        api_url = (
            "https://api.steampowered.com/ISteamUserStats/GetSchemaForGame/v2/?"
            + urllib.parse.urlencode({"key": key_clean, "appid": appid, "l": "english"})
        )
        try:
            body = getter(api_url, timeout)
            payload = json.loads(body)
            return parse_steam_api_schema(payload, steam_appid=appid)
        except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
            notes.append(f"Steam Web API call failed ({exc}); trying keyless public fallback.")

    # Optional store appdetails lookup for clean English game name
    store_name = ""
    try:
        store_url = f"https://store.steampowered.com/api/appdetails?appids={appid}&l=english"
        store_data = json.loads(getter(store_url, timeout))
        app_entry = store_data.get(appid, {}) if isinstance(store_data, dict) else {}
        if isinstance(app_entry, dict) and app_entry.get("success") and isinstance(app_entry.get("data"), dict):
            store_name = str(app_entry["data"].get("name", "")).strip()
    except Exception:
        pass

    comm_url = f"https://steamcommunity.com/stats/{appid}/achievements/?l=english"
    try:
        comm_html = getter(comm_url, timeout)
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise RuntimeError(f"Failed to fetch Steam achievements for AppID {appid}: {exc}") from exc

    fetched = parse_steam_community_html(comm_html, steam_appid=appid, fallback_name=store_name)
    if notes:
        return FetchedSchema(
            source=fetched.source,
            game_name=fetched.game_name,
            steam_appid=fetched.steam_appid,
            uplay_id=fetched.uplay_id,
            achievements=fetched.achievements,
            notes=notes + fetched.notes,
        )
    return fetched


# --- Source 2: Ubisoft Connect Local Cache Reader (strictly read-only) ---


def list_ubisoft_cache_entries(cache_dir: Optional[Path] = None) -> List[Tuple[str, Path]]:
    """Scan Ubisoft Connect local achievements cache folder (read-only) for candidate game files."""
    root = Path(cache_dir) if cache_dir else DEFAULT_UBISOFT_CACHE_PATH
    if not root.is_dir():
        return []

    found: List[Tuple[str, Path]] = []
    try:
        for item in sorted(root.iterdir()):
            if not item.is_file():
                continue
            m = re.search(r"(\d+)", item.stem)
            uplay_id = m.group(1) if m else item.stem
            found.append((uplay_id, item))
    except OSError:
        return []
    return found


def _extract_achievements_from_cache_bytes(raw_bytes: bytes) -> Dict[str, Dict[str, str]]:
    """Safely extract numeric achievement IDs and display names from JSON, zlib, or binary cache bytes."""
    blobs: List[bytes] = [raw_bytes]

    # Try full or embedded zlib decompression safely
    for offset in (0, 2, 4, 8, 12, 16):
        if offset >= len(raw_bytes):
            continue
        try:
            decompressed = zlib.decompress(raw_bytes[offset:])
            if decompressed:
                blobs.append(decompressed)
                break
        except zlib.error:
            pass

    # 1. Try JSON parsing on any decoded blob first
    for blob in blobs:
        text = blob.decode("utf-8", errors="ignore").strip()
        if text.startswith("{") or text.startswith("["):
            try:
                parsed = json.loads(text)
                extracted = _extract_from_json_object(parsed)
                if extracted:
                    return extracted
            except ValueError:
                pass

    # 2. Fallback: parse line/record numeric ID + printable name patterns from UTF-8/ASCII text
    achievements: Dict[str, Dict[str, str]] = {}
    for blob in blobs:
        text = blob.decode("utf-8", errors="ignore")
        for line in text.splitlines():
            line_s = line.strip()
            m_line = re.match(r"^(\d{1,4})\s*[=:\t|]\s*(.+)$", line_s)
            if m_line:
                num_str = str(int(m_line.group(1)))
                name_part, desc_part = _split_name_desc(m_line.group(2))
                if name_part and num_str not in achievements:
                    achievements[num_str] = {"api": num_str, "name": name_part, "desc": desc_part}
        if achievements:
            return achievements

        for match in _UBI_CACHE_TEXT_PAIR_RE.finditer(text):
            num_str = str(int(match.group(1)))
            label = match.group(2).strip()
            if label and num_str not in achievements:
                achievements[num_str] = {"api": num_str, "name": label, "desc": ""}
        if achievements:
            return achievements

    return achievements


def _looks_like_zip_file(path: Path) -> bool:
    """Detect ZIP archives (including extensionless Ubisoft `<uplayId>_<spec>` ZIPs)."""
    try:
        with path.open("rb") as fh:
            magic = fh.read(4)
        if magic in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
            return True
    except OSError:
        return False
    if path.suffix.lower() == ".zip":
        return True
    try:
        return zipfile.is_zipfile(path)
    except OSError:
        return False


def read_ubisoft_cache(
    cache_dir: Optional[Path] = None,
    uplay_id: Optional[str] = None,
    cache_file: Optional[Path] = None,
    configurations_path: Optional[Path] = None,
    language: str = "english",
) -> FetchedSchema:
    """Read-only inspection of Ubisoft Connect local achievements cache archives.

    Reads real Ubisoft ZIP archives (including extensionless `<uplayId>_<spec>` files)
    strictly in memory via `core.ubisoft_cache.read_ubisoft_archive_in_memory` without
    extracting to disk. Falls back to JSON/zlib/text extraction for non-ZIP cache blobs.
    """
    target_file: Optional[Path] = Path(cache_file) if cache_file else None
    resolved_id = str(uplay_id or "").strip()

    if target_file is None:
        entries = list_ubisoft_cache_entries(cache_dir)
        if not entries:
            raise FileNotFoundError(
                f"No Ubisoft Connect cache files found in '{cache_dir or DEFAULT_UBISOFT_CACHE_PATH}'."
            )
        if resolved_id:
            for uid, path in entries:
                if uid == resolved_id or path.name.lower() == resolved_id.lower():
                    target_file = path
                    resolved_id = uid
                    break
            if target_file is None:
                raise FileNotFoundError(
                    f"No Ubisoft cache file matched Uplay ID '{resolved_id}' in '{cache_dir or DEFAULT_UBISOFT_CACHE_PATH}'."
                )
        else:
            resolved_id, target_file = entries[0]

    if not target_file.is_file():
        raise FileNotFoundError(f"Ubisoft cache file not found: {target_file}")

    if not resolved_id:
        m_id = re.match(r"^(\d+)(?:_|$)", target_file.stem)
        if m_id:
            resolved_id = m_id.group(1)

    if _looks_like_zip_file(target_file):
        try:
            archive = read_ubisoft_archive_in_memory(target_file, include_icons=False)
        except UbisoftArchiveError as exc:
            raise ValueError(str(exc)) from exc

        achievements: Dict[str, Dict[str, str]] = {}
        for ach_id in archive.ids:
            disp = archive.pick_text(ach_id, "display_name", language=language) or f"Achievement {ach_id}"
            desc = archive.pick_text(ach_id, "description", language=language)
            achievements[ach_id] = {"api": ach_id, "name": disp, "desc": desc}

        if not achievements:
            raise ValueError(
                f"Could not extract achievement entries from Ubisoft ZIP archive '{target_file.name}'."
            )

        game_name = f"Ubisoft Game (Uplay {resolved_id or target_file.stem})"
        cfg_candidate: Optional[Path] = Path(configurations_path) if configurations_path else None
        if cfg_candidate is None and target_file.parent.name.lower() == "achievements":
            sibling_cfg = target_file.parent.parent / "configuration" / "configurations"
            if sibling_cfg.is_file():
                cfg_candidate = sibling_cfg
        if cfg_candidate is not None and cfg_candidate.is_file():
            blocks = parse_ubisoft_configurations(cfg_candidate)
            meta = resolve_configurations_metadata_for_spec(target_file.name, blocks)
            if meta and meta.title:
                game_name = meta.title

        notes = [
            f"Extracted {len(achievements)} achievements in memory (read-only) from Ubisoft ZIP '{target_file.name}'."
        ]
        if archive.rejected_entries:
            notes.append(f"Rejected {len(archive.rejected_entries)} unsafe ZIP entries.")
        if archive.collisions:
            notes.extend(archive.collisions)

        return FetchedSchema(
            source="ubisoft_cache",
            game_name=game_name,
            uplay_id=resolved_id,
            achievements=achievements,
            notes=notes,
        )

    raw_bytes = target_file.read_bytes()
    achievements = _extract_achievements_from_cache_bytes(raw_bytes)
    if not achievements:
        raise ValueError(
            f"Could not extract achievement entries from Ubisoft cache file '{target_file.name}'."
        )

    return FetchedSchema(
        source="ubisoft_cache",
        game_name=f"Ubisoft Game (Uplay {resolved_id or target_file.stem})",
        uplay_id=resolved_id,
        achievements=achievements,
        notes=[f"Extracted {len(achievements)} achievements (read-only) from '{target_file.name}'."],
    )


# --- Source 3: Local File Importer (.ini / .json) ---


def _split_name_desc(raw_value: str) -> Tuple[str, str]:
    val = raw_value.strip()
    if " - " in val:
        left, right = val.split(" - ", 1)
        return left.strip(), right.strip()
    return val, ""


def _extract_from_json_object(data: Any, key_prefix: str = "") -> Dict[str, Dict[str, str]]:
    achievements: Dict[str, Dict[str, str]] = {}

    if isinstance(data, dict) and isinstance(data.get("game"), dict):
        avail = data["game"].get("availableGameStats", {})
        if isinstance(avail, dict) and isinstance(avail.get("achievements"), list):
            data = avail["achievements"]

    if isinstance(data, list):
        items = [item for item in data if isinstance(item, dict)]
        names = [str(i.get("name") or i.get("api") or i.get("id") or idx).strip() for idx, i in enumerate(items, start=1)]
        for item, raw_api, from_name in zip(items, names, _uplay_ids_from_names(names)[0]):
            num = normalize_numeric_id(item.get("id", raw_api), key_prefix=key_prefix)
            slot = str(num) if num is not None else from_name
            achievements[slot] = {
                "api": raw_api,
                "name": str(item.get("displayName") or item.get("title") or raw_api).strip(),
                "desc": str(item.get("description") or item.get("desc") or "").strip(),
            }
        return achievements

    if isinstance(data, dict):
        for (k, v), from_name in zip(data.items(), _uplay_ids_from_names([str(k).strip() for k in data])[0]):
            num = normalize_numeric_id(k, key_prefix=key_prefix)
            slot = str(num) if num is not None else from_name
            if isinstance(v, dict):
                api = str(
                    v.get("api")
                    or (f"{key_prefix}{k}" if key_prefix and str(k).isdigit() else k)
                ).strip()
                achievements[slot] = {
                    "api": api,
                    "name": str(v.get("displayName") or v.get("name") or f"Achievement {slot}").strip(),
                    "desc": str(v.get("description") or v.get("desc") or "").strip(),
                }
            elif isinstance(v, str) and v.strip():
                if " - " in v:
                    name_part, desc_part = _split_name_desc(v)
                    api = f"{key_prefix}{slot}" if key_prefix else slot
                    achievements[slot] = {"api": api, "name": name_part, "desc": desc_part}
                else:
                    achievements[slot] = {
                        "api": v.strip(),
                        "name": f"Achievement {slot}",
                        "desc": "",
                    }
        return achievements

    return {}


def import_from_local_file(file_path: Path, key_prefix: str = "") -> FetchedSchema:
    """Import achievement mappings/schemas from a local .ini or .json file (read-only)."""
    src = Path(file_path)
    if not src.is_file():
        raise FileNotFoundError(f"File not found: {src}")

    suffix = src.suffix.lower()
    if suffix == ".json":
        parsed = json.loads(src.read_text(encoding="utf-8-sig"))
        achievements = _extract_from_json_object(parsed, key_prefix=key_prefix)
        if not achievements:
            raise ValueError(f"No achievements found in JSON file: {src.name}")
        return FetchedSchema(
            source="local_json",
            game_name=src.stem.replace("_achievements_schema", "").replace("_", " ").title(),
            achievements=achievements,
            notes=[f"Imported {len(achievements)} achievements from JSON '{src.name}'."],
        )

    if suffix == ".ini":
        parser = configparser.ConfigParser(interpolation=None)
        parser.optionxform = str
        parser.read(src, encoding="utf-8-sig")

        achievements: Dict[str, Dict[str, str]] = {}
        sections = [s for s in parser.sections() if s in _MAP_SECTIONS] or list(parser.sections())
        for sec in sections:
            for raw_k, raw_v in parser.items(sec):
                val = raw_v.strip()
                if not val:
                    continue
                named_m = _ACH_NAMED_KEY_RE.match(raw_k.strip())
                if named_m:
                    slot = str(int(named_m.group(1)))
                    if " - " in val:
                        name_part, desc_part = _split_name_desc(val)
                        api = f"{key_prefix}{slot}" if key_prefix else slot
                        achievements[slot] = {"api": api, "name": name_part, "desc": desc_part}
                    else:
                        achievements[slot] = {
                            "api": val,
                            "name": f"Achievement {slot}",
                            "desc": "",
                        }
                    continue

                num = normalize_numeric_id(raw_k, key_prefix=key_prefix)
                if num is None:
                    continue
                slot = str(num)
                if " - " in val:
                    name_part, desc_part = _split_name_desc(val)
                    api = f"{key_prefix}{slot}" if key_prefix else slot
                    achievements[slot] = {"api": api, "name": name_part, "desc": desc_part}
                else:
                    achievements[slot] = {
                        "api": val,
                        "name": f"Achievement {slot}",
                        "desc": "",
                    }

        if not achievements:
            raise ValueError(f"No achievement entries found in INI file: {src.name}")
        return FetchedSchema(
            source="local_ini",
            game_name=src.stem.replace("_", " ").title(),
            achievements=achievements,
            notes=[f"Imported {len(achievements)} achievements from INI '{src.name}'."],
        )

    raise ValueError(f"Unsupported schema file extension '{suffix}'. Expected .ini or .json.")


# --- Save profile directly into games_db.json ---


def make_slug(text: str) -> str:
    cleaned = _SLUG_RE.sub("_", text.strip().lower()).strip("_")
    return cleaned or "custom_ubisoft_game"


def save_profile_to_games_db(games_db_path: Path, profile: Dict[str, Any]) -> Dict[str, Any]:
    """Validate and atomically save/update a game profile directly in games_db.json."""
    name = str(profile.get("name", "")).strip()
    if not name:
        raise ValueError("Game profile requires a non-empty 'name'.")

    slug = make_slug(str(profile.get("slug") or name))
    generation = str(profile.get("generation", "R1")).strip().upper()
    if generation not in ("R1", "R2", "ORBIT"):
        raise ValueError(f"Invalid generation '{generation}'. Expected R1 or R2.")

    arch = str(profile.get("arch", "x64")).strip().lower()
    if arch not in ("x86", "x64"):
        raise ValueError(f"Invalid arch '{arch}'. Expected x86 or x64.")

    raw_ids = profile.get("uplay_ids", [])
    if isinstance(raw_ids, str):
        uplay_ids = [tok.strip() for tok in raw_ids.split(",") if tok.strip()]
    else:
        uplay_ids = [str(tok).strip() for tok in raw_ids if str(tok).strip()]

    steam_appid = str(profile.get("steam_appid", "")).strip()
    if not steam_appid:
        raise ValueError("Game profile requires a non-empty 'steam_appid'.")

    key_prefix = str(profile.get("key_prefix", ""))
    zero_pad = max(0, int(profile.get("zero_pad", 0) or 0))
    achievements = profile.get("achievements")
    ach_clean: Dict[str, Dict[str, str]] = {}
    if isinstance(achievements, dict):
        for k, v in achievements.items():
            if isinstance(v, dict):
                ach_clean[str(k).strip()] = {
                    "api": str(v.get("api") or k).strip(),
                    "name": str(v.get("name") or f"Achievement {k}").strip(),
                    "desc": str(v.get("desc") or "").strip(),
                }

    count = max(int(profile.get("achievement_count", 0) or 0), len(ach_clean))
    normalized: Dict[str, Any] = {
        "slug": slug,
        "name": name,
        "generation": generation,
        "arch": arch,
        "exe": str(profile.get("exe", "")).strip(),
        "uplay_ids": uplay_ids,
        "steam_appid": steam_appid,
        "key_prefix": key_prefix,
        "zero_pad": zero_pad,
        "achievement_count": count,
        "notes": str(profile.get("notes", "")).strip(),
    }
    if ach_clean:
        normalized["achievements"] = ach_clean

    db_path = Path(games_db_path)
    if db_path.is_file():
        db = json.loads(db_path.read_text(encoding="utf-8-sig"))
    else:
        db = {
            "schema_version": 3,
            "description": "Multi-ID Ubisoft R1/R2 game database for Universal Ubisoft Achievements Hub.",
            "games": [],
        }

    games = list(db.get("games", []))
    known = next((g for g in games if str(g.get("slug", "")).lower() == slug), {}).get("achievements")
    for ach_id, entry in ach_clean.items():
        if entry["api"] != ach_id:
            continue
        # The Ubisoft cache does not know the Steam names. A bare number must not replace a name or switch off the prefix.
        old = known.get(ach_id) if isinstance(known, dict) else None
        old_name = str(old.get("api") or "").strip() if isinstance(old, dict) else ""
        if old_name and old_name != ach_id:
            entry["api"] = old_name
        elif key_prefix or zero_pad:
            del entry["api"]

    replaced = False
    for idx, existing in enumerate(games):
        if str(existing.get("slug", "")).lower() == slug:
            if not ach_clean:
                normalized["achievement_count"] = max(count, int(existing.get("achievement_count", 0) or 0))
            normalized = {**existing, **normalized}  # keeps the achievements and fields that the profile does not name
            games[idx] = normalized
            replaced = True
            break
    if not replaced:
        games.append(normalized)
    db["games"] = games

    payload = json.dumps(db, indent=2, ensure_ascii=False) + "\n"
    db_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".gamesdb_", suffix=".tmp", dir=str(db_path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(payload)
        os.replace(tmp_path, db_path)
    except Exception:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise

    return normalized
