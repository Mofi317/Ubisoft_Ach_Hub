"""Strictly read-only multi-emulator PC achievement storage parser.

Supports open-source read-only parsing of achievement save formats documented across
Achievement Watcher Next (`emuSave.js`, `emuSaveRoots.js`, `rldBlob.js`, `sse.js`):
  - CODEX / RUNE (Steam) / CPY / Online-Fix (`achievements.ini` + sibling `stats.ini`)
  - RELOADED / RLD! (`achiev.ini` / `Achievements.Bin` / `Achievements.ini`, 5-byte LE hex blobs)
  - 3DM (`achievements.ini` `[State]`=`0101` + `[Time]` RLD blob)
  - ALI213 (`Achievements.Bin` INI: `HaveAchieved` / `HaveAchievedTime` / `HaveHaveAchievedTime`)
  - HOODLUM (`achievements.ini`: `[Achievements]` + `[AchievementsUnlockTimes]`)
  - TENOKE (`SteamData/user_stats.ini`: `[ACHIEVEMENTS]` `{unlocked=..., time=...}` + `[STATS]`)
  - SmartSteamEmu (`stats.bin`: 4-byte count + 24-byte records with reversed CRC32)
  - CreamAPI (`CreamAPI.Achievements.cfg` / `achievements.ini`, 7-digit timestamp fix)
  - RAZOR1911 (`%APPDATA%\\.1911\\<appid>\\achievement`, plain-text lines)
  - SKIDROW (`achieve.dat` INI `[ACHIEVE_DATA]`)
  - Goldberg / GBE Fork / GSE Saves / EMPRESS (`achievements.json` with BOM safety)
"""

from __future__ import annotations

import configparser
import json
import re
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple

from core.gse_writer import normalize_unix_timestamp

_RLD_BLOB_RE = re.compile(r"^[0-9a-fA-F]{10}$")
_RLD_HEX_ALPHA_RE = re.compile(r"[a-fA-F]")
_RAZOR_LINE_RE = re.compile(r"^(\S+)\s+([01])\s+(\d+)\s*$")
_TENOKE_UNLOCKED_RE = re.compile(r"unlocked\s*=\s*(true|false)", re.IGNORECASE)
_TENOKE_TIME_RE = re.compile(r"time\s*=\s*(\d+)", re.IGNORECASE)
_TENOKE_PROGRESS_RE = re.compile(r"(?:progress|value)\s*=\s*([\d.]+)", re.IGNORECASE)

_NON_ACHIEVEMENT_SECTIONS = frozenset({"steamachievements", "steam64", "steam"})
_EXPLICIT_STATE_KEYS = (
    "achieved",
    "state",
    "haveachieved",
    "unlocked",
    "earned",
)

# Reference catalog of common Windows emulator save roots (read-only metadata for open-source tooling).
EMU_SAVE_ROOT_SPECS: Tuple[Dict[str, Any], ...] = (
    {"emulator": "GSE / GBE Fork", "env": "APPDATA", "rel": ("GSE Saves",), "files": ("achievements.json", "stats.json")},
    {"emulator": "Goldberg SteamEmu", "env": "APPDATA", "rel": ("Goldberg SteamEmu Saves",), "files": ("achievements.json", "stats.json", "achievements.ini")},
    {"emulator": "Goldberg Uplay R2", "env": "APPDATA", "rel": ("Goldberg UplayEmu Saves",), "files": ("achievements.json",)},
    {"emulator": "Mini_Uplay_API_Emu R1", "env": "APPDATA", "rel": ("R1 UplayEmu Saves",), "files": ("achievements.json",)},
    {"emulator": "CODEX", "env": "PUBLIC", "rel": ("Documents", "Steam", "CODEX"), "files": ("achievements.ini", "stats.ini")},
    {"emulator": "RUNE (Steam)", "env": "PUBLIC", "rel": ("Documents", "Steam", "RUNE"), "files": ("achievements.ini", "stats.ini")},
    {"emulator": "RUNE (Ubisoft)", "env": "DOCUMENTS", "rel": ("RUNE", "Ubisoft Connect", "achievements"), "files": ("achievements.cfg",)},
    {"emulator": "CPY", "env": "PUBLIC", "rel": ("Documents", "Steam", "CPY"), "files": ("achievements.ini", "stats.ini")},
    {"emulator": "RELOADED (RLD!)", "env": "PUBLIC", "rel": ("Documents", "Steam", "RLD!"), "files": ("achiev.ini", "Achievements.Bin", "Achievements.ini")},
    {"emulator": "3DM", "env": "PROGRAMDATA", "rel": ("Steam",), "files": ("achievements.ini",)},
    {"emulator": "EMPRESS", "env": "PUBLIC", "rel": ("Documents", "EMPRESS"), "files": ("achievements.json",)},
    {"emulator": "Online-Fix", "env": "PUBLIC", "rel": ("Documents", "OnlineFix"), "files": ("Achievements.ini", "Stats.ini")},
    {"emulator": "SmartSteamEmu", "env": "APPDATA", "rel": ("SmartSteamEmu",), "files": ("stats.bin",)},
    {"emulator": "CreamAPI", "env": "APPDATA", "rel": ("CreamAPI",), "files": ("CreamAPI.Achievements.cfg", "achievements.ini")},
    {"emulator": "RAZOR1911", "env": "APPDATA", "rel": (".1911",), "files": ("achievement",)},
    {"emulator": "SKIDROW", "env": "LOCALAPPDATA", "rel": ("SKIDROW",), "files": ("achieve.dat",)},
)


@dataclass(frozen=True)
class NormalizedAchievement:
    """Unified read-only achievement record decoded from any supported emulator save."""

    api_key: str
    achieved: bool
    unlock_time: int = 0
    cur_progress: float = 0.0
    max_progress: Optional[float] = None
    crc: Optional[str] = None
    emulator: str = "generic"


def is_truthy_flag(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value == 1
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes")
    return False


def is_unambiguous_rld_blob(value: Any) -> bool:
    """Return True if `value` is a 10-hex-char RLD! blob that cannot be a decimal timestamp."""
    s = str(value or "").strip()
    return bool(_RLD_BLOB_RE.match(s) and _RLD_HEX_ALPHA_RE.search(s))


def decode_rld_blob(value: Any) -> int:
    """Decode an RLD!/3DM 5-byte (10-hex-char) little-endian uint32 blob (5th byte discarded)."""
    s = str(value or "").strip()
    if len(s) < 8:
        raise ValueError(f"RLD blob too short: {value!r}")
    raw = bytes.fromhex(s)
    if len(raw) < 4:
        raise ValueError(f"RLD blob decoded to <4 bytes: {value!r}")
    return struct.unpack_from("<I", raw, 0)[0]


def parse_sse_stats_bin(data: bytes) -> List[NormalizedAchievement]:
    """Parse SmartSteamEmu `stats.bin` binary format (4-byte int32 count + 24-byte records)."""
    if len(data) < 4:
        raise ValueError("SmartSteamEmu stats.bin too short (< 4 bytes)")
    (expected_count,) = struct.unpack_from("<i", data, 0)
    body = data[4:]
    if expected_count < 0 or len(body) != expected_count * 24:
        raise ValueError(
            f"ERR_UNEXPECTED_STATS_COUNT: header={expected_count}, body_bytes={len(body)}"
        )

    results: List[NormalizedAchievement] = []
    for idx in range(expected_count):
        rec = body[idx * 24 : (idx + 1) * 24]
        (value,) = struct.unpack_from("<i", rec, 20)
        if value > 1 or value < 0:
            # Stats at 100% can read > 1 and carry timestamps; skip non-boolean stats.
            continue
        crc_hex = rec[0:4][::-1].hex()
        (raw_time,) = struct.unpack_from("<i", rec, 8)
        unlock_ts = normalize_unix_timestamp(raw_time, fallback=0) if value == 1 else 0
        results.append(
            NormalizedAchievement(
                api_key=crc_hex,
                achieved=(value == 1),
                unlock_time=unlock_ts,
                crc=crc_hex,
                emulator="smartsteamemu",
            )
        )
    return results


def parse_razor1911_file(text: str) -> Dict[str, NormalizedAchievement]:
    """Parse RAZOR1911 post-2023 plain-text `achievement` file (`<apiname> <0|1> <epoch>`)."""
    out: Dict[str, NormalizedAchievement] = {}
    for line in str(text or "").splitlines():
        m = _RAZOR_LINE_RE.match(line.strip())
        if not m:
            continue
        api_key = m.group(1)
        achieved = m.group(2) == "1"
        ts = normalize_unix_timestamp(m.group(3), fallback=0) if achieved else 0
        out[api_key] = NormalizedAchievement(
            api_key=api_key,
            achieved=achieved,
            unlock_time=ts,
            emulator="razor1911",
        )
    return out


def _parse_lenient_ini(text: str) -> Dict[str, Dict[str, str]]:
    """Lenient case-preserving INI parser supporting quotes, duplicate keys, and BOM."""
    cleaned = text.lstrip("\ufeff")
    sections: Dict[str, Dict[str, str]] = {}
    current_section: Optional[str] = None
    for raw_line in cleaned.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]") and len(line) > 2:
            current_section = line[1:-1].strip()
            sections.setdefault(current_section, {})
            continue
        if "=" in line:
            key, val = line.split("=", 1)
            key_s = key.strip()
            val_s = val.strip()
            if current_section is None:
                current_section = ""
                sections.setdefault(current_section, {})
            sections[current_section][key_s] = val_s
    return sections


def parse_tenoke_user_stats_ini(text: str) -> Dict[str, NormalizedAchievement]:
    """Parse TENOKE `SteamData/user_stats.ini` (`[ACHIEVEMENTS]` + `[STATS]`)."""
    sections = _parse_lenient_ini(text)
    stats: Dict[str, float] = {}
    for sec_name, values in sections.items():
        if sec_name.lower() == "stats":
            for k, v in values.items():
                sk = k.strip().strip('"')
                try:
                    stats[sk] = float(v.rstrip(",").strip())
                except ValueError:
                    pass

    ach_section: Dict[str, str] = {}
    for sec_name, values in sections.items():
        if sec_name.lower() == "achievements":
            ach_section = values
            break

    out: Dict[str, NormalizedAchievement] = {}
    for raw_key, raw_val in ach_section.items():
        key = raw_key.strip().strip('"')
        if not key:
            continue
        m_u = _TENOKE_UNLOCKED_RE.search(raw_val)
        m_t = _TENOKE_TIME_RE.search(raw_val)
        m_p = _TENOKE_PROGRESS_RE.search(raw_val)
        achieved = bool(m_u and m_u.group(1).lower() == "true")
        ts = normalize_unix_timestamp(m_t.group(1), fallback=0) if (achieved and m_t) else 0
        cur_progress = 0.0
        if m_p:
            try:
                cur_progress = float(m_p.group(1))
            except ValueError:
                cur_progress = 0.0
        elif key in stats:
            cur_progress = stats[key]
        out[key] = NormalizedAchievement(
            api_key=key,
            achieved=achieved,
            unlock_time=ts,
            cur_progress=cur_progress,
            emulator="tenoke",
        )
    return out


def read_sibling_stats_ini(directory: Path) -> Dict[str, float]:
    """Read numeric stats from sibling `Stats.ini`/`stats.ini` (`[UserStats]` or `[Stats]`)."""
    for name in ("Stats.ini", "stats.ini"):
        candidate = Path(directory) / name
        if not candidate.is_file():
            continue
        try:
            if candidate.stat().st_size == 0:
                return {}
            sections = _parse_lenient_ini(candidate.read_text(encoding="utf-8-sig", errors="replace"))
        except OSError:
            continue
        out: Dict[str, float] = {}
        for sec_name, values in sections.items():
            if sec_name.lower() in ("userstats", "stats"):
                for k, v in values.items():
                    try:
                        out[k.strip().lower()] = float(v.strip())
                    except ValueError:
                        pass
        return out
    return {}


def _normalize_entry_dict(
    api_key: str,
    raw_fields: Mapping[str, Any],
    emulator: str,
) -> NormalizedAchievement:
    lower = {str(k).lower(): v for k, v in raw_fields.items()}

    # Decode RLD! 5-byte hex blobs in-place if present
    state_val = lower.get("state")
    cur_prog_raw = lower.get("curprogress", lower.get("progress", 0))
    max_prog_raw = lower.get("maxprogress", lower.get("max_progress"))
    time_val = (
        lower.get("unlocktime")
        or lower.get("haveachievedtime")
        or lower.get("havehaveachievedtime")  # Real ALI213 typo preserved intentionally
        or lower.get("time")
        or lower.get("earned_time")
        or lower.get("unlock_time")
        or lower.get("timestamp")
        or 0
    )

    if isinstance(state_val, str) and _RLD_BLOB_RE.match(state_val.strip()):
        emulator = "rld"
        try:
            state_val = decode_rld_blob(state_val)
            if cur_prog_raw:
                cur_prog_raw = decode_rld_blob(cur_prog_raw)
            if max_prog_raw:
                max_prog_raw = decode_rld_blob(max_prog_raw)
            if time_val:
                time_val = decode_rld_blob(time_val)
        except ValueError:
            pass
    elif is_unambiguous_rld_blob(time_val):
        emulator = "rld"
        try:
            time_val = decode_rld_blob(time_val)
            if is_unambiguous_rld_blob(cur_prog_raw):
                cur_prog_raw = decode_rld_blob(cur_prog_raw)
            if is_unambiguous_rld_blob(max_prog_raw):
                max_prog_raw = decode_rld_blob(max_prog_raw)
        except ValueError:
            pass
    elif isinstance(lower.get("unlocktime"), str) and len(lower["unlocktime"].strip()) == 7 and lower["unlocktime"].strip().isdigit():
        # CreamAPI truncated 7-digit timestamp quirk (cs.rin.ru p=2074273)
        emulator = "creamapi"
        time_val = int(lower["unlocktime"].strip()) * 1000

    has_explicit_state = any(k in lower for k in _EXPLICIT_STATE_KEYS)
    achieved = any(
        (
            is_truthy_flag(lower.get("achieved")),
            state_val == 1 or str(state_val).strip() == "1",
            is_truthy_flag(lower.get("haveachieved")),
            is_truthy_flag(lower.get("unlocked")),
            is_truthy_flag(lower.get("earned")),
        )
    )

    try:
        cur_progress = float(cur_prog_raw or 0)
    except (TypeError, ValueError):
        cur_progress = 0.0

    max_progress: Optional[float] = None
    if max_prog_raw is not None and str(max_prog_raw).strip() != "":
        try:
            mp = float(max_prog_raw)
            if mp > 0:
                max_progress = mp
        except (TypeError, ValueError):
            pass

    unlock_time = normalize_unix_timestamp(time_val, fallback=0)

    # Progress reached/exceeded goal without Achieved flag (CODEX Gears 5, RUNE DS2 #225)
    if not achieved and max_progress is not None and cur_progress >= max_progress:
        achieved = True
    # RLD! variant writing only Time without State key (Time > 0 => achieved)
    if not achieved and not has_explicit_state and unlock_time > 0:
        achieved = True

    return NormalizedAchievement(
        api_key=api_key,
        achieved=achieved,
        unlock_time=unlock_time if achieved else 0,
        cur_progress=cur_progress,
        max_progress=max_progress,
        emulator=emulator,
    )


def parse_ini_save(text: str) -> Dict[str, NormalizedAchievement]:
    """Auto-detect and decode INI-based emulator saves (CODEX, RUNE, CPY, RLD!, 3DM, ALI213, HOODLUM, TENOKE, CreamAPI, SKIDROW)."""
    sections = _parse_lenient_ini(text)
    lower_sec_map = {k.lower(): k for k in sections}

    # 1. TENOKE (`[ACHIEVEMENTS]` with `{unlocked=...}` values)
    if "achievements" in lower_sec_map:
        ach_sec = sections[lower_sec_map["achievements"]]
        if any("unlocked" in v.lower() and "{" in v for v in ach_sec.values()):
            return parse_tenoke_user_stats_ini(text)

    # 2. HOODLUM (`[Achievements]` + `[AchievementsUnlockTimes]`)
    if "achievements" in lower_sec_map and "achievementsunlocktimes" in lower_sec_map:
        ach_sec = sections[lower_sec_map["achievements"]]
        time_sec = sections[lower_sec_map["achievementsunlocktimes"]]
        out: Dict[str, NormalizedAchievement] = {}
        for k, v in ach_sec.items():
            achieved = str(v).strip() == "1"
            ts = normalize_unix_timestamp(time_sec.get(k), fallback=0) if achieved else 0
            out[k] = NormalizedAchievement(api_key=k, achieved=achieved, unlock_time=ts, emulator="hoodlum")
        return out

    # 3. 3DM (`[State]` with `0101` + `[Time]` with RLD blob)
    if "state" in lower_sec_map and "time" in lower_sec_map:
        state_sec = sections[lower_sec_map["state"]]
        time_sec = sections[lower_sec_map["time"]]
        out = {}
        for k, v in state_sec.items():
            if v.strip() != "0101":
                continue
            ts = 0
            raw_t = time_sec.get(k)
            if raw_t:
                try:
                    ts = normalize_unix_timestamp(decode_rld_blob(raw_t), fallback=0)
                except ValueError:
                    ts = 0
            out[k] = NormalizedAchievement(api_key=k, achieved=True, unlock_time=ts, emulator="3dm")
        return out

    # 4. SKIDROW (`[ACHIEVE_DATA]` flat key=1 entries)
    if "achieve_data" in lower_sec_map and len(sections) <= 2:
        data_sec = sections[lower_sec_map["achieve_data"]]
        out = {}
        for k, v in data_sec.items():
            achieved = is_truthy_flag(v)
            out[k] = NormalizedAchievement(api_key=k, achieved=achieved, unlock_time=0, emulator="skidrow")
        return out

    # 5. Standard per-achievement section INI (CODEX, RUNE, CPY, RLD!, ALI213, CreamAPI, Online-Fix)
    out = {}
    for sec_name, fields in sections.items():
        if not sec_name or sec_name.lower() in _NON_ACHIEVEMENT_SECTIONS:
            continue
        low_keys = {k.lower() for k in fields}
        if "haveachieved" in low_keys or "haveachievedtime" in low_keys or "havehaveachievedtime" in low_keys:
            emu = "ali213"
        elif "state" in low_keys and any(_RLD_BLOB_RE.match(str(v).strip()) for v in fields.values()):
            emu = "rld"
        else:
            emu = "codex_rune"
        out[sec_name] = _normalize_entry_dict(sec_name, fields, emulator=emu)
    return out


def parse_json_save(text: str) -> Dict[str, NormalizedAchievement]:
    """Parse Goldberg / GBE Fork / GSE Saves / EMPRESS `achievements.json` (UTF-8 BOM safe)."""
    cleaned = text.lstrip("\ufeff").strip()
    if not cleaned:
        return {}
    data = json.loads(cleaned)
    if not isinstance(data, dict):
        return {}
    out: Dict[str, NormalizedAchievement] = {}
    for key, val in data.items():
        if isinstance(val, Mapping):
            out[str(key)] = _normalize_entry_dict(str(key), val, emulator="goldberg_gse")
        else:
            achieved = is_truthy_flag(val)
            out[str(key)] = NormalizedAchievement(
                api_key=str(key),
                achieved=achieved,
                unlock_time=0,
                emulator="goldberg_gse",
            )
    return out


def parse_emulator_save_file(path: Path) -> Dict[str, NormalizedAchievement]:
    """Unified read-only entrypoint that decodes any supported PC emulator achievement file."""
    target = Path(path)
    if not target.is_file():
        return {}
    base = target.name.lower()
    if base == "stats.bin":
        records = parse_sse_stats_bin(target.read_bytes())
        return {r.api_key: r for r in records}
    text = target.read_text(encoding="utf-8-sig", errors="replace")
    if base == "achievement":
        return parse_razor1911_file(text)
    if target.suffix.lower() == ".json":
        return parse_json_save(text)
    return parse_ini_save(text)
