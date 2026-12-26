"""Redacted Diagnostics ZIP exporter for Ubisoft Achievements Hub.

Bundles:
- `diagnostics_summary.json`: app version, platform, frozen/portable mode, and `RuntimePaths` inventory.
- `logs/ubisoft_ach_hub.log`: persistent rotating app log (personal profile paths redacted).
- `operation_log.json`: `FileDeployer` operation history (personal profile paths redacted).
- `hub_config.redacted.json`: strictly redacted copy of `hub_config.json` (strips `steam_api_key`
  and personal paths).
"""

from __future__ import annotations

import ctypes
import json
import math
import os
import platform
import re
import stat
import sys
import tempfile
import time
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from core.atomic_io import replace_with_retry
from core.compat_check import ACH_CORE, LIGHT_PROXY, LUMAPLAY, SIDELOAD, methods_to_try
from core.detector import STRICT_DLL_SIGNATURE_EXES, detect_aw_next_uplay_fix
from core.file_deployer import compute_sha256
from core.gse_writer import default_gse_saves_root
from core.ini_manager import IniDocument, read_text_preserving_encoding
from core.pe_detector import inspect_game_folder, is_ach_core_binary, resolve_known_game_exe
from core.proxy_deployer import (
    canonical_game_dir_key,
    get_default_deployment_manifest_path,
    get_deployment_manifest_entry,
    is_universal_sideload_dll,
    resolve_quick_play_plan,
)
from core.runtime_paths import RuntimePaths
from core.ubisoft_cache import UBISOFT_CONFIG_VDAT_ENCRYPTED, inspect_ubisoft_configurations
from core.version import __version__

_WIN_USER_PATH_RE = re.compile(r"(?i)([A-Z]:\\{1,2}Users\\{1,2})([^\\/\r\n\"']+)")
_WIN_USER_FWD_RE = re.compile(r"(?i)([A-Z]:/Users/)([^\\/\r\n\"']+)")
_GENERIC_WIN_PROFILE_RE = re.compile(r"(?i)[a-z]:(?:\\+|/)users(?:\\+|/)[^\\/\r\n\"'<>|]+")
_POSIX_USER_PATH_RE = re.compile(r"(/(?:Users|home)/)([^/\r\n\"']+)")
_STEAM_KEY_QUERY_RE = re.compile(r"(?i)([?&]key=)([^&\s\"']+)")
_EMAIL_RE = re.compile(r"(?i)\b[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}\b")
_STEAMID64_RE = re.compile(r"\b7656119\d{10}\b")
_CODEX_FALLBACK_LINE_RE = re.compile(r"(?i)[^\r\n]*codex_fallback[^\r\n]*(?:\r?\n)?")
_R1_UPLAY_ID_RE = re.compile(r"\bUplayId=(\d+)\b")
_R2_PRODUCT_ID_RE = re.compile(r"\bProductId=(\d+)\b")
_GENERIC_HOST_TOKENS = frozenset(
    {
        "user",
        "admin",
        "administrator",
        "system",
        "default",
        "desktop",
        "laptop",
        "windows",
        "localhost",
        "pc",
        "server",
        "client",
        "public",
    }
)


def scrub_pii(text: str) -> str:
    """Strictly scrub Windows user profile paths, emails, SteamID64, COMPUTERNAME, usernames, and codex_fallback refs."""
    if not text:
        return ""
    out = text

    # 1. Strip any lines referencing codex_fallback first so local fallback paths never leak
    out = _CODEX_FALLBACK_LINE_RE.sub("", out)

    # 2. Scrub actual home directory in \, /, and JSON-escaped \\ forms
    home = os.path.expanduser("~")
    if home and len(home) > 3:
        variants = {
            home,
            home.replace("\\", "/"),
            home.replace("/", "\\"),
            home.replace("\\", "\\\\"),
            home.replace("/", "\\\\"),
        }
        for variant in sorted(variants, key=len, reverse=True):
            if variant:
                # Only the whole folder name: "C:\\Users\\Johnny Miller" is another account, which step 3 takes out.
                out = re.compile(re.escape(variant) + r"(?=[\\/\"'<>|\r\n]|$)", re.IGNORECASE).sub("%USERPROFILE%", out)

    # 3. Generic Windows profile paths (single/double backslash and forward slash)
    out = _GENERIC_WIN_PROFILE_RE.sub("%USERPROFILE%", out)

    # 4. POSIX /Users/<name> or /home/<name>
    out = _POSIX_USER_PATH_RE.sub(r"\1<REDACTED>", out)

    # 5. Email addresses, SteamID64 identifiers, & Steam API query keys
    out = _EMAIL_RE.sub("<REDACTED>", out)
    out = _STEAMID64_RE.sub("<STEAMID64>", out)
    out = _STEAM_KEY_QUERY_RE.sub(r"\1<REDACTED>", out)

    # 6. Explicit COMPUTERNAME (run before USERNAME so e.g. JOHNNY-PC -> <COMPUTERNAME>)
    computername = (os.environ.get("COMPUTERNAME") or "").strip()
    if len(computername) >= 4 and computername.lower() not in _GENERIC_HOST_TOKENS:
        esc_comp = re.escape(computername)
        out = re.compile(rf"(?i)(?<![^\W\d_]){esc_comp}(?![^\W\d_])").sub("<COMPUTERNAME>", out)

    # 7. Explicit OS USERNAME in paths/identity fields (and standalone if >= 4 chars)
    username = (os.environ.get("USERNAME") or "").strip()
    if username and username.lower() not in _GENERIC_HOST_TOKENS:
        escaped = re.escape(username)
        out = re.compile(
            rf"(?i)(users(?:\\+|/)|(?:user(?:name)?|player(?:name)?|account(?:_?id)?)\s*[=:]\s*[\"']?){escaped}"
        ).sub(r"\1<REDACTED>", out)
        if len(username) >= 4:
            # `\b` would miss "johnny_games" and "johnny2".
            out = re.compile(rf"(?i)(?<![^\W\d_]){escaped}(?![^\W\d_])").sub("<REDACTED>", out)

    return out


def redact_sensitive_text(text: str) -> str:
    """Mask personal OS user-profile directory names and Steam Web API query keys in text."""
    out = _WIN_USER_PATH_RE.sub(r"\1<REDACTED>", text)
    out = _WIN_USER_FWD_RE.sub(r"\1<REDACTED>", out)
    out = _POSIX_USER_PATH_RE.sub(r"\1<REDACTED>", out)
    out = _STEAM_KEY_QUERY_RE.sub(r"\1<REDACTED>", out)
    return out


def _redact_obj(value: Any) -> Any:
    if isinstance(value, str):
        return redact_sensitive_text(value)
    if isinstance(value, list):
        return [_redact_obj(item) for item in value]
    if isinstance(value, dict):
        return {str(k): _redact_obj(v) for k, v in value.items()}
    return value


def redact_config_dict(raw: Dict[str, Any]) -> Dict[str, Any]:
    """Return a strictly redacted copy of `hub_config.json` safe for sharing in bug reports."""
    cleaned: Dict[str, Any] = {}
    for k, v in raw.items():
        key_low = str(k).strip().lower()
        if "api_key" in key_low or "secret" in key_low or "token" in key_low or "password" in key_low:
            cleaned[k] = "[REDACTED]" if str(v or "").strip() else ""
        elif key_low in ("ubisoft_cache_path", "game_dir", "gse_saves_root"):
            cleaned[k] = redact_sensitive_text(str(v or ""))
        elif key_low == "registered_games" and isinstance(v, list):
            redacted_games = []
            for entry in v:
                if isinstance(entry, dict):
                    gcopy = dict(entry)
                    if "game_dir" in gcopy:
                        gcopy["game_dir"] = redact_sensitive_text(str(gcopy.get("game_dir") or ""))
                    redacted_games.append(_redact_obj(gcopy))
            cleaned[k] = redacted_games
        else:
            cleaned[k] = _redact_obj(v)
    return cleaned


def export_diagnostics_zip(
    output_dir: Path,
    *,
    app_dir: Path,
    data_dir: Path,
    runtime_paths: Optional[RuntimePaths] = None,
    config_path: Optional[Path] = None,
    log_path: Optional[Path] = None,
    operation_log_path: Optional[Path] = None,
    output_file: Optional[Path] = None,
) -> Path:
    """Create a redacted `diagnostics-<timestamp>.zip` archive and return its path."""
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    if output_file is not None:
        zip_path = Path(output_file)
        zip_path.parent.mkdir(parents=True, exist_ok=True)
    else:
        ts = time.strftime("%Y%m%d_%H%M%S", time.localtime())
        zip_path = out_dir / f"diagnostics-{ts}.zip"
        counter = 1
        while zip_path.exists():
            zip_path = out_dir / f"diagnostics-{ts}_{counter}.zip"
            counter += 1

    rp = runtime_paths or RuntimePaths.from_root(app_dir)
    inventory_raw = rp.check_presence()
    runtime_status: Dict[str, Dict[str, Any]] = {}
    for key, info in inventory_raw.items():
        runtime_status[key] = {
            "exists": bool(info.get("exists")),
            "size": int(info.get("size") or 0),
            "arch": info.get("arch"),
            "category": info.get("category"),
            "optional": bool(info.get("optional")),
            "path": redact_sensitive_text(str(info.get("path", ""))),
        }

    summary = {
        "app_version": __version__,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "python_version": platform.python_version(),
        "os": f"{platform.system()} {platform.release()}",
        "frozen": bool(getattr(sys, "frozen", False)),
        "app_dir": redact_sensitive_text(str(Path(app_dir).resolve())),
        "data_dir": redact_sensitive_text(str(Path(data_dir).resolve())),
        "runtime_root": redact_sensitive_text(str(rp.root_dir)),
        "runtime_inventory": runtime_status,
    }

    eff_log = Path(log_path) if log_path is not None else (Path(data_dir) / "logs" / "ubisoft_ach_hub.log")
    eff_cfg = Path(config_path) if config_path is not None else (Path(data_dir) / "hub_config.json")
    eff_ops = (
        Path(operation_log_path)
        if operation_log_path is not None
        else (Path(data_dir) / "deploy_backups" / "operation_log.json")
    )

    fd, tmp_name = tempfile.mkstemp(dir=zip_path.parent, prefix=".diag_legacy_", suffix=".zip.tmp")
    os.close(fd)
    tmp_zip = Path(tmp_name)
    try:
        with zipfile.ZipFile(tmp_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
            zf.writestr(
                "diagnostics_summary.json",
                json.dumps(summary, indent=2, ensure_ascii=False) + "\n",
            )

            if eff_log.is_file():
                try:
                    log_text = eff_log.read_text(encoding="utf-8-sig", errors="replace")
                    zf.writestr("logs/ubisoft_ach_hub.log", redact_sensitive_text(log_text))
                except OSError:
                    pass

            if eff_ops.is_file():
                try:
                    ops_text = eff_ops.read_text(encoding="utf-8-sig", errors="replace")
                    zf.writestr("operation_log.json", redact_sensitive_text(ops_text))
                except OSError:
                    pass

            if eff_cfg.is_file():
                try:
                    raw_cfg = json.loads(eff_cfg.read_text(encoding="utf-8-sig"))
                    if isinstance(raw_cfg, dict):
                        redacted = redact_config_dict(raw_cfg)
                    else:
                        redacted = {"note": "hub_config.json did not contain a JSON object"}
                except (OSError, ValueError):
                    redacted = {"note": "hub_config.json could not be parsed"}
                zf.writestr(
                    "hub_config.redacted.json",
                    json.dumps(redacted, indent=2, ensure_ascii=False) + "\n",
                )
        replace_with_retry(tmp_zip, zip_path)
    finally:
        if tmp_zip.exists():
            try:
                tmp_zip.unlink()
            except OSError:
                pass

    return zip_path


def _read_tail_utf8(path: Path, max_bytes: int) -> str:
    """Read up to the last `max_bytes` of `path` safely, dropping any partial leading line."""
    size = path.stat().st_size
    if size <= max_bytes:
        return path.read_text(encoding="utf-8-sig", errors="replace")
    with path.open("rb") as fh:
        fh.seek(max(0, size - max_bytes))
        raw = fh.read(max_bytes)
    nl_idx = raw.find(b"\n")
    if nl_idx != -1 and nl_idx + 1 < len(raw):
        raw = raw[nl_idx + 1 :]
    kb_cap = max(1, max_bytes // 1024)
    return f"[TRUNCATED TO LAST {kb_cap} KB]\n" + raw.decode("utf-8", errors="replace")


def _extract_last_proxy_session(log_text: str) -> str:
    """Return text from the last `DLL loaded:` session marker onward (or full log if absent)."""
    if not log_text:
        return ""
    marker = "DLL loaded:"
    idx = log_text.rfind(marker)
    if idx == -1:
        return log_text
    line_start = log_text.rfind("\n", 0, idx)
    return log_text[line_start + 1 if line_start != -1 else 0 :]


def diagnose_early_exit(
    session_duration_sec: Optional[float],
    debug_log_text: str = "",
) -> Optional[str]:
    """Return a non-blocking hint if a game exited in < 3.0s before proxy/ach_core DllMain attach."""
    if session_duration_sec is None or isinstance(session_duration_sec, bool):
        return None
    try:
        duration = float(session_duration_sec)
    except (TypeError, ValueError):
        return None
    if math.isnan(duration) or math.isinf(duration) or duration < 0.0 or duration >= 3.0:
        return None

    last_session = _extract_last_proxy_session(debug_log_text or "")
    if "DLL loaded:" in last_session:
        return None

    return (
        f"EARLY_EXIT_BEFORE_ATTACH: game exited in {duration:.2f}s (< 3.0s) before proxy/ach_core "
        "DllMain attach (often caused by OS/CPU launch faults such as Intel 13th/14th-gen hybrid "
        "P/E-core scheduling issues, e.g. Far Cry 6, or missing game runtime dependencies)"
    )


# R2 emulators read upc_r2.ini first and only fall back to uplay_r2.ini (AW Next docs, 2026-12).
_R2_INI_PRECEDENCE = ("upc_r2.ini", "uplay_r2.ini")
_R2_LOADER_NAMES = (
    "upc_r2_loader64.dll",
    "upc_r2_loader.dll",
    "uplay_r2_loader64.dll",
    "uplay_r2_loader.dll",
    "uplay_r2_orig64.dll",
    "uplay_r2_orig32.dll",
)


def diagnose_r2_ini(exe_dir: Path | str) -> List[str]:
    """Return read-only AUTO_FLAGS for R2 emulator INI files that explain missing unlocks.

    Reports the cause only: the Hub never writes a `Ticket`, because a made-up session token
    breaks some games. Key values are never included, since a Ticket may be a real session token.
    """
    folder = Path(exe_dir)
    present: List[Path] = []
    for name in _R2_INI_PRECEDENCE:
        cand = folder / name
        try:
            if cand.is_file():
                present.append(cand)
        except OSError:
            continue
    if not present:
        return []

    flags: List[str] = []
    active = present[0]
    if len(present) > 1:
        flags.append(
            f"R2_INI_SHADOWED: both '{present[0].name}' and '{present[1].name}' exist; the R2 loader reads "
            f"'{active.name}' first, so save path and account settings in '{present[1].name}' may be ignored"
        )
    try:
        doc = IniDocument.from_file(active)
    except (OSError, ValueError):
        flags.append(f"R2_INI_UNREADABLE: '{active.name}' could not be read or parsed")
        return flags

    ticket = doc.get("Settings", "Ticket")
    if ticket is not None and not ticket.strip():
        flags.append(
            f"R2_TICKET_EMPTY: '{active.name}' has an empty [Settings] Ticket; some R2 games (e.g. Avatar: "
            "Frontiers of Pandora) then act as signed out and never call the achievement API. The Hub does not "
            "fill it in, because a placeholder breaks some games"
        )

    if (doc.get("Settings", "AchSavePath") or "").strip():
        loaders: List[str] = []
        supported = False
        for name in _R2_LOADER_NAMES:
            dll = folder / name
            try:
                if not dll.is_file():
                    continue
                blob = dll.read_bytes().lower()
            except OSError:
                continue
            loaders.append(name)
            if b"achsavepath" in blob or "achsavepath".encode("utf-16-le") in blob:
                supported = True
        if loaders and not supported:
            flags.append(
                f"R2_ACHSAVEPATH_UNSUPPORTED: '{active.name}' sets AchSavePath, but {', '.join(loaders)} does not "
                "mention that key (older or packed loader); unlocks may stay in "
                "'%APPDATA%\\Goldberg UplayEmu Saves' instead of GSE Saves"
            )
    return flags


@dataclass
class AchCoreDebugLogSummary:
    """Lightweight read-only summary parsed from `uplay_ach_debug.log`."""

    log_path: Optional[Path]
    exists: bool
    engine: str = "unknown"  # "ach_core" | "legacy_r1_proxy" | "legacy_r2_proxy" | "unknown"
    engine_version: str = "unknown"
    arch: Optional[str] = None
    carrier_dll: Optional[str] = None
    exe_name: Optional[str] = None
    steam_appid: Optional[str] = None
    product_id: Optional[str] = None
    write_gse: Optional[bool] = None
    write_goldberg: Optional[bool] = None
    hooked_modules: List[str] = field(default_factory=list)
    can_see_session_start: bool = False  # a start function of the loader is hooked
    saw_session_start: bool = False
    captured_unlock_count: int = 0
    unlocked_keys: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    healthy: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "log_path": str(self.log_path) if self.log_path is not None else None,
            "exists": self.exists,
            "engine": self.engine,
            "engine_version": self.engine_version,
            "arch": self.arch,
            "carrier_dll": self.carrier_dll,
            "exe_name": self.exe_name,
            "steam_appid": self.steam_appid,
            "product_id": self.product_id,
            "write_gse": self.write_gse,
            "write_goldberg": self.write_goldberg,
            "hooked_modules": list(self.hooked_modules),
            "can_see_session_start": self.can_see_session_start,
            "saw_session_start": self.saw_session_start,
            "captured_unlock_count": self.captured_unlock_count,
            "unlocked_keys": list(self.unlocked_keys),
            "warnings": list(self.warnings),
            "errors": list(self.errors),
            "healthy": self.healthy,
        }


_DBG_TAG_RE = re.compile(r"\[(?P<tag>R2-x64|R2-x86|x64|x86)\]\s+(?P<body>.+)$")
_DBG_VERSION_TOKEN_RE = re.compile(r"(?i)\bach_core(?:\s+v?|[/_-])(\d+\.\d+(?:\.\d+){0,2})\b")
_DBG_DLL_LOADED_RE = re.compile(
    r"DLL loaded:\s*Self=(?P<self>[^\s|]+)\s*\|\s*Base=0x[0-9a-fA-F]+\s*\|\s*"
    r"Orig=(?P<orig>[^\s(]+)\s*\((?P<orig_state>LAZY|LOADED|MISSING)\)\s*\|\s*"
    r"SteamAppId=(?P<appid>\(not set\)|[^\s|]+)\s*\|\s*WriteGSE=(?P<gse>[01])\s*\|\s*"
    r"WriteGoldberg=(?P<gb>[01])\s*\|\s*MapEntries=\d+\s*\|\s*IdOffset=-?\d+"
    r"(?:\s*\|\s*ProductId=(?P<pid>[^\s|]+))?(?:\s*\|\s*Exe=(?P<exe>[^\r\n|]+))?"
)
_DBG_LEGACY_INIT_RE = re.compile(
    r"Universal(?:\s+R2)?\s+Proxy initialized\.\s+Self=(?P<self>[^\s|]+)\s*\|\s*"
    r"Orig=(?P<orig>[^\s(]+)\s*\((?P<orig_state>LOADED|MISSING)\)\s*\|\s*"
    r"SteamAppId=(?P<appid>\(not set\)|[^\s|]+)\s*\|\s*WriteGSE=(?P<gse>[01])\s*\|\s*"
    r"WriteGoldberg=(?P<gb>[01])"
)
_DBG_HOOKED_EXPORT_RE = re.compile(r"\bHooked\s+(?P<mod>[^!\s|]+)!(?P<fn>[^\s|]+)")
_DBG_HOOK_SUMMARY_RE = re.compile(r"\bHookEngine summary for\s+(?P<mod>[^\s(]+)")
_DBG_STAGE3_PATCH_RE = re.compile(r"\bStage3 IAT/DelayLoad patched on\s+(?P<mod>[^\s:|]+)")
_DBG_MODULE_KV_RE = re.compile(r"\bModule=(?P<mod>[^\s|]+)")
_DBG_SESSION_START_RE = re.compile(r"\b(?:UPLAY_Init|UPLAY_Start|UPLAY_Startup|UPC_Init) called\b")
_SESSION_START_FUNCTIONS = frozenset({"UPLAY_Init", "UPLAY_Start", "UPLAY_Startup", "UPC_Init"})
_DBG_SAVED_LATER_RE = re.compile(r"^Saved in the background: (?P<key>\S+)")
_LOADER_MISSING_RE = re.compile(r"Original loader '([^']+)' reported MISSING")
_UBISOFT_MODULE_RE = re.compile(r"(?:uplay|upc)_r(?P<gen>[12])", re.IGNORECASE)
_DBG_UNLOCK_LINE_RE = re.compile(
    r"(?:UPLAY_ACH_EarnAchievement|UPLAY_ACH_Write|UPC_AchievementUnlock)\s*->\s*"
    r"RawID=(?P<raw>\d+)\s*\|\s*MappedID=(?P<mapped>-?\d+)\s*->\s*Key=(?P<key>[^\s|]+)"
)
_DBG_ACTION_MAP_MATCH_RE = re.compile(r"\bActionMap match:\s*(?P<act>[^\s]+)\s*->\s*(?P<key>[^\s(]+)")


def parse_uplay_ach_debug_log(
    log_source: Path | str,
    *,
    last_session_only: bool = True,
    max_bytes: int = 512 * 1024,
) -> AchCoreDebugLogSummary:
    """Read-only parser for `uplay_ach_debug.log` summarizing engine, hooks, unlocks, and warnings/errors."""
    cand_path = Path(log_source) if isinstance(log_source, Path) else None
    if cand_path is None and isinstance(log_source, str) and "\n" not in log_source and len(log_source) < 1024:
        probe = Path(log_source)
        if probe.suffix.lower() == ".log" or probe.exists():
            cand_path = probe

    if cand_path is not None:
        summary = AchCoreDebugLogSummary(log_path=cand_path, exists=cand_path.is_file())
        if not summary.exists:
            return summary
        try:
            raw_text = _read_tail_utf8(cand_path, max_bytes)
        except OSError as exc:
            summary.errors.append(f"Failed to read debug log: {exc}")
            return summary
    else:
        raw_text = str(log_source or "")
        summary = AchCoreDebugLogSummary(log_path=None, exists=bool(raw_text.strip()))
        if not summary.exists:
            return summary

    session_text = _extract_last_proxy_session(raw_text) if last_session_only else raw_text
    hooked_seen: List[str] = []
    saved_later: Dict[str, int] = {}

    def _add_module(mod_name: str) -> None:
        clean = mod_name.strip()
        if not clean or clean.lower() in ("(none)", "unknown", "module"):
            return
        if all(existing.lower() != clean.lower() for existing in hooked_seen):
            hooked_seen.append(clean)

    for raw_ln in session_text.splitlines():
        line = raw_ln.strip()
        if not line or line.startswith("[TRUNCATED TO LAST "):
            continue

        body = line
        m_tag = _DBG_TAG_RE.search(line)
        if m_tag:
            tag = m_tag.group("tag")
            summary.arch = "x64" if "x64" in tag else "x86"
            if tag.startswith("R2-") and summary.engine == "unknown":
                summary.engine = "legacy_r2_proxy"
            body = m_tag.group("body").strip()

        m_ver = _DBG_VERSION_TOKEN_RE.search(body)
        if m_ver:
            summary.engine = "ach_core"
            summary.engine_version = m_ver.group(1)

        m_loaded = _DBG_DLL_LOADED_RE.search(body)
        if m_loaded:
            summary.carrier_dll = m_loaded.group("self").strip()
            orig_val = m_loaded.group("orig").strip()
            if orig_val == "ach_core_dynamic":
                summary.engine = "ach_core"
                if summary.engine_version == "unknown":
                    summary.engine_version = "2.0"
            elif summary.engine == "unknown":
                summary.engine = "legacy_r1_proxy"
                summary.engine_version = "1.x"
            appid = m_loaded.group("appid").strip()
            summary.steam_appid = None if appid == "(not set)" else appid
            summary.write_gse = m_loaded.group("gse") == "1"
            summary.write_goldberg = m_loaded.group("gb") == "1"
            pid = (m_loaded.group("pid") or "").strip()
            if pid and pid != "(auto)":
                summary.product_id = pid
            exe_val = (m_loaded.group("exe") or "").strip()
            if exe_val:
                summary.exe_name = exe_val
            if m_loaded.group("orig_state") == "MISSING":
                summary.errors.append(f"Original loader '{orig_val}' reported MISSING during load.")
            continue

        m_legacy = _DBG_LEGACY_INIT_RE.search(body)
        if m_legacy:
            summary.carrier_dll = m_legacy.group("self").strip()
            if summary.engine == "unknown":
                summary.engine = "legacy_r1_proxy"
            if summary.engine_version == "unknown":
                summary.engine_version = "1.x"
            appid = m_legacy.group("appid").strip()
            summary.steam_appid = None if appid == "(not set)" else appid
            summary.write_gse = m_legacy.group("gse") == "1"
            summary.write_goldberg = m_legacy.group("gb") == "1"
            if m_legacy.group("orig_state") == "MISSING":
                summary.errors.append(
                    f"Original loader '{m_legacy.group('orig').strip()}' reported MISSING."
                )
            continue

        for m_exp in _DBG_HOOKED_EXPORT_RE.finditer(body):
            _add_module(m_exp.group("mod"))
            summary.can_see_session_start |= m_exp.group("fn") in _SESSION_START_FUNCTIONS
        summary.saw_session_start |= _DBG_SESSION_START_RE.search(body) is not None
        m_sum = _DBG_HOOK_SUMMARY_RE.search(body)
        if m_sum:
            _add_module(m_sum.group("mod"))
        m_st3 = _DBG_STAGE3_PATCH_RE.search(body)
        if m_st3:
            _add_module(m_st3.group("mod"))

        m_mod_kv = _DBG_MODULE_KV_RE.search(body)
        if m_mod_kv:
            _add_module(m_mod_kv.group("mod"))

        m_r1_id = _R1_UPLAY_ID_RE.search(body)
        if m_r1_id:
            summary.product_id = m_r1_id.group(1)
        m_r2_id = _R2_PRODUCT_ID_RE.search(body)
        if m_r2_id:
            summary.product_id = m_r2_id.group(1)

        m_unl = _DBG_UNLOCK_LINE_RE.search(body)
        if m_unl:
            summary.captured_unlock_count += 1
            key = m_unl.group("key").strip()
            if key and key not in summary.unlocked_keys:
                summary.unlocked_keys.append(key)
            continue

        m_act_unl = _DBG_ACTION_MAP_MATCH_RE.search(body)
        if m_act_unl:
            summary.captured_unlock_count += 1
            key = m_act_unl.group("key").strip()
            if key and key not in summary.unlocked_keys:
                summary.unlocked_keys.append(key)
            continue

        m_later = _DBG_SAVED_LATER_RE.match(body)
        if m_later:
            saved_later[m_later.group("key")] = saved_later.get(m_later.group("key"), 0) + 1
            continue

        upper_body = body.upper()
        if upper_body.startswith("ERROR:") or " [FAILED] " in upper_body or "[FAILED]" in upper_body:
            summary.errors.append(body)
        elif (
            upper_body.startswith("WARNING:")
            or upper_body.startswith("NOTICE:")
            or "HAS NO EXPORT DIRECTORY" in upper_body
        ):
            summary.warnings.append(body)

    for key, saves in saved_later.items():
        # The line does not say which folder was saved. So the problem is settled only if every folder that failed was
        # saved later, and none of them holds a file that cannot be saved to at all.
        about_key = re.compile(rf"(?<!\w){re.escape(key)}(?!\w)")
        reported = [e for e in summary.errors if about_key.search(e)]
        lasting = any("is damaged" in e or "nested too deeply" in e for e in reported)
        if not lasting and saves >= sum("[failed]" in e for e in reported):
            summary.errors = [e for e in summary.errors if e not in reported]
            summary.warnings = [w for w in summary.warnings if not about_key.search(w)]

    summary.hooked_modules = hooked_seen
    summary.healthy = bool(summary.exists and summary.carrier_dll and not summary.errors)
    return summary


def smart_app_control_state() -> str:
    """Mode of Windows 11's Smart App Control: "on", "evaluation", "off", or "not available". Read-only.

    It blocks every DLL without a signature, and Windows allows no exception for a single program.
    """
    try:
        import winreg

        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\CI\Policy") as key:
            value = winreg.QueryValueEx(key, "VerifiedAndReputablePolicyState")[0]
    except (ImportError, OSError):
        return "not available"
    return {0: "off", 1: "on", 2: "evaluation"}.get(value, f"unknown ({value})")


def explain_missing_unlocks(summary: AchCoreDebugLogSummary, exe_dir: Path | str) -> List[str]:
    """What the player can do if the last session brought no achievement, most likely reason first. Read-only."""
    if not summary.exists:
        blocked = [
            "Smart App Control of Windows 11 is on. It blocks DLLs without a signature, and ours have none. Windows Security "
            "> Protection history shows whether that happened. There is no exception for a single program, and turning it off "
            "lowers the protection of the whole PC, so that is your decision.",
        ] if smart_app_control_state() == "on" else []
        return blocked + [
            "The game has not loaded the DLL yet. Start the game's own EXE once, then check again.",
            "Still no log? Then this game does not load a DLL with this name, or the antivirus removed it. "
            "Try another Capture Engine in the settings.",
        ]
    lost = next((m for e in summary.errors if (m := _LOADER_MISSING_RE.search(e))), None)
    if lost:
        return [
            f"The proxy could not load the game's own loader '{lost.group(1)}': the file is gone, often because the antivirus "
            "removed it. Click Setup & Play Now, which restores it from the Hub's backup, and add an exclusion for the game folder.",
        ]
    if summary.captured_unlock_count and summary.errors:
        reason = next((e for e in summary.errors if e.upper().startswith("ERROR:")), summary.errors[0])
        return [
            f"The game sent an achievement, but it could not be saved. The log says: {reason}",
            "If achievements.json is damaged, select the game and click Repair File in the Bridge & Diagnostics tab.",
        ]
    if summary.captured_unlock_count and summary.carrier_dll and (summary.write_gse is False or not summary.steam_appid):
        return [
            "The game sent an achievement, but the DLL does not save it by itself: its INI file says WriteGSE=0 or has no "
            "SteamAppId. Keep the Hub open while you play, or correct the INI file.",
        ]
    if summary.captured_unlock_count:
        return [
            "Saved, but no popup? Use borderless windowed mode, and check that Achievement Watcher is running. "
            "It shows an achievement only once, also if you unlock it again.",
        ]

    generations = {m.group("gen") for name in summary.hooked_modules if (m := _UBISOFT_MODULE_RE.match(name))}
    if summary.engine == "ach_core" and not generations:
        return [
            "The game did not load a Ubisoft loader in this session. That is normal for a launcher: check again after "
            "the game itself was running.",
        ]
    if summary.can_see_session_start and not summary.saw_session_start:
        return ["The game closed before it started its Ubisoft session. Play until you are in the game, then check again."]

    hints = [
        "The game sent no unlock in this session, and the DLL can only catch what the game sends.",
        "Most games send an achievement once and not again for a save that already has it. Try one that is still open "
        "in this save, or start a new game.",
    ]
    if ("2" in generations or summary.engine == "legacy_r2_proxy") and any(
        flag.startswith("R2_TICKET_EMPTY") for flag in diagnose_r2_ini(exe_dir)
    ):
        hints.append(
            "The INI file of the R2 loader has an empty Ticket. Some games (for example Avatar: Frontiers of Pandora) "
            "then act as signed out and send nothing. Players solved it with 'Ticket = fake' under [Settings]. "
            "Other games break with it, so keep a copy of the INI file and put it back if the game acts up."
        )
    return hints


# One quiet session proves nothing: most players simply did not unlock anything new in it.
QUIET_SESSIONS_BEFORE_SWITCHING = 3

_METHOD_NAMES = {ACH_CORE: "ach_core", LIGHT_PROXY: "the Light Proxy", SIDELOAD: "the side-load"}
_METHOD_STEPS = {
    ACH_CORE: "Click Rollback Last Setup, then Setup & Play Now (Auto). It installs ach_core.",
    LIGHT_PROXY: "Click Rollback Last Setup, then Install Light Proxy in the Quick Play tab.",
    SIDELOAD: "Click Rollback Last Setup, then Install Light Proxy in the Quick Play tab. For this loader it "
    "installs the side-load.",
    LUMAPLAY: "Try LumaPlay. If your package does not contain it, put your own copy into the runtime folder "
    "(runtime\\README.md), then click Rollback Last Setup and Install LumaPlay. Players report that it does not "
    "work on Windows 11 24H2.",
}


def _method_of(session: AchCoreDebugLogSummary, text: str) -> str:
    if session.engine == "ach_core":
        return ACH_CORE
    return SIDELOAD if "Mode=SIDELOAD_IAT" in text else LIGHT_PROXY


def suggest_next_step(log_path: Path | str, methods: Sequence[str]) -> str:
    """What to try next if the current method keeps bringing nothing, or "" if there is no reason to change it.

    Judged by what the DLLs recorded in all sessions of the log. `methods` (`methods_to_try`) only says which other ones fit
    the game. Read-only, and only advice: a game that sends nothing looks the same as a player who unlocked nothing.
    """
    try:
        raw = _read_tail_utf8(Path(log_path), 512 * 1024)
    except OSError:
        return ""
    history: Dict[str, List[AchCoreDebugLogSummary]] = {}
    current = ""
    for text in re.split(r"(?m)^(?=.*DLL loaded:)", raw):
        if "DLL loaded:" not in text:
            continue
        session = parse_uplay_ach_debug_log(text + "\n", last_session_only=False)
        current = _method_of(session, text)
        if any(_LOADER_MISSING_RE.search(e) for e in session.errors):
            continue  # the proxy was broken, so this session says nothing about the game
        history.setdefault(current, []).append(session)

    def quiet(method: str) -> str:
        """Why this method can be given up, or ""."""
        sessions = history.get(method, [])
        if not sessions or any(s.captured_unlock_count for s in sessions):
            return ""
        if method != ACH_CORE:  # these stand in for the loader, so a launcher does not load them
            played = len(sessions)
        else:
            seen = [s for s in sessions if any(_UBISOFT_MODULE_RE.match(name) for name in s.hooked_modules)]
            if not seen and len(sessions) >= 2:
                return f"{_METHOD_NAMES[method]} never found a Ubisoft loader in this game ({len(sessions)} sessions)."
            played = sum(s.saw_session_start or not s.can_see_session_start for s in seen)
        if played < QUIET_SESSIONS_BEFORE_SWITCHING:
            return ""
        return f"The game sent nothing in {played} sessions with {_METHOD_NAMES[method]}. If you are sure that you unlocked a new achievement:"

    reason = quiet(current)
    if not reason:
        return ""
    for method in methods:
        if method != current and not quiet(method):
            return f"{reason} {_METHOD_STEPS[method]}"
    return f"{reason} Click Export Bug Report and attach the ZIP to an issue on GitHub. There is no other method for this game."


def _is_dir_writable(target_dir: Path) -> bool:
    """Check if `target_dir` (or its nearest existing ancestor) is writable without creating probe files."""
    probe = Path(target_dir)
    try:
        while not probe.exists() and probe.parent != probe:
            probe = probe.parent
        if not probe.is_dir():
            return False
        st_mode = probe.stat().st_mode
        if not (st_mode & stat.S_IWRITE):
            return False
        return os.access(probe, os.W_OK)
    except OSError:
        return False


def _is_admin_process() -> bool:
    if sys.platform != "win32":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _default_goldberg_saves_root() -> Path:
    appdata = os.environ.get("APPDATA")
    if appdata:
        return Path(appdata) / "Goldberg SteamEmu Saves"
    return Path.home() / "AppData" / "Roaming" / "Goldberg SteamEmu Saves"


def export_diagnostic_bundle(
    output_zip_path: Path | str,
    game_entry: Optional[Dict[str, Any]] = None,
    game_dir: Optional[Path | str] = None,
    build_mode: str = "public",
    app_log_path: Optional[Path | str] = None,
    manifest_path: Optional[Path | str] = None,
    max_log_bytes: int = 512 * 1024,
    *,
    gse_saves_root: Optional[Path | str] = None,
    goldberg_saves_root: Optional[Path | str] = None,
    last_session_duration_sec: Optional[float] = None,
    ubisoft_config_paths: Optional[Sequence[Path]] = None,
    luma_ready: bool = False,
    capture_engine: str = "auto",
    ach_core_carrier: str = "auto",
) -> Path:
    """Export a strict PII-scrubbed diagnostic bug-report ZIP bundle.

    Allowed archive members (and NOTHING else):
      1) summary.txt
      2) ubisoft_ach_hub.log (if present, tail-capped at max_log_bytes)
      3) uplay_ach_debug.log (if present in game_dir/exe_dir, tail-capped at max_log_bytes)
      4) ach_core.ini and uplay_ach_map.ini (if present in game_dir/exe_dir)
      5) rollback_manifest.json (if persistent manifest exists)
    """
    zip_path = Path(output_zip_path)
    zip_path.parent.mkdir(parents=True, exist_ok=True)

    eff_app_log = Path(app_log_path) if app_log_path is not None else None
    eff_manifest = Path(manifest_path) if manifest_path is not None else get_default_deployment_manifest_path()
    eff_gse_root = Path(gse_saves_root) if gse_saves_root is not None else default_gse_saves_root()
    eff_gb_root = Path(goldberg_saves_root) if goldberg_saves_root is not None else _default_goldberg_saves_root()

    gdir = Path(game_dir) if game_dir is not None and str(game_dir).strip() else None
    insp = None
    if gdir is not None and gdir.is_dir():
        known_exe = resolve_known_game_exe(gdir, str((game_entry or {}).get("exe") or ""))
        insp = inspect_game_folder(gdir, main_exe=known_exe)
    exe_dir = insp.main_exe.parent if (insp and insp.main_exe) else gdir

    def _game_file(name: str) -> Optional[Path]:
        return next((d / name for d in (exe_dir, gdir) if d is not None and (d / name).is_file()), None)

    debug_log_path = _game_file("uplay_ach_debug.log")
    ini_paths = [p for p in map(_game_file, ("ach_core.ini", "uplay_ach_map.ini")) if p is not None]

    # --- AUTO_FLAGS ---
    auto_flags: List[str] = []

    # 1. DB_MISMATCH: scan LAST session in uplay_ach_debug.log for UplayId=(\d+) (R1) AND ProductId=(\d+) (R2)
    debug_log_raw = ""
    if debug_log_path is not None:
        try:
            debug_log_raw = _read_tail_utf8(debug_log_path, max_log_bytes)
        except OSError:
            debug_log_raw = ""
    if debug_log_raw and game_entry is not None:
        last_session_log = _extract_last_proxy_session(debug_log_raw)
        db_ids = [str(x).strip() for x in (game_entry.get("uplay_ids") or []) if str(x).strip()]
        r1_ids = sorted(set(_R1_UPLAY_ID_RE.findall(last_session_log)))
        r2_ids = sorted(set(_R2_PRODUCT_ID_RE.findall(last_session_log)))
        runtime_ids = sorted(set(r1_ids + r2_ids))
        missing_ids = [rid for rid in runtime_ids if rid not in db_ids]
        if missing_ids:
            auto_flags.append(
                f"DB_MISMATCH: runtime ID(s) {missing_ids} observed in uplay_ach_debug.log "
                f"missing from games_db uplay_ids={db_ids}"
            )

    # 2. FOREIGN_VERSION_DLL
    if exe_dir is not None and exe_dir.is_dir():
        ver_dll = exe_dir / "version.dll"
        if (
            ver_dll.is_file()
            and not is_universal_sideload_dll(ver_dll)
            and not is_ach_core_binary(ver_dll)
        ):
            auto_flags.append(
                f"FOREIGN_VERSION_DLL: '{ver_dll.name}' exists in game folder and is NOT our Side-load/ach_core DLL"
            )

    # 3. AV_QUARANTINE_SUSPECT
    manifest_entry: Optional[Dict[str, Any]] = None
    if gdir is not None:
        manifest_entry, _ = get_deployment_manifest_entry(gdir, allow_last_fallback=False, manifest_path=eff_manifest)
        if manifest_entry and str(manifest_entry.get("mode") or "") in (
            "ach_core",
            "light_proxy",
            "sideload_version_iat",
        ):
            for dep_raw in manifest_entry.get("deployed_files") or []:
                dep_p = Path(str(dep_raw))
                if dep_p.suffix.lower() in (".dll", ".asi") and not dep_p.is_file():
                    auto_flags.append(
                        f"AV_QUARANTINE_SUSPECT: manifest records active deployment of '{dep_p.name}', "
                        "but DLL is missing on disk"
                    )

    # 4. SAVE_DIR_NOT_WRITABLE
    gse_writable = _is_dir_writable(eff_gse_root)
    gb_writable = _is_dir_writable(eff_gb_root)
    if not gse_writable:
        auto_flags.append(f"SAVE_DIR_NOT_WRITABLE: GSE Saves directory is not writable ({eff_gse_root})")
    if not gb_writable:
        auto_flags.append(f"SAVE_DIR_NOT_WRITABLE: Goldberg directory is not writable ({eff_gb_root})")

    # 5. EARLY_EXIT_BEFORE_ATTACH (non-blocking)
    early_exit_hint = diagnose_early_exit(last_session_duration_sec, debug_log_raw)
    if early_exit_hint:
        auto_flags.append(early_exit_hint)

    # 6. UBISOFT_CONFIG_VDAT_ENCRYPTED (non-blocking)
    try:
        cfg_status = inspect_ubisoft_configurations(
            candidate_paths=[Path(p) for p in ubisoft_config_paths]
            if ubisoft_config_paths is not None
            else None
        )
        if cfg_status.diagnostic_code == UBISOFT_CONFIG_VDAT_ENCRYPTED:
            cfg_name = cfg_status.path.name if cfg_status.path is not None else "configurations.vdat"
            auto_flags.append(
                f"UBISOFT_CONFIG_VDAT_ENCRYPTED: Ubisoft Connect '{cfg_name}' uses encrypted .vdat "
                "container; direct cache/achievements archive fallback active"
            )
    except Exception:
        pass

    # 7. R2 emulator INI problems and AW Next coexistence (non-blocking, read-only)
    if exe_dir is not None and exe_dir.is_dir():
        auto_flags.extend(diagnose_r2_ini(exe_dir))
        aw = detect_aw_next_uplay_fix(gdir if gdir is not None else exe_dir, exe_dir)
        if aw.detected:
            auto_flags.append(f"{'AW_NEXT_PROXY_ACTIVE' if aw.proxy_installed else 'AW_NEXT_FIX_ACTIVE'}: {aw.message}")

    # 8. Windows 11 blocks unsigned DLLs (non-blocking, read-only)
    smart_app_control = smart_app_control_state()
    if smart_app_control == "on":
        auto_flags.append("SMART_APP_CONTROL_ON: Windows blocks DLLs without a signature, so ach_core and the proxies may never load")

    lines: List[str] = [
        "=== AUTO_FLAGS ===",
    ]
    if auto_flags:
        lines.extend(f"- {fl}" for fl in auto_flags)
    else:
        lines.append("- NONE (all automated checks passed)")

    lines.extend(
        [
            "",
            "=== ENVIRONMENT ===",
            f"Hub Version: {__version__}",
            f"Build Mode: {build_mode}",
            f"Frozen EXE: {bool(getattr(sys, 'frozen', False))}",
            f"OS: {platform.system()} {platform.release()} ({platform.machine()}), version {platform.version()}",
            f"Smart App Control: {smart_app_control}",
            f"Admin Process: {_is_admin_process()}",
            f"GSE Saves Dir: {eff_gse_root} (writable={gse_writable})",
            f"Goldberg Saves Dir: {eff_gb_root} (writable={gb_writable})",
        ]
    )

    if game_entry is not None:
        lines.extend(
            [
                "",
                "=== SELECTED GAME ===",
                f"Name: {game_entry.get('name', '?')} ({game_entry.get('slug', '?')})",
                f"SteamAppId: {game_entry.get('steam_appid', '?')}",
                f"DB Uplay IDs: {game_entry.get('uplay_ids', [])}",
            ]
        )

    if gdir is not None:
        lines.extend(["", "=== GAME SNAPSHOT ===", f"Game Dir: {gdir}"])
        if insp is not None:
            strict_sig = bool(insp.main_exe and insp.main_exe.name.lower() in STRICT_DLL_SIGNATURE_EXES)
            qp = resolve_quick_play_plan(
                insp, strict_sig=strict_sig, luma_ready=luma_ready,
                capture_engine=capture_engine, ach_core_carrier=ach_core_carrier,
            )
            lines.extend(
                [
                    f"Main EXE: {insp.main_exe.name if insp.main_exe else 'None'}",
                    f"Arch: {insp.arch} | Profile: {insp.profile}",
                    f"Side-loaded Detours: {insp.side_loaded_detours}",
                    f"Quick Play Decision: {qp.action} ({qp.status_line})",
                ]
            )
            if insp.warnings:
                lines.append("PE Warnings: " + "; ".join(insp.warnings))
        lines.append(
            "Manifest State: "
            + (
                f"mode={manifest_entry.get('mode')} @ {manifest_entry.get('timestamp')}"
                if manifest_entry
                else "none"
            )
        )
        if debug_log_path is not None:
            hints = explain_missing_unlocks(parse_uplay_ach_debug_log(debug_log_path), debug_log_path.parent)
            lines.extend(["Last Session:", *(f"  - {hint}" for hint in hints)])
            step = suggest_next_step(debug_log_path, methods_to_try(insp) if insp is not None else [])
            lines.append(f"Next Step: {step or 'none, keep the current method'}")
        hash_dir = exe_dir or gdir
        if hash_dir.is_dir():
            lines.append("DLL SHA-256 Inventory:")
            dll_names: Sequence[str] = (
                "uplay_r1_loader64.dll",
                "uplay_r1_loader.dll",
                "uplay_r1_orig64.dll",
                "uplay_r1_orig32.dll",
                "upc_r1_loader64.dll",
                "upc_r1_loader.dll",
                "uplay_r2_loader64.dll",
                "uplay_r2_loader.dll",
                "upc_r2_loader64.dll",
                "upc_r2_loader.dll",
                "ubiorbitapi_r2_loader.dll",
                "version.dll",
                "dinput8.dll",
                "ach_core.asi",
                "scripts/ach_core.asi",
                "plugins/ach_core.asi",
            )
            for dn in dll_names:
                dp = hash_dir / dn
                if dp.is_file():
                    try:
                        lines.append(f"  {dn} ({dp.stat().st_size} B): {compute_sha256(dp)}")
                    except OSError:
                        lines.append(f"  {dn}: <unreadable>")

    summary_text = scrub_pii("\n".join(lines) + "\n")

    fd, tmp_name = tempfile.mkstemp(dir=zip_path.parent, prefix=".diag_bundle_", suffix=".zip.tmp")
    os.close(fd)
    tmp_zip = Path(tmp_name)
    try:
        with zipfile.ZipFile(tmp_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
            zf.writestr("summary.txt", summary_text)

            if eff_app_log is not None and eff_app_log.is_file():
                try:
                    app_text = _read_tail_utf8(eff_app_log, max_log_bytes)
                    zf.writestr("ubisoft_ach_hub.log", scrub_pii(app_text))
                except OSError:
                    pass

            if debug_log_raw:
                zf.writestr("uplay_ach_debug.log", scrub_pii(debug_log_raw))

            for ini_path in ini_paths:
                try:
                    zf.writestr(ini_path.name, scrub_pii(read_text_preserving_encoding(ini_path)[0]))
                except OSError:
                    pass

            if eff_manifest.is_file():
                try:
                    if gdir is not None:
                        try:
                            raw_man = json.loads(eff_manifest.read_text(encoding="utf-8-sig"))
                            if isinstance(raw_man, dict) and isinstance(raw_man.get("games"), dict):
                                sel_key = canonical_game_dir_key(gdir)
                                res_key = canonical_game_dir_key(gdir.resolve())
                                raw_games = raw_man["games"]
                                filtered_games: Dict[str, Any] = {}
                                if sel_key and sel_key in raw_games:
                                    filtered_games[sel_key] = raw_games[sel_key]
                                elif res_key and res_key in raw_games:
                                    filtered_games[res_key] = raw_games[res_key]
                                filtered_man = {
                                    "version": int(raw_man.get("version", 1)),
                                    "games": filtered_games,
                                }
                                man_text = json.dumps(filtered_man, indent=2, ensure_ascii=False) + "\n"
                            else:
                                man_text = json.dumps({"version": 1, "games": {}}, indent=2) + "\n"
                        except ValueError:
                            man_text = json.dumps(
                                {"version": 1, "games": {}, "note": "manifest JSON invalid"},
                                indent=2,
                            ) + "\n"
                    else:
                        man_text = eff_manifest.read_text(encoding="utf-8-sig", errors="replace")
                    zf.writestr("rollback_manifest.json", scrub_pii(man_text))
                except OSError:
                    pass
        replace_with_retry(tmp_zip, zip_path)
    finally:
        if tmp_zip.exists():
            try:
                tmp_zip.unlink()
            except OSError:
                pass

    return zip_path
