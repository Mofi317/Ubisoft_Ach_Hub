"""Universal lightweight Uplay R1 achievement proxy deployer (x86 & x64).

Works on Orbit + R1 hybrid titles (e.g., Assassin's Creed Revelations, 2011 era)
and any Uplay R1 title that does not enforce Authenticode signature checks on
`uplay_r1_loader*.dll`:
  - Preserves the game's existing working loader/crack as `uplay_r1_orig32.dll`
    (or `uplay_r1_orig64.dll`), so saves/login/Orbit keep working untouched.
  - Installs the statically-linked lightweight proxy as `uplay_r1_loader*.dll`.
  - Generates `uplay_ach_map.ini` pointing at GSE Saves (and optional Goldberg).
  - Supports full backup and 1-click rollback via `FileDeployer`.
"""

from __future__ import annotations

import json
import logging
import os
import re
import stat
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from core.atomic_io import (
    atomic_write_json as _core_atomic_write_json,
    atomic_write_text as _core_atomic_write_text,
    quarantine_corrupt_file,
    read_text_with_retry,
)
from core.detector import detect_aw_next_uplay_fix
from core.file_deployer import BackupEntry, DeploymentResult, FileDeployer, compute_sha256
from core.ini_manager import read_text_preserving_encoding
from core.mapper import map_achievement_id
from core.pe_detector import (
    ACH_CORE_CARRIER_DLLS,
    ACH_CORE_MARKER_EXPORT,
    PROFILE_NONE,
    PROFILE_ORBIT_ONLY,
    PROFILE_R1_2011_ORBIT,
    PROFILE_UPC_R2,
    UPC_R2_LOADER_NAMES,
    GameFolderInspection,
    analyze_ach_core_carrier_imports,
    anti_cheat_block_reason,
    can_sideload_version_iat_hook,
    inspect_ach_core_ownership,
    inspect_game_folder,
    is_ach_core_binary,
    is_ali213_emulator_dll,
    is_ali213_emulator_pe,
    match_ach_core_for_exe,
    missing_proxy_exports,
    parse_pe,
    refuses_replaced_loader,
)
from core.runtime_paths import DATA_ROOT, get_writable_data_dir, resolve_runtime_root

LogCallback = Callable[[str], None]

PROXY_MARKER_EXPORT = "UPLAY_PROXY_IsUniversalBridge"
SIDELOAD_MARKER_EXPORT = "UPLAY_SIDELOAD_IsUniversalBridge"
VALID_DEPLOY_MODES = ("auto", "ach_core", "legacy_r1_proxy")
VALID_CARRIER_CHOICES = ("auto", "version.dll", "dinput8.dll", "asi")
ASI_LOADER_DIRS = ("scripts", "plugins")
DEFAULT_PROXY_RUNTIME_DIR = resolve_runtime_root() / "runtime" / "proxy"
DEFAULT_CODEX_FALLBACK_DIR = resolve_runtime_root() / "runtime" / "codex_fallback"
DEFAULT_PROXY_BACKUP_DIR = DATA_ROOT / "deploy_backups" / "r1_proxy"
DEFAULT_ACH_CORE_BACKUP_DIR = DATA_ROOT / "deploy_backups" / "ach_core"
_LOGGER = logging.getLogger("ubisoft_ach_hub")


def get_default_deployment_manifest_path() -> Path:
    """Return the persistent writable path for deployment_manifest.json (source & frozen EXE safe)."""
    return get_writable_data_dir() / "deploy_backups" / "deployment_manifest.json"


def canonical_game_dir_key(game_dir: Path | str) -> str:
    """Return canonical normalized key so forward/backslash & casing variants match on Windows."""
    raw = str(game_dir).strip()
    if not raw:
        return ""
    return os.path.normcase(os.path.normpath(os.path.abspath(raw)))


def _utc_iso_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass
class ProxyLogReport:
    """Parsed summary of a game's `uplay_ach_debug.log` written by Light R1/R2 Proxy."""

    log_path: Path
    exists: bool
    healthy: bool = False
    generation: Optional[str] = None
    arch: Optional[str] = None
    self_dll: Optional[str] = None
    orig_dll: Optional[str] = None
    orig_loaded: Optional[bool] = None
    steam_appid: Optional[str] = None
    write_gse: Optional[bool] = None
    map_entries: Optional[int] = None
    id_offset: Optional[int] = None
    product_id: Optional[str] = None
    unlocked_keys: List[str] = field(default_factory=list)
    last_lines: List[str] = field(default_factory=list)
    issues: List[str] = field(default_factory=list)


_PROXY_INIT_RE = re.compile(
    r"\[(?P<tag>R2-x64|R2-x86|x64|x86)\]\s+Universal(?:\s+R2)?\s+Proxy initialized\.\s+"
    r"Self=(?P<self>[^\s|]+)\s*\|\s*Orig=(?P<orig>[^\s(]+)\s*\((?P<orig_state>LOADED|MISSING)\)\s*\|\s*"
    r"SteamAppId=(?P<appid>\(not set\)|[^\s|]+)\s*\|\s*WriteGSE=(?P<gse>[01])\s*\|\s*WriteGoldberg=[01]\s*\|\s*"
    r"MapEntries=(?P<entries>\d+)\s*\|\s*IdOffset=(?P<offset>-?\d+)"
)
_PROXY_EARLY_LOAD_RE = re.compile(
    r"\[(?P<tag>R2-x64|R2-x86|x64|x86)\]\s+DLL loaded:\s+"
    r"Self=(?P<self>[^\s|]+)\s*\|\s*Base=0x[0-9a-fA-F]+\s*\|\s*"
    r"Orig=(?P<orig>[^\s(]+)\s*\((?P<orig_state>LAZY|LOADED|MISSING)\)\s*\|\s*"
    r"SteamAppId=(?P<appid>\(not set\)|[^\s|]+)\s*\|\s*WriteGSE=(?P<gse>[01])\s*\|\s*WriteGoldberg=[01]\s*\|\s*"
    r"MapEntries=(?P<entries>\d+)\s*\|\s*IdOffset=(?P<offset>-?\d+)"
)
_PROXY_UNLOCK_RE = re.compile(
    r"(?:UPLAY_ACH_EarnAchievement|UPLAY_ACH_Write|UPC_AchievementUnlock)\s*->\s*"
    r"RawID=(?P<raw>\d+)\s*\|\s*MappedID=(?P<mapped>-?\d+)\s*->\s*Key=(?P<key>\S+)"
)
_PROXY_UPC_INIT_RE = re.compile(r"UPC_Init called\s*->\s*Version=\d+\s*\|\s*ProductId=(?P<pid>-?\d+)")


def parse_proxy_log(log_path: Path | str) -> ProxyLogReport:
    """Parse `uplay_ach_debug.log` produced by our Universal R1/R2 Light Proxy."""
    target = Path(log_path)
    report = ProxyLogReport(log_path=target, exists=target.is_file())
    if not report.exists:
        report.issues.append(
            f"Proxy log not found yet ({target.name}). Launch the game once (or unlock an achievement for UPLAY_Startup builds)."
        )
        return report

    try:
        lines = [ln.strip() for ln in target.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
    except OSError as exc:
        report.issues.append(f"Failed to read proxy log: {exc}")
        return report

    report.last_lines = lines[-12:]
    seen_keys: List[str] = []
    for line in lines:
        m_init = _PROXY_INIT_RE.search(line)
        if m_init:
            tag = m_init.group("tag")
            report.generation = "R2" if tag.startswith("R2-") else "R1"
            report.arch = "x64" if "x64" in tag else "x86"
            report.self_dll = m_init.group("self")
            report.orig_dll = m_init.group("orig")
            report.orig_loaded = m_init.group("orig_state") == "LOADED"
            appid = m_init.group("appid")
            report.steam_appid = None if appid == "(not set)" else appid
            report.write_gse = m_init.group("gse") == "1"
            report.map_entries = int(m_init.group("entries"))
            report.id_offset = int(m_init.group("offset"))
            continue

        m_early = _PROXY_EARLY_LOAD_RE.search(line)
        if m_early:
            tag = m_early.group("tag")
            report.generation = "R2" if tag.startswith("R2-") else "R1"
            report.arch = "x64" if "x64" in tag else "x86"
            report.self_dll = m_early.group("self")
            report.orig_dll = m_early.group("orig")
            if m_early.group("orig_state") != "LAZY":
                report.orig_loaded = m_early.group("orig_state") == "LOADED"
            appid = m_early.group("appid")
            report.steam_appid = None if appid == "(not set)" else appid
            report.write_gse = m_early.group("gse") == "1"
            report.map_entries = int(m_early.group("entries"))
            report.id_offset = int(m_early.group("offset"))
            continue

        m_pid = _PROXY_UPC_INIT_RE.search(line)
        if m_pid:
            report.product_id = m_pid.group("pid")
            continue

        m_ach = _PROXY_UNLOCK_RE.search(line)
        if m_ach:
            entry = f"{m_ach.group('key')} (RawID={m_ach.group('raw')})"
            if entry not in seen_keys:
                seen_keys.append(entry)

    report.unlocked_keys = seen_keys
    if report.orig_loaded is False:
        report.issues.append(
            f"Original loader '{report.orig_dll}' was MISSING when proxy initialized (check antivirus/quarantine)."
        )
    if not report.steam_appid:
        report.issues.append("SteamAppId was not set in uplay_ach_map.ini.")
    if report.self_dll is None:
        report.issues.append("Proxy log exists but no initialization line was found.")

    report.healthy = bool(report.self_dll and report.orig_loaded is not False and not report.issues)
    return report


@dataclass
class ProxyDeploymentReport:
    """Outcome of deploying the lightweight universal R1 achievement proxy."""

    ok: bool
    game_dir: Path
    exe_dir: Optional[Path]
    game_exe: Optional[Path]
    inspection: GameFolderInspection
    arch: Optional[str] = None
    proxy_source: Optional[Path] = None
    target_loader_path: Optional[Path] = None
    orig_loader_path: Optional[Path] = None
    ini_path: Optional[Path] = None
    backup_root: Optional[Path] = None
    dry_run: bool = False
    deployments: List[DeploymentResult] = field(default_factory=list)
    backups: List[BackupEntry] = field(default_factory=list)
    created_files: List[Path] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    deployment_mode: str = "proxy"
    had_foreign_version: bool = False
    manifest_path: Optional[Path] = None
    engine: str = "legacy_r1_proxy"
    carrier: str = ""
    conflicts: List[str] = field(default_factory=list)
    deployed_artifacts: List[Dict[str, str]] = field(default_factory=list)


def is_universal_proxy_dll(dll_path: Path) -> bool:
    """Return True if dll_path is already our compiled Universal Uplay R1/R2 Proxy."""
    if not dll_path.is_file():
        return False
    pe = parse_pe(dll_path)
    return bool(pe.is_pe and PROXY_MARKER_EXPORT in set(pe.export_names))


def is_universal_sideload_dll(dll_path: Path) -> bool:
    """Return True if dll_path is our compiled Universal version.dll Side-load IAT Hook."""
    if not dll_path.is_file():
        return False
    pe = parse_pe(dll_path)
    return bool(pe.is_pe and SIDELOAD_MARKER_EXPORT in set(pe.export_names))


def is_ach_core_dll(
    dll_path: Path | str,
    *,
    bundled_proxy_dir: Optional[Path | str] = None,
) -> bool:
    """Return True if `dll_path` is owned by `ach_core` (`ACH_CORE_IsUniversalEngine` and/or SHA-256)."""
    _ = ACH_CORE_MARKER_EXPORT  # contract export marker constant re-exported via pe_detector
    return is_ach_core_binary(dll_path, bundled_proxy_dir=bundled_proxy_dir)


def generate_ach_core_ini(
    game: Dict[str, Any],
    *,
    product_id: Optional[str] = None,
    write_gse: bool = True,
    write_goldberg: bool = False,
    write_codex: bool = False,
    custom_json_dir: str = "",
    games_db_path: str = "",
    debug_log: bool = True,
    id_offset: int = 0,
    custom_map: Optional[Dict[int, str]] = None,
    action_map: Optional[Dict[str, str]] = None,
) -> str:
    """Generate `ach_core.ini` matching the `ach_core/ach_core_persistence.cpp` runtime contract.

    Defaults to `WriteGSE = 1`: the DLL saves each unlock at once, so the Achievement Watcher
    popup does not depend on the Hub. The Hub watcher fills in anything the DLL could not save;
    both take the same lock (`interprocess_dir_lock`). `WriteGoldberg` stays off by default.
    """
    steam_appid = str(game.get("steam_appid", "") or "").strip()
    resolved_pid = str(product_id or "").strip()
    if not resolved_pid:
        uplay_ids = game.get("uplay_ids")
        if isinstance(uplay_ids, (list, tuple)):
            for uid in uplay_ids:
                cand = str(uid or "").strip()
                if cand:
                    resolved_pid = cand
                    break
    if not resolved_pid:
        resolved_pid = str(game.get("product_id") or game.get("uplay_id") or "").strip()

    key_prefix = str(game.get("key_prefix", "") or "").strip()

    lines: List[str] = [
        "[Settings]",
        f"SteamAppId = {steam_appid}",
        f"ProductId = {resolved_pid}",
        f"KeyPrefix = {key_prefix}",
        f"WriteGSE = {1 if write_gse else 0}",
        f"WriteGoldberg = {1 if write_goldberg else 0}",
        f"WriteCodex = {1 if write_codex else 0}",
        f"CustomJsonDir = {custom_json_dir.strip()}",
        f"GamesDbPath = {games_db_path.strip()}",
        f"DebugLog = {1 if debug_log else 0}",
        f"IdOffset = {int(id_offset)}",
        "",
        "[Map]",
    ]

    merged_map: Dict[int, str] = {}
    raw_achs = game.get("achievements", {})
    if isinstance(raw_achs, dict):
        sortable = sorted(
            raw_achs.items(),
            key=lambda kv: (0, int(kv[0])) if str(kv[0]).isdigit() else (1, str(kv[0])),
        )
        for raw_key, _meta in sortable:
            digits = "".join(ch for ch in str(raw_key) if ch.isdigit())
            if not digits:
                continue
            api_key = map_achievement_id(digits, game, custom_map=custom_map)
            if api_key:
                merged_map[int(digits)] = api_key

    if custom_map:
        for num_id, api_val in custom_map.items():
            clean_val = str(api_val or "").strip()
            if clean_val:
                merged_map[int(num_id)] = clean_val

    for num_id in sorted(merged_map):
        lines.append(f"{num_id} = {merged_map[num_id]}")

    lines.extend(["", "[ActionMap]"])
    eff_actions: Dict[str, str] = {}
    raw_game_actions = game.get("action_map")
    if isinstance(raw_game_actions, dict):
        for act_k, act_v in raw_game_actions.items():
            ck = str(act_k or "").strip()
            cv = str(act_v or "").strip()
            if ck and cv:
                eff_actions[ck] = cv
    if action_map:
        for act_k, act_v in action_map.items():
            ck = str(act_k or "").strip()
            cv = str(act_v or "").strip()
            if ck and cv:
                eff_actions[ck] = cv
    for act_k in sorted(eff_actions):
        lines.append(f"{act_k} = {eff_actions[act_k]}")

    return "\n".join(lines) + "\n"


def _parse_ini_line(line: str) -> Optional[Tuple[str, str]]:
    text = line.strip()
    if not text or text[0] in ";#[" or "=" not in text:
        return None
    key, _, value = text.partition("=")
    return key.strip(), value.strip()


def _ini_section(line: str) -> Optional[str]:
    """Section name of a header line, with the aliases the DLL accepts folded together."""
    text = line.strip()
    if not (text.startswith("[") and text.endswith("]")):
        return None
    name = text[1:-1].strip()
    return {"AchCore": "Settings", "Achievements": "Map"}.get(name, name)


def _ini_value(text: str, section: str, key: str) -> str:
    current, found = "Settings", ""
    for line in text.splitlines():
        header = _ini_section(line)
        if header is not None:
            current = header
            continue
        pair = _parse_ini_line(line)
        if pair and current == section and pair[0] == key:
            found = pair[1]
    return found


def merge_ach_core_ini(existing: str, generated: str, *, force: Set[str]) -> str:
    """Add what `generated` has and `existing` lacks; keep the user's lines, comments and values.

    Only the `[Settings]` keys in `force` are overwritten.
    """
    wanted: Dict[str, Dict[str, str]] = {}
    current = "Settings"
    for line in generated.splitlines():
        header = _ini_section(line)
        if header is not None:
            current = header
            wanted.setdefault(current, {})
            continue
        pair = _parse_ini_line(line)
        if pair:
            wanted.setdefault(current, {})[pair[0]] = pair[1]

    out: List[str] = []
    section_end: Dict[str, int] = {}
    seen: Set[Tuple[str, str]] = set()
    current = "Settings"
    for line in existing.splitlines():
        header = _ini_section(line)
        pair = _parse_ini_line(line)
        if header is not None:
            current = header
        elif pair:
            key = pair[0]
            if current == "Settings" and key in force and key in wanted.get(current, {}):
                line = f"{key} = {wanted[current][key]}"
            seen.add((current, key))
        out.append(line)
        if line.strip():
            section_end[current] = len(out)

    additions: List[Tuple[int, List[str]]] = []
    for section, values in wanted.items():
        missing = [f"{k} = {v}" for k, v in values.items() if (section, k) not in seen]
        if section in section_end:
            additions.append((section_end[section], missing))
        elif missing:
            additions.append((len(out), ["", f"[{section}]", *missing]))
    # Insert from the end; at equal positions the later section goes in first and so ends up last.
    for at, lines in sorted(reversed(additions), key=lambda item: item[0], reverse=True):
        out[at:at] = lines
    return "\n".join(out) + "\n"


def _ini_unchanged_since_install(ini_path: Path, game_dir: Path, manifest_path: Path) -> bool:
    """True only if the manifest proves that nobody edited the INI after the Hub wrote it."""
    entry, _ = get_deployment_manifest_entry(game_dir, manifest_path=manifest_path)
    for item in (entry or {}).get("deployed_artifacts") or []:
        if isinstance(item, dict) and _path_key(str(item.get("path") or "")) == _path_key(ini_path):
            return not item.get("user_edited") and str(item.get("sha256") or "").lower() == compute_sha256(ini_path).lower()
    return False


def _save_ini_history(ini_path: Path, backup_root: Path) -> Path:
    """Copy the INI aside. Not a FileDeployer backup: rollback must remove the Hub's INI, not restore it."""
    folder = backup_root / "ini_history"
    folder.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    target = folder / f"{stamp}_{ini_path.name}"
    target.write_bytes(ini_path.read_bytes())
    return target


def is_ach_core_outdated(carrier_path: Path, main_exe: Path, *, proxy_dir: Path) -> bool:
    """True if the installed ach_core differs from the build shipped with this Hub."""
    match = match_ach_core_for_exe(main_exe, proxy_dir=proxy_dir)
    if not match.ok or match.source_path is None or not match.source_path.is_file():
        return False
    try:
        return compute_sha256(carrier_path) != compute_sha256(match.source_path)
    except OSError:
        return False


def generate_proxy_map_ini(
    game: Dict[str, Any],
    *,
    write_gse: bool = True,
    write_goldberg: bool = False,
    write_codex: bool = False,
    custom_json_dir: str = "",
    id_offset: int = 0,
    debug_log: bool = True,
) -> str:
    """Generate uplay_ach_map.ini for the lightweight universal R1 proxy."""
    steam_appid = str(game.get("steam_appid", "") or "").strip()
    if not steam_appid:
        raise ValueError(
            f"Game '{game.get('name') or game.get('slug') or 'unknown'}' has no SteamAppId configured."
        )
    key_prefix = str(game.get("key_prefix", "") or "").strip()

    lines: List[str] = [
        "[Settings]",
        f"SteamAppId = {steam_appid}",
        f"KeyPrefix = {key_prefix}",
        f"IdOffset = {int(id_offset)}",
        f"WriteGSE = {1 if write_gse else 0}",
        f"WriteGoldberg = {1 if write_goldberg else 0}",
        f"WriteCodex = {1 if write_codex else 0}",
        f"CustomJsonDir = {custom_json_dir.strip()}",
        f"DebugLog = {1 if debug_log else 0}",
        "",
        "[Map]",
    ]

    raw_achs = game.get("achievements", {})
    if isinstance(raw_achs, dict):
        sortable = sorted(
            raw_achs.items(),
            key=lambda kv: (0, int(kv[0])) if str(kv[0]).isdigit() else (1, str(kv[0])),
        )
        for raw_key, _meta in sortable:
            digits = "".join(ch for ch in str(raw_key) if ch.isdigit())
            if not digits:
                continue
            api_key = map_achievement_id(digits, game)
            if api_key:
                lines.append(f"{int(digits)} = {api_key}")

    lines.extend(["", "[ActionMap]"])
    return "\n".join(lines) + "\n"


def _atomic_write_text(target: Path, content: str) -> None:
    _core_atomic_write_text(target, content, prefix=".proxy_ini_")


def _path_key(path: Path | str) -> str:
    try:
        return str(Path(path).resolve()).lower()
    except OSError:
        return str(path).lower()


def _find_latest_non_proxy_backup(deployer: FileDeployer, target_loader: Path) -> Optional[BackupEntry]:
    target_key = _path_key(target_loader)
    for entry in reversed(deployer.list_backups()):
        if _path_key(entry.original_path) != target_key:
            continue
        bak_path = Path(entry.backup_path)
        if not bak_path.is_file():
            bak_path = Path(deployer.backup_root) / "files" / bak_path.name  # the portable Hub folder was moved or renamed
        if (
            bak_path.is_file()
            and not is_universal_proxy_dll(bak_path)
            and not is_universal_sideload_dll(bak_path)
        ):
            return replace(entry, backup_path=str(bak_path))
    return None


def _last_proxy_record(game_dir: Path, manifest_path: Path) -> Optional[Dict[str, Any]]:
    """The newest Light Proxy setup of this game, also if another setup lies on top of it."""
    record: Any = get_deployment_manifest_entry(game_dir, manifest_path=manifest_path)[0]
    while isinstance(record, dict) and record.get("mode") != "light_proxy":
        record = record.get("previous")
    return record if isinstance(record, dict) else None


def _unreadable(paths: Iterable[Optional[Path]]) -> List[str]:
    """One error for each existing file that cannot be opened. Without its content nobody can tell whose file it is."""
    errors: List[str] = []
    for path in paths:
        if path is None or not path.is_file():
            continue
        try:
            with path.open("rb") as handle:
                handle.read(1)
        except OSError as exc:
            errors.append(f"'{path.name}' is in use or blocked ({exc}). Nothing was changed. Close the game, allow the file in the antivirus, and try again.")
    return errors


def _has_backup_for_path(deployer: FileDeployer, target_path: Path) -> bool:
    target_key = _path_key(target_path)
    return any(_path_key(entry.original_path) == target_key for entry in deployer.list_backups())


def _keep_map_ini_edits(
    ini_target: Path,
    ini_text: str,
    bkp_root: Path,
    game_dir: Path,
    manifest_path: Path,
    *,
    custom_json_dir: str,
    id_offset: int,
) -> Tuple[str, bool]:
    """Copy the current uplay_ach_map.ini aside; returns the text to write and whether it holds the user's edits."""
    _save_ini_history(ini_target, bkp_root)
    if _ini_unchanged_since_install(ini_target, game_dir, manifest_path):
        return ini_text, False  # nobody edited it, so a corrected mapping must replace the old one
    old, _enc = read_text_preserving_encoding(ini_target)
    old = old.replace("\r\n", "\n")
    if _ini_value(old, "Settings", "SteamAppId") != _ini_value(ini_text, "Settings", "SteamAppId"):
        return ini_text, False
    force = {"WriteGSE", "WriteGoldberg"}
    if custom_json_dir:
        force.add("CustomJsonDir")
    if id_offset:
        force.add("IdOffset")
    return merge_ach_core_ini(old, ini_text, force=force), True


def _map_ini_artifact(ini_target: Path, user_edited: bool) -> Dict[str, str]:
    """Manifest record that shows later whether somebody edited the INI."""
    return {
        "path": str(ini_target),
        "sha256": compute_sha256(ini_target),
        "role": "config",
        **({"user_edited": "1"} if user_edited else {}),
    }


def find_compatible_codex_fallback(
    arch: Optional[str],
    required_exports: Sequence[str] = (),
    fallback_root: Optional[Path | str] = None,
) -> Optional[Tuple[Path, Optional[Path]]]:
    """Locate a local Full_AIO CODEX R1 fallback DLL (+ optional codex.ini) matching arch & exports."""
    if arch not in ("x86", "x64"):
        return None
    root = Path(fallback_root) if fallback_root is not None else DEFAULT_CODEX_FALLBACK_DIR
    arch_dir = root / arch
    if not arch_dir.is_dir():
        return None

    candidates = (
        ("uplay_r1_loader64.dll", "codex64.dll", "uplay_r164.dll")
        if arch == "x64"
        else ("uplay_r1_loader.dll", "codex.dll", "uplay_r1.dll")
    )
    req_set = {fn for fn in required_exports if fn}
    ini_cand = arch_dir / "codex.ini"
    ini_path = ini_cand if ini_cand.is_file() else None

    for name in candidates:
        cand = arch_dir / name
        if not cand.is_file():
            continue
        pe = parse_pe(cand)
        if not pe.is_pe or not pe.is_dll or pe.arch != arch:
            continue
        if is_ali213_emulator_pe(pe)[0]:
            continue
        if req_set and not req_set.issubset(set(pe.export_names)):
            continue
        return cand, ini_path
    return None


def deploy_r1_proxy(
    game: Dict[str, Any],
    game_dir: Path | str,
    *,
    proxy_runtime_dir: Optional[Path | str] = None,
    codex_fallback_dir: Optional[Path | str] = None,
    allow_codex_fallback: bool = True,
    backup_root: Optional[Path | str] = None,
    manifest_path: Optional[Path | str] = None,
    main_exe: Optional[Path | str] = None,
    write_gse: bool = True,
    write_goldberg: bool = False,
    custom_json_dir: str = "",
    id_offset: int = 0,
    dry_run: bool = False,
    on_log: Optional[LogCallback] = None,
) -> ProxyDeploymentReport:
    """Deploy the lightweight universal R1 achievement proxy + uplay_ach_map.ini."""
    folder = Path(game_dir)
    proxy_dir = Path(proxy_runtime_dir) if proxy_runtime_dir is not None else DEFAULT_PROXY_RUNTIME_DIR
    bkp_root = (
        Path(backup_root)
        if backup_root is not None
        else (get_writable_data_dir() / "deploy_backups" / "r1_proxy")
    )
    eff_manifest_path = Path(manifest_path) if manifest_path is not None else get_default_deployment_manifest_path()

    inspection = inspect_game_folder(folder, main_exe=main_exe)
    report = ProxyDeploymentReport(
        ok=False,
        game_dir=folder,
        exe_dir=inspection.main_exe.parent if inspection.main_exe else None,
        game_exe=inspection.main_exe,
        inspection=inspection,
        arch=inspection.arch,
        backup_root=bkp_root,
        dry_run=dry_run,
        manifest_path=eff_manifest_path,
    )

    if inspection.main_exe is None or inspection.exe_report is None or not inspection.exe_report.is_valid_pe:
        report.errors.append("Cannot deploy R1 proxy: no valid game executable found.")
        return report

    blocked = anti_cheat_block_reason(folder, inspection.main_exe.parent)
    if blocked:
        report.errors.append(blocked)
        return report

    imported_fns = set(inspection.exe_report.imported_uplay_functions or [])
    has_visible_startup = bool(
        imported_fns & {"UPLAY_Init", "UPLAY_Startup", "UPLAY_Start", "UPLAY_StartCN", "UPC_Init"}
    )
    if has_visible_startup and not (
        imported_fns
        & {
            "UPLAY_ACH_EarnAchievement",
            "UPLAY_ACH_Write",
            "UPLAY_WIN_SetActionsCompleted",
            "UPC_AchievementUnlock",
        }
    ):
        report.warnings.append(
            f"WARNING: '{inspection.main_exe.name}' does not import any Uplay achievement API "
            "(UPLAY_ACH_EarnAchievement / UPLAY_ACH_Write / UPC_AchievementUnlock). "
            "This older EXE build may not fire achievements."
        )

    arch = inspection.exe_report.arch
    if arch not in ("x86", "x64"):
        report.errors.append(f"Unsupported game architecture for proxy: {arch}")
        return report

    exe_dir = inspection.main_exe.parent
    imported_lower = {n.lower() for n in (inspection.exe_report.imported_loaders or [])}
    is_r2 = (
        inspection.profile == PROFILE_UPC_R2
        or bool(imported_lower & UPC_R2_LOADER_NAMES)
        or (
            not imported_lower
            and any((exe_dir / name).is_file() for name in UPC_R2_LOADER_NAMES)
        )
    )

    if is_r2:
        if arch == "x64":
            proxy_src = proxy_dir / "uplay_r2_proxy64.dll"
            orig_name = "uplay_r2_orig64.dll"
            upc_candidate = "upc_r2_loader64.dll"
            uplay_candidate = "uplay_r2_loader64.dll"
        else:
            proxy_src = proxy_dir / "uplay_r2_proxy32.dll"
            orig_name = "uplay_r2_orig32.dll"
            upc_candidate = "upc_r2_loader.dll"
            uplay_candidate = "uplay_r2_loader.dll"
    else:
        if arch == "x64":
            proxy_src = proxy_dir / "uplay_r1_proxy64.dll"
            orig_name = "uplay_r1_orig64.dll"
            upc_candidate = "upc_r1_loader64.dll"
            uplay_candidate = "uplay_r1_loader64.dll"
        else:
            proxy_src = proxy_dir / "uplay_r1_proxy32.dll"
            orig_name = "uplay_r1_orig32.dll"
            upc_candidate = "upc_r1_loader.dll"
            uplay_candidate = "uplay_r1_loader.dll"

    # Auto-detect whether this game imports upc_*_loader*.dll or uplay_*_loader*.dll
    if upc_candidate in imported_lower:
        loader_name = upc_candidate
    elif uplay_candidate in imported_lower:
        loader_name = uplay_candidate
    elif (exe_dir / upc_candidate).is_file() and not (exe_dir / uplay_candidate).is_file():
        loader_name = upc_candidate
    else:
        loader_name = uplay_candidate
        if not (exe_dir / uplay_candidate).exists():  # neither is there: the proxy was removed, so its record has the name
            record = _last_proxy_record(folder, eff_manifest_path) or {}
            if any(isinstance(p, dict) and p.get("orig_name") == upc_candidate for p in record.get("renamed_originals") or []):
                loader_name = upc_candidate

    report.proxy_source = proxy_src
    target_loader = exe_dir / loader_name
    orig_loader = exe_dir / orig_name
    ini_target = exe_dir / "uplay_ach_map.ini"
    report.target_loader_path = target_loader
    report.orig_loader_path = orig_loader
    report.ini_path = ini_target

    # Guard & Side-load IAT Hook: ALI213 loaders refuse module renaming (uplay_r1_orig32/64.dll).
    already_proxy = is_universal_proxy_dll(target_loader)
    use_version_sideload = False
    sideload_src = proxy_dir / ("uplay_r1_sideload64.dll" if arch == "x64" else "uplay_r1_sideload32.dll")
    version_target = exe_dir / "version.dll"
    codex_fallback_pair: Optional[Tuple[Path, Optional[Path]]] = None
    if target_loader.is_file() and not already_proxy:
        is_ali, ali_hits = is_ali213_emulator_dll(target_loader)
        if is_ali:
            if not is_r2:
                sideload_ok, _sideload_info = can_sideload_version_iat_hook(inspection.main_exe)
                if sideload_ok and sideload_src.is_file():
                    use_version_sideload = True
            if not use_version_sideload and allow_codex_fallback and not is_r2:
                codex_fallback_pair = find_compatible_codex_fallback(
                    arch,
                    inspection.exe_report.imported_uplay_functions or (),
                    fallback_root=codex_fallback_dir,
                )
            if not use_version_sideload and codex_fallback_pair is None:
                details = "; ".join(ali_hits) if ali_hits else "ALI213 signature"
                msg = (
                    f"ALI213 loader detected ('{target_loader.name}': {details}). "
                    f"ALI213 refuses renaming to '{orig_name}' and terminates with a blank Error dialog "
                    "before the Light Proxy can load. Use LumaPlay mode (if your game's imports are "
                    "compatible) or replace the loader with a proxy-compatible one (e.g., CODEX) in Full_AIO."
                )
                report.errors.append(msg)
                if on_log:
                    on_log(f"[Proxy Guard] {msg}")
                return report
    elif already_proxy and orig_loader.is_file():
        is_ali, ali_hits = is_ali213_emulator_dll(orig_loader)
        if is_ali:
            details = "; ".join(ali_hits) if ali_hits else "ALI213 signature"
            msg = (
                f"Existing '{orig_name}' is an ALI213 loader ({details}), which cannot run under "
                "a renamed filename. Click 'Rollback Last Setup' to restore the original files, "
                "then run Setup again to deploy Side-load IAT Hook (version.dll) or LumaPlay."
            )
            report.errors.append(msg)
            if on_log:
                on_log(f"[Proxy Guard] {msg}")
            return report

    sibling = exe_dir / (uplay_candidate if loader_name == upc_candidate else upc_candidate)
    if (
        not use_version_sideload
        and not already_proxy
        and is_universal_proxy_dll(sibling)
        and orig_loader.is_file()
        and not (target_loader.is_file() and compute_sha256(orig_loader) == compute_sha256(target_loader))
    ):
        # Both proxies would forward to the same file, so the first one would get the wrong loader.
        report.errors.append(
            f"The Light Proxy is already installed for '{sibling.name}' in this folder and keeps the game's loader as "
            f"'{orig_name}'. Click Rollback Last Setup first, or use ach_core, which can watch both loaders."
        )
        if on_log:
            on_log(f"[Proxy Guard] {report.errors[-1]}")
        return report

    if use_version_sideload:
        report.deployment_mode = "sideload_version_iat"
        report.proxy_source = sideload_src
        report.target_loader_path = version_target
        report.orig_loader_path = target_loader
    elif not proxy_src.is_file():
        report.errors.append(f"Compiled proxy DLL not found: {proxy_src}")
        return report
    else:
        refusal = ""
        if refuses_replaced_loader(inspection.main_exe, orig_loader if already_proxy else target_loader):
            refusal = (
                f"'{inspection.main_exe.name}' checks the signature of its Ubisoft loader and does not start "
                "with another one ('Error 0 checking DLL signature!')."
            )
        else:
            missing = missing_proxy_exports(inspection.main_exe, loader_name, proxy_src)
            if missing:
                refusal = (
                    f"The game needs {len(missing)} function(s) of '{loader_name}' that the Light Proxy does not have "
                    f"({', '.join(missing[:3])}{', ...' if len(missing) > 3 else ''}), so it would not start."
                )
        if refusal:
            msg = f"{refusal} Use the ach_core engine instead: it leaves the loader as it is."
            report.errors.append(msg)
            if on_log:
                on_log(f"[Proxy Guard] {msg}")
            return report

    try:
        ini_text = generate_proxy_map_ini(
            game,
            write_gse=write_gse,
            write_goldberg=write_goldberg,
            custom_json_dir=custom_json_dir,
            id_offset=id_offset,
        )
    except ValueError as exc:
        report.errors.append(str(exc))
        return report

    deployer = FileDeployer(
        backup_root=bkp_root,
        enforce_restrictions=False,
        on_log=on_log,
    )

    def _deploy(src: Path, dst: Path, *, create_backup: bool = True) -> Optional[DeploymentResult]:
        existed = dst.exists()
        res = deployer.deploy_file(
            src,
            dst,
            mode="replace" if existed else "copy",
            create_backup=create_backup,
            verify_hash=True,
            dry_run=dry_run,
            confirmed=True,
        )
        report.deployments.append(res)
        if res.backup_entry is not None:
            report.backups.append(res.backup_entry)
        if not dry_run and not existed and res.status == "completed":
            report.created_files.append(dst)
        if res.status not in ("completed", "skipped", "dry_run"):
            report.errors.append(f"Failed to deploy '{dst.name}': {res.message}")
            return None
        return res

    def _hub_created(path: Path, *, without_record: bool = True) -> bool:
        """Whether the last proxy setup created `path`; `without_record` is the answer if there is no record of one."""
        last = _last_proxy_record(folder, eff_manifest_path)
        if last is None:
            return without_record
        return _path_key(path) in {_path_key(str(created)) for created in last.get("created_files") or []}

    def _restore_preserved(lost: BackupEntry) -> bool:
        """Put the loader that belongs behind the proxy back from the Hub's backup."""
        source = Path(lost.backup_path)
        if is_ali213_emulator_dll(source)[0]:  # it cannot run under another name; a CODEX loader stood here instead
            fallback = find_compatible_codex_fallback(
                arch, inspection.exe_report.imported_uplay_functions or (), fallback_root=codex_fallback_dir
            ) if allow_codex_fallback and not is_r2 else None
            if fallback is None:
                report.errors.append(
                    f"'{orig_name}' is missing, and the backup is an ALI213 loader, which cannot run behind the proxy. "
                    "Click Rollback Last Setup: it puts that loader back in its place. Then run the setup again."
                )
                return False
            source = fallback[0]
        if _deploy(source, orig_loader) is None:
            return False
        report.warnings.append(f"'{orig_name}' was missing; restored it.")
        return True

    if use_version_sideload:
        already_sideload = is_universal_sideload_dll(version_target)
        if already_sideload:
            sl_sha = compute_sha256(sideload_src)
            cur_sha = compute_sha256(version_target)
            if cur_sha == sl_sha:
                report.deployments.append(
                    DeploymentResult(
                        action="update",
                        status="skipped",
                        source_path=sideload_src,
                        dest_path=version_target,
                        source_sha256=sl_sha,
                        dest_sha256=cur_sha,
                        dry_run=dry_run,
                        message="Side-load version.dll already installed with matching SHA-256.",
                    )
                )
                report.warnings.append("Side-load version.dll already up to date (SHA-256 match); skipped overwrite.")
            else:
                if _deploy(sideload_src, version_target, create_backup=False) is None:
                    return report
            if not dry_run:
                prior_ver_bkp = _find_latest_non_proxy_backup(deployer, version_target)
                if prior_ver_bkp is not None and all(b.backup_id != prior_ver_bkp.backup_id for b in report.backups):
                    report.backups.append(prior_ver_bkp)
                elif not _has_backup_for_path(deployer, version_target):
                    if version_target not in report.created_files:
                        report.created_files.append(version_target)
        else:
            # Keep ALI213 uplay_r1_loader*.dll / .ubi / ALI213.ini 100% untouched; deploy version.dll
            had_foreign_version = version_target.is_file()
            report.had_foreign_version = had_foreign_version
            if had_foreign_version:
                foreign_warn = (
                    f"Detected pre-existing foreign '{version_target.name}' (e.g., ASI Loader or ReShade) "
                    f"in '{exe_dir}'. Your existing tool will be disabled while Side-load mode is active "
                    "because our version.dll forwards only to System32\\version.dll. Backing up original "
                    f"'{version_target.name}' before replacing it; 'Rollback Last Setup' will restore it cleanly."
                )
                report.warnings.append(foreign_warn)
                if on_log:
                    on_log(f"[R1 Side-load] WARNING: {foreign_warn}")
            if _deploy(sideload_src, version_target, create_backup=had_foreign_version) is None:
                return report

        if not dry_run:
            ini_user_edited = False
            ini_existed = ini_target.exists()
            ini_had_prior_backup = _has_backup_for_path(deployer, ini_target)
            same_ini = False
            if ini_existed:
                try:
                    same_ini = ini_target.read_text(encoding="utf-8", errors="replace") == ini_text
                except OSError:
                    same_ini = False
            if not same_ini:
                if ini_existed and already_sideload:
                    ini_text, ini_user_edited = _keep_map_ini_edits(
                        ini_target, ini_text, bkp_root, folder, eff_manifest_path,
                        custom_json_dir=custom_json_dir, id_offset=id_offset,
                    )
                elif ini_existed:
                    bkp = deployer.backup_file(
                        ini_target,
                        operation="r1_sideload_ini",
                        note=f"Pre-overwrite backup for {game.get('slug', 'game')}",
                    )
                    if bkp is not None:
                        report.backups.append(bkp)
                _atomic_write_text(ini_target, ini_text)
            if not ini_existed or (already_sideload and not ini_had_prior_backup):
                if ini_target not in report.created_files:
                    report.created_files.append(ini_target)

        if on_log:
            on_log(
                f"[R1 Side-load] Installed {sideload_src.name} -> version.dll "
                f"(IAT Hook on {inspection.main_exe.name}; kept {target_loader.name} untouched, "
                f"SteamAppId={game.get('steam_appid')}, WriteGSE={int(write_gse)}, WriteGoldberg={int(write_goldberg)})."
            )
        if not dry_run:
            record_deployment_in_manifest(
                game_dir=folder,
                exe_dir=exe_dir,
                game_id=str(game.get("steam_appid") or game.get("slug") or ""),
                mode="sideload_version_iat",
                deployed_files=[version_target, ini_target],
                renamed_originals=[],
                backups=report.backups,
                created_files=report.created_files,
                backup_root=bkp_root,
                had_foreign_version=report.had_foreign_version,
                manifest_path=eff_manifest_path,
                deployed_artifacts=[_map_ini_artifact(ini_target, ini_user_edited)],
            )
        report.ok = True
        return report

    # Preserve existing non-proxy loader as uplay_r1_orig32/64.dll (never overwrite orig with proxy!)
    used_codex_fallback = False
    if codex_fallback_pair is not None:
        codex_dll, codex_ini = codex_fallback_pair
        if not dry_run:
            ali_bkp = deployer.backup_file(
                target_loader,
                operation="pre_codex_fallback",
                note=f"Backup original ALI213 {target_loader.name} before CODEX fallback",
            )
            if ali_bkp is not None:
                report.backups.append(ali_bkp)
        if _deploy(codex_dll, orig_loader, create_backup=True) is None:
            return report
        if codex_ini is not None and not (exe_dir / "codex.ini").exists():
            if _deploy(codex_ini, exe_dir / "codex.ini", create_backup=False) is None:
                return report
        used_codex_fallback = True
        fb_msg = (
            f"ALI213 detected on '{target_loader.name}'; backed up original ALI213 and deployed "
            f"compatible CODEX fallback '{codex_dll.name}' -> '{orig_loader.name}' behind Light Proxy."
        )
        report.warnings.append(fb_msg)
        if on_log:
            on_log(f"[Proxy Fallback] {fb_msg}")
    elif target_loader.is_file() and not already_proxy:
        if not orig_loader.is_file():
            if _deploy(target_loader, orig_loader) is None:
                return report
        else:
            target_sha = compute_sha256(target_loader)
            orig_sha = compute_sha256(orig_loader)
            if target_sha != orig_sha:
                # C2: target_loader is a different non-proxy loader than existing orig_loader -> update with backup
                if _deploy(target_loader, orig_loader, create_backup=True) is None:
                    return report
                report.warnings.append(
                    f"Updated '{orig_name}' from modified non-proxy '{loader_name}' (previous copy backed up)."
                )
            elif not dry_run and _hub_created(orig_loader, without_record=False):
                report.created_files.append(orig_loader)  # still ours: the store only put the same loader back
    elif already_proxy and orig_loader.is_file():
        report.warnings.append(f"Existing proxy detected; keeping preserved {orig_name}.")
    elif already_proxy:
        lost = _find_latest_non_proxy_backup(deployer, target_loader)
        if lost is None:
            report.errors.append(f"'{orig_name}' (the game's original loader) is missing and no backup of it was found.")
            return report
        if not _restore_preserved(lost):
            return report
    elif not target_loader.exists() and not orig_loader.exists():
        lost = _find_latest_non_proxy_backup(deployer, target_loader)  # the antivirus may have removed both
        if lost is not None and not _restore_preserved(lost):
            return report

    # C1: Skip overwriting if proxy is already installed with identical SHA-256, and preserve original rollback record
    if already_proxy:
        proxy_sha = compute_sha256(proxy_src)
        target_sha = compute_sha256(target_loader)
        if target_sha == proxy_sha:
            report.deployments.append(
                DeploymentResult(
                    action="update",
                    status="skipped",
                    source_path=proxy_src,
                    dest_path=target_loader,
                    source_sha256=proxy_sha,
                    dest_sha256=target_sha,
                    dry_run=dry_run,
                    message="Proxy DLL already installed with matching SHA-256.",
                )
            )
            report.warnings.append("Proxy DLL already up to date (SHA-256 match); skipped overwrite.")
        else:
            # Upgrade older proxy binary without recording the old proxy DLL as an original-loader backup
            if _deploy(proxy_src, target_loader, create_backup=False) is None:
                return report

        if not dry_run:
            prior_bkp = _find_latest_non_proxy_backup(deployer, target_loader)
            if prior_bkp is not None and all(b.backup_id != prior_bkp.backup_id for b in report.backups):
                report.backups.append(prior_bkp)
            if orig_loader.is_file() and not _has_backup_for_path(deployer, orig_loader) and _hub_created(orig_loader):
                if orig_loader not in report.created_files:
                    report.created_files.append(orig_loader)
    else:
        # Install compiled proxy as uplay_r1_loader.dll / uplay_r1_loader64.dll
        proxy_was_lost = not target_loader.exists() and orig_loader.is_file() and not is_universal_proxy_dll(orig_loader)
        if _deploy(proxy_src, target_loader, create_backup=not used_codex_fallback) is None:
            return report
        if proxy_was_lost and not dry_run:
            # The loader name belongs to the preserved original, so rollback must restore it, not delete it.
            report.created_files.remove(target_loader)
            prior_bkp = _find_latest_non_proxy_backup(deployer, target_loader)
            if prior_bkp is not None:
                report.backups.append(prior_bkp)
            if not _has_backup_for_path(deployer, orig_loader) and _hub_created(orig_loader):
                report.created_files.append(orig_loader)
            already_proxy = True

    # Write uplay_ach_map.ini atomically (with backup only if overwriting a pre-proxy user file)
    if not dry_run:
        ini_user_edited = False
        ini_existed = ini_target.exists()
        ini_had_prior_backup = _has_backup_for_path(deployer, ini_target)
        same_ini = False
        if ini_existed:
            try:
                same_ini = ini_target.read_text(encoding="utf-8", errors="replace") == ini_text
            except OSError:
                same_ini = False

        if not same_ini:
            if ini_existed and already_proxy:
                ini_text, ini_user_edited = _keep_map_ini_edits(
                    ini_target, ini_text, bkp_root, folder, eff_manifest_path,
                    custom_json_dir=custom_json_dir, id_offset=id_offset,
                )
            elif ini_existed:
                bkp = deployer.backup_file(
                    ini_target,
                    operation="r1_proxy_ini",
                    note=f"Pre-overwrite backup for {game.get('slug', 'game')}",
                )
                if bkp is not None:
                    report.backups.append(bkp)
            _atomic_write_text(ini_target, ini_text)

        if not ini_existed or (already_proxy and not ini_had_prior_backup):
            if ini_target not in report.created_files:
                report.created_files.append(ini_target)

    if on_log:
        gen_tag = "R2 Proxy" if is_r2 else "R1 Proxy"
        on_log(
            f"[{gen_tag}] Installed {proxy_src.name} -> {target_loader.name} "
            f"(orig={orig_loader.name}, SteamAppId={game.get('steam_appid')}, "
            f"WriteGSE={int(write_gse)}, WriteGoldberg={int(write_goldberg)})."
        )

    if not dry_run:
        record_deployment_in_manifest(
            game_dir=folder,
            exe_dir=exe_dir,
            game_id=str(game.get("steam_appid") or game.get("slug") or ""),
            mode="light_proxy",
            deployed_files=[target_loader, ini_target],
            renamed_originals=[{"orig_name": target_loader.name, "renamed_name": orig_loader.name}],
            backups=report.backups,
            created_files=report.created_files,
            backup_root=bkp_root,
            had_foreign_version=False,
            manifest_path=eff_manifest_path,
            deployed_artifacts=[_map_ini_artifact(ini_target, ini_user_edited)],
        )
    report.ok = True
    return report


def _needs_preserved_loader(target: Path, preserved: Path) -> bool:
    """True if `target` is our proxy or gone, and `preserved` holds the game's own loader: it may be the last copy."""
    return (
        (not target.exists() or is_universal_proxy_dll(target))
        and preserved.is_file()
        and not is_universal_proxy_dll(preserved)
    )


def find_installed_proxy(exe_dir: Path, arch: Optional[str]) -> Tuple[Optional[Path], bool]:
    """`(proxy, complete)`: the Light Proxy in place of a Ubisoft loader, and whether the loader it forwards to is there."""
    suffix, bits = ("64", "64") if arch == "x64" else ("", "32")
    for generation in ("r1", "r2"):
        for prefix in ("uplay", "upc"):
            proxy = exe_dir / f"{prefix}_{generation}_loader{suffix}.dll"
            if is_universal_proxy_dll(proxy):
                return proxy, (exe_dir / f"uplay_{generation}_orig{bits}.dll").is_file()
    return None, False


def _is_foreign_replacement(target: Path) -> bool:
    """True if the Hub's DLL at `target` was replaced from outside (game update, other tool)."""
    return target.is_file() and not (
        is_universal_proxy_dll(target) or is_universal_sideload_dll(target) or is_ach_core_binary(target)
    )


def rollback_r1_proxy(
    report: ProxyDeploymentReport,
    *,
    on_log: Optional[LogCallback] = None,
) -> List[str]:
    """Restore backed-up original loader and remove proxy-created files."""
    errors: List[str] = _unreadable([report.target_loader_path, report.orig_loader_path])
    if errors:
        return errors
    bkp_root = report.backup_root or (get_writable_data_dir() / "deploy_backups" / "r1_proxy")
    deployer = FileDeployer(
        backup_root=bkp_root,
        enforce_restrictions=False,
        on_log=on_log,
    )

    target_key = _path_key(report.target_loader_path) if report.target_loader_path else ""
    is_proxy_setup = report.deployment_mode != "sideload_version_iat"
    restored: Set[str] = set()
    failed: Dict[str, Tuple[str, str]] = {}  # path -> (error, SHA-256 of the file that belongs there)
    orig_key = _path_key(report.orig_loader_path) if is_proxy_setup and report.orig_loader_path else ""
    for entry in reversed(report.backups):
        entry_key = _path_key(entry.original_path)
        if entry_key in failed or (entry_key == orig_key and target_key in failed):
            continue  # an older copy must not take the place of the preserved loader, which is needed now
        if target_key and _path_key(entry.original_path) == target_key:
            bak_p = Path(entry.backup_path)
            if is_universal_proxy_dll(bak_p) or is_universal_sideload_dll(bak_p):
                continue
            if _is_foreign_replacement(Path(entry.original_path)):
                restored.add(target_key)
                continue
        try:
            res = deployer.restore_backup(entry.backup_id, confirmed=True)
            restored.add(_path_key(entry.original_path))
            if res.status != "completed":
                failed[entry_key] = (f"Restore failed for {entry.original_path}: {res.message}", entry.sha256)
        except Exception as exc:
            failed[entry_key] = (f"Restore error for {entry.original_path} ({entry.backup_id}): {exc}", entry.sha256)

    # Defensive fallback: if target_loader is still a proxy DLL or gone, restore from latest non-proxy backup or preserved orig_loader
    if report.target_loader_path and (
        is_universal_proxy_dll(report.target_loader_path)
        or (is_proxy_setup and report.orig_loader_path and _needs_preserved_loader(report.target_loader_path, report.orig_loader_path))
    ):
        fallback_bkp = _find_latest_non_proxy_backup(deployer, report.target_loader_path) if target_key not in failed else None
        if fallback_bkp is not None:
            try:
                res = deployer.restore_backup(fallback_bkp.backup_id, confirmed=True)
                if res.status != "completed":
                    errors.append(f"Fallback restore failed for {report.target_loader_path}: {res.message}")
            except Exception as exc:
                failed[target_key] = (f"Fallback restore error for {report.target_loader_path}: {exc}", fallback_bkp.sha256)
        if report.orig_loader_path and _needs_preserved_loader(report.target_loader_path, report.orig_loader_path):
            res = deployer.deploy_file(
                report.orig_loader_path,
                report.target_loader_path,
                mode="replace" if report.target_loader_path.exists() else "copy",
                create_backup=False,
                verify_hash=True,
                confirmed=True,
            )
            if res.status != "completed":
                errors.append(f"Orig fallback restore failed for {report.target_loader_path}: {res.message}")
        restored.add(target_key)
        if target_key in failed and report.target_loader_path.is_file() and compute_sha256(report.target_loader_path) == failed[target_key][1]:
            del failed[target_key]  # the preserved loader is the same file, and it is back in its place
    errors.extend(message for message, _sha in failed.values())

    for created in reversed(report.created_files):
        if _path_key(created) in restored:
            continue
        if (
            is_proxy_setup
            and report.target_loader_path
            and report.orig_loader_path
            and _path_key(created) == _path_key(report.orig_loader_path)
            and _needs_preserved_loader(report.target_loader_path, created)
        ):
            errors.append(f"Kept '{created.name}': it is the only copy of the game's loader.")
            continue
        if created.exists():
            if not _can_safely_unlink_created_file(
                created,
                deployed_artifacts=report.deployed_artifacts,
            ):
                continue
            try:
                os.chmod(created, stat.S_IWRITE | stat.S_IREAD)
                created.unlink()
            except OSError as exc:
                errors.append(f"Failed to remove {created}: {exc}")

    if not errors:
        remove_deployment_manifest_entry(report.game_dir, manifest_path=report.manifest_path)

    return errors


def _normalize_carrier_choice(carrier: str) -> str:
    raw = str(carrier or "auto").strip().lower()
    if raw in ("", "auto"):
        return "auto"
    if raw in ("version.dll", "version"):
        return "version.dll"
    if raw in ("dinput8.dll", "dinput8"):
        return "dinput8.dll"
    if raw in ("asi", ".asi", "ach_core.asi"):
        return "asi"
    raise ValueError(
        f"Unsupported ach_core carrier '{carrier}'. Expected one of: {', '.join(VALID_CARRIER_CHOICES)}."
    )


def _normalize_deploy_mode(mode: str) -> str:
    raw = str(mode or "auto").strip().lower()
    if raw in ("", "auto"):
        return "auto"
    if raw == "ach_core":
        return "ach_core"
    if raw in ("legacy_r1_proxy", "legacy", "r1_proxy", "proxy"):
        return "legacy_r1_proxy"
    raise ValueError(
        f"Unsupported deployment mode '{mode}'. Expected one of: {', '.join(VALID_DEPLOY_MODES)}."
    )


def _is_protected_carrier_filename(path: Path) -> bool:
    name_low = path.name.lower()
    if name_low in ("version.dll", "dinput8.dll"):
        return True
    if path.suffix.lower() == ".asi":
        return True
    return False


def _can_safely_unlink_created_file(
    target: Path,
    *,
    deployed_artifacts: Optional[Sequence[Dict[str, str]]] = None,
    bundled_proxy_dir: Optional[Path | str] = None,
) -> bool:
    """Verify Hub ownership before deleting a carrier DLL/ASI on rollback."""
    if not _is_protected_carrier_filename(target):
        return True
    if is_ach_core_binary(target, bundled_proxy_dir=bundled_proxy_dir):
        return True
    if is_universal_sideload_dll(target) or is_universal_proxy_dll(target):
        return True
    if deployed_artifacts:
        target_key = _path_key(target)
        for item in deployed_artifacts:
            if not isinstance(item, dict):
                continue
            rec_path = str(item.get("path") or "").strip()
            rec_sha = str(item.get("sha256") or "").strip().lower()
            if rec_path and rec_sha and _path_key(rec_path) == target_key:
                try:
                    if compute_sha256(target).lower() == rec_sha:
                        return True
                except OSError:
                    return False
    return False


def find_installed_ach_core_carrier(
    exe_dir: Path,
    *,
    bundled_proxy_dir: Optional[Path | str] = None,
) -> Optional[Tuple[str, Path]]:
    """Return `(carrier_label, carrier_path)` if `ach_core` is currently deployed in `exe_dir`."""
    candidates: List[Tuple[str, Path]] = [
        ("version.dll", exe_dir / "version.dll"),
        ("dinput8.dll", exe_dir / "dinput8.dll"),
    ]
    for sub in ASI_LOADER_DIRS:
        candidates.append((f"{sub}/ach_core.asi", exe_dir / sub / "ach_core.asi"))
    candidates.append(("ach_core.asi", exe_dir / "ach_core.asi"))

    for label, cand in candidates:
        if cand.is_file() and is_ach_core_binary(cand, bundled_proxy_dir=bundled_proxy_dir):
            return label, cand
    return None


def select_ach_core_carrier(
    exe_dir: Path,
    carrier: str = "auto",
    *,
    bundled_proxy_dir: Optional[Path | str] = None,
    main_exe: Optional[Path | str] = None,
    on_log: Optional[LogCallback] = None,
) -> Tuple[Optional[str], Optional[Path], bool, List[str]]:
    """Select a conflict-safe carrier path for `ach_core` without overwriting third-party DLLs.

    With `carrier="auto"` and a `main_exe`, carriers that the EXE or its local engine DLLs
    actually import come first (Watch Dogs: `Disrupt_b64.dll` -> `dinput8.dll`), then ASI
    loader folders, then the remaining carriers, which may only load via LoadLibrary.
    Without `main_exe` the fixed `version.dll` -> `dinput8.dll` -> ASI order is kept.

    Returns `(carrier_label, carrier_path, already_ach_core, conflict_messages)`.
    """

    def _log(msg: str) -> None:
        _LOGGER.info(msg)
        if on_log:
            on_log(msg)

    norm = _normalize_carrier_choice(carrier)
    candidates: List[Tuple[str, Path]] = []
    imported_set: Optional[Set[str]] = None
    if norm == "auto":
        asi_candidates = [
            (f"{sub}/ach_core.asi", exe_dir / sub / "ach_core.asi")
            for sub in ASI_LOADER_DIRS
            if (exe_dir / sub).is_dir()
        ]
        analysis = (
            analyze_ach_core_carrier_imports(main_exe, exe_dir) if main_exe is not None else None
        )
        if analysis is not None and analysis.ok and analysis.imported_carriers:
            _log(f"[ach_core Carrier] {analysis.reason}")
            for name in analysis.imported_carriers:
                candidates.append((name, exe_dir / name))
            candidates.extend(asi_candidates)
            for name in ACH_CORE_CARRIER_DLLS:
                if name not in analysis.imported_carriers:
                    candidates.append((name, exe_dir / name))
        else:
            if analysis is not None:
                _log(f"[ach_core Carrier] {analysis.reason} Using default order.")
            candidates.append(("version.dll", exe_dir / "version.dll"))
            candidates.append(("dinput8.dll", exe_dir / "dinput8.dll"))
            candidates.extend(asi_candidates)
        if analysis is not None and analysis.ok:
            imported_set = set(analysis.imported_carriers)
    elif norm == "version.dll":
        candidates.append(("version.dll", exe_dir / "version.dll"))
    elif norm == "dinput8.dll":
        candidates.append(("dinput8.dll", exe_dir / "dinput8.dll"))
    elif norm == "asi":
        placed = False
        for sub in ASI_LOADER_DIRS:
            sub_dir = exe_dir / sub
            if sub_dir.is_dir():
                candidates.append((f"{sub}/ach_core.asi", sub_dir / "ach_core.asi"))
                placed = True
                break
        if not placed:
            candidates.append(("ach_core.asi", exe_dir / "ach_core.asi"))

    def _picked(label: str, path: Path, already: bool) -> Tuple[str, Path, bool, List[str]]:
        note = "existing ach_core carrier" if already else "free slot"
        if imported_set and label in ACH_CORE_CARRIER_DLLS and label not in imported_set:
            _log(
                f"[ach_core Carrier] WARNING: '{label}' is not imported by the game; "
                "it will only load if the game calls LoadLibrary on it."
            )
        _log(f"[ach_core Carrier] Selected '{label}' ({note}).")
        return label, path, already, conflicts

    conflicts: List[str] = []
    for label, cand_path in candidates:
        if not cand_path.exists():
            return _picked(label, cand_path, False)
        ownership = inspect_ach_core_ownership(cand_path, bundled_proxy_dir=bundled_proxy_dir)
        if ownership.is_ach_core:
            return _picked(label, cand_path, True)
        conflicts.append(
            f"Third-party '{label}' already exists at '{cand_path}' ({ownership.reason}); preserved untouched."
        )

    return None, None, False, conflicts


def deploy_ach_core(
    game: Dict[str, Any],
    game_dir: Path | str,
    *,
    carrier: str = "auto",
    proxy_runtime_dir: Optional[Path | str] = None,
    backup_root: Optional[Path | str] = None,
    manifest_path: Optional[Path | str] = None,
    main_exe: Optional[Path | str] = None,
    product_id: Optional[str] = None,
    standalone: bool = False,
    write_gse: Optional[bool] = None,
    write_goldberg: Optional[bool] = None,
    write_codex: bool = False,
    custom_json_dir: str = "",
    games_db_path: str = "",
    id_offset: int = 0,
    debug_log: bool = True,
    custom_map: Optional[Dict[int, str]] = None,
    action_map: Optional[Dict[str, str]] = None,
    dry_run: bool = False,
    on_log: Optional[LogCallback] = None,
) -> ProxyDeploymentReport:
    """Deploy `ach_core32.dll` / `ach_core64.dll` via a conflict-safe carrier + `ach_core.ini`.

    - Never overwrites third-party `version.dll` / `dinput8.dll` / `.asi` binaries.
    - Updates existing `ach_core`-owned carrier binaries idempotently.
    - Keeps the user's edits in an existing `ach_core.ini` and copies it to `ini_history` before changing it.
      `write_gse` / `write_goldberg` left at None keep the user's value, except that `WriteGSE` is
      switched on when an older DLL is replaced (older installs had it off by default).
    - Defaults to `WriteGSE=1` (the DLL saves unlocks itself, the Hub is the backup) and
      `WriteGoldberg=0`.
    - Records every deployed artifact (`carrier` + `ach_core.ini` + SHA-256 + `engine="ach_core"`)
      in `deploy_backups/deployment_manifest.json` for clean rollback.
    """
    folder = Path(game_dir)
    proxy_dir = Path(proxy_runtime_dir) if proxy_runtime_dir is not None else DEFAULT_PROXY_RUNTIME_DIR
    bkp_root = (
        Path(backup_root)
        if backup_root is not None
        else (get_writable_data_dir() / "deploy_backups" / "ach_core")
    )
    eff_manifest_path = (
        Path(manifest_path) if manifest_path is not None else get_default_deployment_manifest_path()
    )

    inspection = inspect_game_folder(folder, main_exe=main_exe)
    report = ProxyDeploymentReport(
        ok=False,
        game_dir=folder,
        exe_dir=inspection.main_exe.parent if inspection.main_exe else None,
        game_exe=inspection.main_exe,
        inspection=inspection,
        arch=inspection.arch,
        backup_root=bkp_root,
        dry_run=dry_run,
        deployment_mode="ach_core",
        manifest_path=eff_manifest_path,
        engine="ach_core",
    )

    if inspection.main_exe is None or inspection.exe_report is None or not inspection.exe_report.is_valid_pe:
        report.errors.append("Cannot deploy ach_core: no valid game executable found.")
        return report

    blocked = anti_cheat_block_reason(folder, inspection.main_exe.parent)
    if blocked:
        report.errors.append(blocked)
        return report

    match = match_ach_core_for_exe(inspection.main_exe, proxy_dir=proxy_dir)
    if not match.ok or match.source_path is None or match.arch not in ("x86", "x64"):
        report.errors.append(match.reason or "Unsupported game executable architecture for ach_core.")
        return report

    report.arch = match.arch
    ach_src = match.source_path
    report.proxy_source = ach_src
    if not ach_src.is_file():
        report.errors.append(f"Compiled ach_core binary not found: {ach_src}")
        return report

    exe_dir = inspection.main_exe.parent
    report.exe_dir = exe_dir
    installed = find_installed_ach_core_carrier(exe_dir, bundled_proxy_dir=proxy_dir)
    if installed is not None and _normalize_carrier_choice(carrier) == "auto":
        carrier = "asi" if installed[0].endswith(".asi") else installed[0]
    try:
        carrier_label, carrier_path, already_ach_core, conflicts = select_ach_core_carrier(
            exe_dir,
            carrier=carrier,
            bundled_proxy_dir=proxy_dir,
            main_exe=inspection.main_exe,
            on_log=on_log,
        )
    except ValueError as exc:
        report.errors.append(str(exc))
        return report

    report.conflicts.extend(conflicts)
    for c_msg in conflicts:
        report.warnings.append(c_msg)
        if on_log:
            on_log(f"[ach_core Carrier Guard] {c_msg}")

    if any("version.dll" in c.lower() for c in conflicts):
        report.had_foreign_version = True

    if carrier_path is None or carrier_label is None:
        conflict_detail = "; ".join(conflicts) if conflicts else "no eligible carrier slot available"
        err_msg = (
            f"Cannot deploy ach_core into '{exe_dir}': all candidate carriers conflicted with "
            f"existing third-party files ({conflict_detail}). Third-party files were left untouched."
        )
        report.errors.append(err_msg)
        if on_log:
            on_log(f"[ach_core Deploy] BLOCKED: {err_msg}")
        return report

    eff_write_gse = True if write_gse is None else bool(write_gse)
    eff_write_goldberg = False if write_goldberg is None else bool(write_goldberg)

    ini_target = exe_dir / "ach_core.ini"
    ini_text = generate_ach_core_ini(
        game,
        product_id=product_id,
        write_gse=eff_write_gse,
        write_goldberg=eff_write_goldberg,
        write_codex=write_codex,
        custom_json_dir=custom_json_dir,
        games_db_path=games_db_path,
        debug_log=debug_log,
        id_offset=id_offset,
        custom_map=custom_map,
        action_map=action_map,
    )

    report.carrier = carrier_label
    report.target_loader_path = carrier_path
    report.ini_path = ini_target

    deployer = FileDeployer(
        backup_root=bkp_root,
        enforce_restrictions=False,
        on_log=on_log,
    )

    src_sha = compute_sha256(ach_src)
    updating_dll = False
    if already_ach_core:
        # Double-verify ownership right before touching an existing file
        if not is_ach_core_binary(carrier_path, bundled_proxy_dir=proxy_dir):
            report.errors.append(
                f"Refusing to overwrite non-ach_core carrier '{carrier_path}'."
            )
            return report
        cur_sha = compute_sha256(carrier_path)
        updating_dll = cur_sha != src_sha
        if not updating_dll:
            report.deployments.append(
                DeploymentResult(
                    action="update",
                    status="skipped",
                    source_path=ach_src,
                    dest_path=carrier_path,
                    source_sha256=src_sha,
                    dest_sha256=cur_sha,
                    dry_run=dry_run,
                    message=f"ach_core carrier '{carrier_label}' already installed with matching SHA-256.",
                )
            )
            report.warnings.append(
                f"ach_core carrier '{carrier_label}' already up to date (SHA-256 match); skipped overwrite."
            )
        else:
            res = deployer.deploy_file(
                ach_src,
                carrier_path,
                mode="replace",
                create_backup=False,
                verify_hash=True,
                dry_run=dry_run,
                confirmed=True,
            )
            report.deployments.append(res)
            if res.status not in ("completed", "skipped", "dry_run"):
                report.errors.append(f"Failed to update ach_core carrier '{carrier_label}': {res.message}")
                return report
        if not dry_run and not _has_backup_for_path(deployer, carrier_path):
            if carrier_path not in report.created_files:
                report.created_files.append(carrier_path)
    else:
        if carrier_path.exists():
            report.errors.append(
                f"Refusing to overwrite existing third-party file '{carrier_path}'."
            )
            return report
        res = deployer.deploy_file(
            ach_src,
            carrier_path,
            mode="copy",
            create_backup=False,
            verify_hash=True,
            dry_run=dry_run,
            confirmed=True,
        )
        report.deployments.append(res)
        if res.status not in ("completed", "skipped", "dry_run"):
            report.errors.append(f"Failed to deploy ach_core carrier '{carrier_label}': {res.message}")
            return report
        if not dry_run and res.status == "completed":
            report.created_files.append(carrier_path)

    if not dry_run and installed is not None and _path_key(installed[1]) != _path_key(carrier_path):
        try:
            os.chmod(installed[1], stat.S_IWRITE | stat.S_IREAD)
            installed[1].unlink()
        except OSError as exc:
            # Two copies in one game would both load, so take the new one out again.
            try:
                carrier_path.unlink()
            except OSError as undo_exc:
                report.errors.append(f"Could not remove '{carrier_path}' again: {undo_exc}")
            report.created_files = [p for p in report.created_files if _path_key(p) != _path_key(carrier_path)]
            report.errors.append(
                f"Could not move ach_core from '{installed[0]}' to '{carrier_label}': {exc}. Close the game and try again."
            )
            return report
        already_ach_core = True
        report.warnings.append(f"Moved ach_core from '{installed[0]}' to '{carrier_label}'.")

    if not dry_run:
        ini_user_edited = False
        prev_entry, _ = get_deployment_manifest_entry(folder, manifest_path=eff_manifest_path)
        if (prev_entry or {}).get("mode") == "ach_core":
            already_ach_core = True  # only the carrier is gone or moves; the INI is the Hub's
        ini_existed = ini_target.exists()
        ini_had_prior_backup = _has_backup_for_path(deployer, ini_target)
        same_ini = False
        if ini_existed:
            try:
                raw_ini = ini_target.read_bytes()
            except OSError as exc:
                report.errors.append(f"Could not read the existing '{ini_target}'; it was left unchanged: {exc}")
                return report
            try:
                old_ini = raw_ini.decode("utf-8-sig")
            except UnicodeDecodeError:
                old_ini = raw_ini.decode("cp1252", errors="replace")
            old_ini = old_ini.replace("\r\n", "\n")
            if already_ach_core and not _ini_unchanged_since_install(ini_target, folder, eff_manifest_path):
                old_appid = _ini_value(old_ini, "Settings", "SteamAppId")
                new_appid = str(game.get("steam_appid") or "").strip()
                if old_appid and old_appid != new_appid:
                    report.warnings.append(
                        f"ach_core.ini was for another game (SteamAppId {old_appid}); it was written again."
                    )
                else:
                    force = {
                        name
                        for name, given in (
                            ("WriteGSE", write_gse is not None or updating_dll),
                            ("WriteGoldberg", write_goldberg is not None),
                            ("WriteCodex", write_codex),
                            ("ProductId", bool(product_id)),
                            ("CustomJsonDir", bool(custom_json_dir)),
                            ("GamesDbPath", bool(games_db_path)),
                            ("IdOffset", id_offset != 0),
                        )
                        if given
                    }
                    ini_text = merge_ach_core_ini(old_ini, ini_text, force=force)
                    ini_user_edited = True
                    report.warnings.append("Kept your own settings in ach_core.ini.")
            same_ini = old_ini == ini_text

        if not same_ini:
            if ini_existed and already_ach_core:
                saved = _save_ini_history(ini_target, bkp_root)
                if on_log:
                    on_log(f"[ach_core] Previous ach_core.ini saved to {saved}")
            if ini_existed and not already_ach_core:
                bkp = deployer.backup_file(
                    ini_target,
                    operation="ach_core_ini",
                    note=f"Pre-overwrite ach_core.ini backup for {game.get('slug', 'game')}",
                )
                if bkp is not None:
                    report.backups.append(bkp)
            _atomic_write_text(ini_target, ini_text)

        if not ini_existed or (already_ach_core and not ini_had_prior_backup):
            if ini_target not in report.created_files:
                report.created_files.append(ini_target)
        else:
            prior_ini_bkp = next(
                (
                    entry
                    for entry in reversed(deployer.list_backups())
                    if _path_key(entry.original_path) == _path_key(ini_target)
                    and Path(entry.backup_path).is_file()
                ),
                None,
            )
            if prior_ini_bkp is not None and all(
                b.backup_id != prior_ini_bkp.backup_id for b in report.backups
            ):
                report.backups.append(prior_ini_bkp)

        carrier_sha = compute_sha256(carrier_path)
        ini_sha = compute_sha256(ini_target)
        report.deployed_artifacts = [
            {
                "path": str(carrier_path),
                "sha256": carrier_sha,
                "role": "carrier",
                "carrier": carrier_label,
                "engine": "ach_core",
            },
            {
                "path": str(ini_target),
                "sha256": ini_sha,
                "role": "config",
                "engine": "ach_core",
                **({"user_edited": "1"} if ini_user_edited else {}),
            },
        ]

        record_deployment_in_manifest(
            game_dir=folder,
            exe_dir=exe_dir,
            game_id=str(game.get("steam_appid") or game.get("slug") or ""),
            mode="ach_core",
            deployed_files=[carrier_path, ini_target],
            renamed_originals=[],
            backups=report.backups,
            created_files=report.created_files,
            backup_root=bkp_root,
            had_foreign_version=report.had_foreign_version,
            manifest_path=eff_manifest_path,
            engine="ach_core",
            carrier=carrier_label,
            deployed_artifacts=report.deployed_artifacts,
        )

    if on_log:
        on_log(
            f"[ach_core] Installed {ach_src.name} -> {carrier_label} "
            f"(SteamAppId={game.get('steam_appid', '')}, "
            f"WriteGSE={_ini_value(ini_text, 'Settings', 'WriteGSE')}, "
            f"WriteGoldberg={_ini_value(ini_text, 'Settings', 'WriteGoldberg')})."
        )

    report.ok = True
    return report


def deploy_capture_engine(
    game: Dict[str, Any],
    game_dir: Path | str,
    *,
    mode: str = "auto",
    carrier: str = "auto",
    proxy_runtime_dir: Optional[Path | str] = None,
    codex_fallback_dir: Optional[Path | str] = None,
    allow_codex_fallback: bool = True,
    backup_root: Optional[Path | str] = None,
    manifest_path: Optional[Path | str] = None,
    main_exe: Optional[Path | str] = None,
    product_id: Optional[str] = None,
    standalone: bool = False,
    write_gse: Optional[bool] = None,
    write_goldberg: Optional[bool] = None,
    custom_json_dir: str = "",
    games_db_path: str = "",
    id_offset: int = 0,
    dry_run: bool = False,
    on_log: Optional[LogCallback] = None,
) -> ProxyDeploymentReport:
    """Unified deployment dispatcher supporting `auto` (prefers `ach_core`), `ach_core`, and `legacy_r1_proxy`.

    Warns (does not block) when AW Next's own Uplay fix is already applied to the folder.
    """
    report = _deploy_capture_engine_impl(
        game,
        game_dir,
        mode=mode,
        carrier=carrier,
        proxy_runtime_dir=proxy_runtime_dir,
        codex_fallback_dir=codex_fallback_dir,
        allow_codex_fallback=allow_codex_fallback,
        backup_root=backup_root,
        manifest_path=manifest_path,
        main_exe=main_exe,
        product_id=product_id,
        standalone=standalone,
        write_gse=write_gse,
        write_goldberg=write_goldberg,
        custom_json_dir=custom_json_dir,
        games_db_path=games_db_path,
        id_offset=id_offset,
        dry_run=dry_run,
        on_log=on_log,
    )
    aw = detect_aw_next_uplay_fix(Path(game_dir), report.exe_dir)
    if aw.detected:
        report.warnings.append(aw.message)
        if on_log:
            on_log(f"[AW Next Guard] WARNING: {aw.message}")
    return report


def _deploy_capture_engine_impl(
    game: Dict[str, Any],
    game_dir: Path | str,
    *,
    mode: str,
    carrier: str,
    proxy_runtime_dir: Optional[Path | str],
    codex_fallback_dir: Optional[Path | str],
    allow_codex_fallback: bool,
    backup_root: Optional[Path | str],
    manifest_path: Optional[Path | str],
    main_exe: Optional[Path | str],
    product_id: Optional[str],
    standalone: bool,
    write_gse: Optional[bool],
    write_goldberg: Optional[bool],
    custom_json_dir: str,
    games_db_path: str,
    id_offset: int,
    dry_run: bool,
    on_log: Optional[LogCallback],
) -> ProxyDeploymentReport:
    norm_mode = _normalize_deploy_mode(mode)
    proxy_dir = Path(proxy_runtime_dir) if proxy_runtime_dir is not None else DEFAULT_PROXY_RUNTIME_DIR

    if norm_mode == "auto":
        insp = inspect_game_folder(Path(game_dir), main_exe=main_exe)
        ach_available = False
        if insp.main_exe is not None:
            m = match_ach_core_for_exe(insp.main_exe, proxy_dir=proxy_dir)
            ach_available = bool(m.ok and m.source_path is not None and m.source_path.is_file())
        else:
            ach_available = (proxy_dir / "ach_core32.dll").is_file() or (proxy_dir / "ach_core64.dll").is_file()
        norm_mode = "ach_core" if ach_available else "legacy_r1_proxy"

    if norm_mode == "ach_core":
        return deploy_ach_core(
            game=game,
            game_dir=game_dir,
            carrier=carrier,
            proxy_runtime_dir=proxy_dir,
            backup_root=backup_root,
            manifest_path=manifest_path,
            main_exe=main_exe,
            product_id=product_id,
            standalone=standalone,
            write_gse=write_gse,
            write_goldberg=write_goldberg,
            custom_json_dir=custom_json_dir,
            games_db_path=games_db_path,
            id_offset=id_offset,
            dry_run=dry_run,
            on_log=on_log,
        )

    eff_legacy_gse = True if write_gse is None else bool(write_gse)
    eff_legacy_gb = False if write_goldberg is None else bool(write_goldberg)
    return deploy_r1_proxy(
        game=game,
        game_dir=game_dir,
        proxy_runtime_dir=proxy_dir,
        codex_fallback_dir=codex_fallback_dir,
        allow_codex_fallback=allow_codex_fallback,
        backup_root=backup_root,
        manifest_path=manifest_path,
        main_exe=main_exe,
        write_gse=eff_legacy_gse,
        write_goldberg=eff_legacy_gb,
        custom_json_dir=custom_json_dir,
        id_offset=id_offset,
        dry_run=dry_run,
        on_log=on_log,
    )


def rollback_ach_core(
    report: ProxyDeploymentReport,
    *,
    on_log: Optional[LogCallback] = None,
) -> List[str]:
    """Roll back an `ach_core` session deployment report cleanly without touching third-party files."""
    return rollback_r1_proxy(report, on_log=on_log)


# --- Persistent Deployment Manifest & 3-Tier / On-Disk Smart Rollback ---

_PROXY_RENAME_PAIRS: Tuple[Tuple[str, str], ...] = (
    ("uplay_r1_loader64.dll", "uplay_r1_orig64.dll"),
    ("uplay_r1_loader.dll", "uplay_r1_orig32.dll"),
    ("upc_r1_loader64.dll", "uplay_r1_orig64.dll"),
    ("upc_r1_loader.dll", "uplay_r1_orig32.dll"),
    ("uplay_r2_loader64.dll", "uplay_r2_orig64.dll"),
    ("uplay_r2_loader.dll", "uplay_r2_orig32.dll"),
    ("upc_r2_loader64.dll", "uplay_r2_orig64.dll"),
    ("upc_r2_loader.dll", "uplay_r2_orig32.dll"),
    ("ubiorbitapi_r2_loader64.dll", "ubiorbitapi_r2_orig64.dll"),
    ("ubiorbitapi_r2_loader.dll", "ubiorbitapi_r2_orig.dll"),
    ("ubiorbitapi_r2_loader.dll", "ubiorbitapi_r2_orig32.dll"),
)


def load_deployment_manifest(manifest_path: Optional[Path | str] = None) -> Dict[str, Any]:
    """Load persistent deployment_manifest.json safely, quarantining corrupt JSON if encountered."""
    mpath = Path(manifest_path) if manifest_path is not None else get_default_deployment_manifest_path()
    if not mpath.is_file():
        return {"version": 1, "last_game_dir": "", "games": {}}
    try:
        raw = json.loads(read_text_with_retry(mpath, encoding="utf-8-sig"))
        if not isinstance(raw, dict):
            raise ValueError("Manifest root is not a JSON object")
        games = raw.get("games")
        if not isinstance(games, dict):
            games = {}
        return {
            "version": int(raw.get("version", 1)),
            "last_game_dir": str(raw.get("last_game_dir") or ""),
            "games": games,
        }
    except (ValueError, json.JSONDecodeError) as exc:
        quarantine_corrupt_file(mpath)
        _LOGGER.warning("Corrupt deployment_manifest.json quarantined (%s); starting fresh.", exc)
        return {"version": 1, "last_game_dir": "", "games": {}}


def save_deployment_manifest(
    manifest: Dict[str, Any],
    manifest_path: Optional[Path | str] = None,
) -> Path:
    """Atomically persist deployment_manifest.json (temp file -> fsync -> os.replace)."""
    mpath = Path(manifest_path) if manifest_path is not None else get_default_deployment_manifest_path()
    mpath.parent.mkdir(parents=True, exist_ok=True)
    _core_atomic_write_json(mpath, manifest, prefix=".deploy_manifest_")
    return mpath


def record_deployment_in_manifest(
    *,
    game_dir: Path | str,
    exe_dir: Optional[Path | str],
    game_id: str,
    mode: str,
    deployed_files: Sequence[Path | str],
    renamed_originals: Sequence[Dict[str, str]],
    backups: Sequence[BackupEntry],
    created_files: Sequence[Path | str],
    backup_root: Optional[Path | str],
    had_foreign_version: bool = False,
    manifest_path: Optional[Path | str] = None,
    engine: str = "",
    carrier: str = "",
    deployed_artifacts: Optional[Sequence[Dict[str, str]]] = None,
) -> Dict[str, Any]:
    """Record a successful setup (ach_core / Proxy / Side-load / LumaPlay) in deployment_manifest.json."""
    key = canonical_game_dir_key(game_dir)
    if not key:
        return {}
    manifest = load_deployment_manifest(manifest_path)
    eff_engine = str(engine or ("ach_core" if mode == "ach_core" else ("lumaplay" if mode == "lumaplay" else "legacy_r1_proxy")))
    entry: Dict[str, Any] = {
        "game_dir": str(Path(game_dir).resolve()),
        "canonical_key": key,
        "exe_dir": str(Path(exe_dir).resolve()) if exe_dir else str(Path(game_dir).resolve()),
        "game_id": str(game_id or ""),
        "mode": str(mode),
        "engine": eff_engine,
        "carrier": str(carrier or ""),
        "timestamp": _utc_iso_now(),
        "deployed_files": [str(p) for p in deployed_files],
        "deployed_artifacts": [dict(a) for a in (deployed_artifacts or [])],
        "renamed_originals": [dict(r) for r in renamed_originals],
        "backups": [asdict(b) for b in backups],
        "created_files": [str(p) for p in created_files],
        "backup_root": str(backup_root) if backup_root else "",
        "had_foreign_version": bool(had_foreign_version),
    }
    prev = manifest["games"].get(key)
    if isinstance(prev, dict):
        if prev.get("mode") != entry["mode"]:
            entry["previous"] = prev
        else:
            if isinstance(prev.get("previous"), dict):
                entry["previous"] = prev["previous"]
            if mode == "lumaplay":  # the first setup holds the user's originals
                old_b, old_c = list(prev.get("backups") or []), list(prev.get("created_files") or [])
                known = {_path_key(b["original_path"]) for b in old_b} | {_path_key(p) for p in old_c}
                entry["backups"] = old_b + [b for b in entry["backups"] if _path_key(b["original_path"]) not in known]
                entry["created_files"] = old_c + [p for p in entry["created_files"] if _path_key(p) not in known]
    manifest["games"][key] = entry
    manifest["last_game_dir"] = key
    save_deployment_manifest(manifest, manifest_path)
    return entry


def get_deployment_manifest_entry(
    game_dir: Optional[Path | str] = None,
    *,
    allow_last_fallback: bool = False,
    manifest_path: Optional[Path | str] = None,
) -> Tuple[Optional[Dict[str, Any]], bool]:
    """Return (entry, used_last_fallback) from deployment_manifest.json."""
    manifest = load_deployment_manifest(manifest_path)
    games: Dict[str, Any] = manifest.get("games", {})
    if game_dir is not None and str(game_dir).strip():
        key = canonical_game_dir_key(game_dir)
        if key in games and isinstance(games[key], dict):
            return games[key], False
    if allow_last_fallback:
        last_key = str(manifest.get("last_game_dir") or "").strip()
        if last_key and last_key in games and isinstance(games[last_key], dict):
            return games[last_key], True
    return None, False


def remove_deployment_manifest_entry(
    game_dir: Optional[Path | str] = None,
    manifest_path: Optional[Path | str] = None,
    *,
    canonical_key: Optional[str] = None,
) -> bool:
    """Remove a rolled-back game's entry from deployment_manifest.json atomically."""
    key = str(canonical_key or "").strip()
    if not key and game_dir is not None:
        key = canonical_game_dir_key(game_dir)
    if not key:
        return False
    manifest = load_deployment_manifest(manifest_path)
    games: Dict[str, Any] = manifest.get("games", {})
    old = games.pop(key, None)
    removed = old is not None
    if isinstance(old, dict) and isinstance(old.get("previous"), dict):
        games[key] = old["previous"]
        save_deployment_manifest(manifest, manifest_path)
        return True
    if manifest.get("last_game_dir") == key:
        manifest["last_game_dir"] = next(reversed(games.keys()), "") if games else ""
    if removed:
        save_deployment_manifest(manifest, manifest_path)
    return removed


def _is_reparse_or_symlink(path: Path) -> bool:
    """Return True if `path` itself is a symlink or Win32 reparse point (junction)."""
    try:
        if path.is_symlink():
            return True
        st = os.lstat(path)
        file_attrs = getattr(st, "st_file_attributes", 0)
        reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
        return bool(file_attrs & reparse_flag)
    except OSError:
        return False


def _resolve_contained_game_path(
    raw_path: Path | str,
    *,
    game_dir: Path,
    exe_dir: Path,
) -> Tuple[Optional[Path], Optional[str]]:
    """Resolve `raw_path` and verify strict containment inside `exe_dir` or `game_dir`."""
    raw_str = str(raw_path or "").strip()
    if not raw_str:
        return None, "empty path"
    cand = Path(raw_str)
    if not cand.is_absolute():
        cand = exe_dir / cand

    game_norm = os.path.normcase(str(game_dir))
    cur = cand
    while cur != cur.parent and os.path.normcase(str(cur)) != game_norm:
        if cur != cand and os.path.normcase(str(cur.resolve())) == game_norm:
            break  # the game folder itself, reached through a junction above it
        if _is_reparse_or_symlink(cur):
            try:
                link_target = cur.resolve()
            except OSError as exc:
                return None, f"unresolvable symlink/junction '{cur}': {exc}"
            if cur == cand or not link_target.is_relative_to(game_dir):
                return None, f"symlink/junction '{cur}' is not allowed or escapes '{game_dir}'"
        cur = cur.parent

    try:
        resolved = cand.resolve()
    except OSError as exc:
        return None, f"cannot resolve '{cand}': {exc}"

    if resolved == game_dir or resolved == exe_dir:
        return None, f"target '{resolved}' points to directory root instead of a file"
    if not (resolved.is_relative_to(exe_dir) or resolved.is_relative_to(game_dir)):
        return None, f"target '{resolved}' escapes game directory '{game_dir}'"
    return resolved, None


def rollback_from_manifest_entry(
    entry: Dict[str, Any],
    *,
    on_log: Optional[LogCallback] = None,
    manifest_path: Optional[Path | str] = None,
    allowed_backup_root: Optional[Path | str] = None,
) -> List[str]:
    """Execute rollback from a persisted deployment_manifest.json entry with strict path containment."""
    errors: List[str] = []

    def _warn_reject(msg: str) -> None:
        _LOGGER.warning("[Manifest Rollback Security] %s", msg)
        if on_log:
            on_log(f"[Rollback Security] WARNING: {msg}")
        errors.append(msg)

    raw_game_dir = str(entry.get("game_dir") or "").strip()
    if not raw_game_dir:
        _warn_reject("Rejected manifest rollback: missing 'game_dir' in manifest entry.")
        return errors

    try:
        game_dir = Path(raw_game_dir).resolve()
        raw_exe_dir = str(entry.get("exe_dir") or raw_game_dir).strip()
        exe_dir = Path(raw_exe_dir).resolve()
    except OSError as exc:
        _warn_reject(f"Rejected manifest rollback: invalid game_dir/exe_dir ({exc}).")
        return errors

    if not exe_dir.is_relative_to(game_dir):
        _warn_reject(
            f"Rejected manifest rollback: exe_dir '{exe_dir}' is outside game_dir '{game_dir}'."
        )
        return errors

    mode = str(entry.get("mode") or "")
    default_bkp_sub = (
        "lumaplay"
        if mode == "lumaplay"
        else ("ach_core" if mode == "ach_core" else "r1_proxy")
    )
    default_bkp = get_writable_data_dir() / "deploy_backups" / default_bkp_sub
    bkp_root_raw = str(entry.get("backup_root") or "").strip()
    try:
        bkp_root = (Path(bkp_root_raw) if bkp_root_raw else default_bkp).resolve()
        if allowed_backup_root is not None:
            allowed_bkp = Path(allowed_backup_root).resolve()
            bkp_ok = bkp_root.is_relative_to(allowed_bkp)
        else:
            allowed_bkp = get_writable_data_dir().resolve()
            bkp_ok = (bkp_root != allowed_bkp) and bkp_root.is_relative_to(allowed_bkp)
    except OSError as exc:
        _warn_reject(f"Rejected manifest rollback: invalid backup_root ({exc}).")
        return errors

    if (
        not bkp_ok
        and allowed_backup_root is None
        and (bkp_root.parent.name, bkp_root.name) == ("deploy_backups", default_bkp_sub)
        and not bkp_root.exists()
    ):
        bkp_root, bkp_ok = default_bkp.resolve(), True  # the portable Hub folder was moved or renamed
        entry = {**entry, "backups": [
            {**b, "backup_path": str(bkp_root / "files" / Path(str(b.get("backup_path") or "")).name)}
            for b in entry.get("backups") or [] if isinstance(b, dict)
        ]}

    if not bkp_ok:
        _warn_reject(
            f"Rejected manifest rollback: backup_root '{bkp_root}' violates containment under '{allowed_bkp}'."
        )
        return errors

    deployer = FileDeployer(
        backup_root=bkp_root,
        enforce_restrictions=False,
        on_log=on_log,
    )

    pairs = [p for p in entry.get("renamed_originals") or [] if isinstance(p, dict)]
    touched = [Path(str(f)) for f in entry.get("deployed_files") or []]
    touched += [exe_dir / Path(str(p.get(k) or "")).name for p in pairs for k in ("orig_name", "renamed_name") if p.get(k)]
    errors.extend(_unreadable(f for f in touched if _resolve_contained_game_path(str(f), game_dir=game_dir, exe_dir=exe_dir)[0] is not None))
    if errors:
        return errors

    restored: Set[str] = set()
    failed: Dict[str, Tuple[str, str]] = {}  # path -> (error, SHA-256 of the file that belongs there)
    last_copies: Set[str] = set()
    raw_backups = entry.get("backups") or []
    for b_dict in reversed(raw_backups):
        if not isinstance(b_dict, dict):
            continue
        bid = str(b_dict.get("backup_id") or "").strip()
        orig_p_raw = str(b_dict.get("original_path") or "").strip()
        bak_p_raw = str(b_dict.get("backup_path") or "").strip()

        safe_orig_p, orig_err = _resolve_contained_game_path(
            orig_p_raw, game_dir=game_dir, exe_dir=exe_dir
        )
        if safe_orig_p is None:
            _warn_reject(f"Blocked out-of-bounds backup restore target '{orig_p_raw}': {orig_err}")
            continue

        if bak_p_raw:
            try:
                bak_resolved = Path(bak_p_raw).resolve()
            except OSError as exc:
                _warn_reject(f"Blocked invalid backup_path '{bak_p_raw}': {exc}")
                continue
            if bak_resolved == bkp_root or not bak_resolved.is_relative_to(bkp_root):
                _warn_reject(
                    f"Blocked out-of-root backup_path '{bak_p_raw}' (outside '{bkp_root}')."
                )
                continue
        else:
            bak_resolved = Path()

        stored_entry = deployer.get_backup(bid) if bid else None
        if stored_entry is not None:
            stored_orig, st_err = _resolve_contained_game_path(
                stored_entry.original_path, game_dir=game_dir, exe_dir=exe_dir
            )
            if stored_orig is None:
                _warn_reject(
                    f"Blocked tampered backup manifest original_path '{stored_entry.original_path}': {st_err}"
                )
                continue
            try:
                stored_bak = Path(stored_entry.backup_path).resolve()
                if not stored_bak.is_file():
                    stored_bak = bkp_root / "files" / stored_bak.name
            except OSError as exc:
                _warn_reject(f"Blocked unreadable stored backup_path for '{bid}': {exc}")
                continue
            if stored_bak == bkp_root or not stored_bak.is_relative_to(bkp_root):
                _warn_reject(
                    f"Blocked stored backup_path '{stored_bak}' escaping backup_root '{bkp_root}'."
                )
                continue
            bak_check_path = stored_bak
        else:
            bak_check_path = bak_resolved

        if _path_key(safe_orig_p) in failed:
            continue  # an older copy must not take the place of the newest one
        if mode != "lumaplay" and bak_check_path.is_file() and (
            is_universal_proxy_dll(bak_check_path)
            or is_universal_sideload_dll(bak_check_path)
            or is_ach_core_binary(bak_check_path)
        ):
            continue
        if mode != "lumaplay" and safe_orig_p.suffix.lower() == ".dll" and _is_foreign_replacement(safe_orig_p):
            restored.add(_path_key(safe_orig_p))
            continue
        try:
            res = deployer.restore_backup(bid, dest_override=safe_orig_p, confirmed=True)
            restored.add(_path_key(safe_orig_p))
            if res.status != "completed":
                failed[_path_key(safe_orig_p)] = (f"Restore failed for {safe_orig_p}: {res.message}", str(b_dict.get("sha256") or ""))
        except Exception as exc:
            failed[_path_key(safe_orig_p)] = (f"Restore error for {safe_orig_p} ({bid}): {exc}", str(b_dict.get("sha256") or ""))

    # Defensive restore from renamed_originals if the proxy loader is still present on disk, or nothing is
    for pair in entry.get("renamed_originals") or []:
        if not isinstance(pair, dict):
            continue
        orig_name = str(pair.get("orig_name") or "").strip()
        renamed_name = str(pair.get("renamed_name") or "").strip()
        if not orig_name or not renamed_name:
            continue
        if (
            Path(orig_name).name != orig_name
            or orig_name in (".", "..")
            or "/" in orig_name
            or "\\" in orig_name
            or ":" in orig_name
            or Path(renamed_name).name != renamed_name
            or renamed_name in (".", "..")
            or "/" in renamed_name
            or "\\" in renamed_name
            or ":" in renamed_name
        ):
            _warn_reject(
                f"Blocked traversal in renamed_originals ({orig_name!r} <-> {renamed_name!r})."
            )
            continue
        orig_p, orig_err = _resolve_contained_game_path(
            exe_dir / orig_name, game_dir=game_dir, exe_dir=exe_dir
        )
        renamed_p, ren_err = _resolve_contained_game_path(
            exe_dir / renamed_name, game_dir=game_dir, exe_dir=exe_dir
        )
        if orig_p is None or renamed_p is None:
            _warn_reject(
                f"Blocked out-of-bounds renamed_originals ({orig_err or ren_err})."
            )
            continue
        if _needs_preserved_loader(orig_p, renamed_p):
            res = deployer.deploy_file(
                renamed_p,
                orig_p,
                mode="replace" if orig_p.exists() else "copy",
                create_backup=False,
                verify_hash=True,
                confirmed=True,
            )
            restored.add(_path_key(orig_p))
            if res.status != "completed":
                errors.append(f"Fallback restore failed for {orig_p}: {res.message}")
            if _needs_preserved_loader(orig_p, renamed_p):
                last_copies.add(_path_key(renamed_p))
            elif _path_key(orig_p) in failed and compute_sha256(orig_p) == failed[_path_key(orig_p)][1]:
                del failed[_path_key(orig_p)]  # the preserved loader is the same file, and it is back in its place
    errors.extend(message for message, _sha in failed.values())

    manifest_artifacts = entry.get("deployed_artifacts")
    artifact_list = manifest_artifacts if isinstance(manifest_artifacts, list) else []
    for created_raw in reversed(entry.get("created_files") or []):
        safe_cp, cp_err = _resolve_contained_game_path(
            str(created_raw), game_dir=game_dir, exe_dir=exe_dir
        )
        if safe_cp is None:
            _warn_reject(f"Blocked out-of-bounds created_files deletion '{created_raw}': {cp_err}")
            continue
        if _path_key(safe_cp) in restored:
            continue
        if _path_key(safe_cp) in last_copies:
            errors.append(f"Kept '{safe_cp.name}': it is the only copy of the game's loader.")
            continue
        if safe_cp.exists():
            # Safety invariant: never unlink version.dll / dinput8.dll / .asi unless Hub-owned
            if not _can_safely_unlink_created_file(safe_cp, deployed_artifacts=artifact_list):
                continue
            try:
                os.chmod(safe_cp, stat.S_IWRITE | stat.S_IREAD)
                safe_cp.unlink()
            except OSError as exc:
                errors.append(f"Failed to remove {safe_cp}: {exc}")

    if not errors:
        pref_key = str(entry.get("canonical_key") or "").strip()
        if pref_key or entry.get("game_dir"):
            remove_deployment_manifest_entry(
                entry.get("game_dir"),
                manifest_path=manifest_path,
                canonical_key=pref_key or None,
            )
    return errors


@dataclass
class OnDiskRollbackPlan:
    """Tier 3 on-disk smart fallback rollback plan when no manifest/session entry exists."""

    game_dir: Path
    exe_dir: Path
    restore_pairs: List[Tuple[Path, Path]] = field(default_factory=list)  # (renamed_orig, target_loader)
    delete_files: List[Path] = field(default_factory=list)
    descriptions: List[str] = field(default_factory=list)
    has_sideload_version: bool = False


def plan_ondisk_smart_rollback(
    game_dir: Path | str,
    *,
    main_exe: Optional[Path | str] = None,
) -> Optional[OnDiskRollbackPlan]:
    """Inspect game_dir for a reversible Light Proxy or our Side-load setup without manifest."""
    gdir = Path(game_dir)
    if not gdir.is_dir():
        return None
    insp = inspect_game_folder(gdir, main_exe=main_exe)
    exe_dir = insp.main_exe.parent if insp.main_exe else gdir

    restore_pairs: List[Tuple[Path, Path]] = []
    delete_files: List[Path] = []
    descriptions: List[str] = []
    has_sideload_version = False

    seen_targets: set[str] = set()
    for loader_name, orig_name in _PROXY_RENAME_PAIRS:
        loader_p = exe_dir / loader_name
        orig_p = exe_dir / orig_name
        lkey = loader_name.lower()
        if lkey in seen_targets:
            continue
        if is_universal_proxy_dll(loader_p) and orig_p.is_file() and not is_universal_proxy_dll(orig_p):
            seen_targets.add(lkey)
            restore_pairs.append((orig_p, loader_p))
            delete_files.append(orig_p)
            descriptions.append(f"Restore {orig_name} -> {loader_name} (and remove {orig_name})")

    version_p = exe_dir / "version.dll"
    if version_p.is_file() and is_universal_sideload_dll(version_p):
        has_sideload_version = True
        delete_files.append(version_p)
        descriptions.append(
            "Remove our Side-load IAT Hook version.dll "
            "(Note: without a manifest record, any previously backed-up foreign version.dll "
            "such as ASI Loader / ReShade will NOT be restored automatically; check deploy_backups/r1_proxy if you had one)"
        )

    ach_carrier = find_installed_ach_core_carrier(exe_dir)
    if ach_carrier is not None:
        ach_label, ach_path = ach_carrier
        if ach_path not in delete_files:
            delete_files.append(ach_path)
            descriptions.append(f"Remove Hub-owned ach_core carrier ({ach_label})")
        ach_ini = exe_dir / "ach_core.ini"
        if ach_ini.is_file() and ach_ini not in delete_files:
            delete_files.append(ach_ini)
            descriptions.append("Remove ach_core.ini")

    if not restore_pairs and not delete_files:
        return None

    ini_p = exe_dir / "uplay_ach_map.ini"
    if ini_p.is_file():
        delete_files.append(ini_p)
        descriptions.append("Remove uplay_ach_map.ini")

    return OnDiskRollbackPlan(
        game_dir=gdir,
        exe_dir=exe_dir,
        restore_pairs=restore_pairs,
        delete_files=delete_files,
        descriptions=descriptions,
        has_sideload_version=has_sideload_version,
    )


def execute_ondisk_smart_rollback(
    plan: OnDiskRollbackPlan,
    *,
    backup_root: Optional[Path | str] = None,
    on_log: Optional[LogCallback] = None,
) -> List[str]:
    """Execute a confirmed Tier 3 OnDiskRollbackPlan safely."""
    errors: List[str] = []
    bkp_root = (
        Path(backup_root)
        if backup_root is not None
        else (get_writable_data_dir() / "deploy_backups" / "r1_proxy")
    )
    deployer = FileDeployer(
        backup_root=bkp_root,
        enforce_restrictions=False,
        on_log=on_log,
    )

    for src_orig, dst_loader in plan.restore_pairs:
        res = deployer.deploy_file(
            src_orig,
            dst_loader,
            mode="replace",
            create_backup=False,
            verify_hash=True,
            confirmed=True,
        )
        if res.status != "completed":
            errors.append(f"Failed to restore {src_orig.name} -> {dst_loader.name}: {res.message}")

    if not errors:
        for del_p in plan.delete_files:
            if del_p.exists():
                if not _can_safely_unlink_created_file(del_p):
                    continue
                try:
                    os.chmod(del_p, stat.S_IWRITE | stat.S_IREAD)
                    del_p.unlink()
                except OSError as exc:
                    errors.append(f"Failed to remove {del_p}: {exc}")

    return errors


@dataclass
class RollbackResolution:
    """Deterministic 4-step rollback resolution across Session, Exact Manifest, On-Disk, and Last-Game."""

    tier: str  # "session_proxy" | "session_lumaplay" | "manifest_exact" | "ondisk_smart" | "manifest_last_fallback" | "none"
    session_report: Any = None
    manifest_entry: Optional[Dict[str, Any]] = None
    ondisk_plan: Optional[OnDiskRollbackPlan] = None


def resolve_rollback_target(
    selected_dir: Optional[Path | str],
    *,
    last_proxy_deploy: Any = None,
    last_lumaplay_deploy: Any = None,
    main_exe: Optional[Path | str] = None,
    manifest_path: Optional[Path | str] = None,
) -> RollbackResolution:
    """Resolve rollback target in strict priority order:
    1) Tier 1: In-memory session record matching `selected_dir` (or last session if `selected_dir` is None)
    2) Tier 2: Exact persistent manifest match for `selected_dir` (`allow_last_fallback=False`)
    3) Tier 3: On-disk smart fallback on `selected_dir` (`plan_ondisk_smart_rollback`)
    4) Fallback: Last-game persistent manifest entry (`allow_last_fallback=True`) ONLY when `selected_dir`
       is None or after Tier 3 found nothing on `selected_dir`.
    """
    sel_path: Optional[Path] = None
    if selected_dir is not None and str(selected_dir).strip():
        cand = Path(selected_dir)
        if cand.is_dir():
            sel_path = cand
    selected_key = canonical_game_dir_key(sel_path) if sel_path is not None else ""

    # 1. Tier 1 (Session)
    if last_proxy_deploy is not None:
        sess_key = canonical_game_dir_key(last_proxy_deploy.game_dir)
        if not selected_key or selected_key == sess_key:
            return RollbackResolution(tier="session_proxy", session_report=last_proxy_deploy)

    if last_lumaplay_deploy is not None:
        sess_key = canonical_game_dir_key(last_lumaplay_deploy.game_dir)
        if not selected_key or selected_key == sess_key:
            return RollbackResolution(tier="session_lumaplay", session_report=last_lumaplay_deploy)

    # 2. Tier 2 (Exact Manifest Match)
    if sel_path is not None:
        exact_entry, _ = get_deployment_manifest_entry(
            sel_path,
            allow_last_fallback=False,
            manifest_path=manifest_path,
        )
        if exact_entry is not None:
            return RollbackResolution(tier="manifest_exact", manifest_entry=exact_entry)

    # 3. Tier 3 (On-Disk Smart Fallback on selected_dir)
    if sel_path is not None:
        plan = plan_ondisk_smart_rollback(sel_path, main_exe=main_exe)
        if plan is not None:
            return RollbackResolution(tier="ondisk_smart", ondisk_plan=plan)

    # 4. Last-Game Manifest Fallback (only when selected_dir is None or Tier 3 found nothing)
    last_entry, _ = get_deployment_manifest_entry(
        None,
        allow_last_fallback=True,
        manifest_path=manifest_path,
    )
    if last_entry is not None:
        return RollbackResolution(tier="manifest_last_fallback", manifest_entry=last_entry)

    return RollbackResolution(tier="none")


# --- Unified Quick Play Decision Helper (Single Source of Truth for UI & Diagnostics) ---


def detect_ali213_in_inspection(
    insp: GameFolderInspection,
    exe_dir: Path,
) -> Optional[Tuple[str, List[str]]]:
    """Return (filename, reasons) if an ALI213 loader DLL is present in the game folder."""
    for fl in insp.folder_loaders:
        if fl.is_ali213_emulator:
            return fl.filename, [r for r in fl.reasons if "ALI213" in r] or ["ALI213 signature"]
    for orig_name in (
        "uplay_r1_orig64.dll",
        "uplay_r1_orig32.dll",
        "uplay_r2_orig64.dll",
        "uplay_r2_orig32.dll",
    ):
        cand = exe_dir / orig_name
        if cand.is_file():
            is_ali, hits = is_ali213_emulator_dll(cand)
            if is_ali:
                return orig_name, hits
    return None


@dataclass(frozen=True)
class QuickPlayPlan:
    """Unified decision output consumed identically by Quick Play status bar, launcher, and diagnostics."""

    action: str
    status_line: str
    badge_text: str
    badge_tone: str  # "emerald" | "sky" | "amber"
    cta_text: str
    proxy_ready: bool = False
    sideload_ready: bool = False
    ach_core_ready: bool = False
    ach_core_carrier: Optional[str] = None
    luma_ready: bool = False
    ali213_hit: Optional[Tuple[str, List[str]]] = None
    codex_fallback: Optional[Tuple[Path, Optional[Path]]] = None
    aw_next_warning: Optional[str] = None


@dataclass(frozen=True)
class QuickPlayLaunch:
    """What Quick Play starts, as opposed to `game_exe`, which is the deploy target."""

    exe: Path
    cwd: Path
    game_exe: Path
    via_lumaplay: bool = False

    @property
    def watch_exes(self) -> Tuple[str, ...]:
        """Process names of the session: the real game first, then its launcher."""
        return tuple(dict.fromkeys((self.game_exe.name, self.exe.name)))


def resolve_quick_play_launch(
    game_exe: Path | str,
    *,
    luma_launcher: Optional[Path | str] = None,
) -> QuickPlayLaunch:
    """Launch through a ready `LumaPlay_x64/x86.exe` if given, else start the game directly."""
    game = Path(game_exe)
    exe = Path(luma_launcher) if luma_launcher is not None else game
    return QuickPlayLaunch(
        exe=exe, cwd=exe.parent, game_exe=game, via_lumaplay=luma_launcher is not None
    )


def resolve_quick_play_plan(
    insp: GameFolderInspection,
    *,
    strict_sig: bool = False,
    luma_ready: bool = False,
    proxy_runtime_dir: Optional[Path | str] = None,
    codex_fallback_dir: Optional[Path | str] = None,
    capture_engine: str = "legacy_r1_proxy",
    ach_core_carrier: str = "auto",
) -> QuickPlayPlan:
    """Single source of truth for Quick Play mode selection and status-bar display.

    If AW Next's Uplay fix is detected in the folder, the chosen plan carries
    `aw_next_warning` and an amber badge suffix; the action itself is unchanged.
    """
    plan = _resolve_quick_play_plan_impl(
        insp,
        strict_sig=strict_sig,
        luma_ready=luma_ready,
        proxy_runtime_dir=proxy_runtime_dir,
        codex_fallback_dir=codex_fallback_dir,
        capture_engine=capture_engine,
        ach_core_carrier=ach_core_carrier,
    )
    exe_dir = insp.main_exe.parent if insp.main_exe else None
    aw = detect_aw_next_uplay_fix(insp.game_dir, exe_dir)
    if not aw.detected:
        return plan
    return replace(
        plan,
        aw_next_warning=aw.message,
        status_line=f"{plan.status_line}  |  WARNING: "
        + ("AW Next achievement proxy already installed here" if aw.proxy_installed else "AW Next Uplay fix also applied here"),
        badge_tone="amber" if plan.badge_tone == "sky" else plan.badge_tone,
    )


def lumaplay_can_run(insp: GameFolderInspection) -> bool:
    """LumaPlay is made for Uplay R1 games of 2013 and later. Not for R2, for 2011 games, or if the API is not visible."""
    if insp.main_exe is None or insp.side_loaded_detours:
        return False
    if any((insp.main_exe.parent / name).is_file() for name in ("upc_r1_loader.dll", "upc_r1_loader64.dll")):
        return False
    return (insp.profile or PROFILE_NONE) not in (PROFILE_UPC_R2, PROFILE_R1_2011_ORBIT, PROFILE_ORBIT_ONLY, PROFILE_NONE)


def _resolve_quick_play_plan_impl(
    insp: GameFolderInspection,
    *,
    strict_sig: bool,
    luma_ready: bool,
    proxy_runtime_dir: Optional[Path | str],
    codex_fallback_dir: Optional[Path | str],
    capture_engine: str,
    ach_core_carrier: str,
) -> QuickPlayPlan:
    exe_dir = insp.main_exe.parent if insp.main_exe else insp.game_dir
    arch = insp.arch or "?"
    profile = insp.profile or "?"
    p_dir = Path(proxy_runtime_dir) if proxy_runtime_dir is not None else DEFAULT_PROXY_RUNTIME_DIR

    blocked = anti_cheat_block_reason(insp.game_dir, exe_dir)
    if blocked:
        return QuickPlayPlan(
            action="block_anti_cheat",
            status_line=f"BLOCKED: {blocked}",
            badge_text="  BLOCKED • ANTI-CHEAT  ",
            badge_tone="amber",
            cta_text="▶   Anti-Cheat Game (Blocked)",
        )

    installed_proxy, proxy_complete = find_installed_proxy(exe_dir, insp.arch)
    if installed_proxy is not None and not proxy_complete:
        return QuickPlayPlan(
            action="setup_r2_proxy" if "_r2_" in installed_proxy.name.lower() else "setup_r1_proxy",
            status_line=(
                "Repair: the game's own loader behind the Light Proxy is missing (often removed by the antivirus) "
                "-> will restore it from the Hub's backup"
            ),
            badge_text="  NEEDS REPAIR  ",
            badge_tone="amber",
            cta_text="▶   Repair & Play Now",
            luma_ready=luma_ready,
        )

    installed_ach = find_installed_ach_core_carrier(exe_dir, bundled_proxy_dir=p_dir)
    ach_core_ready = installed_ach is not None and (exe_dir / "ach_core.ini").is_file()
    if (
        ach_core_ready
        and installed_ach is not None
        and insp.main_exe is not None
        and is_ach_core_outdated(installed_ach[1], insp.main_exe, proxy_dir=p_dir)
    ):
        return QuickPlayPlan(
            action="update_ach_core",
            status_line=(
                f"Mode: ach_core ({installed_ach[0]}) is an older build -> will update it and keep your settings"
            ),
            badge_text="  UPDATE AVAILABLE  ",
            badge_tone="amber",
            cta_text="▶   Update & Play Now",
            ach_core_ready=True,
            ach_core_carrier=installed_ach[0],
            luma_ready=luma_ready,
        )
    if ach_core_ready and installed_ach is not None:
        return QuickPlayPlan(
            action="launch_ach_core",
            status_line=(
                f"Mode: ach_core ({installed_ach[0]}) installed -> streams JSONL unlocks to Hub GSE Saves"
                + (" (launches via LumaPlay)" if luma_ready else "")
            ),
            badge_text="  READY • ACH_CORE  ",
            badge_tone="emerald",
            cta_text="▶   Play Now (ach_core Ready)",
            ach_core_ready=True,
            ach_core_carrier=installed_ach[0],
            luma_ready=luma_ready,
        )

    proxy_ready = proxy_complete and (exe_dir / "uplay_ach_map.ini").is_file()
    sideload_ready = (
        is_universal_sideload_dll(exe_dir / "version.dll")
        and (exe_dir / "uplay_ach_map.ini").is_file()
    )

    eff_engine = str(capture_engine or "legacy_r1_proxy").strip().lower()
    # Watch_Dogs works best with LumaPlay. The Public package has none, and ach_core leaves the signed loader alone, too.
    lumaplay_available = luma_ready or (p_dir.parent / "lumaplay" / arch / f"LumaPlay_{arch}.exe").is_file()
    wants_lumaplay = strict_sig and eff_engine == "auto" and lumaplay_available
    # "auto" chooses for a game that is not set up yet. A proxy that is installed already was the player's choice.
    keeps_proxy = eff_engine == "auto" and (proxy_ready or sideload_ready)
    if eff_engine in ("auto", "ach_core") and not wants_lumaplay and not keeps_proxy and insp.main_exe is not None:
        m_ach = match_ach_core_for_exe(insp.main_exe, proxy_dir=p_dir)
        ach_bin_ok = bool(m_ach.ok and m_ach.source_path is not None and m_ach.source_path.is_file())
        if ach_bin_ok or eff_engine == "ach_core":
            try:
                sel_lbl, _sel_p, _already, conflicts = select_ach_core_carrier(
                    exe_dir,
                    carrier=ach_core_carrier,
                    bundled_proxy_dir=p_dir,
                    main_exe=insp.main_exe,
                )
            except ValueError:
                sel_lbl, conflicts = None, ["Invalid carrier setting"]
            if sel_lbl is not None and ach_bin_ok:
                return QuickPlayPlan(
                    action="setup_ach_core",
                    status_line=(
                        f"Auto Plan: Will install ach_core via '{sel_lbl}' + live JSONL watcher to GSE Saves"
                    ),
                    badge_text="  NEEDS SETUP  ",
                    badge_tone="sky",
                    cta_text="▶   Setup & Play Now (Auto)",
                    ach_core_carrier=sel_lbl,
                )
            if eff_engine == "ach_core":
                detail = "; ".join(conflicts) if conflicts else "missing ach_core binary or carrier conflict"
                return QuickPlayPlan(
                    action="block_ach_core_conflict",
                    status_line=f"BLOCKED: ach_core cannot deploy safely ({detail})",
                    badge_text="  WARNING • CARRIER CONFLICT  ",
                    badge_tone="amber",
                    cta_text="▶   Carrier Conflict",
                )

    ali213_hit = detect_ali213_in_inspection(insp, exe_dir)

    if proxy_ready and ali213_hit is not None:
        ali_name, _ = ali213_hit
        return QuickPlayPlan(
            action="block_ali213_behind_proxy",
            status_line=(
                f"WARNING: '{ali_name}' is an ALI213 loader (refuses proxy renaming) — "
                "click 'Rollback Last Setup' then click Setup to deploy Side-load (version.dll)."
            ),
            badge_text="  WARNING • ALI213 PROXY  ",
            badge_tone="amber",
            cta_text="▶   Play Now (ALI213 Warning)",
            proxy_ready=True,
            sideload_ready=sideload_ready,
            luma_ready=luma_ready,
            ali213_hit=ali213_hit,
        )

    if sideload_ready:
        return QuickPlayPlan(
            action="launch_sideload",
            status_line=(
                "Mode: Side-load IAT Hook (version.dll) installed -> writes directly to GSE Saves "
                "(ALI213 untouched)"
            ),
            badge_text="  READY • SIDE-LOAD HOOK  ",
            badge_tone="emerald",
            cta_text="▶   Play Now (Side-load Ready)",
            sideload_ready=True,
            luma_ready=luma_ready,
            ali213_hit=ali213_hit,
        )

    if proxy_ready:
        return QuickPlayPlan(
            action="launch_proxy",
            status_line="Mode: Light Proxy installed -> writes directly to GSE Saves",
            badge_text="  READY • LIGHT PROXY  ",
            badge_tone="emerald",
            cta_text="▶   Play Now (Light Proxy Ready)",
            proxy_ready=True,
            luma_ready=luma_ready,
        )

    if luma_ready:
        return QuickPlayPlan(
            action="launch_lumaplay",
            status_line="Mode: LumaPlay installed -> launches game + live watcher to GSE Saves",
            badge_text="  READY • LUMAPLAY  ",
            badge_tone="emerald",
            cta_text="▶   Play Now (LumaPlay Ready)",
            luma_ready=True,
            ali213_hit=ali213_hit,
        )

    if profile == PROFILE_UPC_R2:
        return QuickPlayPlan(
            action="setup_r2_proxy",
            status_line="Auto Plan: Will install Light R2 Proxy (writes directly to GSE Saves)",
            badge_text="  NEEDS SETUP  ",
            badge_tone="sky",
            cta_text="▶   Setup & Play Now (Auto)",
            ali213_hit=ali213_hit,
        )

    if strict_sig:
        return QuickPlayPlan(
            action="setup_lumaplay_strict",
            status_line="Auto Plan: Will install LumaPlay (required for strict signed-DLL check)",
            badge_text="  NEEDS SETUP  ",
            badge_tone="sky",
            cta_text="▶   Setup & Play Now (Auto)",
            ali213_hit=ali213_hit,
        )

    has_upc_r1 = any((exe_dir / nm).is_file() for nm in ("upc_r1_loader.dll", "upc_r1_loader64.dll"))
    has_cracked_loader = any(not fl.is_clean_original for fl in insp.folder_loaders)
    req_fns = (insp.exe_report.imported_uplay_functions or ()) if insp.exe_report else ()

    # Evaluate ALI213 before Orbit / side-loaded detour branches to match deploy_r1_proxy() precedence
    if ali213_hit is not None:
        ali_name, _ali_hits = ali213_hit
        p_dir = Path(proxy_runtime_dir) if proxy_runtime_dir is not None else DEFAULT_PROXY_RUNTIME_DIR
        sl_name = "uplay_r1_sideload64.dll" if arch == "x64" else "uplay_r1_sideload32.dll"
        if insp.main_exe and can_sideload_version_iat_hook(insp.main_exe)[0] and (p_dir / sl_name).is_file():
            return QuickPlayPlan(
                action="setup_ali213_sideload",
                status_line=(
                    "Auto Plan: ALI213 loader detected -> will install Side-load IAT Hook "
                    "(version.dll, keeps ALI213 untouched)"
                ),
                badge_text="  NEEDS SETUP  ",
                badge_tone="sky",
                cta_text="▶   Setup & Play Now (Auto)",
                ali213_hit=ali213_hit,
            )

        codex_fb = find_compatible_codex_fallback(
            arch,
            req_fns,
            fallback_root=codex_fallback_dir,
        )
        if codex_fb is not None:
            return QuickPlayPlan(
                action="setup_ali213_codex",
                status_line=(
                    f"Auto Plan: ALI213 loader detected -> will deploy local CODEX fallback "
                    f"('{codex_fb[0].name}') behind Light Proxy"
                ),
                badge_text="  NEEDS SETUP  ",
                badge_tone="sky",
                cta_text="▶   Setup & Play Now (Auto)",
                ali213_hit=ali213_hit,
                codex_fallback=codex_fb,
            )

        if lumaplay_can_run(insp):
            return QuickPlayPlan(
                action="setup_ali213_lumaplay",
                status_line=(
                    "Auto Plan: ALI213 loader detected (incompatible with Light Proxy renaming) "
                    "-> will install LumaPlay"
                ),
                badge_text="  NEEDS SETUP  ",
                badge_tone="sky",
                cta_text="▶   Setup & Play Now (Auto)",
                ali213_hit=ali213_hit,
            )

        return QuickPlayPlan(
            action="block_ali213_unsupported",
            status_line=(
                f"BLOCKED: ALI213 loader '{ali_name}' is incompatible with Light Proxy renaming "
                f"and profile '{profile}' cannot fall back automatically."
            ),
            badge_text="  WARNING • ALI213 BLOCKED  ",
            badge_tone="amber",
            cta_text="▶   ALI213 Not Supported",
            ali213_hit=ali213_hit,
        )

    if profile == PROFILE_R1_2011_ORBIT:
        return QuickPlayPlan(
            action="setup_r1_proxy_orbit",
            status_line="Auto Plan: Will install Light R1 Proxy (best for Orbit + R1)",
            badge_text="  NEEDS SETUP  ",
            badge_tone="sky",
            cta_text="▶   Setup & Play Now (Auto)",
            ali213_hit=ali213_hit,
        )

    if insp.side_loaded_detours:
        return QuickPlayPlan(
            action="setup_r1_proxy_detour",
            status_line=(
                f"Auto Plan: Will install Light R1 Proxy "
                f"(reclaims side-loaded detour: {', '.join(insp.side_loaded_detours)})"
            ),
            badge_text="  NEEDS SETUP  ",
            badge_tone="sky",
            cta_text="▶   Setup & Play Now (Auto)",
            ali213_hit=ali213_hit,
        )

    if has_upc_r1 or has_cracked_loader or (eff_engine == "legacy_r1_proxy" and not lumaplay_available):
        return QuickPlayPlan(
            action="setup_r1_proxy",
            status_line="Auto Plan: Will install Light R1 Proxy (writes directly to GSE Saves)",
            badge_text="  NEEDS SETUP  ",
            badge_tone="sky",
            cta_text="▶   Setup & Play Now (Auto)",
        )

    return QuickPlayPlan(
        action="setup_lumaplay",
        status_line="Auto Plan: Click 'Setup & Play Now (Auto)' to configure & launch",
        badge_text="  NEEDS SETUP  ",
        badge_tone="sky",
        cta_text="▶   Setup & Play Now (Auto)",
    )
