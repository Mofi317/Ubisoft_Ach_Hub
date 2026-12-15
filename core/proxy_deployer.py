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

import os
import re
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from core.atomic_io import atomic_write_text as _core_atomic_write_text
from core.file_deployer import BackupEntry, DeploymentResult, FileDeployer, compute_sha256
from core.mapper import map_achievement_id
from core.pe_detector import (
    PROFILE_UPC_R2,
    UPC_R2_LOADER_NAMES,
    GameFolderInspection,
    can_sideload_version_iat_hook,
    inspect_game_folder,
    is_ali213_emulator_dll,
    is_ali213_emulator_pe,
    parse_pe,
)
from core.runtime_paths import DATA_ROOT, get_writable_data_dir, resolve_runtime_root

LogCallback = Callable[[str], None]

PROXY_MARKER_EXPORT = "UPLAY_PROXY_IsUniversalBridge"
SIDELOAD_MARKER_EXPORT = "UPLAY_SIDELOAD_IsUniversalBridge"
DEFAULT_PROXY_RUNTIME_DIR = resolve_runtime_root() / "runtime" / "proxy"
DEFAULT_CODEX_FALLBACK_DIR = resolve_runtime_root() / "runtime" / "codex_fallback"
DEFAULT_PROXY_BACKUP_DIR = DATA_ROOT / "deploy_backups" / "r1_proxy"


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
    r"SteamAppId=(?P<appid>[^\s|]+)\s*\|\s*WriteGSE=(?P<gse>[01])\s*\|\s*WriteGoldberg=[01]\s*\|\s*"
    r"MapEntries=(?P<entries>\d+)\s*\|\s*IdOffset=(?P<offset>-?\d+)"
)
_PROXY_EARLY_LOAD_RE = re.compile(
    r"\[(?P<tag>R2-x64|R2-x86|x64|x86)\]\s+DLL loaded:\s+"
    r"Self=(?P<self>[^\s|]+)\s*\|\s*Base=0x[0-9a-fA-F]+\s*\|\s*"
    r"Orig=(?P<orig>[^\s(]+)\s*\((?P<orig_state>LAZY|LOADED|MISSING)\)\s*\|\s*"
    r"SteamAppId=(?P<appid>[^\s|]+)\s*\|\s*WriteGSE=(?P<gse>[01])\s*\|\s*WriteGoldberg=[01]\s*\|\s*"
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
        if (
            bak_path.is_file()
            and not is_universal_proxy_dll(bak_path)
            and not is_universal_sideload_dll(bak_path)
        ):
            return entry
    return None


def _has_backup_for_path(deployer: FileDeployer, target_path: Path) -> bool:
    target_key = _path_key(target_path)
    return any(_path_key(entry.original_path) == target_key for entry in deployer.list_backups())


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
    )

    if inspection.main_exe is None or inspection.exe_report is None or not inspection.exe_report.is_valid_pe:
        report.errors.append("Cannot deploy R1 proxy: no valid game executable found.")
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

    if use_version_sideload:
        report.deployment_mode = "sideload_version_iat"
        report.proxy_source = sideload_src
        report.target_loader_path = version_target
        report.orig_loader_path = target_loader
    elif not proxy_src.is_file():
        report.errors.append(f"Compiled proxy DLL not found: {proxy_src}")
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
            if had_foreign_version:
                foreign_warn = (
                    f"Detected pre-existing foreign '{version_target.name}' (e.g., ASI Loader or ReShade) "
                    f"in '{exe_dir}'. Backing up original '{version_target.name}' before replacing it with "
                    "the Side-load IAT Hook; 'Rollback Last Setup' will restore it cleanly."
                )
                report.warnings.append(foreign_warn)
                if on_log:
                    on_log(f"[R1 Side-load] WARNING: {foreign_warn}")
            if _deploy(sideload_src, version_target, create_backup=had_foreign_version) is None:
                return report

        if not dry_run:
            ini_existed = ini_target.exists()
            ini_had_prior_backup = _has_backup_for_path(deployer, ini_target)
            same_ini = False
            if ini_existed:
                try:
                    same_ini = ini_target.read_text(encoding="utf-8", errors="replace") == ini_text
                except OSError:
                    same_ini = False
            if not same_ini:
                if ini_existed and not already_sideload:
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
    elif already_proxy and orig_loader.is_file():
        report.warnings.append(f"Existing proxy detected; keeping preserved {orig_name}.")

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
            if orig_loader.is_file() and not _has_backup_for_path(deployer, orig_loader):
                if orig_loader not in report.created_files:
                    report.created_files.append(orig_loader)
    else:
        # Install compiled proxy as uplay_r1_loader.dll / uplay_r1_loader64.dll
        if _deploy(proxy_src, target_loader, create_backup=not used_codex_fallback) is None:
            return report

    # Write uplay_ach_map.ini atomically (with backup only if overwriting a pre-proxy user file)
    if not dry_run:
        ini_existed = ini_target.exists()
        ini_had_prior_backup = _has_backup_for_path(deployer, ini_target)
        same_ini = False
        if ini_existed:
            try:
                same_ini = ini_target.read_text(encoding="utf-8", errors="replace") == ini_text
            except OSError:
                same_ini = False

        if not same_ini:
            if ini_existed and not already_proxy:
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

    report.ok = True
    return report


def rollback_r1_proxy(
    report: ProxyDeploymentReport,
    *,
    on_log: Optional[LogCallback] = None,
) -> List[str]:
    """Restore backed-up original loader and remove proxy-created files."""
    errors: List[str] = []
    bkp_root = report.backup_root or (get_writable_data_dir() / "deploy_backups" / "r1_proxy")
    deployer = FileDeployer(
        backup_root=bkp_root,
        enforce_restrictions=False,
        on_log=on_log,
    )

    target_key = _path_key(report.target_loader_path) if report.target_loader_path else ""
    for entry in reversed(report.backups):
        if target_key and _path_key(entry.original_path) == target_key:
            bak_p = Path(entry.backup_path)
            if is_universal_proxy_dll(bak_p) or is_universal_sideload_dll(bak_p):
                continue
        try:
            res = deployer.restore_backup(entry.backup_id, confirmed=True)
            if res.status != "completed":
                errors.append(f"Restore failed for {entry.original_path}: {res.message}")
        except Exception as exc:
            errors.append(f"Restore error for {entry.original_path} ({entry.backup_id}): {exc}")

    # Defensive fallback: if target_loader is still a proxy DLL, restore from latest non-proxy backup or preserved orig_loader
    if report.target_loader_path and is_universal_proxy_dll(report.target_loader_path):
        fallback_bkp = _find_latest_non_proxy_backup(deployer, report.target_loader_path)
        if fallback_bkp is not None:
            try:
                res = deployer.restore_backup(fallback_bkp.backup_id, confirmed=True)
                if res.status != "completed":
                    errors.append(f"Fallback restore failed for {report.target_loader_path}: {res.message}")
            except Exception as exc:
                errors.append(f"Fallback restore error for {report.target_loader_path}: {exc}")
        elif (
            report.orig_loader_path
            and report.orig_loader_path.is_file()
            and not is_universal_proxy_dll(report.orig_loader_path)
        ):
            res = deployer.deploy_file(
                report.orig_loader_path,
                report.target_loader_path,
                mode="replace",
                create_backup=False,
                verify_hash=True,
                confirmed=True,
            )
            if res.status != "completed":
                errors.append(f"Orig fallback restore failed for {report.target_loader_path}: {res.message}")

    for created in reversed(report.created_files):
        if created.exists():
            try:
                os.chmod(created, stat.S_IWRITE | stat.S_IREAD)
                created.unlink()
            except OSError as exc:
                errors.append(f"Failed to remove {created}: {exc}")

    return errors
