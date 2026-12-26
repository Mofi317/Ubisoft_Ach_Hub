"""Universal Ubisoft Achievements Hub — English-Only CustomTkinter Dark-Mode GUI.

Read & Write achievement bridge and file/configuration manager with automatic backups,
SHA-256 verification, and isolated DRM-safety guardrails.

Tabs:
  1. Bridge & Diagnostics: Game Doctor scanner, Universal Schema Fetcher modal
     (Steam / Ubisoft Cache / INI-JSON), adapters (Mini_Uplay R1, LumaPlay Win32
     RegNotifyChangeKeyValue, Goldberg R2, Official Ubisoft .spool, RUNE .cfg),
     live watcher, sync, Test AW simulation, schema export, and live console log.
  2. Files, INI & Schema Editor: Direct achievements_schema.json export to any folder,
     format-preserving INI editor (IniManager), architecture-aware File & DLL Deployer
     (FileDeployer / DLLManager with dry-run, auto-backup, and rollback), and GSE
     achievements.json live editor / relock / reset tools.
  3. Save Vault & Auto-Watch: Timestamped savegame snapshots & SHA-256 restore vault,
     plus registered games table for background process auto-watching.
  4. Settings & Credits: Steam Web API key, Ubisoft Connect cache override, live
     Background System Tray & Auto-Watch switch, Goldberg mirror switch, and credits.
"""

from __future__ import annotations

import configparser
import ctypes
import json
import os
import queue
import subprocess
import sys
import threading
import time
import tkinter as tk
from contextlib import contextmanager, nullcontext
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Tuple


def _show_fatal_startup_dialog(title: str, message: str) -> None:
    """Display a fatal startup error dialog even when `console=False` or Tk fails to initialize."""
    if sys.platform == "win32":
        try:
            ctypes.windll.user32.MessageBoxW(0, str(message), str(title), 0x10)
            return
        except Exception:
            pass
    try:
        tmp_root = tk.Tk()
        tmp_root.withdraw()
        messagebox.showerror(title, message, parent=tmp_root)
        tmp_root.destroy()
    except Exception:
        pass

_REPO_OR_EXE_DIR = (
    Path(sys.executable).resolve().parent
    if getattr(sys, "frozen", False)
    else Path(__file__).resolve().parent
)
if str(_REPO_OR_EXE_DIR) not in sys.path:
    sys.path.insert(0, str(_REPO_OR_EXE_DIR))

from adapters import (  # noqa: E402
    BaseAdapter,
    GoldbergR2Adapter,
    LumaPlayAdapter,
    AchCoreEventsAdapter,
    MiniUplayR1Adapter,
    RuneUplayAdapter,
    UbisoftSpoolAdapter,
)
from adapters.lumaplay import (  # noqa: E402
    LumaPlayDeploymentReport,
    deploy_lumaplay_runtime,
    parse_lumaplay_log,
    rollback_lumaplay_deployment,
)
from core.atomic_io import (
    read_text_with_retry,  # noqa: E402
    atomic_write_json,
    atomic_write_text,
    interprocess_dir_lock,
    quarantine_corrupt_file,
)
from core.compat_check import methods_to_try  # noqa: E402
from core.diagnostics import (  # noqa: E402
    explain_missing_unlocks,
    export_diagnostic_bundle,
    parse_uplay_ach_debug_log,
    suggest_next_step,
)
from core.app_logger import (  # noqa: E402
    APP_VERSION,
    get_log_file_path,
    install_tk_exception_hook,
    log_error,
    log_info,
    log_warning,
    setup_app_logger,
    shutdown_app_logger,
)
from core.config import (  # noqa: E402
    DEFAULT_UBISOFT_CACHE_PATH,
    VALID_ACH_CORE_CARRIERS,
    VALID_CAPTURE_ENGINES,
    ConfigManager,
    HubConfig,
    RegisteredGameProfile,
)
from core.detector import (  # noqa: E402
    STRICT_DLL_SIGNATURE_EXES,
    DetectionResult,
    diagnose_aw_compatibility,
    scan_game_folder,
)
from core.detector import detect_aw_next_uplay_fix  # noqa: E402
from core.dll_manager import DLLManager, DLLValidationError  # noqa: E402
from core.file_deployer import (  # noqa: E402
    BackupEntry,
    ConfirmationRequiredError,
    FileDeployer,
    RestrictedTargetError,
)
from core.achievements_repair import RepairPlan, is_earned  # noqa: E402
from core.game_ids import game_steam_appid, game_uplay_ids, sanitize_game_entry  # noqa: E402
from core.gse_writer import CorruptAchievementsError, GSESavesWriter, default_gse_saves_root  # noqa: E402
from core.ini_manager import (  # noqa: E402
    IniDocument,
    IniManager,
    read_text_preserving_encoding,
    validate_ini_text,
)
from core.mapper import (  # noqa: E402
    export_achievements_schema,
    get_achievement_metadata,
    load_custom_mappings_for_game,
    load_ini_mapping,
    map_achievement_id,
)
from core.pe_detector import (  # noqa: E402
    PROFILE_R1_2011_ORBIT,
    PROFILE_UPC_R2,
    GameFolderInspection,
    can_sideload_version_iat_hook,
    inspect_game_folder,
    resolve_known_game_exe,
    validate_ubiapi_dll,
)
from core.proxy_deployer import (  # noqa: E402
    DEFAULT_PROXY_RUNTIME_DIR,
    ProxyDeploymentReport,
    deploy_ach_core,
    get_deployment_manifest_entry,
    deploy_r1_proxy,
    detect_ali213_in_inspection,
    execute_ondisk_smart_rollback,
    find_installed_ach_core_carrier,
    is_universal_proxy_dll,
    is_universal_sideload_dll,
    load_deployment_manifest,
    find_installed_proxy,
    parse_proxy_log,
    QuickPlayLaunch,
    record_deployment_in_manifest,
    remove_deployment_manifest_entry,
    resolve_quick_play_launch,
    resolve_quick_play_plan,
    resolve_rollback_target,
    rollback_from_manifest_entry,
    rollback_r1_proxy,
)
from core.registry_manager import LumaPlayRegistryManager  # noqa: E402
from core.runtime_paths import (  # noqa: E402
    BUNDLE_ROOT,
    PROJECT_ROOT,
    RuntimePaths,
    get_writable_data_dir,
    resolve_runtime_root,
)
from core.save_vault import SaveVault, SnapshotMetadata, detect_save_folders  # noqa: E402
from core.schema_fetcher import (  # noqa: E402
    FetchedSchema,
    fetch_from_steam,
    import_from_local_file,
    list_ubisoft_cache_entries,
    make_slug,
    read_ubisoft_cache,
    save_profile_to_games_db,
)
from core.tray_service import TrayAutoWatchService, list_running_process_names  # noqa: E402
from core.watch_runtime import monitor_launch_session  # noqa: E402

try:
    import customtkinter as ctk  # type: ignore[import-not-found]

    HAS_CTK = True
except ImportError:
    ctk = None  # type: ignore[assignment]
    HAS_CTK = False


APP_TITLE = "Universal Ubisoft Achievements Hub"


def detect_ali213_in_game_dir(
    insp: GameFolderInspection,
    exe_dir: Path,
) -> Optional[Tuple[str, List[str]]]:
    """Return (filename, reasons) if an ALI213 loader DLL is present in the game folder."""
    return detect_ali213_in_inspection(insp, exe_dir)


@contextmanager
def _windows_dll_search_for_children() -> Iterator[None]:
    """Start a program without the DLL folder of the packaged Hub.

    PyInstaller sets it to `_internal`, and child programs inherit it: a 64-bit game would load the Hub's VCRUNTIME140.dll,
    zlib1.dll, or libcrypto-3.dll instead of the ones of Windows.
    """
    if sys.platform != "win32":
        yield
        return
    kernel32 = ctypes.WinDLL("kernel32")
    folder = ctypes.create_unicode_buffer(32768)
    kernel32.GetDllDirectoryW(len(folder), folder)
    if not folder.value:
        yield
        return
    kernel32.SetDllDirectoryW(None)
    try:
        yield
    finally:
        kernel32.SetDllDirectoryW(folder)


def snapshot_proxy_log_state(exe_dir: Path) -> Tuple[bool, Optional[int], Optional[int]]:
    """Capture (exists, mtime_ns, size) of uplay_ach_debug.log prior to launching a game."""
    log_file = exe_dir / "uplay_ach_debug.log"
    if not log_file.is_file():
        return False, None, None
    try:
        st = log_file.stat()
        return True, st.st_mtime_ns, st.st_size
    except OSError:
        return False, None, None


def monitor_proxy_launch_process(
    proc: Any,
    exe_path: Path,
    exe_dir: Path,
    on_log: Callable[[str], None],
    *,
    timeout_seconds: float = 8.0,
    poll_interval: float = 0.25,
    pre_launch_log_state: Optional[Tuple[bool, Optional[int], Optional[int]]] = None,
) -> Optional[int]:
    """Watch a newly launched game process for early exit before Light Proxy loads.

    If the process exits within `timeout_seconds` and `uplay_ach_debug.log` was not
    created or was not updated compared to `pre_launch_log_state` (both size and
    mtime_ns unchanged), logs the exit code and a clear diagnostic warning.
    Returns the exit code if the process exited early, or None if still running.
    """
    if proc is None:
        return None
    start = time.monotonic()
    deadline = start + max(0.0, float(timeout_seconds))
    sleep_step = max(0.02, float(poll_interval))
    log_file = exe_dir / "uplay_ach_debug.log"
    prev_exists, prev_mtime_ns, prev_size = (
        pre_launch_log_state if pre_launch_log_state is not None else (False, None, None)
    )

    while True:
        exit_code = proc.poll()
        if exit_code is not None:
            elapsed = time.monotonic() - start
            cur_exists, cur_mtime_ns, cur_size = snapshot_proxy_log_state(exe_dir)
            log_unchanged = (
                prev_exists
                and cur_exists
                and cur_mtime_ns == prev_mtime_ns
                and cur_size == prev_size
            )
            if not cur_exists or log_unchanged:
                detail = (
                    f"without updating pre-existing '{log_file.name}'"
                    if log_unchanged
                    else f"before '{log_file.name}' was created"
                )
                on_log(
                    f"[Proxy Watch] WARNING: '{exe_path.name}' exited early after {elapsed:.1f}s "
                    f"(exit code {exit_code}) {detail} — the process "
                    "closed before Light Proxy finished loading (possible incompatible/anti-rename "
                    "loader such as ALI213, missing DLL dependency, or antivirus block)."
                )
            return int(exit_code)
        now = time.monotonic()
        if now >= deadline:
            return None
        time.sleep(min(sleep_step, deadline - now))

# Modern cohesive dark-slate theme palette
THEME = {
    "bg_root": "#0B1120",
    "bg_header": "#111827",
    "bg_card": "#111827",
    "bg_panel": "#0F172A",
    "bg_input": "#0B1324",
    "border": "#1E293B",
    "border_strong": "#334155",
    "text_primary": "#F8FAFC",
    "text_secondary": "#CBD5E1",
    "text_muted": "#94A3B8",
    "accent": "#2563EB",
    "accent_hover": "#1D4ED8",
    "emerald": "#059669",
    "emerald_hover": "#047857",
    "emerald_soft": "#064E3B",
    "slate_btn": "#1E293B",
    "slate_btn_hover": "#334155",
    "amber": "#D97706",
    "amber_soft": "#451A03",
    "danger": "#BE123C",
    "danger_hover": "#9F1239",
    "sky": "#0284C7",
}

ADAPTER_OPTIONS = (
    "Mini_Uplay_API_Emu (R1)",
    "ach_core Universal Hook (JSONL)",
    "LumaPlay (R1)",
    "Goldberg Uplay R2",
    "Official Ubisoft Connect (.spool)",
    "RUNE Ubisoft Connect (achievements.cfg)",
)

CREDITS_TEXT = (
    f"Universal Ubisoft Achievements Hub v{APP_VERSION} is built for the PC gaming preservation and "
    "achievement-tracking community with Read & Write configuration management, automatic backups, and safety guards.\n\n"
    "Open-Source Credits & Attribution:\n"
    "  • Achievement Watcher contributors (xan105, Shirow / Achievement Watcher Next) — Desktop achievement notification overlay, Ubisoft .spool / RUNE formats & GSE Saves ecosystem\n"
    "  • PSerban93 / JokerVerse (Achievements) — Event-driven LumaPlay Registry & Uplay achievement identity research\n"
    "  • Steam006 — Uplay R1 achievement/registry research & LumaPlay architecture reference\n"
    "  • Rat431 — Ubisoft R1/R2 emulator telemetry & save format documentation\n"
    "  • demde — Mini_Uplay_API_Emu (Win11 24H2+ R1 JSON & log telemetry format)\n"
    "  • Mr_Goldberg — Goldberg SteamEmu & Uplay R2 Saves/GSE achievement format standards\n"
)


def _read_valid_games_db(path: Path) -> Optional[Dict[str, Any]]:
    """None if the content is damaged. Raises `OSError` if the file stays locked, which says nothing about it."""
    try:
        data = json.loads(read_text_with_retry(path, encoding="utf-8-sig"))
    except (json.JSONDecodeError, UnicodeDecodeError):
        return None
    if isinstance(data, dict) and isinstance(data.get("games"), list):
        return data
    return None


def _sanitize_games_db(data: Dict[str, Any], *, source: Path) -> Dict[str, Any]:
    """Normalize every game's `uplay_ids` in memory (the file on disk is left untouched)."""
    games: List[Dict[str, Any]] = []
    for entry in data.get("games", []):
        if not isinstance(entry, dict):
            log_warning(f"games_db '{source}': skipped non-object entry {entry!r:.80}")
            continue
        fixed, warnings = sanitize_game_entry(entry)
        for msg in warnings:
            log_warning(f"games_db '{source}': {msg}")
        games.append(fixed)
    out = dict(data)
    out["games"] = games
    return out


def load_games_db(
    path: Path,
    fallback_candidates: Optional[Sequence[Path]] = None,
) -> Dict[str, Any]:
    """Load `games_db.json`, safely quarantining & recovering from bundled copy if missing or corrupt."""
    target = Path(path)
    locked = False
    if target.is_file():
        try:
            data = _read_valid_games_db(target)
        except OSError as exc:
            data, locked = None, True
            log_error(f"games_db.json at '{target}' is in use ({exc}); left as it is and using the shipped list for now.")
        if data is not None:
            return _sanitize_games_db(data, source=target)
        if not locked:
            backup = quarantine_corrupt_file(target, move=True)
            log_error(
                f"Corrupt games_db.json at '{target}'; quarantined to '{backup}' and attempting recovery."
            )

    candidates: Sequence[Path] = (
        fallback_candidates
        if fallback_candidates is not None
        else (PROJECT_ROOT / "games_db.json", BUNDLE_ROOT / "games_db.json")
    )
    target_resolved = target.resolve() if target.parent.exists() else target
    for cand in candidates:
        cand_path = Path(cand)
        if not cand_path.is_file():
            continue
        try:
            if cand_path.resolve() == target_resolved:
                continue
        except OSError:
            pass
        try:
            recovered = _read_valid_games_db(cand_path)
        except OSError:
            continue
        if recovered is not None:
            if locked:  # the user's own list still exists: never write over it
                return _sanitize_games_db(recovered, source=cand_path)
            try:
                atomic_write_json(target, recovered, prefix=".gamesdb_")
                log_info(f"Recovered games_db.json from '{cand_path}' -> '{target}'")
            except OSError as exc:
                log_error(f"Loaded games_db.json from fallback '{cand_path}' (could not persist to '{target}': {exc})")
            return _sanitize_games_db(recovered, source=cand_path)

    log_error(f"No valid games_db.json found at '{target}' or fallbacks; starting with empty catalog.")
    return {"games": []}


def first_uplay_id_for_game(game: Optional[Dict[str, Any]]) -> str:
    """Return the first configured uplay_id for a game dict, or empty string if none."""
    if not isinstance(game, dict):
        return ""
    uids = game_uplay_ids(game)
    return uids[0] if uids else ""


def select_latest_restore_candidate(
    file_deployer: FileDeployer,
    dll_deployer: FileDeployer,
) -> Optional[Tuple[str, Any]]:
    """Compare latest timestamps across unrestored folder batches, standalone file backups, and DLL backups.

    Returns `("batch", BatchDeploymentRecord)`, `("file", BackupEntry)`, `("dll", BackupEntry)`, or `None`.
    """
    batch_backup_ids = file_deployer.get_batch_backup_ids()
    candidates: List[Tuple[str, str, str, Any]] = []

    for rec in file_deployer.list_folder_deployments(include_restored=False):
        candidates.append((rec.timestamp, rec.batch_id, "batch", rec))

    for b in file_deployer.list_backups():
        if b.backup_id in batch_backup_ids:
            continue
        candidates.append((b.timestamp, b.backup_id, "file", b))

    for b in dll_deployer.list_backups():
        candidates.append((b.timestamp, b.backup_id, "dll", b))

    if not candidates:
        return None
    candidates.sort(key=lambda item: (item[0], item[1]))
    _ts, _id, kind, obj = candidates[-1]
    return kind, obj


class SchemaFetcherModal:
    """Modal dialog to fetch/import an achievement schema and save directly into games_db.json."""

    def __init__(
        self,
        parent_app: "UbisoftAchHubGUI",
        initial_scan: Optional[DetectionResult] = None,
    ) -> None:
        self.app = parent_app
        self.fetched: Optional[FetchedSchema] = None
        self._cache_entries: List[Tuple[str, Path]] = []

        self.win = ctk.CTkToplevel(parent_app.root) if HAS_CTK else tk.Toplevel(parent_app.root)
        self.win.title("Add / Fetch Game Schema")
        self.win.geometry("760x620")
        self.win.minsize(680, 560)
        self.win.transient(parent_app.root)
        self.win.grab_set()
        self.win.bind("<Destroy>", self._on_destroy)

        # Fetch source variables
        self.steam_id_var = tk.StringVar(value="")
        self.cache_dir_var = tk.StringVar(value=str(parent_app.config.effective_ubisoft_cache_path()))
        self.cache_choice_var = tk.StringVar(value="")
        self.local_file_var = tk.StringVar(value="")

        # Profile fields to save to games_db.json
        inferred_name = ""
        inferred_exe = ""
        inferred_gen = "R1"
        inferred_arch = "x64"
        if initial_scan is not None:
            if initial_scan.matched_exe:
                inferred_exe = initial_scan.matched_exe.name
                inferred_name = initial_scan.matched_exe.stem
            if initial_scan.uplay_gen in ("R1", "R2"):
                inferred_gen = initial_scan.uplay_gen
            if initial_scan.arch in ("x86", "x64"):
                inferred_arch = initial_scan.arch

        self.name_var = tk.StringVar(value=inferred_name)
        self.slug_var = tk.StringVar(value=make_slug(inferred_name) if inferred_name else "")
        self.gen_var = tk.StringVar(value=inferred_gen)
        self.arch_var = tk.StringVar(value=inferred_arch)
        self.exe_var = tk.StringVar(value=inferred_exe)
        self.uplay_ids_var = tk.StringVar(value="")
        self.profile_steam_var = tk.StringVar(value="")
        self.prefix_var = tk.StringVar(value="")
        self.zpad_var = tk.StringVar(value="0")
        self.notes_var = tk.StringVar(value="")
        self.status_var = tk.StringVar(
            value="Fetch from Steam, read Ubisoft Connect local cache, or import a local .ini / .json file."
        )

        self._build_modal()
        self._scan_cache_dir()

    def _build_modal(self) -> None:
        Frame = ctk.CTkFrame if HAS_CTK else tk.Frame
        Label = ctk.CTkLabel if HAS_CTK else tk.Label
        Button = ctk.CTkButton if HAS_CTK else tk.Button
        Entry = ctk.CTkEntry if HAS_CTK else tk.Entry

        # 1. Source Tabs
        if HAS_CTK:
            src_tabs = ctk.CTkTabview(self.win, height=170)
            src_tabs.pack(fill="x", padx=12, pady=(10, 6))
            t_steam = src_tabs.add("1. Steam Fetch")
            t_cache = src_tabs.add("2. Ubisoft Local Cache")
            t_local = src_tabs.add("3. Local INI / JSON")
        else:
            src_tabs = ttk.Notebook(self.win)
            src_tabs.pack(fill="x", padx=12, pady=(10, 6))
            t_steam = tk.Frame(src_tabs)
            t_cache = tk.Frame(src_tabs)
            t_local = tk.Frame(src_tabs)
            src_tabs.add(t_steam, text="1. Steam Fetch")
            src_tabs.add(t_cache, text="2. Ubisoft Local Cache")
            src_tabs.add(t_local, text="3. Local INI / JSON")

        # Steam tab
        rs1 = Frame(t_steam, fg_color="transparent") if HAS_CTK else Frame(t_steam)
        rs1.pack(fill="x", padx=8, pady=12)
        Label(rs1, text="Steam AppID:").pack(side="left", padx=(0, 8))
        Entry(rs1, textvariable=self.steam_id_var, width=160 if HAS_CTK else 18).pack(side="left", padx=(0, 8))
        Button(rs1, text="Fetch from Steam", command=self._fetch_steam).pack(side="left", padx=4)
        Label(
            t_steam,
            text="Uses your optional Steam Web API key from Settings, or automatically falls back to keyless public Steam data.",
            anchor="w",
        ).pack(fill="x", padx=10, pady=(0, 8))

        # Ubisoft Cache tab
        rc1 = Frame(t_cache, fg_color="transparent") if HAS_CTK else Frame(t_cache)
        rc1.pack(fill="x", padx=8, pady=(8, 4))
        Label(rc1, text="Cache Folder:").pack(side="left", padx=(0, 6))
        Entry(rc1, textvariable=self.cache_dir_var).pack(side="left", fill="x", expand=True, padx=4)
        Button(rc1, text="Browse", width=70 if HAS_CTK else 8, command=self._browse_cache_dir).pack(
            side="left", padx=2
        )
        Button(rc1, text="Refresh", width=70 if HAS_CTK else 8, command=self._scan_cache_dir).pack(
            side="left", padx=2
        )

        rc2 = Frame(t_cache, fg_color="transparent") if HAS_CTK else Frame(t_cache)
        rc2.pack(fill="x", padx=8, pady=(4, 8))
        Label(rc2, text="Cache Archive:").pack(side="left", padx=(0, 6))
        self.cache_menu = self.app._make_option_menu(
            rc2, self.cache_choice_var, ["(No cache files found)"], width=300
        )
        self.cache_menu.pack(side="left", padx=(0, 8))
        Button(rc2, text="Read Cache (Read-Only)", command=self._read_cache).pack(side="left")

        # Local INI / JSON tab
        rl1 = Frame(t_local, fg_color="transparent") if HAS_CTK else Frame(t_local)
        rl1.pack(fill="x", padx=8, pady=12)
        Label(rl1, text="INI / JSON File:").pack(side="left", padx=(0, 6))
        Entry(rl1, textvariable=self.local_file_var).pack(side="left", fill="x", expand=True, padx=4)
        Button(rl1, text="Browse", width=75 if HAS_CTK else 9, command=self._browse_local_file).pack(
            side="left", padx=2
        )
        Button(rl1, text="Import File", command=self._import_local).pack(side="left", padx=4)
        Label(
            t_local,
            text="Supports .ini ([Achievements], [Map], [AchievementMap], Achievement_N = Name - Desc) and .json schemas.",
            anchor="w",
        ).pack(fill="x", padx=10, pady=(0, 8))

        # 2. Game Profile Fields (Saved into games_db.json)
        form = Frame(self.win)
        form.pack(fill="x", padx=12, pady=6)

        f1 = Frame(form, fg_color="transparent") if HAS_CTK else Frame(form)
        f1.pack(fill="x", padx=8, pady=(8, 3))
        Label(f1, text="Game Name:").pack(side="left", padx=(0, 4))
        Entry(f1, textvariable=self.name_var).pack(side="left", fill="x", expand=True, padx=(0, 8))
        Label(f1, text="Slug:").pack(side="left", padx=(0, 4))
        Entry(f1, textvariable=self.slug_var, width=160 if HAS_CTK else 18).pack(side="left")

        f2 = Frame(form, fg_color="transparent") if HAS_CTK else Frame(form)
        f2.pack(fill="x", padx=8, pady=3)
        Label(f2, text="Gen:").pack(side="left", padx=(0, 4))
        self.app._make_option_menu(f2, self.gen_var, ["R1", "R2"], width=75).pack(side="left", padx=(0, 8))
        Label(f2, text="Arch:").pack(side="left", padx=(0, 4))
        self.app._make_option_menu(f2, self.arch_var, ["x64", "x86"], width=75).pack(side="left", padx=(0, 8))
        Label(f2, text="Main Exe:").pack(side="left", padx=(0, 4))
        Entry(f2, textvariable=self.exe_var).pack(side="left", fill="x", expand=True)

        f3 = Frame(form, fg_color="transparent") if HAS_CTK else Frame(form)
        f3.pack(fill="x", padx=8, pady=3)
        Label(f3, text="Uplay IDs (comma-sep):").pack(side="left", padx=(0, 4))
        Entry(f3, textvariable=self.uplay_ids_var, width=150 if HAS_CTK else 16).pack(side="left", padx=(0, 8))
        Label(f3, text="Steam AppID:").pack(side="left", padx=(0, 4))
        Entry(f3, textvariable=self.profile_steam_var, width=105 if HAS_CTK else 12).pack(
            side="left", padx=(0, 8)
        )
        Label(f3, text="Prefix:").pack(side="left", padx=(0, 4))
        Entry(f3, textvariable=self.prefix_var, width=110 if HAS_CTK else 12).pack(side="left", padx=(0, 6))
        Label(f3, text="Zero-Pad:").pack(side="left", padx=(0, 4))
        Entry(f3, textvariable=self.zpad_var, width=45 if HAS_CTK else 4).pack(side="left")

        f4 = Frame(form, fg_color="transparent") if HAS_CTK else Frame(form)
        f4.pack(fill="x", padx=8, pady=(3, 8))
        Label(f4, text="Notes:").pack(side="left", padx=(0, 6))
        Entry(f4, textvariable=self.notes_var).pack(side="left", fill="x", expand=True)

        # 3. Preview Box
        prev_frame = Frame(self.win)
        prev_frame.pack(fill="both", expand=True, padx=12, pady=4)
        Label(prev_frame, textvariable=self.status_var, anchor="w").pack(fill="x", padx=8, pady=(6, 2))
        if HAS_CTK:
            self.preview_box = ctk.CTkTextbox(prev_frame, font=("Consolas", 11))
            self.preview_box.pack(fill="both", expand=True, padx=8, pady=(2, 8))
        else:
            self.preview_box = tk.Text(prev_frame, height=8, font=("Consolas", 10))
            self.preview_box.pack(fill="both", expand=True, padx=8, pady=(2, 8))

        # 4. Save / Cancel buttons
        bottom = Frame(self.win, fg_color="transparent") if HAS_CTK else Frame(self.win)
        bottom.pack(fill="x", padx=12, pady=(4, 10))
        Button(bottom, text="Save to games_db.json", command=self._save_profile).pack(side="right", padx=4)
        Button(bottom, text="Close", width=85 if HAS_CTK else 10, command=self.win.destroy).pack(
            side="right", padx=4
        )

    _closed = False

    def _on_destroy(self, event: Any) -> None:
        if event.widget is self.win:
            self._closed = True

    def _apply_fetched(self, schema: FetchedSchema) -> None:
        old, self.fetched = self.fetched, schema
        old_name = old.game_name if old else ""

        def _fill(var: tk.StringVar, new: str, previous: str) -> None:
            # Replace empty fields and values from the previous fetch, never the user's own text.
            if new and var.get().strip() in ("", previous):
                var.set(new)

        _fill(self.name_var, schema.game_name, old_name)
        _fill(self.slug_var, make_slug(self.name_var.get()) if self.name_var.get().strip() else "", make_slug(old_name) if old_name else "")
        _fill(self.profile_steam_var, schema.steam_appid, old.steam_appid if old else "")
        _fill(self.uplay_ids_var, schema.uplay_id, old.uplay_id if old else "")

        self._prefill_existing()

        self.status_var.set(
            f"Loaded {len(schema.achievements)} achievements from {schema.source} ({schema.game_name})."
        )
        self.preview_box.delete("1.0", "end")
        for note in schema.notes:
            self.preview_box.insert("end", f"# {note}\n")
        for idx, (slot, entry) in enumerate(schema.achievements.items()):
            if idx >= 40:
                self.preview_box.insert("end", f"... (+{len(schema.achievements) - 40} more)\n")
                break
            self.preview_box.insert(
                "end",
                f"{slot:>3s} | api={entry.get('api', slot):20s} | {entry.get('name', '')} — {entry.get('desc', '')}\n",
            )

    def _fetch_steam(self) -> None:
        appid = self.steam_id_var.get().strip()
        if not appid.isdigit():
            messagebox.showinfo("Steam Fetch", "Enter a numeric Steam AppID first.", parent=self.win)
            return
        self.status_var.set(f"Fetching Steam schema for AppID {appid}...")
        api_key = self.app.config.steam_api_key

        def _worker() -> None:
            try:
                schema = fetch_from_steam(appid, api_key=api_key, timeout=12.0)
                self.win.after(0, lambda s=schema: None if self._closed else self._apply_fetched(s))
            except Exception as exc:
                msg = str(exc)
                self.win.after(
                    0,
                    lambda m=msg: None if self._closed else (
                        self.status_var.set(f"Steam fetch failed: {m}"),
                        messagebox.showerror("Steam Fetch Failed", m, parent=self.win),
                    ),
                )

        threading.Thread(target=_worker, daemon=True).start()

    def _browse_cache_dir(self) -> None:
        chosen = filedialog.askdirectory(title="Select Ubisoft Connect Cache Folder", parent=self.win)
        if chosen:
            self.cache_dir_var.set(chosen)
            self._scan_cache_dir()

    def _scan_cache_dir(self) -> None:
        path = Path(self.cache_dir_var.get().strip() or str(DEFAULT_UBISOFT_CACHE_PATH))
        self._cache_entries = list_ubisoft_cache_entries(path)
        labels = [f"{uid} ({p.name})" for uid, p in self._cache_entries] or ["(No cache files found)"]
        self.cache_choice_var.set(labels[0])
        if HAS_CTK:
            self.cache_menu.configure(values=labels)
        else:
            menu = self.cache_menu["menu"]
            menu.delete(0, "end")
            for lbl in labels:
                menu.add_command(label=lbl, command=lambda v=lbl: self.cache_choice_var.set(v))

    def _read_cache(self) -> None:
        if not self._cache_entries:
            messagebox.showinfo(
                "Ubisoft Cache",
                "No local Ubisoft Connect cache files were found in the selected folder.",
                parent=self.win,
            )
            return
        selected_label = self.cache_choice_var.get()
        chosen_entry: Optional[Tuple[str, Path]] = None
        for uid, path in self._cache_entries:
            if f"{uid} ({path.name})" == selected_label:
                chosen_entry = (uid, path)
                break
        if chosen_entry is None:
            chosen_entry = self._cache_entries[0]
        try:
            schema = read_ubisoft_cache(uplay_id=chosen_entry[0], cache_file=chosen_entry[1])
            self._apply_fetched(schema)
        except Exception as exc:
            messagebox.showerror("Ubisoft Cache Read Failed", str(exc), parent=self.win)

    def _browse_local_file(self) -> None:
        chosen = filedialog.askopenfilename(
            title="Select Local .ini or .json Achievement Schema",
            filetypes=[("Schema files", "*.ini *.json"), ("All files", "*.*")],
            parent=self.win,
        )
        if chosen:
            self.local_file_var.set(chosen)

    def _import_local(self) -> None:
        raw = self.local_file_var.get().strip()
        if not raw:
            messagebox.showinfo("Import File", "Select a local .ini or .json file first.", parent=self.win)
            return
        try:
            schema = import_from_local_file(Path(raw), key_prefix=self.prefix_var.get())
            self._apply_fetched(schema)
        except Exception as exc:
            messagebox.showerror("Import Failed", str(exc), parent=self.win)

    _prefilled_slug = ""  # existing game whose saved values are shown in the dialog

    def _prefill_existing(self) -> bool:
        """Show the saved values of a game that is already in the list. True if a field was filled in.

        The dialog saves what it shows, so a value the user has not seen must not be lost or kept silently.
        """
        slug = make_slug(self.slug_var.get().strip() or self.name_var.get().strip())
        known = self.app._find_game_by_slug(slug)
        if known is None or slug == self._prefilled_slug:
            return False
        self._prefilled_slug = slug
        filled = False
        for var, value in (
            (self.exe_var, known.get("exe")),
            (self.uplay_ids_var, ", ".join(known.get("uplay_ids") or [])),
            (self.prefix_var, known.get("key_prefix")),
            (self.zpad_var, known.get("zero_pad")),
            (self.notes_var, known.get("notes")),
        ):
            if value and str(var.get()).strip() in ("", "0"):
                var.set(str(value))
                filled = True
        return filled

    def _save_profile(self) -> None:
        if self._prefill_existing():
            messagebox.showinfo(
                "Game Already in the List",
                "The empty fields now show the values saved for this game. Check them, then save again.",
                parent=self.win,
            )
            return
        try:
            profile: Dict[str, Any] = {
                "name": self.name_var.get().strip(),
                "slug": self.slug_var.get().strip() or self.name_var.get().strip(),
                "generation": self.gen_var.get().strip(),
                "arch": self.arch_var.get().strip(),
                "exe": self.exe_var.get().strip(),
                "uplay_ids": self.uplay_ids_var.get().strip(),
                "steam_appid": self.profile_steam_var.get().strip(),
                "key_prefix": self.prefix_var.get(),
                "zero_pad": int(self.zpad_var.get().strip() or "0"),
                "notes": self.notes_var.get().strip(),
            }
            if self.fetched and self.fetched.achievements:
                profile["achievements"] = self.fetched.achievements
                profile["achievement_count"] = len(self.fetched.achievements)
            saved = save_profile_to_games_db(self.app.db_path, profile)
            self.app._reload_games_db(select_slug=saved["slug"])
            self.app._log_threadsafe(
                f"[Schema Fetcher] Saved '{saved['name']}' ({saved.get('achievement_count', 0)} achievements) to games_db.json."
            )
            self.win.destroy()
        except Exception as exc:
            messagebox.showerror("Save Profile Failed", str(exc), parent=self.win)


class UbisoftAchHubGUI:
    """English-only 4-tab CustomTkinter Dark-Mode GUI with Read & Write managers and auto-backups."""

    def __init__(self, project_root: Path = PROJECT_ROOT, enable_tray_icon: bool = True) -> None:
        self.project_root = Path(project_root)
        self.data_root = get_writable_data_dir(self.project_root)
        self.logs_dir = self.data_root / "logs"
        self.app_log_path = setup_app_logger(self.logs_dir)
        if self.data_root.resolve() != self.project_root.resolve():
            log_info(
                f"Application folder '{self.project_root}' is not writable; "
                f"using fallback data directory '{self.data_root}'."
            )

        self.db_path = self.data_root / "games_db.json"
        self.config_path = self.data_root / "hub_config.json"
        self.vault_root = self.data_root / "save_vault"
        self.deploy_backups_root = self.data_root / "deploy_backups"
        self.mappings_dir = self.data_root / "mappings"
        self.schemas_dir = self.data_root / "schemas"

        self.config_manager = ConfigManager(self.config_path)
        self.config: HubConfig = self.config_manager.load()
        self.save_vault = SaveVault(self.vault_root)

        self.games_db = load_games_db(
            self.db_path,
            fallback_candidates=(
                self.project_root / "games_db.json",
                BUNDLE_ROOT / "games_db.json",
            ),
        )
        self.games: List[Dict[str, Any]] = list(self.games_db.get("games", []))

        self.file_deployer = FileDeployer(
            backup_root=self.deploy_backups_root,
            on_log=self._log_threadsafe,
            enforce_restrictions=False,
        )
        self.ini_manager = IniManager(enforce_restrictions=False)
        self.dll_manager = DLLManager(
            state_dir=self.deploy_backups_root / "dll_state",
            games_db=self.games_db,
            on_log=self._log_threadsafe,
            enforce_restrictions=False,
        )
        self.registry_manager = LumaPlayRegistryManager()

        self._watch_stop_event: Optional[threading.Event] = None
        self._watch_thread: Optional[threading.Thread] = None
        self._auto_watchers: Dict[str, Tuple[threading.Event, threading.Thread]] = {}
        self._ui_log_queue: queue.Queue[str] = queue.Queue()
        self._ui_status_queue: queue.Queue[str] = queue.Queue()
        self._settings_lock = threading.Lock()
        self._runtime_settings: Dict[str, Any] = {
            "gse_root": str(default_gse_saves_root()),
            "mirror_goldberg": bool(self.config.mirror_goldberg),
            "capture_engine": self.config.capture_engine,
            "ach_core_carrier": self.config.ach_core_carrier,
            "dry_run": False,
            "selected_adapter": ADAPTER_OPTIONS[0],
            "log_override": "",
        }
        self._last_scan: Optional[DetectionResult] = None
        self._last_lumaplay_deploy: Optional[LumaPlayDeploymentReport] = None
        self._last_proxy_deploy: Optional[ProxyDeploymentReport] = None
        self.runtime_paths = RuntimePaths.from_root(resolve_runtime_root())
        self._snapshots: List[SnapshotMetadata] = []
        self._detected_save_paths: List[Path] = []
        self._quitting = False

        if HAS_CTK:
            ctk.set_appearance_mode("dark")
            ctk.set_default_color_theme("blue")
            self.root = ctk.CTk()
            self.root.configure(fg_color=THEME["bg_root"])
        else:
            self.root = tk.Tk()

        self.root.title(f"{APP_TITLE} v{APP_VERSION}")
        self.root.geometry("1100x840")
        self.root.minsize(960, 720)
        for ico_cand in (
            self.project_root / "assets" / "app_icon.ico",
            BUNDLE_ROOT / "assets" / "app_icon.ico",
        ):
            if ico_cand.is_file():
                try:
                    self.root.iconbitmap(str(ico_cand))
                except Exception:
                    pass
                break
        install_tk_exception_hook(self.root, on_ui_log=self._log_threadsafe, show_dialog=True)

        self.game_labels = self._format_game_labels(self.games)

        # Tab 1: Bridge & Diagnostics variables
        self.game_dir_var = tk.StringVar(value="")
        self.selected_game_var = tk.StringVar(value=self.game_labels[0] if self.game_labels else "")
        self.selected_adapter_var = tk.StringVar(value=ADAPTER_OPTIONS[0])
        self.gse_root_var = tk.StringVar(value=str(default_gse_saves_root()))
        self.log_override_var = tk.StringVar(value="")
        self.dry_run_var = tk.BooleanVar(value=False)
        self.sim_id_var = tk.StringVar(value="45")
        self.status_var = tk.StringVar(value="Ready — Read & Write mode (auto-backups enabled)")

        # Tab 2: Files, INI & Schema Editor variables
        self.editor_file_var = tk.StringVar(value="")
        self.editor_mode_var = tk.StringVar(value="ini")  # "ini" | "gse_json"
        self.deploy_src_var = tk.StringVar(value="")
        self.deploy_dest_var = tk.StringVar(value="")
        self.schema_target_dir_var = tk.StringVar(value="")
        self.schema_prefixed_var = tk.BooleanVar(value=False)
        self.reg_ach_id_var = tk.StringVar(value="1")
        self.reg_uplay_id_var = tk.StringVar(value="")

        # Tab 3: Save Vault & Auto-Watch variables
        self.save_folder_var = tk.StringVar(value="")
        self.detected_save_choice_var = tk.StringVar(value="(Select detected save folder)")
        self.snapshot_note_var = tk.StringVar(value="")

        # Tab 3: Settings & Credits variables
        self.steam_api_key_var = tk.StringVar(value=self.config.steam_api_key)
        self.show_api_key_var = tk.BooleanVar(value=False)
        self.ubi_cache_override_var = tk.StringVar(value=self.config.ubisoft_cache_path)
        self.tray_autowatch_var = tk.BooleanVar(value=self.config.tray_autowatch_enabled)
        self.mirror_goldberg_var = tk.BooleanVar(value=self.config.mirror_goldberg)
        self.capture_engine_var = tk.StringVar(value=self.config.capture_engine)
        self.ach_core_carrier_var = tk.StringVar(value=self.config.ach_core_carrier)

        # Keep thread-safe runtime settings snapshot synchronized from main UI thread
        for _var in (
            self.gse_root_var,
            self.mirror_goldberg_var,
            self.capture_engine_var,
            self.ach_core_carrier_var,
            self.dry_run_var,
            self.selected_adapter_var,
            self.log_override_var,
        ):
            _var.trace_add("write", lambda *_a: self._sync_runtime_settings_snapshot())
        self._sync_runtime_settings_snapshot()

        self.tray_service = TrayAutoWatchService(
            get_registered_games=lambda: list(self.config.registered_games),
            on_game_launched=self._on_autowatch_game_launched,
            on_game_exited=self._on_autowatch_game_exited,
            on_open_hub=lambda: self.root.after(0, self._restore_from_tray),
            on_sync_all=lambda: self.root.after(0, self._sync_all_registered_games),
            on_quit=lambda: self.root.after(0, self._quit_application),
            on_log=self._log_threadsafe,
            poll_interval=3.0,
            enable_tray_icon=enable_tray_icon,
            # Keep the watcher alive across quick restarts and splash -> game hand-offs.
            exit_grace_seconds=10.0,
        )

        self._shown_slug = str(self.games[0].get("slug") or "") if self.games else ""
        self._build_ui()
        self._sync_reg_uplay_id_for_current_game()
        self._refresh_game_summary()
        self._refresh_detected_save_folders()
        self._refresh_snapshots_list()
        self._refresh_registered_games_list()

        if self.config.tray_autowatch_enabled:
            self.tray_service.set_enabled(True)

        self.root.protocol("WM_DELETE_WINDOW", self._on_window_close_request)
        self.root.bind("<Unmap>", self._on_window_unmap)
        if self.config_manager.unread:
            self._log_threadsafe(
                "WARNING: hub_config.json is in use by another program, so the Hub runs with default settings. "
                "Your settings are kept. Close the Hub and start it again."
            )
        self._pump_ui_queues()

    # --- Helper utilities ---

    @staticmethod
    def _format_game_labels(games: List[Dict[str, Any]]) -> List[str]:
        return [
            f"{g['name']} ({g.get('generation', 'R1')} | Steam {g.get('steam_appid', '')})"
            for g in games
        ]

    def _current_game(self) -> Dict[str, Any]:
        sel = self.selected_game_var.get()
        if sel in self.game_labels:
            return self.games[self.game_labels.index(sel)]
        if not self.games:
            raise RuntimeError(
                "games_db.json is missing or damaged, and there is no second copy of it. "
                "Extract the Hub again to restore the file."
            )
        return self.games[0]

    def _find_game_by_slug(self, slug: str) -> Optional[Dict[str, Any]]:
        for g in self.games:
            if str(g.get("slug", "")).lower() == slug.lower():
                return g
        return None

    def _reload_games_db(self, select_slug: Optional[str] = None) -> None:
        self.games_db = load_games_db(self.db_path)
        self.games = list(self.games_db.get("games", []))
        self.game_labels = self._format_game_labels(self.games)
        menus = [m for m in (getattr(self, "game_menu", None), getattr(self, "quick_game_menu", None)) if m is not None]
        for menu_widget in menus:
            if HAS_CTK:
                menu_widget.configure(values=self.game_labels)
            else:
                menu = menu_widget["menu"]
                menu.delete(0, "end")
                for lbl in self.game_labels:
                    menu.add_command(
                        label=lbl,
                        command=lambda v=lbl: (self.selected_game_var.set(v), self._on_game_changed()),
                    )
        if select_slug:
            for idx, g in enumerate(self.games):
                if g["slug"] == select_slug:
                    self.selected_game_var.set(self.game_labels[idx])
                    break
        self._on_game_changed()

    def _sync_reg_uplay_id_for_current_game(self) -> None:
        """Populate reg_uplay_id_var with the selected game's first uplay_id (still user-editable)."""
        self.reg_uplay_id_var.set(first_uplay_id_for_game(self._current_game() if self.games else None))

    _shown_slug = ""  # game that was selected before

    def _on_game_changed(self) -> None:
        slug = str(self._current_game().get("slug") or "") if self.games else ""
        if self._shown_slug and slug != self._shown_slug and self.log_override_var.get().strip():
            self.log_override_var.set("")
            self._log_threadsafe("Cleared the optional log file, because it belonged to the previous game.")
        self._shown_slug = slug
        self._sync_reg_uplay_id_for_current_game()
        self._refresh_game_summary()
        self._refresh_detected_save_folders()
        self._refresh_snapshots_list()
        self._refresh_quick_play_status()

    MAX_UI_LOG_LINES = 1000
    MAX_QUICK_LOG_LINES = 250

    def _sync_runtime_settings_snapshot(self) -> None:
        """Copy Tk settings vars into a lock-protected dict on the main thread for worker threads."""
        snapshot = {
            "gse_root": self.gse_root_var.get().strip() or str(default_gse_saves_root()),
            "mirror_goldberg": bool(self.mirror_goldberg_var.get()),
            "capture_engine": self.capture_engine_var.get().strip() or "auto",
            "ach_core_carrier": self.ach_core_carrier_var.get().strip() or "auto",
            "dry_run": bool(self.dry_run_var.get()),
            "selected_adapter": self.selected_adapter_var.get() or ADAPTER_OPTIONS[0],
            "log_override": self.log_override_var.get().strip(),
        }
        with self._settings_lock:
            self._runtime_settings = snapshot

    def _get_runtime_settings_snapshot(self) -> Dict[str, Any]:
        with self._settings_lock:
            return dict(self._runtime_settings)

    def _log_threadsafe(self, msg: str) -> None:
        log_info(msg)
        ts = time.strftime("%H:%M:%S")
        line = f"[{ts}] {msg}"
        if hasattr(self, "_ui_log_queue"):
            self._ui_log_queue.put(line)

    def _trim_textbox_lines(self, widget: Any, max_lines: int) -> None:
        try:
            line_count = int(str(widget.index("end-1c")).split(".")[0])
            if line_count > max_lines:
                excess = line_count - max_lines
                widget.delete("1.0", f"{excess + 1}.0")
        except Exception:
            pass

    def _append_log_line(self, line: str) -> None:
        if hasattr(self, "log_box"):
            self.log_box.insert("end", line + "\n")
            self._trim_textbox_lines(self.log_box, self.MAX_UI_LOG_LINES)
            self.log_box.see("end")
        if hasattr(self, "quick_log_box"):
            self.quick_log_box.configure(state="normal")
            self.quick_log_box.insert("end", line + "\n")
            self._trim_textbox_lines(self.quick_log_box, self.MAX_QUICK_LOG_LINES)
            self.quick_log_box.see("end")
            self.quick_log_box.configure(state="disabled")

    def _pump_ui_queues(self) -> None:
        """Drain background log and status queues on the main Tk thread (bounded per tick)."""
        if self._quitting:
            return
        try:
            for _ in range(100):
                try:
                    line = self._ui_log_queue.get_nowait()
                except queue.Empty:
                    break
                self._append_log_line(line)

            latest_status: Optional[str] = None
            while True:
                try:
                    latest_status = self._ui_status_queue.get_nowait()
                except queue.Empty:
                    break
            if latest_status is not None and hasattr(self, "status_var"):
                self.status_var.set(latest_status)
        except tk.TclError:
            return
        try:
            self.root.after(100, self._pump_ui_queues)
        except tk.TclError:
            pass

    def _export_diagnostics_zip(self) -> None:
        ts = time.strftime("%Y%m%d_%H%M%S", time.localtime())
        game = self._current_game() if self.games else None
        raw_dir = self.game_dir_var.get().strip()
        game_slug = str(game.get("slug") or "global").strip() if game else "global"
        safe_slug = "".join(c if (c.isalnum() or c in ("-", "_")) else "_" for c in game_slug) or "global"
        default_name = f"ubisoft_ach_hub_diag_{safe_slug}_{ts}.zip"
        chosen = filedialog.asksaveasfilename(
            title="Export Bug Report (.zip)",
            initialdir=str(self.logs_dir),
            initialfile=default_name,
            defaultextension=".zip",
            filetypes=[("ZIP Archive", "*.zip")],
        )
        if not chosen:
            return
        try:
            has_luma = (self.runtime_paths.root_dir / "lumaplay" / "x64" / "LumaPlay_x64.exe").is_file()
            build_mode = "full" if has_luma else "public"
            out_path = export_diagnostic_bundle(
                output_zip_path=Path(chosen),
                game_entry=game,
                game_dir=Path(raw_dir) if raw_dir else None,
                build_mode=build_mode,
                app_log_path=get_log_file_path(),
                luma_ready=bool(raw_dir) and self._is_lumaplay_ready_in_folder(Path(raw_dir))[0],
                capture_engine=self.capture_engine_var.get(),
                ach_core_carrier=self.ach_core_carrier_var.get(),
            )
            self._log_threadsafe(f"[Diagnostics] Exported PII-scrubbed bug report -> {out_path}")
            messagebox.showinfo(
                "Bug Report Exported",
                f"Saved PII-scrubbed diagnostic bundle to:\n{out_path}\n\n"
                "(User profile paths, usernames, emails, and Steam API keys were automatically scrubbed; "
                "player saves and achievements.json are never included.)",
            )
        except Exception as exc:
            self._log_threadsafe(f"[Diagnostics] Export failed: {exc}")
            messagebox.showerror("Diagnostics Export Failed", str(exc))

    def _open_app_log(self) -> None:
        log_file = get_log_file_path()
        log_file.parent.mkdir(parents=True, exist_ok=True)
        if not log_file.exists():
            log_info("Opened application log file.")
        try:
            if os.name == "nt":
                os.startfile(str(log_file))  # type: ignore[attr-defined]
            else:
                subprocess.Popen(["xdg-open", str(log_file)])
        except OSError as exc:
            messagebox.showinfo("Application Log", f"Log file location:\n{log_file}\n({exc})")

    def _count_unlocked_gse(self, steam_appid: str) -> int:
        if not steam_appid or not str(steam_appid).isdigit():
            return 0
        gse_root = Path(self.gse_root_var.get().strip() or str(default_gse_saves_root()))
        ach_file = gse_root / str(steam_appid) / "achievements.json"
        if not ach_file.is_file():
            return 0
        try:
            data = json.loads(ach_file.read_text(encoding="utf-8-sig", errors="replace"))
        except (OSError, ValueError):
            return 0
        if not isinstance(data, dict):
            return 0
        return sum(1 for v in data.values() if isinstance(v, dict) and bool(v.get("earned")))

    def _set_status_threadsafe(self, text: str) -> None:
        if hasattr(self, "_ui_status_queue"):
            self._ui_status_queue.put(text)

    def _make_option_menu(
        self,
        parent: Any,
        variable: tk.StringVar,
        values: List[str],
        width: int = 180,
        command: Any = None,
    ) -> Any:
        if HAS_CTK:
            return ctk.CTkOptionMenu(
                parent,
                variable=variable,
                values=values,
                width=width,
                height=32,
                corner_radius=8,
                fg_color=THEME["slate_btn"],
                button_color=THEME["accent"],
                button_hover_color=THEME["accent_hover"],
                dropdown_fg_color=THEME["bg_card"],
                dropdown_hover_color=THEME["slate_btn_hover"],
                text_color=THEME["text_primary"],
                command=command,
            )
        return tk.OptionMenu(parent, variable, *values, command=command)

    def _build_writer(self) -> GSESavesWriter:
        snap = self._get_runtime_settings_snapshot()
        gse_root = Path(snap["gse_root"] or str(default_gse_saves_root()))
        return GSESavesWriter(
            gse_saves_root=gse_root,
            mirror_goldberg_steam=bool(snap["mirror_goldberg"]),
            dry_run=bool(snap["dry_run"]),
            relock_log=self.data_root / "relock_times.json",
        )

    def _build_adapter(self, adapter_choice: Optional[str] = None, *, use_log_override: bool = True) -> BaseAdapter:
        snap = self._get_runtime_settings_snapshot()
        choice = adapter_choice or snap["selected_adapter"]
        log_override = snap["log_override"]
        log_path = Path(log_override) if log_override and use_log_override else None

        if choice in ("ach_core Universal Hook (JSONL)", "ach_core_events", "ach_core"):
            return AchCoreEventsAdapter(
                events_path=log_path,
                mappings_dir=self.mappings_dir,
                on_log=self._log_threadsafe,
            )
        if choice == "LumaPlay (R1)":
            return LumaPlayAdapter(mappings_dir=self.mappings_dir, on_log=self._log_threadsafe)
        if choice == "Goldberg Uplay R2":
            return GoldbergR2Adapter(
                log_path=log_path,
                mappings_dir=self.mappings_dir,
                on_log=self._log_threadsafe,
            )
        if choice == "Official Ubisoft Connect (.spool)":
            return UbisoftSpoolAdapter(
                mappings_dir=self.mappings_dir,
                on_log=self._log_threadsafe,
            )
        if choice == "RUNE Ubisoft Connect (achievements.cfg)":
            return RuneUplayAdapter(
                mappings_dir=self.mappings_dir,
                on_log=self._log_threadsafe,
            )
        return MiniUplayR1Adapter(
            log_path=log_path,
            mappings_dir=self.mappings_dir,
            on_log=self._log_threadsafe,
        )

    # --- UI Construction (3 Clean Tabs) ---

    def _build_ui(self) -> None:
        Frame = ctk.CTkFrame if HAS_CTK else tk.Frame
        Label = ctk.CTkLabel if HAS_CTK else tk.Label
        Button = ctk.CTkButton if HAS_CTK else tk.Button

        # Sleek modern header bar
        if HAS_CTK:
            header = ctk.CTkFrame(
                self.root,
                fg_color=THEME["bg_header"],
                border_width=1,
                border_color=THEME["border"],
                corner_radius=12,
            )
        else:
            header = Frame(self.root)
        header.pack(fill="x", padx=16, pady=(12, 6))

        # Pack right_wrap FIRST so Export Bug Report / App Log never clip at default/min window width
        right_wrap = Frame(header, fg_color="transparent") if HAS_CTK else Frame(header)
        right_wrap.pack(side="right", padx=(6, 14), pady=8)
        if HAS_CTK:
            ctk.CTkButton(
                right_wrap,
                text="Export Bug Report",
                width=124,
                height=30,
                corner_radius=8,
                fg_color=THEME["slate_btn"],
                hover_color=THEME["slate_btn_hover"],
                border_width=1,
                border_color=THEME["border_strong"],
                font=("Segoe UI", 11, "bold"),
                command=self._export_diagnostics_zip,
            ).pack(side="right", padx=(6, 0))
            ctk.CTkButton(
                right_wrap,
                text="App Log",
                width=78,
                height=30,
                corner_radius=8,
                fg_color=THEME["slate_btn"],
                hover_color=THEME["slate_btn_hover"],
                border_width=1,
                border_color=THEME["border_strong"],
                font=("Segoe UI", 11, "bold"),
                command=self._open_app_log,
            ).pack(side="right", padx=(6, 0))
            ctk.CTkLabel(
                right_wrap,
                text="Auto-Backup Active",
                font=("Segoe UI", 11, "bold"),
                fg_color=THEME["emerald_soft"],
                text_color="#6EE7B7",
                corner_radius=8,
                padx=10,
                pady=4,
            ).pack(side="right")
        else:
            Button(right_wrap, text="Export Bug Report", command=self._export_diagnostics_zip).pack(side="right", padx=(6, 0))
            Button(right_wrap, text="App Log", command=self._open_app_log).pack(side="right", padx=(8, 0))
            Label(right_wrap, text="Auto-Backup Active", font=("Segoe UI", 9)).pack(side="right")

        brand_wrap = Frame(header, fg_color="transparent") if HAS_CTK else Frame(header)
        brand_wrap.pack(side="left", padx=(14, 6), pady=10, fill="x", expand=True)
        Label(
            brand_wrap,
            text=APP_TITLE,
            font=("Segoe UI", 18, "bold") if HAS_CTK else ("Segoe UI", 14, "bold"),
            **({"text_color": THEME["text_primary"]} if HAS_CTK else {}),
        ).pack(side="left")

        if HAS_CTK:
            ctk.CTkLabel(
                brand_wrap,
                text=f"  v{APP_VERSION}  ",
                font=("Segoe UI", 11, "bold"),
                fg_color=THEME["accent"],
                text_color="#FFFFFF",
                corner_radius=6,
            ).pack(side="left", padx=(10, 0))
            ctk.CTkLabel(
                brand_wrap,
                text="Orbit  •  Uplay R1  •  Uplay R2  →  GSE Saves",
                font=("Segoe UI", 11),
                text_color=THEME["text_muted"],
            ).pack(side="left", padx=(10, 0))

        if HAS_CTK:
            self.tabs = ctk.CTkTabview(
                self.root,
                fg_color=THEME["bg_root"],
                segmented_button_fg_color=THEME["bg_header"],
                segmented_button_selected_color=THEME["accent"],
                segmented_button_selected_hover_color=THEME["accent_hover"],
                segmented_button_unselected_color=THEME["bg_header"],
                segmented_button_unselected_hover_color=THEME["slate_btn"],
                text_color=THEME["text_primary"],
                corner_radius=12,
                border_width=1,
                border_color=THEME["border"],
            )
            self.tabs.pack(fill="both", expand=True, padx=16, pady=4)
            tab_quick = self.tabs.add("Quick Play")
            tab_bridge = self.tabs.add("Bridge & Diagnostics")
            tab_editor = self.tabs.add("Files, INI & Schema Editor")
            tab_vault = self.tabs.add("Save Vault & Auto-Watch")
            tab_settings = self.tabs.add("Settings & Credits")
        else:
            self.tabs = ttk.Notebook(self.root)
            self.tabs.pack(fill="both", expand=True, padx=14, pady=4)
            tab_quick = tk.Frame(self.tabs)
            tab_bridge = tk.Frame(self.tabs)
            tab_editor = tk.Frame(self.tabs)
            tab_vault = tk.Frame(self.tabs)
            tab_settings = tk.Frame(self.tabs)
            self.tabs.add(tab_quick, text="Quick Play")
            self.tabs.add(tab_bridge, text="Bridge & Diagnostics")
            self.tabs.add(tab_editor, text="Files, INI & Schema Editor")
            self.tabs.add(tab_vault, text="Save Vault & Auto-Watch")
            self.tabs.add(tab_settings, text="Settings & Credits")

        self._build_quick_play_tab(tab_quick)
        self._build_bridge_tab(tab_bridge)
        self._build_editor_deploy_tab(tab_editor)
        self._build_vault_autowatch_tab(tab_vault)
        self._build_settings_credits_tab(tab_settings)
        self._refresh_quick_play_status()

        # Sleek Status Bar
        if HAS_CTK:
            status_bar = ctk.CTkFrame(
                self.root,
                fg_color=THEME["bg_header"],
                border_width=1,
                border_color=THEME["border"],
                corner_radius=10,
            )
        else:
            status_bar = Frame(self.root)
        status_bar.pack(fill="x", padx=16, pady=(2, 10))
        Label(
            status_bar,
            textvariable=self.status_var,
            anchor="w",
            **({"text_color": THEME["text_muted"], "font": ("Segoe UI", 11)} if HAS_CTK else {}),
        ).pack(side="left", fill="x", expand=True, padx=12, pady=5)
        if HAS_CTK:
            ctk.CTkLabel(
                status_bar,
                text=f"Log: {self.app_log_path.name}",
                font=("Consolas", 10),
                text_color=THEME["text_muted"],
            ).pack(side="right", padx=12, pady=5)

        self._log_threadsafe(
            f"[Ready] {APP_TITLE} v{APP_VERSION} initialized ({len(self.games)} games loaded). "
            f"Persistent log: {self.app_log_path}"
        )

    def _make_card(self, parent: Any) -> Any:
        if HAS_CTK:
            return ctk.CTkFrame(
                parent,
                fg_color=THEME["bg_card"],
                border_width=1,
                border_color=THEME["border"],
                corner_radius=12,
            )
        return tk.Frame(parent)

    def _make_step_header(self, card: Any, step_num: str, title: str, subtitle: str = "") -> None:
        Frame = ctk.CTkFrame if HAS_CTK else tk.Frame
        Label = ctk.CTkLabel if HAS_CTK else tk.Label
        row = Frame(card, fg_color="transparent") if HAS_CTK else Frame(card)
        row.pack(fill="x", padx=14, pady=(12, 6))
        if HAS_CTK:
            ctk.CTkLabel(
                row,
                text=f" {step_num} ",
                font=("Segoe UI", 11, "bold"),
                fg_color=THEME["accent"],
                text_color="#FFFFFF",
                corner_radius=6,
                width=24,
            ).pack(side="left", padx=(0, 8))
            ctk.CTkLabel(
                row,
                text=title,
                font=("Segoe UI", 14, "bold"),
                text_color=THEME["text_primary"],
            ).pack(side="left")
            if subtitle:
                ctk.CTkLabel(
                    row,
                    text=f"  —  {subtitle}",
                    font=("Segoe UI", 11),
                    text_color=THEME["text_muted"],
                ).pack(side="left")
        else:
            Label(row, text=f"{step_num}. {title}", font=("Segoe UI", 12, "bold"), anchor="w").pack(side="left")

    def _build_quick_play_tab(self, parent: Any) -> None:
        Frame = ctk.CTkFrame if HAS_CTK else tk.Frame
        Label = ctk.CTkLabel if HAS_CTK else tk.Label
        Button = ctk.CTkButton if HAS_CTK else tk.Button
        Entry = ctk.CTkEntry if HAS_CTK else tk.Entry
        Check = ctk.CTkCheckBox if HAS_CTK else tk.Checkbutton

        sub_font = ("Segoe UI", 12) if HAS_CTK else ("Segoe UI", 10)
        big_btn_font = ("Segoe UI", 15, "bold") if HAS_CTK else ("Segoe UI", 12, "bold")

        # Card 1: Select Game Folder & Auto-Detect
        card1 = self._make_card(parent)
        card1.pack(fill="x", padx=10, pady=(10, 6))
        self._make_step_header(card1, "1", "Select Your Game Folder", "Root folder or bin\\ subfolder")

        r1 = Frame(card1, fg_color="transparent") if HAS_CTK else Frame(card1)
        r1.pack(fill="x", padx=14, pady=(2, 6))
        if HAS_CTK:
            ctk.CTkEntry(
                r1,
                textvariable=self.game_dir_var,
                placeholder_text=r"e.g. C:\games\Far Cry 4  or  C:\games\Scott Pilgrim vs The World CE",
                fg_color=THEME["bg_input"],
                border_color=THEME["border_strong"],
                height=34,
                corner_radius=8,
            ).pack(side="left", fill="x", expand=True, padx=(0, 8))
            ctk.CTkButton(
                r1,
                text="Browse Folder",
                width=124,
                height=34,
                corner_radius=8,
                fg_color=THEME["slate_btn"],
                hover_color=THEME["slate_btn_hover"],
                border_width=1,
                border_color=THEME["border_strong"],
                command=self._quick_browse_and_scan,
            ).pack(side="left", padx=3)
            ctk.CTkButton(
                r1,
                text="Auto-Detect",
                width=114,
                height=34,
                corner_radius=8,
                fg_color=THEME["accent"],
                hover_color=THEME["accent_hover"],
                font=("Segoe UI", 12, "bold"),
                command=self._scan_game_dir,
            ).pack(side="left", padx=(3, 0))
        else:
            Entry(r1, textvariable=self.game_dir_var).pack(side="left", fill="x", expand=True, padx=(0, 8))
            Button(r1, text="Browse Folder", width=14, command=self._quick_browse_and_scan).pack(side="left", padx=3)
            Button(r1, text="Auto-Detect", width=13, command=self._scan_game_dir).pack(side="left", padx=3)

        r1b = Frame(card1, fg_color="transparent") if HAS_CTK else Frame(card1)
        r1b.pack(fill="x", padx=14, pady=(2, 12))
        Label(
            r1b,
            text="Game Profile:",
            font=sub_font,
            **({"text_color": THEME["text_secondary"]} if HAS_CTK else {}),
        ).pack(side="left", padx=(0, 8))
        self.quick_game_menu = self._make_option_menu(
            r1b,
            self.selected_game_var,
            self.game_labels,
            width=390,
            command=lambda _v: self._on_game_changed(),
        )
        self.quick_game_menu.pack(side="left", padx=(0, 8))
        if HAS_CTK:
            ctk.CTkButton(
                r1b,
                text="+ Fetch Game from Steam",
                width=190,
                height=32,
                corner_radius=8,
                fg_color=THEME["slate_btn"],
                hover_color=THEME["slate_btn_hover"],
                border_width=1,
                border_color=THEME["border_strong"],
                command=self._open_schema_fetcher_modal,
            ).pack(side="left")
        else:
            Button(r1b, text="+ Fetch Game from Steam", width=22, command=self._open_schema_fetcher_modal).pack(
                side="left"
            )

        # Card 2: Achievement Output Path (GSE Saves + Optional Goldberg Mirror)
        card2 = self._make_card(parent)
        card2.pack(fill="x", padx=10, pady=6)
        self._make_step_header(card2, "2", "Achievement Output Path", "Watched live by Achievement Watcher")

        r2 = Frame(card2, fg_color="transparent") if HAS_CTK else Frame(card2)
        r2.pack(fill="x", padx=14, pady=(2, 12))
        Label(
            r2,
            text="GSE Saves:",
            font=sub_font,
            **({"text_color": THEME["text_secondary"]} if HAS_CTK else {}),
        ).pack(side="left", padx=(0, 8))
        if HAS_CTK:
            ctk.CTkEntry(
                r2,
                textvariable=self.gse_root_var,
                fg_color=THEME["bg_input"],
                border_color=THEME["border_strong"],
                height=34,
                corner_radius=8,
            ).pack(side="left", fill="x", expand=True, padx=(0, 8))
            ctk.CTkCheckBox(
                r2,
                text="Also Mirror Goldberg",
                variable=self.mirror_goldberg_var,
                fg_color=THEME["accent"],
                hover_color=THEME["accent_hover"],
                command=self._on_quick_mirror_goldberg_toggle,
            ).pack(side="left", padx=8)
            ctk.CTkButton(
                r2,
                text="Open Folder",
                width=108,
                height=34,
                corner_radius=8,
                fg_color=THEME["slate_btn"],
                hover_color=THEME["slate_btn_hover"],
                border_width=1,
                border_color=THEME["border_strong"],
                command=self._open_gse_folder,
            ).pack(side="left", padx=(4, 0))
        else:
            Entry(r2, textvariable=self.gse_root_var).pack(side="left", fill="x", expand=True, padx=(0, 8))
            Check(
                r2,
                text="Also Mirror Goldberg Saves",
                variable=self.mirror_goldberg_var,
                command=self._on_quick_mirror_goldberg_toggle,
            ).pack(side="left", padx=6)
            Button(r2, text="Open Folder", width=12, command=self._open_gse_folder).pack(side="left", padx=3)

        # Card 3: Diagnostic Overview + One-Click Setup & Play
        card3 = self._make_card(parent)
        card3.pack(fill="both", expand=True, padx=10, pady=(6, 10))
        self._make_step_header(card3, "3", "Setup & Play", "Automatic R1 / R2 / Orbit detection & safe backup")

        # Elevated status & progress panel inside Card 3
        if HAS_CTK:
            status_panel = ctk.CTkFrame(
                card3,
                fg_color=THEME["bg_panel"],
                border_width=1,
                border_color=THEME["border_strong"],
                corner_radius=10,
            )
        else:
            status_panel = Frame(card3)
        status_panel.pack(fill="x", padx=14, pady=(2, 12))

        top_badge_row = Frame(status_panel, fg_color="transparent") if HAS_CTK else Frame(status_panel)
        top_badge_row.pack(fill="x", padx=12, pady=(10, 4))
        if HAS_CTK:
            self.quick_badge_label = ctk.CTkLabel(
                top_badge_row,
                text="  SELECT FOLDER  ",
                font=("Segoe UI", 11, "bold"),
                fg_color=THEME["slate_btn"],
                text_color=THEME["text_secondary"],
                corner_radius=6,
                padx=8,
                pady=3,
            )
            self.quick_badge_label.pack(side="left")
            self.quick_progress_label = ctk.CTkLabel(
                top_badge_row,
                text="0 / 0 unlocked in GSE Saves",
                font=("Segoe UI", 11, "bold"),
                text_color=THEME["text_muted"],
            )
            self.quick_progress_label.pack(side="right")
        else:
            self.quick_badge_label = Label(top_badge_row, text="SELECT FOLDER")
            self.quick_badge_label.pack(side="left")
            self.quick_progress_label = Label(top_badge_row, text="0 / 0 unlocked")
            self.quick_progress_label.pack(side="right")

        self.quick_status_label = Label(
            status_panel,
            text="Pick a game folder above — the Hub detects 32-bit/64-bit, Orbit, R1 & R2 automatically.",
            font=sub_font,
            justify="left",
            anchor="w",
            **({"text_color": THEME["text_secondary"]} if HAS_CTK else {}),
        )
        self.quick_status_label.pack(fill="x", padx=12, pady=(2, 8))

        if HAS_CTK:
            self.quick_progress_bar = ctk.CTkProgressBar(
                status_panel,
                height=8,
                corner_radius=4,
                fg_color=THEME["bg_input"],
                progress_color=THEME["emerald"],
            )
            self.quick_progress_bar.set(0.0)
            self.quick_progress_bar.pack(fill="x", padx=12, pady=(0, 10))

        # Primary Hero CTA button
        if HAS_CTK:
            self.quick_play_btn = ctk.CTkButton(
                card3,
                text="▶   Setup & Play Now (Auto)",
                font=big_btn_font,
                height=48,
                corner_radius=10,
                fg_color=THEME["accent"],
                hover_color=THEME["accent_hover"],
                text_color="#FFFFFF",
                command=self._quick_setup_and_play,
            )
            self.quick_play_btn.pack(fill="x", padx=14, pady=(0, 10))
        else:
            self.quick_play_btn = Button(
                card3,
                text="Setup & Play Now (Auto)",
                font=big_btn_font,
                command=self._quick_setup_and_play,
            )
            self.quick_play_btn.pack(fill="x", padx=14, pady=(0, 10))

        # Secondary Action Bar
        r3 = Frame(card3, fg_color="transparent") if HAS_CTK else Frame(card3)
        r3.pack(fill="x", padx=14, pady=(0, 10))
        if HAS_CTK:
            sec_style = dict(
                height=34,
                corner_radius=8,
                fg_color=THEME["slate_btn"],
                hover_color=THEME["slate_btn_hover"],
                border_width=1,
                border_color=THEME["border_strong"],
                font=("Segoe UI", 12),
            )
            ctk.CTkButton(r3, text="Install ach_core", command=self._one_click_setup_ach_core, **sec_style).pack(
                side="left", padx=(0, 8)
            )
            ctk.CTkButton(r3, text="Install Light Proxy", command=self._one_click_setup_r1_proxy, **sec_style).pack(
                side="left", padx=(0, 8)
            )
            ctk.CTkButton(r3, text="Install LumaPlay", command=self._one_click_setup_lumaplay, **sec_style).pack(
                side="left", padx=(0, 8)
            )
            ctk.CTkButton(
                r3,
                text="Check Game Log",
                command=self._check_lumaplay_log,
                height=34,
                corner_radius=8,
                fg_color=THEME["sky"],
                hover_color=THEME["accent_hover"],
                font=("Segoe UI", 12, "bold"),
            ).pack(side="left", padx=(0, 8))
            ctk.CTkButton(r3, text="Open App Log", command=self._open_app_log, **sec_style).pack(
                side="left", padx=(0, 8)
            )
            ctk.CTkButton(
                r3,
                text="Rollback Last Setup",
                command=self._rollback_lumaplay_setup,
                height=34,
                corner_radius=8,
                fg_color=THEME["danger"],
                hover_color=THEME["danger_hover"],
                font=("Segoe UI", 12, "bold"),
            ).pack(side="right")
        else:
            Button(r3, text="Install ach_core", command=self._one_click_setup_ach_core).pack(side="left", padx=(0, 8))
            Button(r3, text="Install Light Proxy", command=self._one_click_setup_r1_proxy).pack(side="left", padx=(0, 8))
            Button(r3, text="Install LumaPlay", command=self._one_click_setup_lumaplay).pack(side="left", padx=(0, 8))
            Button(r3, text="Check Game Log", command=self._check_lumaplay_log).pack(side="left", padx=(0, 8))
            Button(r3, text="Open App Log", command=self._open_app_log).pack(side="left", padx=(0, 8))
            Button(r3, text="Rollback Last Setup", command=self._rollback_lumaplay_setup).pack(side="right")

        # Compact live activity strip at bottom of Quick Play
        if HAS_CTK:
            ctk.CTkLabel(
                card3,
                text="Recent Activity (also saved to logs/ubisoft_ach_hub.log)",
                font=("Segoe UI", 11, "bold"),
                text_color=THEME["text_muted"],
                anchor="w",
            ).pack(fill="x", padx=14, pady=(2, 3))
            self.quick_log_box = ctk.CTkTextbox(
                card3,
                height=110,
                font=("Consolas", 11),
                fg_color=THEME["bg_input"],
                border_width=1,
                border_color=THEME["border"],
                text_color="#CBD5E1",
                corner_radius=8,
            )
            self.quick_log_box.pack(fill="both", expand=True, padx=14, pady=(0, 12))
            self.quick_log_box.configure(state="disabled")

    def _quick_browse_and_scan(self) -> None:
        self._browse_game_dir()
        if self.game_dir_var.get().strip():
            self._scan_game_dir()

    def _resolve_main_exe_for_game(self, game_dir: Path) -> Optional[Path]:
        """Prefer the selected game's known executable (or its DX11 variant) if present in game_dir."""
        game = self._current_game() if self.games else None
        if not game:
            return None
        return resolve_known_game_exe(game_dir, str(game.get("exe", "") or ""))

    def _refresh_quick_play_status(self) -> None:
        if not hasattr(self, "quick_status_label"):
            return
        game = self._current_game() if self.games else None
        raw_dir = self.game_dir_var.get().strip()
        game_name = game["name"] if game else "None"
        ach_count = len(game.get("achievements", {})) if game else 0
        steam_id = str(game.get("steam_appid", "-") or "-") if game else "-"
        unlocked_count = self._count_unlocked_gse(steam_id)

        if hasattr(self, "quick_progress_label"):
            self.quick_progress_label.configure(
                text=f"{unlocked_count} / {ach_count} unlocked in GSE Saves"
            )
        if HAS_CTK and hasattr(self, "quick_progress_bar"):
            ratio = (unlocked_count / ach_count) if ach_count > 0 else 0.0
            self.quick_progress_bar.set(min(1.0, max(0.0, ratio)))

        if not raw_dir or not Path(raw_dir).is_dir():
            if hasattr(self, "quick_badge_label"):
                if HAS_CTK:
                    self.quick_badge_label.configure(
                        text="  SELECT FOLDER  ",
                        fg_color=THEME["slate_btn"],
                        text_color=THEME["text_secondary"],
                    )
                else:
                    self.quick_badge_label.configure(text="SELECT FOLDER")
            if HAS_CTK and hasattr(self, "quick_play_btn"):
                self.quick_play_btn.configure(
                    text="▶   Setup & Play Now (Auto)",
                    fg_color=THEME["accent"],
                    hover_color=THEME["accent_hover"],
                )
            self.quick_status_label.configure(
                text=(
                    f"Game: {game_name}  (Steam {steam_id}  |  {ach_count} achievements)\n"
                    "Folder: Not selected yet — click 'Browse Folder' to choose your game directory."
                )
            )
            return

        gdir = Path(raw_dir)
        insp = inspect_game_folder(gdir, main_exe=self._resolve_main_exe_for_game(gdir))
        exe_name = insp.main_exe.name if insp.main_exe else "Not detected"
        arch = insp.arch or "?"
        profile = insp.profile or "?"

        strict_sig = bool(insp.main_exe and insp.main_exe.name.lower() in STRICT_DLL_SIGNATURE_EXES)
        luma_ready, _lp_exe, _reason = self._is_lumaplay_ready_in_folder(gdir)
        plan = resolve_quick_play_plan(
            insp,
            strict_sig=strict_sig,
            luma_ready=luma_ready,
            capture_engine=self.capture_engine_var.get(),
            ach_core_carrier=self.ach_core_carrier_var.get(),
        )

        status_line = plan.status_line
        badge_text = plan.badge_text
        cta_text = plan.cta_text
        if plan.badge_tone == "emerald":
            badge_bg = THEME["emerald_soft"]
            badge_fg = "#6EE7B7"
            cta_bg = THEME["emerald"]
            cta_hover = THEME["emerald_hover"]
        elif plan.badge_tone == "amber":
            badge_bg = THEME["amber_soft"]
            badge_fg = "#FCD34D"
            cta_bg = THEME["amber"]
            cta_hover = THEME["amber"]
        else:
            badge_bg = THEME["sky"]
            badge_fg = "#FFFFFF"
            cta_bg = THEME["accent"]
            cta_hover = THEME["accent_hover"]

        ach_warning = ""
        if insp.exe_report and insp.exe_report.imported_uplay_functions:
            fns = set(insp.exe_report.imported_uplay_functions)
            has_visible_startup = bool(
                fns & {"UPLAY_Init", "UPLAY_Startup", "UPLAY_Start", "UPLAY_StartCN", "UPC_Init"}
            )
            if has_visible_startup and not (
                fns
                & {
                    "UPLAY_ACH_EarnAchievement",
                    "UPLAY_ACH_Write",
                    "UPLAY_WIN_SetActionsCompleted",
                    "UPC_AchievementUnlock",
                }
            ):
                badge_text = "  WARNING • NO ACH API  "
                badge_bg = THEME["amber_soft"]
                badge_fg = "#FCD34D"
                ach_warning = (
                    "\nWARNING: This EXE build does not import UPLAY_ACH_* / UPC_AchievementUnlock — "
                    "achievements may not unlock on this version!"
                )

        if hasattr(self, "quick_badge_label"):
            if HAS_CTK:
                self.quick_badge_label.configure(text=badge_text, fg_color=badge_bg, text_color=badge_fg)
            else:
                self.quick_badge_label.configure(text=badge_text.strip())
        if HAS_CTK and hasattr(self, "quick_play_btn"):
            self.quick_play_btn.configure(text=cta_text, fg_color=cta_bg, hover_color=cta_hover)

        self.quick_status_label.configure(
            text=(
                f"Game: {game_name}  (Steam {steam_id}  |  {ach_count} achievements)\n"
                f"Detected EXE: {exe_name}  |  Arch: {arch}  |  Profile: {profile}\n"
                f"{status_line}{ach_warning}"
            )
        )

    def _launch_executable(self, exe_path: Path, cwd: Path) -> Optional[subprocess.Popen]:
        """Launch a Windows executable, falling back to ShellExecuteW('runas') on WinError 740."""
        try:
            with _windows_dll_search_for_children():
                return subprocess.Popen([str(exe_path)], cwd=str(cwd))
        except OSError as exc:
            if os.name == "nt" and getattr(exc, "winerror", None) == 740:
                ret = ctypes.windll.shell32.ShellExecuteW(
                    None, "runas", str(exe_path), None, str(cwd), 1
                )
                if ret <= 32:
                    raise OSError(f"Elevated launch (ShellExecuteW) failed with code {ret}") from exc
                return None
            else:
                raise

    def _start_proxy_launch_monitor(
        self,
        proc: Optional[subprocess.Popen],
        exe_path: Path,
        exe_dir: Path,
        *,
        timeout_seconds: float = 8.0,
        pre_launch_log_state: Optional[Tuple[bool, Optional[int], Optional[int]]] = None,
    ) -> Optional[threading.Thread]:
        """Monitor a proxy-launched game process for 8s to catch early exit before proxy load."""
        if proc is None:
            return None
        thread = threading.Thread(
            target=monitor_proxy_launch_process,
            args=(proc, exe_path, exe_dir, self._log_threadsafe),
            kwargs={
                "timeout_seconds": timeout_seconds,
                "pre_launch_log_state": pre_launch_log_state,
            },
            name="ProxyLaunchMonitor",
            daemon=True,
        )
        thread.start()
        return thread

    # Stop event of the running Quick Play process monitor, if any.
    _launch_session_stop: Optional[threading.Event] = None

    def _restart_watcher(self) -> None:
        """Start the live watcher with the current adapter, replacing one that is still running."""
        if self._watch_thread and self._watch_thread.is_alive():
            self._stop_watcher()
        self._start_watcher()

    def _stop_launch_session(self) -> None:
        if self._launch_session_stop is not None:
            self._launch_session_stop.set()
            self._launch_session_stop = None

    def _start_launch_session(self, launch: QuickPlayLaunch) -> threading.Thread:
        """Track the game together with its launcher; stop the live watcher only when both are gone."""
        self._stop_launch_session()
        session_stop = threading.Event()
        self._launch_session_stop = session_stop
        watcher_stop = getattr(self, "_watch_stop_event", None)
        game = self._current_game()
        adapter_name = self.selected_adapter_var.get()
        raw_dir = self.game_dir_var.get().strip()
        game_dir = Path(raw_dir) if raw_dir else None

        def _worker() -> None:
            outcome = monitor_launch_session(
                launch.game_exe.name,
                launch.watch_exes,
                list_running_process_names,
                session_stop,
                self._log_threadsafe,
            )
            if outcome != "exited" or session_stop.is_set():
                return
            if watcher_stop is not None:
                watcher_stop.set()
            try:
                self._build_adapter(adapter_name).sync_existing(
                    game, self._build_writer(), game_dir=game_dir
                )
            except Exception as exc:
                self._log_threadsafe(f"[Quick Play Watch] Final sync failed: {exc}")
            self._log_threadsafe("[Quick Play Watch] Game closed; final sync done, watcher stopped.")

        thread = threading.Thread(target=_worker, name="QuickPlaySession", daemon=True)
        thread.start()
        return thread

    def _quick_setup_and_play(self) -> None:
        raw_dir = self.game_dir_var.get().strip()
        if not raw_dir or not Path(raw_dir).is_dir():
            messagebox.showinfo("Quick Play", "Please select a game folder first (Step 1).")
            return
        gdir = Path(raw_dir)
        insp = inspect_game_folder(gdir, main_exe=self._resolve_main_exe_for_game(gdir))
        if not insp.main_exe:
            messagebox.showerror("Quick Play", "No valid game executable found in the selected folder.")
            return

        exe_dir = insp.main_exe.parent
        strict_sig = insp.main_exe.name.lower() in STRICT_DLL_SIGNATURE_EXES
        luma_ready, _lp_exe, _reason = self._is_lumaplay_ready_in_folder(gdir)
        plan = resolve_quick_play_plan(
            insp,
            strict_sig=strict_sig,
            luma_ready=luma_ready,
            capture_engine=self.capture_engine_var.get(),
            ach_core_carrier=self.ach_core_carrier_var.get(),
        )

        if plan.action == "block_anti_cheat":
            self._log_threadsafe(f"[Quick Play] {plan.status_line}")
            messagebox.showwarning(
                "Anti-Cheat Game",
                f"{plan.status_line}\n\nIf the Hub's files are already in this game, "
                "click 'Rollback Last Setup' to remove them.",
            )
            self._refresh_quick_play_status()
            return

        if plan.aw_next_warning and plan.action != "block_ach_core_conflict":
            self._log_threadsafe(f"[AW Next Guard] {plan.aw_next_warning}")
            if not messagebox.askyesno(
                "AW Next Uplay Fix Detected",
                f"{plan.aw_next_warning}\n\nContinue with the Hub setup anyway?",
                icon="warning",
            ):
                self._refresh_quick_play_status()
                return

        if plan.action == "block_ach_core_conflict":
            self._log_threadsafe(f"[Quick Play] {plan.status_line}")
            messagebox.showwarning("ach_core Carrier Conflict", plan.status_line)
            self._refresh_quick_play_status()
            return

        if plan.action in ("setup_ach_core", "update_ach_core", "launch_ach_core"):
            if plan.action != "launch_ach_core":
                # An update must replace the installed file, not add a second one in another slot.
                installed = plan.ach_core_carrier if plan.action == "update_ach_core" else None
                rep_ach = self._one_click_setup_ach_core(silent_success=True, carrier=installed)
                if rep_ach is None or rep_ach.dry_run:
                    self._refresh_quick_play_status()
                    return
            self.selected_adapter_var.set("ach_core Universal Hook (JSONL)")
            self._sync_existing()
            self._restart_watcher()
            launch = resolve_quick_play_launch(
                insp.main_exe, luma_launcher=_lp_exe if luma_ready else None
            )
            try:
                pre_log_state = snapshot_proxy_log_state(exe_dir)
                proc = self._launch_executable(launch.exe, launch.cwd)
                carrier_tag = plan.ach_core_carrier or "auto"
                self._log_threadsafe(
                    f"[Quick Play] Launched {launch.exe.name} (game: {insp.main_exe.name}) "
                    f"via ach_core ({carrier_tag}) + Live JSONL Watcher -> GSE Saves"
                )
                self._start_launch_session(launch)
                # LumaPlay may exit right after starting the game; that is not an early game exit.
                if not launch.via_lumaplay:
                    self._start_proxy_launch_monitor(
                        proc, insp.main_exe, exe_dir, pre_launch_log_state=pre_log_state
                    )
            except OSError as exc:
                messagebox.showerror("Launch Failed", f"Could not launch {launch.exe}:\n{exc}")
            self._refresh_quick_play_status()
            return

        if plan.action == "block_ali213_behind_proxy":
            ali_name, ali_hits = plan.ali213_hit or ("uplay_r1_orig64.dll", ["ALI213 signature"])
            msg = (
                f"Detected ALI213 loader '{ali_name}' ({'; '.join(ali_hits)}) behind Light Proxy.\n\n"
                "ALI213 refuses module renaming (uplay_r1_orig64.dll / uplay_r1_orig32.dll) and "
                "exits with a blank Error dialog before the proxy loads.\n\n"
                "Recommended fix:\n"
                "1. Click 'Rollback Last Setup' to restore the original files.\n"
                "2. Click Setup again to deploy Side-load IAT Hook (version.dll) or LumaPlay."
            )
            self._log_threadsafe(f"[Quick Play] Blocked proxy launch: {ali_name} is ALI213.")
            messagebox.showwarning("ALI213 Loader Incompatible with Light Proxy", msg)
            self._refresh_quick_play_status()
            return

        if plan.action in ("launch_sideload", "launch_proxy", "launch_lumaplay"):
            self._setup_and_play_lumaplay()
            self._refresh_quick_play_status()
            return

        if plan.action == "block_ali213_unsupported":
            ali_name, ali_hits = plan.ali213_hit or ("uplay_r1_loader64.dll", ["ALI213 signature"])
            msg = (
                f"Detected ALI213 loader '{ali_name}' ({'; '.join(ali_hits)}).\n\n"
                "ALI213 does not support Light Proxy renaming (uplay_r1_orig32/64.dll), and this "
                f"game profile ({insp.profile}) is not eligible for automatic LumaPlay fallback.\n\n"
                "Switch to a proxy-compatible loader (such as CODEX) in Full_AIO to track achievements."
            )
            self._log_threadsafe(f"[Quick Play] Blocked: {msg}")
            messagebox.showwarning("ALI213 Loader Not Supported by Light Proxy", msg)
            self._refresh_quick_play_status()
            return

        if plan.action in (
            "setup_r2_proxy",
            "setup_r1_proxy_orbit",
            "setup_r1_proxy_detour",
            "setup_ali213_sideload",
            "setup_ali213_codex",
            "setup_r1_proxy",
        ):
            if plan.action == "setup_ali213_sideload":
                self._log_threadsafe(
                    "[Quick Play] Detected ALI213 loader; deploying Side-load IAT Hook "
                    "(version.dll) while keeping ALI213 untouched..."
                )
            elif plan.action == "setup_ali213_codex" and plan.codex_fallback is not None:
                self._log_threadsafe(
                    f"[Quick Play] Detected ALI213 loader; using local CODEX fallback "
                    f"'{plan.codex_fallback[0].name}' behind Light Proxy..."
                )
            rep = self._one_click_setup_r1_proxy(silent_success=True)
            if rep is None or rep.dry_run:
                self._refresh_quick_play_status()
                return
            try:
                pre_log_state = snapshot_proxy_log_state(exe_dir)
                proc = self._launch_executable(insp.main_exe, exe_dir)
                mode_tag = (
                    "Side-load IAT Hook (version.dll)"
                    if rep.deployment_mode == "sideload_version_iat"
                    else ("Light R2 Proxy" if plan.action == "setup_r2_proxy" else "Light Proxy")
                )
                self._log_threadsafe(
                    f"[Quick Play] Launched {insp.main_exe.name} via {mode_tag} -> GSE Saves"
                )
                self._start_proxy_launch_monitor(
                    proc, insp.main_exe, exe_dir, pre_launch_log_state=pre_log_state
                )
            except OSError as exc:
                messagebox.showerror("Launch Failed", f"Could not launch {insp.main_exe}:\n{exc}")
            self._refresh_quick_play_status()
            return

        if plan.action == "setup_ali213_lumaplay":
            self._log_threadsafe(
                "[Quick Play] Detected ALI213 loader — switching to LumaPlay mode automatically."
            )

        self._setup_and_play_lumaplay()
        self._refresh_quick_play_status()

    def _build_bridge_tab(self, parent: Any) -> None:
        Frame = ctk.CTkFrame if HAS_CTK else tk.Frame
        Label = ctk.CTkLabel if HAS_CTK else tk.Label
        Button = ctk.CTkButton if HAS_CTK else tk.Button
        Entry = ctk.CTkEntry if HAS_CTK else tk.Entry
        Check = ctk.CTkCheckBox if HAS_CTK else tk.Checkbutton

        # 1. Game Folder Picker + Game Doctor Diagnostic Panel
        doc_frame = Frame(parent)
        doc_frame.pack(fill="x", padx=8, pady=5)

        row_dir = Frame(doc_frame, fg_color="transparent") if HAS_CTK else Frame(doc_frame)
        row_dir.pack(fill="x", padx=8, pady=(6, 3))
        Label(row_dir, text="Game Folder:").pack(side="left", padx=(0, 8))
        Entry(row_dir, textvariable=self.game_dir_var).pack(side="left", fill="x", expand=True, padx=4)
        Button(row_dir, text="Browse", width=75 if HAS_CTK else 9, command=self._browse_game_dir).pack(
            side="left", padx=3
        )
        Button(
            row_dir,
            text="Scan (Game Doctor)",
            width=145 if HAS_CTK else 18,
            command=self._scan_game_dir,
        ).pack(side="left", padx=3)

        self.doctor_label = Label(
            doc_frame,
            text=(
                "Game Doctor: Select a Ubisoft game folder and click 'Scan (Game Doctor)' to inspect "
                "PE arch, DLL type/signature status, config/log files, and achievements_schema.json validity."
            ),
            justify="left",
            anchor="w",
        )
        self.doctor_label.pack(fill="x", padx=10, pady=(2, 6))

        # 2. Game Dropdown + "+ Add / Fetch Game Schema..." + Adapter Dropdown
        sel_frame = Frame(parent)
        sel_frame.pack(fill="x", padx=8, pady=5)

        row_sel = Frame(sel_frame, fg_color="transparent") if HAS_CTK else Frame(sel_frame)
        row_sel.pack(fill="x", padx=8, pady=(6, 3))
        Label(row_sel, text="Game:").pack(side="left", padx=(0, 6))
        self.game_menu = self._make_option_menu(
            row_sel,
            self.selected_game_var,
            self.game_labels,
            width=330,
            command=lambda _v: self._on_game_changed(),
        )
        self.game_menu.pack(side="left", padx=(0, 8))
        Button(
            row_sel,
            text="+ Add / Fetch Game Schema...",
            width=195 if HAS_CTK else 24,
            command=self._open_schema_fetcher_modal,
        ).pack(side="left", padx=(0, 12))

        Label(row_sel, text="Adapter:").pack(side="left", padx=(0, 6))
        self._make_option_menu(
            row_sel, self.selected_adapter_var, list(ADAPTER_OPTIONS), width=200
        ).pack(side="left")

        self.game_summary_label = Label(sel_frame, text="", justify="left", anchor="w")
        self.game_summary_label.pack(fill="x", padx=10, pady=(2, 6))

        # 3. Output Paths & Options
        opt_frame = Frame(parent)
        opt_frame.pack(fill="x", padx=8, pady=5)

        row_gse = Frame(opt_frame, fg_color="transparent") if HAS_CTK else Frame(opt_frame)
        row_gse.pack(fill="x", padx=8, pady=(6, 3))
        Label(row_gse, text="GSE Saves Root:").pack(side="left", padx=(0, 8))
        Entry(row_gse, textvariable=self.gse_root_var).pack(side="left", fill="x", expand=True, padx=4)
        Button(row_gse, text="Browse", width=75 if HAS_CTK else 9, command=self._browse_gse_root).pack(
            side="left", padx=3
        )
        Check(
            row_gse,
            text="Also Mirror Goldberg Saves",
            variable=self.mirror_goldberg_var,
            command=self._on_quick_mirror_goldberg_toggle,
        ).pack(side="left", padx=(8, 4))

        row_log = Frame(opt_frame, fg_color="transparent") if HAS_CTK else Frame(opt_frame)
        row_log.pack(fill="x", padx=8, pady=(3, 6))
        Label(row_log, text="Optional Log File (upc_r1/r2.log):").pack(side="left", padx=(0, 8))
        Entry(row_log, textvariable=self.log_override_var).pack(
            side="left", fill="x", expand=True, padx=4
        )
        Button(row_log, text="Browse", width=75 if HAS_CTK else 9, command=self._browse_log_file).pack(
            side="left", padx=3
        )
        Check(row_log, text="Dry Run", variable=self.dry_run_var).pack(side="left", padx=(8, 4))

        # 4. Actions, 1-Click LumaPlay Setup/Play & Test AW Simulation
        act_frame = Frame(parent)
        act_frame.pack(fill="x", padx=8, pady=5)

        row_luma = Frame(act_frame, fg_color="transparent") if HAS_CTK else Frame(act_frame)
        row_luma.pack(fill="x", padx=8, pady=(6, 3))
        Button(
            row_luma,
            text="1-Click Setup LumaPlay",
            command=self._one_click_setup_lumaplay,
        ).pack(side="left", padx=(0, 6))
        Button(
            row_luma,
            text="1-Click ach_core",
            command=self._one_click_setup_ach_core,
        ).pack(side="left", padx=(0, 6))
        Button(
            row_luma,
            text="1-Click Light Proxy (Orbit/R1)",
            command=self._one_click_setup_r1_proxy,
        ).pack(side="left", padx=(0, 6))
        Button(
            row_luma,
            text="Play via LumaPlay + Live Watch",
            command=self._setup_and_play_lumaplay,
        ).pack(side="left", padx=(0, 6))
        Button(
            row_luma,
            text="Check LumaPlay Log",
            command=self._check_lumaplay_log,
        ).pack(side="left", padx=(0, 6))
        Button(
            row_luma,
            text="Rollback Last Setup",
            command=self._rollback_lumaplay_setup,
        ).pack(side="left", padx=(0, 6))

        row_btns = Frame(act_frame, fg_color="transparent") if HAS_CTK else Frame(act_frame)
        row_btns.pack(fill="x", padx=8, pady=(3, 3))
        Button(row_btns, text="Start Live Watcher", command=self._start_watcher).pack(side="left", padx=(0, 6))
        Button(row_btns, text="Stop Watcher", command=self._stop_watcher).pack(side="left", padx=(0, 6))
        Button(row_btns, text="Sync Existing", command=self._sync_existing).pack(side="left", padx=(0, 6))
        Button(row_btns, text="Export Schema JSON", command=self._export_schema).pack(
            side="left", padx=(0, 6)
        )
        Button(row_btns, text="Open GSE Saves Folder", command=self._open_gse_folder).pack(side="right")

        row_sim = Frame(act_frame, fg_color="transparent") if HAS_CTK else Frame(act_frame)
        row_sim.pack(fill="x", padx=8, pady=(3, 6))
        Label(row_sim, text="Simulate Achievement ID:").pack(side="left", padx=(0, 8))
        Entry(row_sim, textvariable=self.sim_id_var, width=90 if HAS_CTK else 12).pack(
            side="left", padx=(0, 8)
        )
        Button(row_sim, text="Simulate Unlock (Test AW)", command=self._simulate_unlock).pack(
            side="left", padx=(0, 6)
        )
        Button(row_sim, text="Relock ID", command=self._relock_achievement_id).pack(
            side="left", padx=(0, 6)
        )
        Button(row_sim, text="Reset Game Unlocks", command=self._reset_game_achievements).pack(
            side="left", padx=(0, 6)
        )
        Button(row_sim, text="Repair File", width=95 if HAS_CTK else 11, command=self._repair_achievements_file).pack(
            side="left", padx=(0, 10)
        )
        Button(row_sim, text="Clear Log", width=85 if HAS_CTK else 10, command=self._clear_log).pack(
            side="right"
        )

        # 5. Live Console Log
        log_frame = Frame(parent)
        log_frame.pack(fill="both", expand=True, padx=8, pady=(4, 6))
        if HAS_CTK:
            self.log_box = ctk.CTkTextbox(log_frame, font=("Consolas", 11))
            self.log_box.pack(fill="both", expand=True, padx=8, pady=8)
        else:
            self.log_box = tk.Text(log_frame, height=11, font=("Consolas", 10))
            self.log_box.pack(fill="both", expand=True, padx=8, pady=8)

    def _build_editor_deploy_tab(self, parent: Any) -> None:
        Frame = ctk.CTkFrame if HAS_CTK else tk.Frame
        Label = ctk.CTkLabel if HAS_CTK else tk.Label
        Button = ctk.CTkButton if HAS_CTK else tk.Button
        Entry = ctk.CTkEntry if HAS_CTK else tk.Entry
        Check = ctk.CTkCheckBox if HAS_CTK else tk.Checkbutton

        # Section A: Direct achievements_schema.json Export to Target Folder
        sch_frame = Frame(parent)
        sch_frame.pack(fill="x", padx=8, pady=5)
        Label(
            sch_frame,
            text="Direct Schema Export (achievements_schema.json -> Target Folder with Auto-Backup)",
            font=("Segoe UI", 13, "bold") if HAS_CTK else ("Segoe UI", 11, "bold"),
            anchor="w",
        ).pack(fill="x", padx=10, pady=(8, 4))

        rs = Frame(sch_frame, fg_color="transparent") if HAS_CTK else Frame(sch_frame)
        rs.pack(fill="x", padx=8, pady=(2, 8))
        Label(rs, text="Target Folder:").pack(side="left", padx=(0, 6))
        Entry(rs, textvariable=self.schema_target_dir_var).pack(side="left", fill="x", expand=True, padx=4)
        Button(rs, text="Browse", width=75 if HAS_CTK else 9, command=self._browse_schema_target_dir).pack(
            side="left", padx=2
        )
        Check(rs, text="Use Prefixed Keys", variable=self.schema_prefixed_var).pack(side="left", padx=6)
        Button(rs, text="Export Schema to Target", command=self._export_schema_to_target).pack(
            side="left", padx=4
        )

        # Section B: INI & GSE JSON Configuration Editor
        ini_frame = Frame(parent)
        ini_frame.pack(fill="both", expand=True, padx=8, pady=5)
        Label(
            ini_frame,
            text="INI & GSE achievements.json Live Editor (Format-Preserving with Auto-Backup)",
            font=("Segoe UI", 13, "bold") if HAS_CTK else ("Segoe UI", 11, "bold"),
            anchor="w",
        ).pack(fill="x", padx=10, pady=(8, 4))

        ri1 = Frame(ini_frame, fg_color="transparent") if HAS_CTK else Frame(ini_frame)
        ri1.pack(fill="x", padx=8, pady=3)
        Label(ri1, text="File Path:").pack(side="left", padx=(0, 6))
        Entry(ri1, textvariable=self.editor_file_var).pack(side="left", fill="x", expand=True, padx=4)
        Button(ri1, text="Browse INI", width=90 if HAS_CTK else 11, command=self._browse_editor_ini).pack(
            side="left", padx=2
        )
        Button(ri1, text="Load INI", width=80 if HAS_CTK else 9, command=self._load_ini_into_editor).pack(
            side="left", padx=2
        )
        Button(
            ri1,
            text="Load Current GSE JSON",
            width=155 if HAS_CTK else 20,
            command=self._load_gse_json_into_editor,
        ).pack(side="left", padx=2)

        ri2 = Frame(ini_frame, fg_color="transparent") if HAS_CTK else Frame(ini_frame)
        ri2.pack(fill="x", padx=8, pady=3)
        Button(ri2, text="Validate Content", command=self._validate_editor_content).pack(side="left", padx=(0, 6))
        Button(ri2, text="Save Changes (Auto-Backup)", command=self._save_editor_content).pack(
            side="left", padx=(0, 6)
        )
        self.editor_status_label = Label(ri2, text="Load an .ini file or the current game's GSE achievements.json to edit.", anchor="w")
        self.editor_status_label.pack(side="left", fill="x", expand=True, padx=8)

        if HAS_CTK:
            self.editor_box = ctk.CTkTextbox(ini_frame, font=("Consolas", 11))
            self.editor_box.pack(fill="both", expand=True, padx=8, pady=(2, 8))
        else:
            self.editor_box = tk.Text(ini_frame, height=10, font=("Consolas", 10))
            self.editor_box.pack(fill="both", expand=True, padx=8, pady=(2, 8))

        # Section C: File & Module Deployer (FileDeployer + DLLManager with Rollback)
        dep_frame = Frame(parent)
        dep_frame.pack(fill="x", padx=8, pady=5)
        Label(
            dep_frame,
            text="File & Module Deployer (PE Arch Check, SHA-256, Dry-Run, Auto-Backup & Rollback)",
            font=("Segoe UI", 13, "bold") if HAS_CTK else ("Segoe UI", 11, "bold"),
            anchor="w",
        ).pack(fill="x", padx=10, pady=(8, 4))

        rd1 = Frame(dep_frame, fg_color="transparent") if HAS_CTK else Frame(dep_frame)
        rd1.pack(fill="x", padx=8, pady=3)
        Label(rd1, text="Source File / Folder:").pack(side="left", padx=(0, 6))
        Entry(rd1, textvariable=self.deploy_src_var).pack(side="left", fill="x", expand=True, padx=4)
        Button(rd1, text="Browse File", width=90 if HAS_CTK else 11, command=self._browse_deploy_src).pack(
            side="left", padx=2
        )
        Button(
            rd1, text="Browse Folder", width=105 if HAS_CTK else 13, command=self._browse_deploy_src_folder
        ).pack(side="left", padx=2)

        rd2 = Frame(dep_frame, fg_color="transparent") if HAS_CTK else Frame(dep_frame)
        rd2.pack(fill="x", padx=8, pady=3)
        Label(rd2, text="Destination Dir:").pack(side="left", padx=(0, 6))
        Entry(rd2, textvariable=self.deploy_dest_var).pack(side="left", fill="x", expand=True, padx=4)
        Button(rd2, text="Browse", width=75 if HAS_CTK else 9, command=self._browse_deploy_dest).pack(
            side="left", padx=2
        )

        rd3 = Frame(dep_frame, fg_color="transparent") if HAS_CTK else Frame(dep_frame)
        rd3.pack(fill="x", padx=8, pady=(3, 6))
        Button(rd3, text="Dry-Run Preview", command=lambda: self._deploy_file_action(dry_run=True)).pack(
            side="left", padx=(0, 6)
        )
        Button(rd3, text="Deploy File/DLL (Auto-Backup)", command=lambda: self._deploy_file_action(dry_run=False)).pack(
            side="left", padx=(0, 6)
        )
        Button(
            rd3,
            text="Deploy Folder (Auto-Backup)",
            command=lambda: self._deploy_folder_action(dry_run=False),
        ).pack(side="left", padx=(0, 6))
        Button(rd3, text="Restore Last Backup", command=self._restore_last_deploy_backup).pack(
            side="left", padx=(0, 6)
        )

        # Section D: Explicit LumaPlay Registry Tools (User-Triggered Only)
        reg_frame = Frame(parent)
        reg_frame.pack(fill="x", padx=8, pady=(2, 5))
        rr = Frame(reg_frame, fg_color="transparent") if HAS_CTK else Frame(reg_frame)
        rr.pack(fill="x", padx=8, pady=6)
        Label(
            rr,
            text="LumaPlay Registry Tools:",
            font=("Segoe UI", 12, "bold") if HAS_CTK else ("Segoe UI", 10, "bold"),
        ).pack(side="left", padx=(0, 8))
        Label(rr, text="Uplay ID:").pack(side="left", padx=(0, 4))
        Entry(rr, textvariable=self.reg_uplay_id_var, width=75 if HAS_CTK else 9).pack(side="left", padx=(0, 6))
        Label(rr, text="ACH ID:").pack(side="left", padx=(0, 4))
        Entry(rr, textvariable=self.reg_ach_id_var, width=55 if HAS_CTK else 6).pack(side="left", padx=(0, 8))
        Button(rr, text="Set DWORD=1", width=105 if HAS_CTK else 12, command=lambda: self._reg_set_ach(1)).pack(
            side="left", padx=2
        )
        Button(rr, text="Set DWORD=0", width=105 if HAS_CTK else 12, command=lambda: self._reg_set_ach(0)).pack(
            side="left", padx=2
        )
        Button(rr, text="Reset Game Reg", width=120 if HAS_CTK else 14, command=self._reg_reset_game).pack(
            side="left", padx=2
        )
        Button(
            rr, text="Check/Set InstallDir", width=135 if HAS_CTK else 17, command=self._reg_check_or_set_install_dir
        ).pack(side="right", padx=2)

    def _build_vault_autowatch_tab(self, parent: Any) -> None:
        Frame = ctk.CTkFrame if HAS_CTK else tk.Frame
        Label = ctk.CTkLabel if HAS_CTK else tk.Label
        Button = ctk.CTkButton if HAS_CTK else tk.Button
        Entry = ctk.CTkEntry if HAS_CTK else tk.Entry

        # Section A: Save Vault Snapshot Manager
        vault_frame = Frame(parent)
        vault_frame.pack(fill="both", expand=True, padx=8, pady=5)

        Label(
            vault_frame,
            text="Read-Only Savegame Backup & Restore Vault (Never modifies game EXEs or DLLs)",
            font=("Segoe UI", 13, "bold") if HAS_CTK else ("Segoe UI", 11, "bold"),
            anchor="w",
        ).pack(fill="x", padx=10, pady=(8, 4))

        rv1 = Frame(vault_frame, fg_color="transparent") if HAS_CTK else Frame(vault_frame)
        rv1.pack(fill="x", padx=8, pady=3)
        Label(rv1, text="Detected Save Folders:").pack(side="left", padx=(0, 6))
        self.detected_save_menu = self._make_option_menu(
            rv1,
            self.detected_save_choice_var,
            ["(No detected save folders)"],
            width=420,
            command=self._on_detected_save_selected,
        )
        self.detected_save_menu.pack(side="left", padx=(0, 8))
        Button(rv1, text="Refresh", width=75 if HAS_CTK else 9, command=self._refresh_detected_save_folders).pack(
            side="left"
        )

        rv2 = Frame(vault_frame, fg_color="transparent") if HAS_CTK else Frame(vault_frame)
        rv2.pack(fill="x", padx=8, pady=3)
        Label(rv2, text="Save Folder Path:").pack(side="left", padx=(0, 6))
        Entry(rv2, textvariable=self.save_folder_var).pack(side="left", fill="x", expand=True, padx=4)
        Button(rv2, text="Browse", width=75 if HAS_CTK else 9, command=self._browse_save_folder).pack(
            side="left", padx=3
        )
        Label(rv2, text="Note:").pack(side="left", padx=(6, 4))
        Entry(rv2, textvariable=self.snapshot_note_var, width=160 if HAS_CTK else 18).pack(side="left")

        rv3 = Frame(vault_frame, fg_color="transparent") if HAS_CTK else Frame(vault_frame)
        rv3.pack(fill="x", padx=8, pady=(4, 4))
        Button(rv3, text="Create Snapshot", command=self._create_snapshot).pack(side="left", padx=(0, 6))
        Button(rv3, text="Restore Selected Snapshot", command=self._restore_selected_snapshot).pack(
            side="left", padx=(0, 6)
        )
        Button(rv3, text="Refresh Snapshots", command=self._refresh_snapshots_list).pack(
            side="left", padx=(0, 6)
        )
        Button(rv3, text="Open Vault Folder", command=self._open_vault_folder).pack(side="right")

        self.snapshots_list = tk.Listbox(
            vault_frame,
            height=8,
            bg="#1f1f1f" if HAS_CTK else "white",
            fg="#eaeaea" if HAS_CTK else "black",
            selectbackground="#1f6aa5",
            font=("Consolas", 10),
        )
        self.snapshots_list.pack(fill="both", expand=True, padx=8, pady=(2, 8))

        # Section B: Registered Games for Background Auto-Watch
        aw_frame = Frame(parent)
        aw_frame.pack(fill="both", expand=True, padx=8, pady=5)

        aw_hdr = Frame(aw_frame, fg_color="transparent") if HAS_CTK else Frame(aw_frame)
        aw_hdr.pack(fill="x", padx=8, pady=(8, 4))
        Label(
            aw_hdr,
            text="Registered Games for Background Auto-Watch (Playnite / Desktop / Launcher Detection)",
            font=("Segoe UI", 13, "bold") if HAS_CTK else ("Segoe UI", 11, "bold"),
        ).pack(side="left")
        Button(aw_hdr, text="Add Current Game", command=self._register_current_game).pack(
            side="right", padx=4
        )
        Button(aw_hdr, text="Remove Selected", command=self._unregister_selected_game).pack(
            side="right", padx=4
        )
        Button(aw_hdr, text="Sync All Registered", command=self._sync_all_registered_games).pack(
            side="right", padx=4
        )

        self.registered_list = tk.Listbox(
            aw_frame,
            height=7,
            bg="#1f1f1f" if HAS_CTK else "white",
            fg="#eaeaea" if HAS_CTK else "black",
            selectbackground="#1f6aa5",
            font=("Consolas", 10),
        )
        self.registered_list.pack(fill="both", expand=True, padx=8, pady=(2, 8))

    def _build_settings_credits_tab(self, parent: Any) -> None:
        Frame = ctk.CTkFrame if HAS_CTK else tk.Frame
        Label = ctk.CTkLabel if HAS_CTK else tk.Label
        Button = ctk.CTkButton if HAS_CTK else tk.Button
        Entry = ctk.CTkEntry if HAS_CTK else tk.Entry
        Switch = ctk.CTkSwitch if HAS_CTK else tk.Checkbutton
        Check = ctk.CTkCheckBox if HAS_CTK else tk.Checkbutton

        # Settings card
        cfg_frame = Frame(parent)
        cfg_frame.pack(fill="x", padx=8, pady=6)
        Label(
            cfg_frame,
            text="Hub Settings (Persisted in hub_config.json)",
            font=("Segoe UI", 14, "bold") if HAS_CTK else ("Segoe UI", 12, "bold"),
            anchor="w",
        ).pack(fill="x", padx=10, pady=(8, 6))

        r1 = Frame(cfg_frame, fg_color="transparent") if HAS_CTK else Frame(cfg_frame)
        r1.pack(fill="x", padx=10, pady=4)
        Label(r1, text="Steam Web API Key (optional):").pack(side="left", padx=(0, 8))
        self.api_key_entry = Entry(r1, textvariable=self.steam_api_key_var, show="*")
        self.api_key_entry.pack(side="left", fill="x", expand=True, padx=4)
        Check(
            r1, text="Show Key", variable=self.show_api_key_var, command=self._toggle_api_key_visibility
        ).pack(side="left", padx=6)

        r2 = Frame(cfg_frame, fg_color="transparent") if HAS_CTK else Frame(cfg_frame)
        r2.pack(fill="x", padx=10, pady=4)
        Label(r2, text="Ubisoft Connect Cache Path Override:").pack(side="left", padx=(0, 8))
        Entry(r2, textvariable=self.ubi_cache_override_var).pack(side="left", fill="x", expand=True, padx=4)
        Button(
            r2, text="Browse", width=80 if HAS_CTK else 10, command=self._browse_settings_cache_path
        ).pack(side="left", padx=4)

        r3 = Frame(cfg_frame, fg_color="transparent") if HAS_CTK else Frame(cfg_frame)
        r3.pack(fill="x", padx=10, pady=6)
        Switch(
            r3,
            text="Enable Background System Tray & Auto-Watch",
            variable=self.tray_autowatch_var,
            command=self._on_toggle_tray_autowatch,
        ).pack(side="left", padx=(0, 24))
        Switch(
            r3,
            text="Mirror to Goldberg SteamEmu Saves (AW 1.6.8 compat; disable for AW Next GSE Saves only)",
            variable=self.mirror_goldberg_var,
            command=self._persist_settings,
        ).pack(side="left")

        r3_eng = Frame(cfg_frame, fg_color="transparent") if HAS_CTK else Frame(cfg_frame)
        r3_eng.pack(fill="x", padx=10, pady=4)
        Label(r3_eng, text="Capture Engine:").pack(side="left", padx=(0, 8))
        self._make_option_menu(
            r3_eng,
            self.capture_engine_var,
            list(VALID_CAPTURE_ENGINES),
            command=lambda _v: self._on_capture_settings_changed(),
        ).pack(side="left", padx=(0, 18))
        Label(r3_eng, text="ach_core Carrier:").pack(side="left", padx=(0, 8))
        self._make_option_menu(
            r3_eng,
            self.ach_core_carrier_var,
            list(VALID_ACH_CORE_CARRIERS),
            command=lambda _v: self._on_capture_settings_changed(),
        ).pack(side="left")

        r4 = Frame(cfg_frame, fg_color="transparent") if HAS_CTK else Frame(cfg_frame)
        r4.pack(fill="x", padx=10, pady=(4, 10))
        Button(r4, text="Save Settings", command=self._persist_settings).pack(side="left")

        # Credits card
        cred_frame = Frame(parent)
        cred_frame.pack(fill="both", expand=True, padx=8, pady=6)
        Label(
            cred_frame,
            text="Credits & Open-Source Attribution",
            font=("Segoe UI", 14, "bold") if HAS_CTK else ("Segoe UI", 12, "bold"),
            anchor="w",
        ).pack(fill="x", padx=10, pady=(10, 4))

        if HAS_CTK:
            cred_box = ctk.CTkTextbox(cred_frame, font=("Segoe UI", 12), wrap="word")
            cred_box.pack(fill="both", expand=True, padx=10, pady=(2, 10))
            cred_box.insert("1.0", CREDITS_TEXT)
            cred_box.configure(state="disabled")
        else:
            cred_box = tk.Text(cred_frame, height=10, font=("Segoe UI", 10), wrap="word")
            cred_box.pack(fill="both", expand=True, padx=10, pady=(2, 10))
            cred_box.insert("1.0", CREDITS_TEXT)
            cred_box.configure(state="disabled")

    # --- Tab 1: Bridge & Diagnostics Handlers ---

    def _refresh_game_summary(self) -> None:
        if not self.games:
            return
        g = self._current_game()
        ids_str = ", ".join(g.get("uplay_ids", [])) or "(none)"
        prefix = g.get("key_prefix") or "(none)"
        zpad = g.get("zero_pad", 0)
        summary = (
            f"Gen: {g.get('generation')} ({g.get('arch')}) | Exe: {g.get('exe', '?')} | "
            f"Uplay IDs: [{ids_str}] | Steam AppID: {g.get('steam_appid')} | "
            f"Prefix: {prefix} | Zero-Pad: {zpad}\n"
            f"Notes: {g.get('notes', '')}"
        )
        self.game_summary_label.configure(text=summary)

    def _browse_game_dir(self) -> None:
        chosen = filedialog.askdirectory(title="Select Ubisoft Game Folder")
        if chosen:
            previous = self.game_dir_var.get().strip()
            self.game_dir_var.set(chosen)
            for field in (self.schema_target_dir_var, self.deploy_dest_var):
                if field.get().strip() in ("", previous):  # never a folder that the user chose there
                    field.set(chosen)
            self._scan_game_dir()

    def _browse_gse_root(self) -> None:
        chosen = filedialog.askdirectory(title="Select GSE Saves Root Directory")
        if chosen:
            self.gse_root_var.set(chosen)

    def _browse_log_file(self) -> None:
        chosen = filedialog.askopenfilename(
            title="Select upc_r1.log or upc_r2.log (Read-Only)",
            filetypes=[("Log files", "*.log"), ("All files", "*.*")],
        )
        if chosen:
            self.log_override_var.set(chosen)

    def _scan_game_dir(self) -> None:
        raw = self.game_dir_var.get().strip()
        if not raw:
            messagebox.showinfo("Game Doctor Scan", "Please select a game folder first.")
            return
        res = scan_game_folder(Path(raw), self.games_db)
        self._last_scan = res
        self.doctor_label.configure(text=res.doctor_summary)
        self._log_threadsafe("[Game Doctor] Scan complete:")
        for line in res.doctor_summary.splitlines():
            self._log_threadsafe(f"  {line}")
        for note in res.notes:
            self._log_threadsafe(f"  Note: {note}")

        aw_compat = diagnose_aw_compatibility(mirror_goldberg=self.mirror_goldberg_var.get())
        for warn in aw_compat.warnings:
            self._log_threadsafe(f"  [AW Compat] {warn}")

        if res.matched_game:
            idx = next(
                (i for i, g in enumerate(self.games) if g["slug"] == res.matched_game["slug"]),
                None,
            )
            if idx is not None:
                self.selected_game_var.set(self.game_labels[idx])
                self._on_game_changed()
            if (
                (Path(raw) / "LumaPlayFiles").is_dir()
                or (Path(raw) / "LumaPlay_x86.exe").is_file()
                or (Path(raw) / "LumaPlay_x64.exe").is_file()
                or (res.matched_exe and res.matched_exe.name.lower() in STRICT_DLL_SIGNATURE_EXES)
            ):
                self.selected_adapter_var.set("LumaPlay (R1)")
            elif res.uplay_gen == "R2" or res.matched_game.get("generation") == "R2":
                self.selected_adapter_var.set("Goldberg Uplay R2")
            else:
                self.selected_adapter_var.set("LumaPlay (R1)")
        else:
            self._refresh_detected_save_folders()
        self._refresh_quick_play_status()

    def _on_quick_mirror_goldberg_toggle(self) -> None:
        self.config.mirror_goldberg = bool(self.mirror_goldberg_var.get())
        self.config_manager.save(self.config)
        state = "ON (GSE Saves + Goldberg SteamEmu Saves)" if self.config.mirror_goldberg else "OFF (GSE Saves only)"
        self._log_threadsafe(f"[Output] Achievement output mode -> {state}")

    def _is_lumaplay_ready_in_folder(self, game_dir: Path) -> Tuple[bool, Optional[Path], Optional[str]]:
        """Check whether game_dir already has a clean LumaPlay setup ready to launch."""
        insp = inspect_game_folder(game_dir, main_exe=self._resolve_main_exe_for_game(game_dir))
        if not insp.main_exe or not insp.exe_report or not insp.exe_report.is_valid_pe:
            return False, None, "No valid game executable found."
        strict_sig = insp.main_exe.name.lower() in STRICT_DLL_SIGNATURE_EXES
        if insp.side_loaded_detours and not strict_sig:
            return (
                False,
                None,
                f"Side-loaded Uplay detour active ({', '.join(insp.side_loaded_detours)}); Light Proxy required.",
            )
        arch = insp.exe_report.arch
        if arch not in ("x86", "x64"):
            return False, None, f"Unsupported EXE architecture: {arch}"
        exe_dir = insp.main_exe.parent
        launcher = exe_dir / ("LumaPlay_x64.exe" if arch == "x64" else "LumaPlay_x86.exe")
        lp_dll = exe_dir / "LumaPlayFiles" / ("LumaPlay_x64.dll" if arch == "x64" else "LumaPlay_x86.dll")
        ubiapi = exe_dir / "LumaPlayFiles" / "UbiAPI.dll"
        ini_file = exe_dir / "LumaPlayFiles" / "LumaPlay.ini"
        loader_name = "uplay_r1_loader64.dll" if arch == "x64" else "uplay_r1_loader.dll"
        loader_ok = any(
            fl.path == exe_dir / loader_name and fl.is_clean_original
            for fl in insp.folder_loaders
        )
        ubi_ok = ubiapi.is_file() and validate_ubiapi_dll(ubiapi, expected_arch=arch).valid
        if launcher.is_file() and lp_dll.is_file() and ini_file.is_file() and loader_ok and ubi_ok:
            return True, launcher, None
        return False, launcher if launcher.is_file() else None, "LumaPlay files incomplete or cracked loader detected."

    def _confirm_profile_matches_exe(self, main_exe: Optional[Path]) -> bool:
        """Ask before a setup writes the selected game's IDs into a folder that holds another EXE."""
        if main_exe is None:
            return True
        game = self._current_game()
        known = {str(x).strip().lower() for x in [game.get("exe"), *(game.get("alt_exes") or [])] if str(x or "").strip()}
        known |= {f"{Path(x).stem}_d3d11.exe" for x in known}
        if main_exe.name.lower() in known:
            return True
        return messagebox.askyesno(
            "Check the Selected Game",
            f"The selected game is '{game['name']}', but this folder contains '{main_exe.name}', which the Hub "
            "does not know for that game.\n\nAchievements would be saved for the selected game. Continue?",
            icon="warning",
        )

    def _confirm_aw_next(self, gdir: Path, resolved_exe: Optional[Path], silent: bool) -> bool:
        """Ask before a setup in a game that AW Next already handles. Quick Play has asked already."""
        if silent:
            return True
        aw = detect_aw_next_uplay_fix(gdir, resolved_exe.parent if resolved_exe else None)
        if not aw.detected:
            return True
        return bool(
            messagebox.askyesno(
                "AW Next Uplay Fix Detected",
                f"{aw.message}\n\nContinue with the Hub setup anyway?",
                icon="warning",
            )
        )

    def _one_click_setup_ach_core(
        self, *, silent_success: bool = False, carrier: Optional[str] = None
    ) -> Optional[ProxyDeploymentReport]:
        raw_dir = self.game_dir_var.get().strip()
        if not raw_dir or not Path(raw_dir).is_dir():
            messagebox.showinfo("1-Click ach_core Setup", "Please select a valid game folder first.")
            return None

        game = self._current_game()
        dry = bool(self.dry_run_var.get())
        carrier_pref = carrier or self.ach_core_carrier_var.get().strip() or "auto"
        if carrier_pref.endswith(".asi"):
            carrier_pref = "asi"
        gdir = Path(raw_dir)
        resolved_exe = self._resolve_main_exe_for_game(gdir)
        if resolved_exe is None and not self._confirm_profile_matches_exe(inspect_game_folder(gdir).main_exe):
            return None
        if not self._confirm_aw_next(gdir, resolved_exe, silent_success):
            return None

        report = deploy_ach_core(
            game=game,
            game_dir=gdir,
            custom_map=load_custom_mappings_for_game(game, self.mappings_dir),
            carrier=carrier_pref,
            main_exe=resolved_exe,
            dry_run=dry,
            on_log=self._log_threadsafe,
        )
        if not report.ok:
            err_text = "\n".join(f"- {e}" for e in report.errors)
            self._log_threadsafe(f"[ach_core Setup] FAILED:\n{err_text}")
            messagebox.showerror("ach_core Setup Failed", err_text)
            return None

        if not dry:
            self._last_proxy_deploy = report
            self._last_lumaplay_deploy = None
        self.selected_adapter_var.set("ach_core Universal Hook (JSONL)")
        for warn in report.warnings:
            self._log_threadsafe(f"[ach_core Setup] Note: {warn}")

        mirror_gb = bool(self.mirror_goldberg_var.get())
        summary = (
            f"Game: {game['name']}\n"
            f"Arch / Profile: {report.arch} / {report.inspection.profile}\n"
            f"Engine / Carrier: ach_core ({report.carrier})\n"
            f"Carrier Path: {report.target_loader_path}\n"
            f"Config INI: {report.ini_path}\n"
            f"Hub Output: GSE Saves{' + Goldberg SteamEmu Saves' if mirror_gb else ''}\n"
            f"Mode: {'DRY RUN (no files changed)' if dry else 'APPLIED'}"
        )
        self._log_threadsafe(f"[ach_core Setup] Ready ({report.carrier}) -> launch {report.game_exe}")
        if not silent_success:
            messagebox.showinfo("ach_core Setup Complete", summary)
        self._refresh_quick_play_status()
        return report

    def _one_click_setup_r1_proxy(self, *, silent_success: bool = False) -> Optional[ProxyDeploymentReport]:
        raw_dir = self.game_dir_var.get().strip()
        if not raw_dir or not Path(raw_dir).is_dir():
            messagebox.showinfo("1-Click Light Proxy", "Please select a valid game folder first.")
            return None

        game = self._current_game()
        dry = bool(self.dry_run_var.get())
        write_goldberg = bool(self.mirror_goldberg_var.get())
        gdir = Path(raw_dir)
        resolved_exe = self._resolve_main_exe_for_game(gdir)
        pre_insp = inspect_game_folder(gdir, main_exe=resolved_exe)
        if resolved_exe is None and not self._confirm_profile_matches_exe(pre_insp.main_exe):
            return None
        if not self._confirm_aw_next(gdir, resolved_exe, silent_success):
            return None
        pre_exe_dir = pre_insp.main_exe.parent if pre_insp.main_exe else gdir
        if not dry and pre_insp.main_exe and detect_ali213_in_inspection(pre_insp, pre_exe_dir) is not None:
            ver_p = pre_exe_dir / "version.dll"
            sideload_bin = DEFAULT_PROXY_RUNTIME_DIR / (
                "uplay_r1_sideload64.dll" if pre_insp.arch == "x64" else "uplay_r1_sideload32.dll"
            )
            if (
                pre_insp.profile != PROFILE_UPC_R2
                and pre_insp.arch in ("x86", "x64")
                and sideload_bin.is_file()
                and ver_p.is_file()
                and not is_universal_sideload_dll(ver_p)
                and can_sideload_version_iat_hook(pre_insp.main_exe)[0]
            ):
                proceed = messagebox.askyesno(
                    "Foreign version.dll Detected",
                    f"A pre-existing 'version.dll' (such as an ASI Loader or ReShade) was found in:\n"
                    f"{pre_exe_dir}\n\n"
                    "Installing Side-load IAT Hook will back up your existing 'version.dll' and "
                    "temporarily disable that tool while Side-load mode is active (our version.dll "
                    "forwards only to System32\\version.dll).\n\n"
                    "Clicking 'Rollback Last Setup' later will restore your original 'version.dll' "
                    "from the persistent manifest/backup.\n\n"
                    "Continue with Side-load installation?",
                )
                if not proceed:
                    self._log_threadsafe("[R1 Side-load] Cancelled by user to preserve foreign version.dll.")
                    return None

        report = deploy_r1_proxy(
            game=game,
            game_dir=gdir,
            main_exe=resolved_exe,
            write_gse=True,
            write_goldberg=write_goldberg,
            dry_run=dry,
            on_log=self._log_threadsafe,
        )
        if not report.ok:
            err_text = "\n".join(f"- {e}" for e in report.errors)
            self._log_threadsafe(f"[R1 Proxy Setup] FAILED:\n{err_text}")
            messagebox.showerror("Light Proxy Setup Failed", err_text)
            return None

        if not dry:
            self._last_proxy_deploy = report
            self._last_lumaplay_deploy = None
        for warn in report.warnings:
            self._log_threadsafe(f"[R1 Proxy Setup] Note: {warn}")

        is_sideload = report.deployment_mode == "sideload_version_iat"
        orig_label = "Original Untouched" if is_sideload else "Original Preserved"
        dll_label = "Side-load DLL" if is_sideload else "Proxy DLL"
        summary = (
            f"Game: {game['name']}\n"
            f"Arch / Profile: {report.arch} / {report.inspection.profile}\n"
            f"{dll_label}: {report.target_loader_path}\n"
            f"{orig_label}: {report.orig_loader_path}\n"
            f"Map INI: {report.ini_path} (SteamAppId={game.get('steam_appid')})\n"
            f"Output: GSE Saves{' + Goldberg SteamEmu Saves' if write_goldberg else ''}\n"
            f"Backups created: {len(report.backups)}\n"
            f"Mode: {'DRY RUN (no files changed)' if dry else ('APPLIED (Side-load IAT Hook)' if is_sideload else 'APPLIED')}"
        )
        self._log_threadsafe(f"[R1 Proxy Setup] Ready -> launch {report.game_exe}")
        if not silent_success:
            messagebox.showinfo("Light Proxy Setup Complete", summary)
        return report

    def _one_click_setup_lumaplay(self, *, silent_success: bool = False) -> Optional[LumaPlayDeploymentReport]:
        raw_dir = self.game_dir_var.get().strip()
        if not raw_dir or not Path(raw_dir).is_dir():
            messagebox.showinfo("1-Click LumaPlay Setup", "Please select a valid game folder first.")
            return None

        # Guard: Orbit+R1 hybrid games and side-loaded detour games (except strict signed-DLL EXEs like watch_dogs.exe) require Light Proxy.
        gdir = Path(raw_dir)
        pre_insp = inspect_game_folder(gdir, main_exe=self._resolve_main_exe_for_game(gdir))
        strict_sig = bool(pre_insp.main_exe and pre_insp.main_exe.name.lower() in STRICT_DLL_SIGNATURE_EXES)
        if not strict_sig and (pre_insp.profile == PROFILE_R1_2011_ORBIT or pre_insp.side_loaded_detours):
            reason_note = (
                f"side-loaded Uplay detour ({', '.join(pre_insp.side_loaded_detours)})"
                if pre_insp.side_loaded_detours
                else "2011 Orbit+R1 game"
            )
            self._log_threadsafe(
                f"[LumaPlay Setup] Detected {reason_note} — switching to Light Proxy automatically."
            )
            self._one_click_setup_r1_proxy(silent_success=silent_success)
            return None

        if not self._confirm_profile_matches_exe(pre_insp.main_exe):
            return None
        game = self._current_game()
        dry = bool(self.dry_run_var.get())
        report = deploy_lumaplay_runtime(
            game=game,
            game_dir=gdir,
            main_exe=self._resolve_main_exe_for_game(gdir),
            runtime_paths=self.runtime_paths,
            dry_run=dry,
            on_log=self._log_threadsafe,
        )
        if not report.ok:
            if not dry and (report.backups or report.created_files):
                report.errors.extend(rollback_lumaplay_deployment(report, on_log=self._log_threadsafe))
            err_text = "\n".join(f"- {e}" for e in report.errors)
            self._log_threadsafe(f"[LumaPlay Setup] FAILED:\n{err_text}")
            messagebox.showerror("LumaPlay Setup Failed", err_text)
            return None

        if not dry:
            self._last_lumaplay_deploy = report
            self._last_proxy_deploy = None
            lp_deployed: List[Path] = []
            if report.launcher_exe:
                lp_deployed.append(report.launcher_exe)
            if report.ini_path:
                lp_deployed.append(report.ini_path)
            entry = record_deployment_in_manifest(
                game_dir=gdir,
                exe_dir=report.exe_dir or gdir,
                game_id=str(report.uplay_game_id or game.get("steam_appid") or game.get("slug") or ""),
                mode="lumaplay",
                deployed_files=lp_deployed,
                renamed_originals=[],
                backups=report.backups,
                created_files=report.created_files,
                backup_root=report.backup_root,
                had_foreign_version=False,
            )
            # After a repeated setup the record still holds the first run's originals: roll back to those.
            if entry:
                report.backups = [BackupEntry(**b) for b in entry["backups"]]
                report.created_files = [Path(p) for p in entry["created_files"]]
        self.selected_adapter_var.set("LumaPlay (R1)")
        for warn in report.warnings:
            self._log_threadsafe(f"[LumaPlay Setup] Note: {warn}")

        loader_info = (
            f"Reused clean {report.loader_selection.target_loader_name}"
            if report.reused_existing_clean_loader and report.loader_selection
            else (
                f"{report.loader_selection.source_loader.name} -> {report.loader_selection.target_loader_name}"
                if report.loader_selection and report.loader_selection.source_loader
                else "OK"
            )
        )
        summary = (
            f"Game: {game['name']}\n"
            f"Arch / Profile: {report.inspection.arch} / {report.inspection.profile}\n"
            f"Loader: {loader_info}\n"
            f"Launcher: {report.launcher_exe or 'Not copied'}\n"
            f"LumaPlay.ini: {report.ini_path} (UplayGameID={report.uplay_game_id})\n"
            f"Backups created: {len(report.backups)}\n"
            f"Mode: {'DRY RUN (no files changed)' if dry else 'APPLIED'}"
        )
        self._log_threadsafe(f"[LumaPlay Setup] Ready -> {report.launcher_exe}")
        if not silent_success:
            messagebox.showinfo("LumaPlay Setup Complete", summary)
        return report

    def _setup_and_play_lumaplay(self) -> None:
        raw_dir = self.game_dir_var.get().strip()
        if not raw_dir or not Path(raw_dir).is_dir():
            messagebox.showinfo("Play via LumaPlay", "Please select a valid game folder first.")
            return

        game_dir = Path(raw_dir)
        pre_insp = inspect_game_folder(game_dir, main_exe=self._resolve_main_exe_for_game(game_dir))

        # Smart route: 2011 Orbit+R1 games OR folders already using our Light Proxy launch directly!
        if pre_insp.main_exe:
            exe_dir = pre_insp.main_exe.parent
            proxy_installed = (
                (
                    find_installed_proxy(exe_dir, pre_insp.arch)[1]
                    or is_universal_sideload_dll(exe_dir / "version.dll")
                )
                and (exe_dir / "uplay_ach_map.ini").is_file()
            )
            strict_sig = pre_insp.main_exe.name.lower() in STRICT_DLL_SIGNATURE_EXES
            if not strict_sig and (
                pre_insp.profile == PROFILE_R1_2011_ORBIT or pre_insp.side_loaded_detours or proxy_installed
            ):
                if not proxy_installed:
                    reason_note = (
                        f"side-loaded Uplay detour ({', '.join(pre_insp.side_loaded_detours)})"
                        if pre_insp.side_loaded_detours
                        else "2011 Orbit+R1 game"
                    )
                    self._log_threadsafe(
                        f"[Play] Detected {reason_note} — deploying Light Proxy (GSE Saves)..."
                    )
                    rep = self._one_click_setup_r1_proxy(silent_success=True)
                    if rep is None or rep.dry_run:
                        return
                try:
                    pre_log_state = snapshot_proxy_log_state(exe_dir)
                    proc = self._launch_executable(pre_insp.main_exe, exe_dir)
                    self._log_threadsafe(
                        f"[Play via Light Proxy] Launched {pre_insp.main_exe.name} "
                        f"(Achievements -> GSE Saves/{self._current_game().get('steam_appid')})"
                    )
                    self._start_proxy_launch_monitor(
                        proc, pre_insp.main_exe, exe_dir, pre_launch_log_state=pre_log_state
                    )
                except OSError as exc:
                    self._log_threadsafe(f"[Play via Light Proxy] Launch failed: {exc}")
                    messagebox.showerror("Launch Failed", f"Could not launch {pre_insp.main_exe}:\n{exc}")
                return

        ready, launcher_path, reason = self._is_lumaplay_ready_in_folder(game_dir)
        if not ready:
            self._log_threadsafe(f"[Play via LumaPlay] Auto-installing LumaPlay ({reason})...")
            report = self._one_click_setup_lumaplay(silent_success=True)
            if report is None or report.dry_run:
                return
            launcher_path = report.launcher_exe

        if not launcher_path or not launcher_path.is_file():
            messagebox.showerror(
                "Play via LumaPlay",
                "LumaPlay launcher executable (LumaPlay_x86.exe / LumaPlay_x64.exe) was not found.",
            )
            return

        # Ensure adapter is LumaPlay (R1), sync existing unlocks to GSE Saves, and start live watcher
        self.selected_adapter_var.set("LumaPlay (R1)")
        self._sync_existing()
        self._restart_watcher()

        launch = resolve_quick_play_launch(
            pre_insp.main_exe or launcher_path, luma_launcher=launcher_path
        )
        try:
            self._launch_executable(launch.exe, launch.cwd)
            self._start_launch_session(launch)
            self._log_threadsafe(
                f"[Play via LumaPlay] Launched {launcher_path.name} (Live Watcher -> {self.gse_root_var.get()})"
            )
        except OSError as exc:
            self._log_threadsafe(f"[Play via LumaPlay] Launch failed: {exc}")
            messagebox.showerror("Launch Failed", f"Could not launch {launcher_path}:\n{exc}")

    def _rollback_done_text(self, game_dir: Path | str | None) -> str:
        """Success text after a rollback; says so when an earlier Hub setup is still in the game folder."""
        earlier, _ = get_deployment_manifest_entry(game_dir) if game_dir else (None, None)
        if earlier is None:
            return "Original game files have been restored."
        return (
            f"The last setup was removed. An earlier {earlier.get('mode') or 'Hub'} setup is still installed in this "
            "game.\n\nClick Rollback again to remove it too."
        )

    def _rollback_lumaplay_setup(self) -> None:
        raw_dir = self.game_dir_var.get().strip()
        selected_dir = Path(raw_dir) if raw_dir and Path(raw_dir).is_dir() else None
        resolved_exe = self._resolve_main_exe_for_game(selected_dir) if selected_dir is not None else None

        resolution = resolve_rollback_target(
            selected_dir,
            last_proxy_deploy=self._last_proxy_deploy,
            last_lumaplay_deploy=self._last_lumaplay_deploy,
            main_exe=resolved_exe,
        )

        # 1. Tier 1 (Session)
        if resolution.tier == "session_proxy" and resolution.session_report is not None:
            rep = resolution.session_report
            if not messagebox.askyesno(
                "Rollback Light Proxy / Side-load Setup",
                f"Restore original loader and remove Hub setup files in:\n{rep.game_dir}?",
            ):
                return
            errors = rollback_r1_proxy(rep, on_log=self._log_threadsafe)
            if errors:
                messagebox.showwarning("Rollback Warnings", "\n".join(errors))
            else:
                self._log_threadsafe("[Rollback] Restored original files cleanly (Session Tier 1).")
                self._last_proxy_deploy = None
                messagebox.showinfo("Rollback Complete", self._rollback_done_text(rep.game_dir))
            self._refresh_quick_play_status()
            return

        if resolution.tier == "session_lumaplay" and resolution.session_report is not None:
            rep = resolution.session_report
            if not messagebox.askyesno(
                "Rollback LumaPlay Setup",
                f"Restore backed-up files and remove newly created LumaPlay files in:\n{rep.game_dir}?",
            ):
                return
            errors = rollback_lumaplay_deployment(rep, on_log=self._log_threadsafe)
            if errors:
                messagebox.showwarning("Rollback Warnings", "\n".join(errors))
            else:
                remove_deployment_manifest_entry(rep.game_dir)
                self._log_threadsafe("[LumaPlay Rollback] Restored original files cleanly (Session Tier 1).")
                self._last_lumaplay_deploy = None
                messagebox.showinfo("Rollback Complete", self._rollback_done_text(rep.game_dir))
            self._refresh_quick_play_status()
            return

        # 2. Tier 2 (Exact Persistent Manifest Match)
        if resolution.tier == "manifest_exact" and resolution.manifest_entry is not None:
            manifest_entry = resolution.manifest_entry
            target_dir_str = str(manifest_entry.get("game_dir") or "")
            mode_label = str(manifest_entry.get("mode") or "setup")
            prompt = (
                f"Found persistent {mode_label} setup record from {manifest_entry.get('timestamp', '?')} for:\n"
                f"{target_dir_str}\n\n"
                "Restore original files and remove Hub setup files?"
            )
            if not messagebox.askyesno("Rollback Setup (Persistent Manifest)", prompt):
                return
            errors = rollback_from_manifest_entry(manifest_entry, on_log=self._log_threadsafe)
            if errors:
                messagebox.showwarning("Rollback Warnings", "\n".join(errors))
            else:
                self._log_threadsafe(f"[Rollback] Restored original files cleanly for {target_dir_str} (Manifest Tier 2).")
                messagebox.showinfo("Rollback Complete", self._rollback_done_text(target_dir_str))
            self._refresh_quick_play_status()
            return

        # 3. Tier 3 (Safe On-Disk Smart Fallback on selected_dir)
        if resolution.tier == "ondisk_smart" and resolution.ondisk_plan is not None:
            plan = resolution.ondisk_plan
            actions_bullet = "\n".join(f"- {d}" for d in plan.descriptions)
            foreign_note = ""
            if plan.has_sideload_version:
                foreign_note = (
                    "\n\nImportant: Removing our Side-load version.dll without a manifest will NOT "
                    "automatically restore a previously backed-up foreign version.dll (e.g., ASI Loader / ReShade). "
                    "If you had one, check 'deploy_backups/r1_proxy' to restore it manually."
                )
            if not messagebox.askyesno(
                "Smart On-Disk Rollback (No Manifest Found)",
                f"Detected Hub setup files on disk in:\n{plan.exe_dir}\n\n"
                f"The following restore actions will be performed:\n{actions_bullet}"
                f"{foreign_note}\n\n"
                "Continue?",
            ):
                return
            errors = execute_ondisk_smart_rollback(plan, on_log=self._log_threadsafe)
            if errors:
                messagebox.showwarning("Rollback Warnings", "\n".join(errors))
            else:
                self._log_threadsafe(f"[Rollback] On-disk smart rollback completed for {plan.exe_dir} (Tier 3).")
                messagebox.showinfo("Rollback Complete", "Original game files have been restored.")
            self._refresh_quick_play_status()
            return

        # 4. Last-Game Persistent Manifest Fallback (only when selected_dir is None or Tier 3 found nothing)
        if resolution.tier == "manifest_last_fallback" and resolution.manifest_entry is not None:
            manifest_entry = resolution.manifest_entry
            target_dir_str = str(manifest_entry.get("game_dir") or "")
            mode_label = str(manifest_entry.get("mode") or "setup")
            prompt = (
                "No setup record or on-disk proxy was found in the currently selected folder, "
                f"but a previous setup ({mode_label}) was found in persistent history for:\n{target_dir_str}\n\n"
                "Roll back that game folder now?"
            )
            if not messagebox.askyesno("Rollback Last Recorded Game (Persistent Manifest)", prompt):
                return
            errors = rollback_from_manifest_entry(manifest_entry, on_log=self._log_threadsafe)
            if errors:
                messagebox.showwarning("Rollback Warnings", "\n".join(errors))
            else:
                self._log_threadsafe(
                    f"[Rollback] Restored original files cleanly for {target_dir_str} (Manifest Last-Game Fallback)."
                )
                messagebox.showinfo("Rollback Complete", "Original game files have been restored.")
            self._refresh_quick_play_status()
            return

        messagebox.showinfo(
            "Rollback Setup",
            "No active Hub setup was found in this session, persistent history, or the selected game folder.\n\n"
            "Select your game folder in Step 1, or use 'Restore Last Backup' in Tab 3 (Files, INI & Schema Editor).",
        )

    def _check_lumaplay_log(self) -> None:
        raw_dir = self.game_dir_var.get().strip()
        if not raw_dir or not Path(raw_dir).is_dir():
            messagebox.showinfo("Check Game Log", "Please select a valid game folder first.")
            return
        game_dir = Path(raw_dir)
        insp = inspect_game_folder(game_dir, main_exe=self._resolve_main_exe_for_game(game_dir))
        base_dir = insp.main_exe.parent if insp.main_exe else game_dir

        # 1. Check ach_core / Light Proxy log (uplay_ach_debug.log) first if installed or log exists
        proxy_log_path = base_dir / "uplay_ach_debug.log"
        ach_carrier = find_installed_ach_core_carrier(base_dir)
        dbg_summary = parse_uplay_ach_debug_log(proxy_log_path) if proxy_log_path.is_file() else None
        if ach_carrier is not None or (dbg_summary is not None and dbg_summary.engine == "ach_core"):
            ds = dbg_summary or parse_uplay_ach_debug_log(proxy_log_path)
            carrier_disp = ds.carrier_dll or (ach_carrier[0] if ach_carrier else "-")
            hooks_disp = ", ".join(ds.hooked_modules) if ds.hooked_modules else "none recorded yet"
            lines = [
                f"Mode: ach_core Universal Engine (v{ds.engine_version} / {ds.arch or insp.arch or '?'})",
                f"Log: {proxy_log_path}",
                f"Healthy: {ds.healthy}",
                f"Carrier DLL: {carrier_disp}  |  Exe: {ds.exe_name or (insp.main_exe.name if insp.main_exe else '-')}",
                f"Hooked Target Modules: {hooks_disp}",
                f"SteamAppId: {ds.steam_appid or '-'}  |  WriteGSE: {ds.write_gse}  |  WriteGoldberg: {ds.write_goldberg}",
                f"Captured Unlocks Logged: {ds.captured_unlock_count}",
            ]
            if ds.product_id:
                lines.append(f"Observed Runtime ProductId: {ds.product_id}")
            if ds.unlocked_keys:
                lines.extend(f"  ✓ {k}" for k in ds.unlocked_keys[-10:])
            if ds.warnings:
                lines.append("Warnings / Notices:")
                lines.extend(f"  - {w}" for w in ds.warnings[-8:])
            if ds.errors:
                lines.append("Errors:")
                lines.extend(f"  - {err}" for err in ds.errors[-8:])
            lines.append("What to check:")
            lines.extend(f"  - {hint}" for hint in explain_missing_unlocks(ds, base_dir))
            if step := suggest_next_step(proxy_log_path, methods_to_try(insp)):
                lines.extend(["Next step:", f"  - {step}"])
            msg = "\n".join(lines)
            self._log_threadsafe(f"[Check Game Log — ach_core]\n{msg}")
            if ds.healthy:
                messagebox.showinfo("Game Log (ach_core) — Healthy", msg)
            else:
                messagebox.showwarning("Game Log (ach_core) — Notice", msg)
            return

        loader_candidates = (
            ("uplay_r1_loader64.dll", "upc_r1_loader64.dll", "uplay_r2_loader64.dll", "upc_r2_loader64.dll")
            if insp.arch == "x64"
            else ("uplay_r1_loader.dll", "upc_r1_loader.dll", "uplay_r2_loader.dll", "upc_r2_loader.dll")
        )
        proxy_installed = (
            any(is_universal_proxy_dll(base_dir / nm) for nm in loader_candidates)
            or is_universal_sideload_dll(base_dir / "version.dll")
        )

        lp_dir = base_dir / "LumaPlayFiles"
        lp_candidates = [
            lp_dir / "GameLogs" / "LumaPlay.log",
            lp_dir / "LumaPlay.log",
            base_dir / "LumaPlay.log",
        ]
        lp_log_path = next((p for p in lp_candidates if p.is_file()), None)

        if proxy_log_path.is_file() or (proxy_installed and lp_log_path is None):
            prep = parse_proxy_log(proxy_log_path)
            lines = [
                f"Mode: Universal Light Proxy ({prep.generation or '?'} / {prep.arch or insp.arch or '?'})",
                f"Log: {prep.log_path}",
                f"Healthy: {prep.healthy}",
                f"Proxy DLL: {prep.self_dll or '-'}  |  Original: {prep.orig_dll or '-'} "
                f"({'LOADED' if prep.orig_loaded else ('MISSING' if prep.orig_loaded is False else '?')})",
                f"SteamAppId: {prep.steam_appid or '-'}  |  WriteGSE: {prep.write_gse}  |  "
                f"Mapped: {prep.map_entries if prep.map_entries is not None else '-'}  |  IdOffset: {prep.id_offset if prep.id_offset is not None else 0}",
            ]
            if prep.product_id:
                lines.append(f"Observed Uplay ProductId: {prep.product_id}")
            if prep.unlocked_keys:
                lines.append(f"Unlocked Achievements Logged ({len(prep.unlocked_keys)}):")
                lines.extend(f"  ✓ {k}" for k in prep.unlocked_keys[-10:])
            else:
                lines.append("Unlocked Achievements Logged: 0 so far")
            if prep.issues:
                lines.append("Issues:")
                lines.extend(f"  - {iss}" for iss in prep.issues)
            if prep.exists:
                lines.append("What to check:")
                ds = dbg_summary or parse_uplay_ach_debug_log(proxy_log_path)
                lines.extend(f"  - {hint}" for hint in explain_missing_unlocks(ds, base_dir))
                if step := suggest_next_step(proxy_log_path, methods_to_try(insp)):
                    lines.extend(["Next step:", f"  - {step}"])
            msg = "\n".join(lines)
            self._log_threadsafe(f"[Check Game Log — Proxy]\n{msg}")
            if prep.healthy:
                messagebox.showinfo("Game Log (Light Proxy) — Healthy", msg)
            else:
                messagebox.showwarning("Game Log (Light Proxy) — Notice", msg)
            return

        # 2. Fall back to LumaPlay log diagnostics + UplayGameID auto-fix
        target_lp_log = lp_log_path or lp_candidates[0]
        rep = parse_lumaplay_log(target_lp_log, ini_path=lp_dir / "LumaPlay.ini")
        lines = [
            "Mode: LumaPlay",
            f"Log: {rep.log_path}",
            f"Healthy: {rep.healthy}",
            f"Startup Seen: {rep.saw_startup} | Clean Quit: {rep.has_uplay_quit}",
            f"Expected UplayID: {rep.expected_uplay_id} | Observed UplayID: {rep.observed_uplay_id}",
        ]
        if rep.issues:
            lines.append("Issues:")
            lines.extend(f"  - {iss}" for iss in rep.issues)
        msg = "\n".join(lines)
        self._log_threadsafe(f"[Check Game Log — LumaPlay]\n{msg}")
        if rep.healthy:
            messagebox.showinfo("Game Log (LumaPlay) — Healthy", msg)
            return

        if rep.uplay_id_mismatch and rep.observed_uplay_id and (lp_dir / "LumaPlay.ini").is_file():
            ini_file = lp_dir / "LumaPlay.ini"
            if messagebox.askyesno(
                "UplayGameID Mismatch — Auto-Fix?",
                f"{msg}\n\nAuto-update UplayGameID in LumaPlay.ini from {rep.expected_uplay_id} to {rep.observed_uplay_id}?",
            ):
                self.file_deployer.backup_file(
                    ini_file,
                    operation="lumaplay_id_autofix",
                    note=f"Auto-fix UplayGameID {rep.expected_uplay_id} -> {rep.observed_uplay_id}",
                )
                raw_ini, ini_enc = read_text_preserving_encoding(ini_file)
                import re as _re

                updated_ini = _re.sub(
                    r"(?im)^(\s*UplayGameID\s*=\s*)\d+\b",
                    rf"\g<1>{rep.observed_uplay_id}",
                    raw_ini,
                )
                atomic_write_text(ini_file, updated_ini, prefix=".lumaplay_", encoding=ini_enc)
                self._log_threadsafe(
                    f"[LumaPlay Log] Auto-fixed UplayGameID -> {rep.observed_uplay_id} in {ini_file}"
                )
                messagebox.showinfo(
                    "LumaPlay.ini Updated",
                    f"Updated UplayGameID to {rep.observed_uplay_id} (backup saved). Launch the game again to verify.",
                )
                return

        messagebox.showwarning("Game Log — Issues Detected", msg)

    def _open_schema_fetcher_modal(self) -> None:
        SchemaFetcherModal(self, initial_scan=self._last_scan)

    def _start_watcher(self) -> None:
        if self._watch_thread and self._watch_thread.is_alive():
            self._log_threadsafe("Watcher is already running.")
            return

        game = self._current_game()
        adapter = self._build_adapter()
        writer = self._build_writer()
        game_dir_str = self.game_dir_var.get().strip()
        game_dir = Path(game_dir_str) if game_dir_str else None
        if (
            isinstance(adapter, (GoldbergR2Adapter, MiniUplayR1Adapter))
            and game_dir is not None
            and any((game_dir / name).is_file() for name in ("upc_r1.log", "upc_r2.log"))
            and self._resolve_main_exe_for_game(game_dir) is None
            and not self._confirm_profile_matches_exe(inspect_game_folder(game_dir).main_exe)
        ):
            # These logs do not say which game they belong to.
            self._log_threadsafe(f"The log in '{game_dir}' is not read, because the folder belongs to another game.")
            game_dir = None

        stop_ev = threading.Event()
        self._watch_stop_event = stop_ev
        self._set_status_threadsafe(f"Watching [{adapter.display_name}] -> {game['name']}")

        def _worker() -> None:
            adapter.watch_live(
                game=game,
                writer=writer,
                stop_event=stop_ev,
                game_dir=game_dir,
                poll_interval=1.0,
            )
            self._set_status_threadsafe("Ready — Read & Write mode (auto-backups enabled)")

        self._watch_thread = threading.Thread(target=_worker, name="UbiAchWatcher", daemon=True)
        self._watch_thread.start()

    def _stop_watcher(self) -> None:
        self._stop_launch_session()
        stop_ev = self._watch_stop_event
        self._watch_stop_event = None
        if stop_ev is not None:
            stop_ev.set()
        if self._watch_thread and self._watch_thread.is_alive():
            self._watch_thread.join(timeout=2.5)
        self._watch_thread = None
        self._set_status_threadsafe("Ready — Read & Write mode (auto-backups enabled)")

    def _sync_existing(self) -> None:
        game = self._current_game()
        adapter = self._build_adapter()
        writer = self._build_writer()
        game_dir_str = self.game_dir_var.get().strip()
        game_dir = Path(game_dir_str) if game_dir_str else None

        results = adapter.sync_existing(game, writer, game_dir=game_dir)
        written = sum(1 for r in results if r.status == "written")
        already = sum(1 for r in results if r.status == "already_earned")
        dry = sum(1 for r in results if r.status == "dry_run")
        self._log_threadsafe(
            f"Sync Existing [{adapter.display_name} / {game['name']}]: "
            f"{written} written, {already} already earned, {dry} dry-run."
        )

    def _simulate_unlock(self) -> None:
        game = self._current_game()
        raw_id = self.sim_id_var.get().strip() or "45"
        custom_map = load_custom_mappings_for_game(game, self.mappings_dir)
        api_key = map_achievement_id(raw_id, game, custom_map=custom_map)
        if not api_key:
            messagebox.showinfo("Ignored Key", f"'{raw_id}' is ignored (not a valid achievement ID).")
            return

        name, desc = get_achievement_metadata(raw_id, game)
        writer = self._build_writer()
        res = writer.simulate_unlock(
            steam_appid=game["steam_appid"],
            api_key=api_key,
            display_name=name,
            description=desc,
            force=True,
        )
        mirror_note = f" + mirrored to {res.mirrored_path}" if res.mirrored_path else ""
        self._log_threadsafe(
            f"SIMULATE (Test AW) [{game['name']}] {raw_id} -> {res.api_key} "
            f"({res.status}: {res.target_path}{mirror_note})"
        )

    def _export_schema(self) -> None:
        game = self._current_game()
        out_path = self.schemas_dir / f"{game['slug']}_achievements_schema.json"
        written = export_achievements_schema(game, out_path, use_prefixed_keys=False)
        self._log_threadsafe(f"Exported validated JSON schema -> {written}")

    def _relock_achievement_id(self) -> None:
        game = self._current_game()
        raw_id = self.sim_id_var.get().strip() or "45"
        custom_map = load_custom_mappings_for_game(game, self.mappings_dir)
        api_key = map_achievement_id(raw_id, game, custom_map=custom_map)
        if not api_key:
            messagebox.showinfo("Relock ID", f"'{raw_id}' is not a valid achievement ID.")
            return
        writer = self._build_writer()
        try:
            res = writer.relock_achievement(game["steam_appid"], api_key)
        except (CorruptAchievementsError, OSError) as exc:
            messagebox.showerror("Relock ID", f"Nothing was changed:\n{exc}")
            return
        self._log_threadsafe(
            f"[GSE Editor] Relock [{game['name']}] {raw_id} -> {res.api_key} ({res.status}: {res.target_path})"
        )

    def _folders_of_game(self, game: Dict[str, Any]) -> List[Path]:
        """Folders that can hold the event journal and `[Map]` of this game: selected, registered, or set up before."""
        ids = {game_steam_appid(game), str(game.get("slug") or ""), *game_uplay_ids(game)}  # a setup records one of them
        try:
            setups = [e for e in load_deployment_manifest()["games"].values() if isinstance(e, dict)]
        except OSError as exc:
            self._log_threadsafe(f"[Repair] The list of setups could not be read: {exc}")
            setups = []
        found = [prof.game_dir for prof in self.config.registered_games if prof.game_key == game.get("slug")]
        foreign = [prof.game_dir for prof in self.config.registered_games if prof.game_key != game.get("slug")]
        for entry in setups:
            folders = [str(entry.get("game_dir") or ""), str(entry.get("exe_dir") or "")]
            owner = str(entry.get("game_id") or "")
            if owner and owner in ids:
                found += folders
            elif owner:
                foreign += folders

        def key(folder: str) -> str:
            return os.path.normcase(os.path.normpath(folder))

        chosen = self.game_dir_var.get().strip()
        if chosen and key(chosen) not in {key(folder) for folder in foreign if folder}:  # it may still be the last game's folder
            found.insert(0, chosen)
        unique: Dict[str, Path] = {}
        for folder in found:
            if folder and os.path.isdir(folder):
                unique.setdefault(key(folder), Path(folder))
        return list(unique.values())

    def _titles_by_name(self, game: Dict[str, Any], folders: Sequence[Path]) -> Dict[str, List[str]]:
        """{achievement name: its titles} for every name that this game can have here, custom names included."""
        name_maps: List[Dict[int, str]] = [{}, load_custom_mappings_for_game(game, self.mappings_dir)]
        for folder in folders:
            for ini in (ini for name in ("ach_core.ini", "uplay_ach_map.ini") for ini in (folder / name, *folder.glob(f"*/{name}"))):
                if ini.is_file():
                    try:
                        name_maps.append(load_ini_mapping(ini))
                    except (OSError, ValueError, configparser.Error) as exc:
                        self._log_threadsafe(f"[Repair] '{ini}' could not be read: {exc}")
        titles: Dict[str, List[str]] = {name: [] for name_map in name_maps for name in name_map.values()}
        for ach_id in game.get("achievements") or {}:
            title = get_achievement_metadata(ach_id, game)[0]
            for name_map in name_maps:
                name = map_achievement_id(ach_id, game, custom_map=name_map)
                if name:
                    own = titles.setdefault(name, [])
                    if isinstance(title, str) and title and title not in own:
                        own.append(title)
        return titles

    def _repair_achievements_file(self) -> None:
        """Rebuild a damaged achievements.json from what is still intact in it, then add newer unlocks by a sync."""
        game = self._current_game()
        appid = game_steam_appid(game)
        title = "Repair Achievements File"
        if not appid:
            messagebox.showerror(title, f"'{game.get('name')}' has no valid Steam AppID.")
            return
        folders = self._folders_of_game(game)
        titles = self._titles_by_name(game, folders)
        writer = self._build_writer()
        target = writer.target_path_for(appid)
        try:
            plans = writer.plan_repair(appid, titles)
        except (ValueError, OSError) as exc:
            messagebox.showerror(title, f"The file could not be read:\n{exc}")
            return
        if not plans:
            state = "is fine" if target.is_file() else "does not exist yet"
            messagebox.showinfo(title, f"The achievements file of '{game['name']}' {state}. Nothing to repair.")
            return

        def label(name: str, entry: Any = None) -> str:
            if titles.get(name):
                return titles[name][0]
            own = entry.get("displayName") if isinstance(entry, dict) else None
            return f"{own} ({name})" if own else name  # not a name of this game, so it is shown

        def listed(labels: Sequence[str]) -> str:
            labels = list(dict.fromkeys(labels))
            more = f"\n... and {len(labels) - 12} more" if len(labels) > 12 else ""
            return "\n".join(f"- {text}" for text in labels[:12]) + more

        def describe(plan: RepairPlan) -> str:
            what = "Achievements file" if plan.path == target else "Goldberg copy"
            kept = [label(name, plan.entries[name]) for name in plan.earned]
            text = f"{what}: {plan.path}\n"
            text += f"{len(kept)} unlocked achievement(s) can still be read and will be kept" + (f":\n{listed(kept)}" if kept else ".")
            if plan.doubtful:
                text += f"\n\nNot certain any more, so they are left out:\n{listed([label(name) for name in plan.doubtful])}"
            return text

        found = "\n\n".join(describe(plan) for plan in plans)
        if writer.dry_run:
            messagebox.showinfo(title, f"{found}\n\nDry Run is on: nothing was changed.")
            return
        if not messagebox.askyesno(
            title,
            f"A saved file of '{game['name']}' is damaged.\n\n{found}\n\n"
            "An achievement whose name is gone from the file cannot be listed here. The damaged file stays beside it as a "
            "copy. Unlocks that are missing are added again if the event journal of the game has them.\n\nRepair it now?",
            icon="warning",
        ):
            return

        backups, repaired = [], []
        for plan in plans:
            try:
                backups.append(str(writer.apply_repair(appid, plan)))
                repaired.append(plan)
            except (ValueError, OSError) as exc:
                messagebox.showerror(title, f"This file was not changed:\n{plan.path}\n\n{exc}")
                continue
            self._log_threadsafe(
                f"[Repair] {plan.path}: kept {len(plan.entries)} entries, unlocked: {', '.join(plan.earned) or 'none'}; "
                f"left out: {', '.join(plan.doubtful) or 'none'}; damaged file -> {backups[-1]}"
            )
        if not backups:
            return

        copies = "\n\nCopy of the damaged file:\n" + "\n".join(backups)
        try:
            self._build_adapter().sync_existing(game, writer, game_dir=folders[0] if folders else None)
            for folder in folders:  # the selected adapter may be another one, and then it does not read the journal
                self._build_adapter("ach_core", use_log_override=False).sync_existing(game, writer, game_dir=folder)
            results = []
            for plan in repaired:
                entries = writer.read_achievements(appid, goldberg_copy=plan.path != target)
                now = {text for name, entry in entries.items() if is_earned(entry) for text in (name, label(name, entry))}
                missing = [label(name) for name in plan.doubtful if name not in now and label(name) not in now]
                count = sum(1 for entry in entries.values() if is_earned(entry))
                results.append(
                    f"{'Achievements file' if plan.path == target else 'Goldberg copy'} repaired. "
                    f"{count} unlocked achievement(s) are saved now."
                    + (f"\nStill left out:\n{listed(missing)}" if missing else "")
                )
        except (ValueError, OSError) as exc:
            messagebox.showwarning(title, f"Repaired, but newer unlocks could not be added:\n{exc}{copies}")
            return
        finally:
            self._refresh_quick_play_status()  # it shows the number of unlocks
        messagebox.showinfo(title, "\n\n".join(results) + copies)

    def _reset_game_achievements(self) -> None:
        game = self._current_game()
        if not messagebox.askyesno(
            "Reset Game Achievements",
            f"Relock all recorded achievements for '{game['name']}' (Steam AppID {game['steam_appid']}) in GSE Saves?",
        ):
            return
        writer = self._build_writer()
        try:
            count = writer.reset_game_achievements(game["steam_appid"], remove_file=False)
        except (CorruptAchievementsError, OSError) as exc:
            messagebox.showerror("Reset Game Achievements", f"Nothing was changed:\n{exc}")
            return
        self._log_threadsafe(
            f"[GSE Editor] Relocked {count} achievement(s) in place for '{game['name']}'."
        )

    # --- Tab 2: Files, INI & Schema Editor Handlers ---

    def _browse_schema_target_dir(self) -> None:
        chosen = filedialog.askdirectory(title="Select Target Directory for achievements_schema.json")
        if chosen:
            self.schema_target_dir_var.set(chosen)

    def _export_schema_to_target(self) -> None:
        raw_dir = self.schema_target_dir_var.get().strip() or self.game_dir_var.get().strip()
        if not raw_dir:
            messagebox.showinfo("Export Schema", "Select a target folder first.")
            return
        target_path = Path(raw_dir) / "achievements_schema.json"
        if target_path.is_file():
            self.file_deployer.backup_file(target_path, operation="schema_export", note="Auto-backup before schema export")
        game = self._current_game()
        written = export_achievements_schema(
            game, target_path, use_prefixed_keys=bool(self.schema_prefixed_var.get())
        )
        self._log_threadsafe(f"[Schema Editor] Exported achievements_schema.json -> {written}")
        messagebox.showinfo("Schema Exported", f"Successfully exported:\n{written}")

    def _browse_editor_ini(self) -> None:
        chosen = filedialog.askopenfilename(
            title="Select INI File to Edit",
            filetypes=[("INI / Config files", "*.ini *.cfg"), ("All files", "*.*")],
        )
        if chosen:
            self.editor_file_var.set(chosen)
            self._load_ini_into_editor()

    def _load_ini_into_editor(self) -> None:
        raw_path = self.editor_file_var.get().strip()
        if not raw_path:
            messagebox.showinfo("INI Editor", "Select an INI file path first.")
            return
        p = Path(raw_path)
        if not p.is_file():
            messagebox.showinfo("INI Editor", f"File not found:\n{p}")
            return
        try:
            content, self._editor_encoding = read_text_preserving_encoding(p)
            self.editor_mode_var.set("ini")
            self.editor_box.delete("1.0", "end")
            self.editor_box.insert("1.0", content)
            self._editor_ini_loaded = (str(p), content)
            self.editor_status_label.configure(text=f"Loaded INI: {p.name}")
            self._log_threadsafe(f"[INI Editor] Loaded {p}")
        except OSError as exc:
            messagebox.showerror("Load INI Failed", str(exc))

    def _load_gse_json_into_editor(self) -> None:
        game = self._current_game()
        writer = self._build_writer()
        try:
            target = writer.target_path_for(game["steam_appid"])
            data = writer.read_achievements(game["steam_appid"])
        except (ValueError, OSError) as exc:  # CorruptAchievementsError is a ValueError
            messagebox.showerror("GSE JSON Editor", str(exc))
            return
        self._editor_gse_appid = str(game["steam_appid"])
        self._editor_gse_loaded = data
        self.editor_file_var.set(str(target))
        self.editor_mode_var.set("gse_json")
        self.editor_box.delete("1.0", "end")
        self.editor_box.insert("1.0", json.dumps(data, indent=2, ensure_ascii=False, sort_keys=True) + "\n")
        self.editor_status_label.configure(text=f"Loaded GSE JSON: {game['name']} ({len(data)} entries)")
        self._log_threadsafe(f"[GSE Editor] Loaded {target} ({len(data)} entries)")

    def _validate_editor_content(self) -> None:
        raw_text = self.editor_box.get("1.0", "end")
        if self.editor_mode_var.get() == "gse_json":
            try:
                parsed = json.loads(raw_text)
                if not isinstance(parsed, dict):
                    raise ValueError("Root JSON value must be an object.")
                self.editor_status_label.configure(text=f"Valid JSON ({len(parsed)} achievement entries).")
                messagebox.showinfo("JSON Valid", f"Valid GSE achievements JSON ({len(parsed)} entries).")
            except (json.JSONDecodeError, ValueError) as exc:
                self.editor_status_label.configure(text=f"Invalid JSON: {exc}")
                messagebox.showerror("JSON Validation Failed", str(exc))
            return

        res = validate_ini_text(raw_text, enforce_restrictions=False)
        if res.valid:
            self.editor_status_label.configure(
                text=f"Valid INI ({len(res.sections)} section(s), {res.key_count} key(s))."
            )
            messagebox.showinfo(
                "INI Valid",
                f"Valid INI syntax ({len(res.sections)} section(s), {res.key_count} key(s)).",
            )
        else:
            err_msg = "\n".join(res.errors)
            self.editor_status_label.configure(text="INI validation failed.")
            messagebox.showerror("INI Validation Failed", err_msg)

    def _save_editor_content(self) -> None:
        raw_text = self.editor_box.get("1.0", "end")
        if self.editor_mode_var.get() == "gse_json":
            try:
                parsed = json.loads(raw_text)
                if not isinstance(parsed, dict):
                    raise ValueError("Root JSON value must be an object.")
                writer = self._build_writer()
                appid = self._editor_gse_appid
                if writer.read_achievements(appid) != self._editor_gse_loaded:
                    raise ValueError("achievements.json changed after it was loaded. Load it again before saving.")
                if writer.dry_run:
                    messagebox.showinfo("GSE JSON Editor", "Dry Run is on: nothing was changed.")
                    return
                if writer.target_path_for(appid).is_file():
                    self.file_deployer.backup_file(writer.target_path_for(appid), operation="gse_editor", note="Auto-backup before GSE editor save")
                target = writer.write_raw_achievements(appid, parsed)
                self._editor_gse_loaded = parsed
                self.editor_status_label.configure(text=f"Saved GSE JSON -> {target.name}")
                self._log_threadsafe(f"[GSE Editor] Atomically saved {target} ({len(parsed)} entries)")
            except (json.JSONDecodeError, ValueError, OSError) as exc:
                messagebox.showerror("Save GSE JSON Failed", str(exc))
            return

        raw_path = self.editor_file_var.get().strip()
        if not raw_path:
            messagebox.showinfo("Save INI", "Specify a target INI file path first.")
            return
        p = Path(raw_path)
        raw_text = raw_text.removesuffix("\n")  # the text box adds one line break
        try:
            if p.is_file() and self._editor_ini_loaded != (str(p), read_text_preserving_encoding(p)[0]):
                raise ValueError(
                    f"'{p.name}' is not the file in the editor, or it has changed since it was loaded. "
                    "Click Load INI first. Nothing was saved."
                )
            validation = validate_ini_text(raw_text, enforce_restrictions=False)
            if not validation.valid:
                raise ValueError("\n".join(validation.errors))
            doc = IniDocument.parse(raw_text, encoding=self._editor_encoding)
            self.file_deployer.backup_file(p, operation="ini_editor", note="Auto-backup before INI editor save")
            self.ini_manager.save(doc, p, create_backup=False, enforce_restrictions=False)
            self._editor_ini_loaded = (str(p), read_text_preserving_encoding(p)[0])
            self.editor_status_label.configure(text=f"Saved INI with backup -> {p.name}")
            self._log_threadsafe(f"[INI Editor] Saved {p} (auto-backup created if pre-existing)")
        except (ValueError, OSError) as exc:
            messagebox.showerror("Save INI Failed", str(exc))

    def _browse_deploy_src(self) -> None:
        chosen = filedialog.askopenfilename(title="Select File or DLL to Deploy")
        if chosen:
            self.deploy_src_var.set(chosen)

    def _browse_deploy_src_folder(self) -> None:
        chosen = filedialog.askdirectory(title="Select Folder / Package to Deploy Recursively")
        if chosen:
            self.deploy_src_var.set(chosen)

    def _browse_deploy_dest(self) -> None:
        chosen = filedialog.askdirectory(title="Select Destination Directory")
        if chosen:
            self.deploy_dest_var.set(chosen)

    def _deploy_file_action(self, *, dry_run: bool) -> None:
        src_str = self.deploy_src_var.get().strip()
        dest_str = self.deploy_dest_var.get().strip() or self.game_dir_var.get().strip()
        if not src_str or not dest_str:
            messagebox.showinfo("Deploy File", "Select both a source file/folder and a destination directory.")
            return
        src = Path(src_str)
        if src.is_dir():
            self._deploy_folder_action(dry_run=dry_run)
            return
        dest_dir = Path(dest_str)
        try:
            if src.suffix.lower() == ".dll":
                rec = self.dll_manager.install_dll(
                    source_dll=src,
                    target_dir=dest_dir,
                    dry_run=dry_run,
                    confirmed=True,
                    require_confirmation_on_overwrite=False,
                    notes="Deployed via GUI Files, INI & Schema Editor",
                )
                msg = (
                    f"[DLL Manager] {rec.action} ({rec.status}) {src.name} -> {rec.target_path} "
                    f"[arch={rec.dll_arch}, backup={rec.backup_id or 'none'}]"
                )
            else:
                res = self.file_deployer.deploy_file(
                    source_path=src,
                    dest_path=dest_dir / src.name,
                    mode="copy",
                    create_backup=True,
                    verify_hash=True,
                    dry_run=dry_run,
                    confirmed=True,
                )
                msg = f"[File Deployer] {res.action} ({res.status}): {res.message}"
                if res.status in ("failed", "blocked"):
                    raise OSError(res.message)
            self._log_threadsafe(msg)
            messagebox.showinfo("Dry-Run Preview" if dry_run else "Deploy Complete", msg)
        except (RestrictedTargetError, DLLValidationError, ConfirmationRequiredError, OSError, ValueError) as exc:
            self._log_threadsafe(f"[Deployer Error] {exc}")
            messagebox.showerror("Deploy Error", str(exc))

    def _deploy_folder_action(self, *, dry_run: bool) -> None:
        src_str = self.deploy_src_var.get().strip()
        dest_str = self.deploy_dest_var.get().strip() or self.game_dir_var.get().strip()
        if not src_str or not dest_str:
            messagebox.showinfo("Deploy Folder", "Select both a source folder and a destination directory.")
            return
        src_dir = Path(src_str)
        if not src_dir.is_dir():
            messagebox.showinfo("Deploy Folder", f"Source path is not a folder:\n{src_dir}")
            return
        dest_dir = Path(dest_str)
        try:
            batch = self.file_deployer.deploy_folder(
                source_dir=src_dir,
                dest_dir=dest_dir,
                create_backup=True,
                dry_run=dry_run,
                confirmed=True,
            )
            msg = (
                f"[Folder Deployer] {'Dry-run' if dry_run else 'Completed'} {src_dir.name} -> {dest_dir} "
                f"(files={len(batch.results)}, completed={batch.completed_count}, "
                f"skipped={batch.skipped_count}, failed={batch.failed_count})"
            )
            self._log_threadsafe(msg)
            failed = [r for r in batch.results if r.status in ("failed", "blocked")]
            if failed:
                names = "\n".join(f"- {r.dest_path.name}: {r.message}" for r in failed[:8])
                messagebox.showwarning("Folder Deploy Not Complete", f"{len(failed)} file(s) were not copied:\n{names}\n\n{msg}")
                return
            messagebox.showinfo("Folder Deploy Preview" if dry_run else "Folder Deploy Complete", msg)
        except (ConfirmationRequiredError, OSError, ValueError) as exc:
            self._log_threadsafe(f"[Folder Deployer Error] {exc}")
            messagebox.showerror("Deploy Folder Error", str(exc))

    def _resolve_reg_uplay_id(self) -> str:
        raw = self.reg_uplay_id_var.get().strip()
        if raw:
            return raw
        game = self._current_game()
        uids = game.get("uplay_ids") or []
        return str(uids[0]).strip() if uids else ""

    def _reg_set_ach(self, value: int) -> None:
        uid = self._resolve_reg_uplay_id()
        ach_id = self.reg_ach_id_var.get().strip()
        if not uid or not ach_id:
            messagebox.showinfo("LumaPlay Registry Tools", "Enter both Uplay ID and ACH ID.")
            return
        try:
            acct = self.registry_manager.resolve_account()
            res = self.registry_manager.set_achievement_dword(acct, uid, ach_id, value=value)
            msg = f"[Registry Tools] Set {res.hive}\\{res.key_path}\\{res.value_name} = {res.value}"
            self._log_threadsafe(msg)
            messagebox.showinfo("Registry Updated", msg)
        except (ValueError, PermissionError, RuntimeError, OSError) as exc:
            messagebox.showerror("Registry Write Failed", str(exc))

    def _reg_reset_game(self) -> None:
        uid = self._resolve_reg_uplay_id()
        if not uid:
            messagebox.showinfo("LumaPlay Registry Tools", "Enter or select a game with a Uplay ID first.")
            return
        acct = self.registry_manager.resolve_account()
        if not messagebox.askyesno(
            "Reset LumaPlay Registry Achievements",
            f"Reset all ACH_* DWORD values to 0 under:\nHKCU\\SOFTWARE\\LumaPlay\\{acct}\\{uid}\\Achievements?",
        ):
            return
        try:
            res = self.registry_manager.reset_game_achievements(acct, uid, delete_values=False)
            msg = f"[Registry Tools] Reset {res.affected_count} ACH_* DWORD(s) to 0 for Uplay {uid}."
            self._log_threadsafe(msg)
            messagebox.showinfo("Registry Reset Complete", msg)
        except (ValueError, PermissionError, RuntimeError, OSError) as exc:
            messagebox.showerror("Registry Reset Failed", str(exc))

    def _reg_check_or_set_install_dir(self) -> None:
        current = self.registry_manager.get_ubisoft_launcher_install_dir()
        if current:
            if not messagebox.askyesno(
                "Ubisoft Launcher InstallDir",
                f"Current HKLM Ubisoft Launcher InstallDir:\n{current}\n\nDo you want to change it?",
            ):
                return
        chosen = filedialog.askdirectory(title="Select Ubisoft Launcher InstallDir (e.g. C:\\)")
        if not chosen:
            return
        try:
            res = self.registry_manager.set_ubisoft_launcher_install_dir(chosen)
            msg = f"[Registry Tools] Set {res.hive}\\{res.key_path}\\InstallDir = {res.value}"
            self._log_threadsafe(msg)
            messagebox.showinfo("InstallDir Updated", msg)
        except (ValueError, PermissionError, RuntimeError, OSError) as exc:
            messagebox.showerror("Set InstallDir Failed", str(exc))

    def _restore_last_deploy_backup(self) -> None:
        selected = select_latest_restore_candidate(self.file_deployer, self.dll_manager.deployer)
        if selected is None:
            messagebox.showinfo("Restore Backup", "No file, folder, or DLL deployment backups found yet.")
            return
        source_kind, latest = selected
        if source_kind == "batch":
            prompt = (
                f"Restore folder deployment batch '{latest.batch_id}' in:\n{latest.dest_dir}\n\n"
                f"• Replaced files to restore: {len(latest.replaced_files)}\n"
                f"• Newly added files to delete: {len(latest.created_files)}\n"
                f"• Newly created subfolders to remove (if empty): {len(latest.created_dirs)}\n\n"
                "Continue?"
            )
            if not messagebox.askyesno("Restore Last Folder Deployment", prompt):
                return
            try:
                report = self.file_deployer.restore_folder_deployment(latest.batch_id, confirmed=True)
                self._log_threadsafe(f"[Folder Deployer] {report.message}")
                for err in report.errors:
                    self._log_threadsafe(f"  [Restore Error] {err}")
                if report.errors:
                    messagebox.showwarning(
                        "Folder Restore Completed with Warnings",
                        report.message + "\n\nErrors:\n" + "\n".join(report.errors),
                    )
                else:
                    messagebox.showinfo("Folder Deployment Restored", report.message)
            except (KeyError, OSError, ValueError) as exc:
                messagebox.showerror("Folder Restore Failed", str(exc))
            return

        target = Path(latest.original_path)
        try:
            when = datetime.fromisoformat(latest.timestamp.replace("Z", "+00:00")).astimezone().strftime("%Y-%m-%d %H:%M")
        except ValueError:
            when = latest.timestamp
        undo_note = "" if source_kind == "dll" else (
            "\n\nAnything that was added to the file since then is not in this copy. The file as it is now is saved first: "
            "click Restore Last Backup again to get it back."
        )
        if not messagebox.askyesno(
            "Restore Last Deployment Backup",
            f"Put the copy from {when} back in the place of:\n{target}?{undo_note}",
        ):
            return
        try:
            if source_kind == "dll":
                rec = self.dll_manager.restore_backup(latest.backup_id, confirmed=True)
                msg = f"Restored DLL backup {latest.backup_id} -> {rec.target_path}"
            else:
                # The game may be writing to its achievements file, and then both use this lock.
                in_saves = target.name.lower() == "achievements.json" and target.parent.is_dir()
                with interprocess_dir_lock(target.parent) if in_saves else nullcontext():
                    self.file_deployer.backup_file(target, operation="pre_restore", note=f"Before restoring {latest.backup_id}")
                    res = self.file_deployer.restore_backup(latest.backup_id, confirmed=True)
                msg = res.message
            self._log_threadsafe(f"[File Deployer] Restored {latest.backup_id}: {msg}")
            messagebox.showinfo("Backup Restored", msg)
        except (RestrictedTargetError, OSError, ValueError) as exc:
            messagebox.showerror("Restore Failed", str(exc))

    def _open_folder_in_explorer(self, folder: Path) -> None:
        folder.mkdir(parents=True, exist_ok=True)
        try:
            if hasattr(os, "startfile"):
                os.startfile(str(folder))  # type: ignore[attr-defined]
            else:
                subprocess.Popen(["xdg-open", str(folder)])
            self._log_threadsafe(f"Opened folder: {folder}")
        except OSError as exc:
            self._log_threadsafe(f"Could not open folder {folder}: {exc}")

    def _open_gse_folder(self) -> None:
        gse_root = Path(self.gse_root_var.get().strip() or str(default_gse_saves_root()))
        game = self._current_game()
        target = gse_root / str(game.get("steam_appid", "")).strip()
        self._open_folder_in_explorer(target if target.is_dir() else gse_root)

    def _clear_log(self) -> None:
        self.log_box.delete("1.0", "end")

    # --- Tab 2: Save Vault & Auto-Watch Handlers ---

    _shared_save_paths: Sequence[Path] = ()  # folders that hold the saves of several games
    _auto_save_folder = ""  # value that the Hub, not the user, put into the save-folder field
    _editor_gse_appid = ""  # game whose achievements.json is in the editor
    _editor_gse_loaded: Dict[str, Any] = {}
    _editor_encoding = "utf-8"
    _editor_ini_loaded = ("", "")  # path and text of the INI file in the editor

    def _refresh_detected_save_folders(self) -> None:
        game = self._current_game()
        gdir_str = self.game_dir_var.get().strip()
        detected = detect_save_folders(game, game_dir=Path(gdir_str) if gdir_str else None)
        self._detected_save_paths = [d.path for d in detected]
        self._shared_save_paths = [d.path for d in detected if d.shared]
        labels = [
            f"{'[Found]' if d.exists else '[Missing]'} {d.label} — {d.path}"
            for d in detected
        ] or ["(No detected save folders)"]
        self.detected_save_choice_var.set(labels[0])
        if HAS_CTK:
            self.detected_save_menu.configure(values=labels)
        else:
            menu = self.detected_save_menu["menu"]
            menu.delete(0, "end")
            for lbl in labels:
                menu.add_command(
                    label=lbl,
                    command=lambda v=lbl: (
                        self.detected_save_choice_var.set(v),
                        self._on_detected_save_selected(v),
                    ),
                )
        # Auto-fill first existing save folder if input is empty
        first_existing = next((d.path for d in detected if d.exists and not d.shared), None)
        if first_existing:
            self.save_folder_var.set(str(first_existing))
        elif self.save_folder_var.get() == self._auto_save_folder:
            self.save_folder_var.set("")
        self._auto_save_folder = str(first_existing or "")

    def _on_detected_save_selected(self, selected_label: str) -> None:
        for path in self._detected_save_paths:
            if str(path) in selected_label:
                self.save_folder_var.set(str(path))
                return

    def _browse_save_folder(self) -> None:
        chosen = filedialog.askdirectory(title="Select Savegame Directory to Back Up")
        if chosen:
            self.save_folder_var.set(chosen)

    def _create_snapshot(self) -> None:
        raw_dir = self.save_folder_var.get().strip()
        if not raw_dir:
            messagebox.showinfo("Create Snapshot", "Select a savegame folder first.")
            return
        game = self._current_game()
        if os.path.normcase(os.path.normpath(raw_dir)) in {os.path.normcase(str(p)) for p in self._shared_save_paths}:
            if not messagebox.askyesno(
                "This Folder Belongs to Several Games",
                f"'{raw_dir}' holds the saves of all games that use this crack, not only of '{game['name']}'.\n\n"
                "Restoring this snapshot later would set all of them back. If you can, select the folder of this game "
                "inside it instead.\n\nMake a snapshot of all of them anyway?",
                icon="warning",
            ):
                return
        try:
            meta = self.save_vault.create_snapshot(
                game_key=game["slug"],
                source_dir=Path(raw_dir),
                game_name=game["name"],
                note=self.snapshot_note_var.get().strip(),
            )
            self._log_threadsafe(
                f"[Save Vault] Created snapshot {meta.snapshot_id} "
                f"({meta.files_count} file(s), {meta.total_bytes} bytes)."
            )
            self.snapshot_note_var.set("")
            self._refresh_snapshots_list()
        except Exception as exc:
            messagebox.showerror("Create Snapshot Failed", str(exc))

    def _refresh_snapshots_list(self) -> None:
        self._snapshots = self.save_vault.list_snapshots()
        self.snapshots_list.delete(0, "end")
        for snap in self._snapshots:
            kb = snap.total_bytes / 1024.0
            line = (
                f"{snap.timestamp} | {snap.game_key:20s} | {snap.files_count:3d} files ({kb:6.1f} KB) | "
                f"{snap.source_dir}"
            )
            self.snapshots_list.insert("end", line)

    def _restore_selected_snapshot(self) -> None:
        sel = self.snapshots_list.curselection()
        if not sel:
            messagebox.showinfo("Restore Snapshot", "Select a snapshot from the list first.")
            return
        snap = self._snapshots[sel[0]]
        confirmed = messagebox.askyesno(
            "Confirm Save Snapshot Restore",
            f"Restore snapshot '{snap.snapshot_id}' ({snap.files_count} file(s)) back to:\n"
            f"{snap.source_dir}\n\n"
            "Game executables and DLLs are never modified or deleted. Continue?",
        )
        if not confirmed:
            return
        try:
            res = self.save_vault.restore_snapshot(snap, verify_hashes=True)
            self._log_threadsafe(f"[Save Vault] {res.message}")
            messagebox.showinfo("Restore Complete", res.message)
        except Exception as exc:
            messagebox.showerror("Restore Failed", str(exc))
        finally:
            self._refresh_snapshots_list()  # the saves from before are a snapshot now

    def _open_vault_folder(self) -> None:
        self._open_folder_in_explorer(self.vault_root)

    def _refresh_registered_games_list(self) -> None:
        self.registered_list.delete(0, "end")
        for prof in self.config.registered_games:
            line = (
                f"{(prof.game_name or prof.game_key):28s} | Exe: {prof.exe_name:22s} | "
                f"Adapter: {prof.adapter_name:23s} | Dir: {prof.game_dir or '(AppData/Registry)'}"
            )
            self.registered_list.insert("end", line)

    def _register_current_game(self) -> None:
        game = self._current_game()
        exe_name = str(game.get("exe", "")).strip()
        if not exe_name and self._last_scan and self._last_scan.matched_exe:
            exe_name = self._last_scan.matched_exe.name
        if not exe_name:
            messagebox.showinfo(
                "Register Game",
                "Selected game profile has no executable name configured.",
            )
            return
        raw_dir = self.game_dir_var.get().strip()
        if raw_dir and Path(raw_dir).is_dir() and self._resolve_main_exe_for_game(Path(raw_dir)) is None:
            if not self._confirm_profile_matches_exe(inspect_game_folder(Path(raw_dir)).main_exe):
                return
        profile = RegisteredGameProfile(
            game_key=game["slug"],
            game_name=game["name"],
            exe_name=exe_name,
            game_dir=raw_dir,
            adapter_name=self.selected_adapter_var.get(),
            extra_exe_names=[
                str(x).strip()
                for x in (game.get("alt_exes") or [])
                if isinstance(x, str) and str(x).strip()
            ],
        )
        self.config = self.config_manager.register_game(profile)
        self._refresh_registered_games_list()
        self._log_threadsafe(
            f"[Auto-Watch] Registered '{profile.game_name}' ({profile.exe_name}) with {profile.adapter_name}."
        )

    def _unregister_selected_game(self) -> None:
        sel = self.registered_list.curselection()
        if not sel:
            messagebox.showinfo("Remove Registered Game", "Select a registered game first.")
            return
        prof = self.config.registered_games[sel[0]]
        self.config = self.config_manager.unregister_game(prof.game_key)
        self._refresh_registered_games_list()
        self._log_threadsafe(f"[Auto-Watch] Unregistered '{prof.game_name or prof.game_key}'.")

    def _sync_all_registered_games(self) -> None:
        registered = list(self.config.registered_games)
        if not registered:
            self._log_threadsafe("[Auto-Watch] No registered games to sync.")
            return

        def _worker() -> None:
            writer = self._build_writer()
            total_written = 0
            for prof in registered:
                game = self._find_game_by_slug(prof.game_key)
                if not game:
                    continue
                adapter = self._build_adapter(prof.adapter_name, use_log_override=False)
                gdir = Path(prof.game_dir) if prof.game_dir else None
                res = adapter.sync_existing(game, writer, game_dir=gdir)
                total_written += sum(1 for r in res if r.status == "written")
            self._log_threadsafe(
                f"[Auto-Watch] Sync All Registered Games complete ({len(registered)} game(s), {total_written} new unlock(s))."
            )

        threading.Thread(target=_worker, name="UbiSyncAllReg", daemon=True).start()

    # --- Tab 3: Settings & Tray Lifecycle ---

    def _toggle_api_key_visibility(self) -> None:
        self.api_key_entry.configure(show="" if self.show_api_key_var.get() else "*")

    def _browse_settings_cache_path(self) -> None:
        chosen = filedialog.askdirectory(title="Select Ubisoft Connect Achievements Cache Folder")
        if chosen:
            self.ubi_cache_override_var.set(chosen)

    def _on_capture_settings_changed(self) -> None:
        self._persist_settings()
        self._refresh_quick_play_status()

    def _persist_settings(self) -> None:
        self.config.steam_api_key = self.steam_api_key_var.get().strip()
        self.config.ubisoft_cache_path = self.ubi_cache_override_var.get().strip()
        self.config.mirror_goldberg = bool(self.mirror_goldberg_var.get())
        self.config.tray_autowatch_enabled = bool(self.tray_autowatch_var.get())
        self.config.capture_engine = self.capture_engine_var.get().strip() or "auto"
        self.config.ach_core_carrier = self.ach_core_carrier_var.get().strip() or "auto"
        saved = self.config_manager.save(self.config)
        self._log_threadsafe(f"[Settings] Saved configuration -> {saved.name}")

    def _on_toggle_tray_autowatch(self) -> None:
        enabled = bool(self.tray_autowatch_var.get())
        self.tray_service.set_enabled(enabled)
        self._persist_settings()
        self._set_status_threadsafe(
            "Background System Tray & Auto-Watch ON" if enabled else "Ready — Read & Write mode (auto-backups enabled)"
        )

    def _on_autowatch_game_launched(self, profile: RegisteredGameProfile) -> None:
        game = self._find_game_by_slug(profile.game_key)
        if not game:
            return
        if profile.game_key in self._auto_watchers:
            return
        stop_ev = threading.Event()
        adapter = self._build_adapter(profile.adapter_name, use_log_override=False)
        writer = self._build_writer()
        gdir = Path(profile.game_dir) if profile.game_dir else None

        def _worker() -> None:
            self._set_status_threadsafe(f"Auto-Watching {game['name']} ({profile.exe_name})")
            adapter.watch_live(
                game=game,
                writer=writer,
                stop_event=stop_ev,
                game_dir=gdir,
                poll_interval=2.0,
            )

        t = threading.Thread(target=_worker, name=f"AutoWatch-{profile.game_key}", daemon=True)
        self._auto_watchers[profile.game_key] = (stop_ev, t)
        t.start()

    def _on_autowatch_game_exited(self, profile: RegisteredGameProfile) -> None:
        entry = self._auto_watchers.pop(profile.game_key, None)
        if entry:
            stop_ev, thread = entry
            stop_ev.set()
            if thread.is_alive():
                thread.join(timeout=2.5)
        game = self._find_game_by_slug(profile.game_key)
        if game:
            adapter = self._build_adapter(profile.adapter_name, use_log_override=False)
            writer = self._build_writer()
            gdir = Path(profile.game_dir) if profile.game_dir else None
            adapter.sync_existing(game, writer, game_dir=gdir)
        if not self._auto_watchers:
            self._set_status_threadsafe(
                "Background System Tray & Auto-Watch ON"
                if self.tray_service.is_enabled
                else "Ready — Read & Write mode (auto-backups enabled)"
            )

    def _on_window_unmap(self, _event: Any) -> None:
        if self._quitting or not (self.tray_service.is_enabled and self.tray_service.has_active_tray_icon):
            return
        try:
            if self.root.state() == "iconic":
                self.root.withdraw()
                self._log_threadsafe("[Tray] Minimized to Windows System Tray.")
        except tk.TclError:
            pass

    def _on_window_close_request(self) -> None:
        if (
            not self._quitting
            and self.tray_service.is_enabled
            and self.tray_service.has_active_tray_icon
        ):
            self.root.withdraw()
            self._log_threadsafe("[Tray] Window hidden to System Tray (use Tray -> Quit to exit).")
            return
        self._quit_application()

    def _restore_from_tray(self) -> None:
        try:
            self.root.deiconify()
            self.root.state("normal")
            self.root.lift()
            self.root.focus_force()
        except tk.TclError:
            pass

    def _quit_application(self) -> None:
        self._quitting = True
        self._stop_watcher()
        for _key, (stop_ev, thread) in list(self._auto_watchers.items()):
            stop_ev.set()
            if thread.is_alive():
                thread.join(timeout=1.5)
        self._auto_watchers.clear()
        self.tray_service.shutdown()
        log_info("Ubisoft Achievements Hub shutting down cleanly.")
        shutdown_app_logger()
        try:
            self.root.destroy()
        except tk.TclError:
            pass

    def run(self) -> None:
        self.root.mainloop()


def main() -> int:
    try:
        setup_app_logger(get_writable_data_dir(PROJECT_ROOT) / "logs")
        app = UbisoftAchHubGUI(PROJECT_ROOT)
        app.run()
        return 0
    except Exception as exc:
        try:
            log_error(f"Fatal startup error: {exc}", exc_info=True)
            log_hint = f"\n\nDetails saved to:\n{get_log_file_path()}"
        except Exception:
            log_hint = ""
        _show_fatal_startup_dialog(
            "Ubisoft Achievements Hub — Fatal Error",
            f"Startup failed:\n{exc}{log_hint}",
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
