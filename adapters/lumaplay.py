"""Read-only LumaPlay (Uplay R1) Windows Registry watcher adapter.

Monitors:
    HKEY_CURRENT_USER\\Software\\LumaPlay\\<AccountID>\\<UplayId>\\Achievements

Across ALL Uplay IDs configured in game['uplay_ids'] (e.g., 273 and 437 for AC IV: Black Flag).
Strictly matches ^ACH_(\\d+)$ and ignores ACH_<ID>_Report and Actions\\Action_*.
Strictly read-only (winreg.KEY_READ only; never writes to Registry or modifies game files).
"""

from __future__ import annotations

import ctypes
import os
import re
import stat
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Protocol, Set, Tuple

from core.atomic_io import atomic_write_text as _core_atomic_write_text
from core.file_deployer import BackupEntry, DeploymentResult, FileDeployer
from core.game_ids import game_uplay_ids
from core.gse_writer import GSESavesWriter, WriteResult
from core.mapper import get_achievement_metadata, load_custom_mappings_for_game, map_achievement_id
from core.pe_detector import (
    anti_cheat_block_reason,
    DLL_STATUS_CLEAN_ORIGINAL,
    ExeImportReport,
    GameFolderInspection,
    PROFILE_R1_2011_ORBIT,
    PROFILE_R1_2013,
    PROFILE_R1_2018,
    PROFILE_R1_UNKNOWN,
    UPLAY_R1_LOADER_NAMES,
    UbiAPIValidationResult,
    inspect_game_folder,
    inspect_loader_dll,
    parse_pe,
    validate_ubiapi_dll,
)
from core.runtime_paths import DATA_ROOT, PROJECT_ROOT, RuntimePaths, get_writable_data_dir

from .base import BaseAdapter, LogCallback

try:
    import winreg  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover
    winreg = None  # type: ignore[assignment]

_STRICT_ACH_RE = re.compile(r"^ACH_(\d+)$")
_STRICT_ACTION_RE = re.compile(r"^Action_(\d+)$")
_STRICT_DIGITS_RE = re.compile(r"^\d+$")
_VALID_BINARY_INT_WIDTHS = frozenset({1, 2, 4, 8})

# Win32 RegNotifyChangeKeyValue constants (strictly read-only notification access)
REG_NOTIFY_CHANGE_NAME = 0x00000001
REG_NOTIFY_CHANGE_LAST_SET = 0x00000004
_WIN32_WAIT_OBJECT_0 = 0x00000000
_WIN32_WAIT_TIMEOUT = 0x00000102
_KEY_NOTIFY = 0x0010

# Standard Win32 Registry value type constants (usable even off-Windows in tests)
REG_SZ = 1
REG_BINARY = 3
REG_DWORD = 4
REG_MULTI_SZ = 7
REG_QWORD = 11
_SUPPORTED_REG_TYPES = frozenset({REG_SZ, REG_BINARY, REG_DWORD, REG_QWORD})

DEFAULT_LUMAPLAY_ACCOUNT_ID = "c91c91c9-1c91-c91c-91c9-1c91c91c91c9"
DEFAULT_LUMAPLAY_BACKUP_DIR = DATA_ROOT / "deploy_backups" / "lumaplay"


def is_unlocked_registry_value(val_data: Any, val_type: Optional[int] = None) -> bool:
    """Return True strictly if a Registry value parses to numeric integer 1.

    Explicitly supports:
      - REG_DWORD / REG_QWORD (int, excluding bool): strictly ``val_data == 1``
      - REG_SZ (str): single numeric string equal to 1 (rejecting multi-value,
        embedded NULs with trailing payloads, non-numeric text, zero, or >1)
      - REG_BINARY (bytes / bytearray): valid little-endian unsigned integer 1
        of width 1, 2, 4, or 8 bytes (e.g., ``b"\\x01"``, ``b"\\x01\\x00\\x00\\x00"``)

    Invalid, missing, zero, multi-value, boolean, or unsupported values return False.
    """
    if val_data is None or isinstance(val_data, bool):
        return False

    if val_type is not None and val_type not in _SUPPORTED_REG_TYPES:
        return False

    if isinstance(val_data, int):
        if val_type is not None and val_type not in (REG_DWORD, REG_QWORD):
            return False
        return val_data == 1

    if isinstance(val_data, str):
        if val_type is not None and val_type != REG_SZ:
            return False
        # Reject multi-value NUL-separated payloads (allow only trailing NUL padding)
        stripped_nul = val_data.rstrip("\x00")
        if "\x00" in stripped_nul:
            return False
        cleaned = stripped_nul.strip()
        if not cleaned or not _STRICT_DIGITS_RE.fullmatch(cleaned):
            return False
        return int(cleaned) == 1

    if isinstance(val_data, (bytes, bytearray)):
        if val_type is not None and val_type != REG_BINARY:
            return False
        raw = bytes(val_data)
        if len(raw) not in _VALID_BINARY_INT_WIDTHS:
            return False
        return int.from_bytes(raw, byteorder="little", signed=False) == 1

    return False


class RegistryBackend(Protocol):
    """Minimal read-only Registry access protocol."""

    def enum_subkeys(self, path: str) -> List[str]:
        ...

    def enum_values(self, path: str) -> List[Tuple[str, Any]]:
        ...


class WinRegBackend:
    """Strictly read-only HKCU backend via Python's stdlib winreg."""

    def enum_subkeys(self, path: str) -> List[str]:
        if winreg is None:
            return []
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, path, 0, winreg.KEY_READ) as key:
                out: List[str] = []
                idx = 0
                while True:
                    try:
                        out.append(winreg.EnumKey(key, idx))
                        idx += 1
                    except OSError:
                        break
                return out
        except OSError:
            return []

    def enum_values(self, path: str) -> List[Tuple[str, Any]]:
        if winreg is None:
            return []
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, path, 0, winreg.KEY_READ) as key:
                out: List[Tuple[str, Any]] = []
                idx = 0
                while True:
                    try:
                        name, data, vtype = winreg.EnumValue(key, idx)
                        if vtype in _SUPPORTED_REG_TYPES:
                            out.append((name, data))
                        idx += 1
                    except OSError:
                        break
                return out
        except OSError:
            return []


class InMemoryRegistryBackend:
    """In-memory mock HKCU tree for unit tests."""

    def __init__(self, tree: Optional[Dict[str, Dict[str, Any]]] = None) -> None:
        self._keys: Dict[str, Dict[str, Any]] = {}
        if tree:
            for k, vals in tree.items():
                self.set_key(k, vals)

    @staticmethod
    def _norm(path: str) -> str:
        return path.strip("\\").lower()

    def set_key(self, path: str, values: Optional[Dict[str, Any]] = None) -> None:
        parts = [p for p in path.strip("\\").split("\\") if p]
        prefix = ""
        for part in parts:
            prefix = f"{prefix}\\{part}" if prefix else part
            norm = self._norm(prefix)
            if norm not in self._keys:
                self._keys[norm] = {"__orig__": prefix, "__vals__": {}}
        if values:
            self._keys[self._norm(path)]["__vals__"].update(values)

    def enum_subkeys(self, path: str) -> List[str]:
        base = self._norm(path)
        prefix = f"{base}\\" if base else ""
        subkeys: List[str] = []
        seen: Set[str] = set()
        for norm_key, entry in self._keys.items():
            if not norm_key.startswith(prefix) or norm_key == base:
                continue
            rest = norm_key[len(prefix) :]
            if "\\" not in rest and rest not in seen:
                seen.add(rest)
                subkeys.append(entry["__orig__"].split("\\")[-1])
        return subkeys

    def enum_values(self, path: str) -> List[Tuple[str, Any]]:
        entry = self._keys.get(self._norm(path))
        return list(entry["__vals__"].items()) if entry else []


class RegistryEventWatcher(Protocol):
    """Protocol for an interruptible, read-only Windows Registry change notifier."""

    @property
    def watch_mode(self) -> str:
        ...

    def open(self) -> bool:
        ...

    def wait_for_change(self, stop_event: threading.Event, timeout_sec: float = 1.0) -> bool:
        ...

    def close(self) -> None:
        ...


class WinRegEventWatcher:
    """In-process read-only Win32 `RegNotifyChangeKeyValue` watcher via `ctypes`.

    Replaces PowerShell-hosted registry watchers (which trigger Kaspersky/Bitdefender
    in-memory false positives — PSerban93/Achievements #109) with direct in-process
    Win32 API calls using `winreg.KEY_READ | KEY_NOTIFY` only (zero Registry writes).

    If `HKCU\\Software\\LumaPlay` does not exist yet, watches parent `HKCU\\Software`
    (`watch_subtree=False`, `REG_NOTIFY_CHANGE_NAME`) and promotes automatically once
    `LumaPlay` is created.
    """

    def __init__(self, root_path: str = r"Software\LumaPlay", parent_path: str = r"Software") -> None:
        self.root_path = root_path
        self.parent_path = parent_path
        self._key_obj: Any = None
        self._watching_parent: bool = False
        self._event_handle: Any = None
        self._armed: bool = False
        self._advapi32: Any = None
        self._kernel32: Any = None

    @property
    def watch_mode(self) -> str:
        return "reg-notify-parent" if self._watching_parent else "reg-notify"

    def _init_win32_apis(self) -> bool:
        if sys.platform != "win32" or winreg is None:
            return False
        if self._advapi32 is not None and self._kernel32 is not None:
            return True
        try:
            advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

            advapi32.RegNotifyChangeKeyValue.argtypes = [
                ctypes.c_void_p,  # HKEY
                ctypes.c_bool,  # bWatchSubtree
                ctypes.c_uint32,  # dwNotifyFilter
                ctypes.c_void_p,  # hEvent
                ctypes.c_bool,  # fAsynchronous
            ]
            advapi32.RegNotifyChangeKeyValue.restype = ctypes.c_long

            kernel32.CreateEventW.argtypes = [
                ctypes.c_void_p,
                ctypes.c_bool,
                ctypes.c_bool,
                ctypes.c_wchar_p,
            ]
            kernel32.CreateEventW.restype = ctypes.c_void_p

            kernel32.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
            kernel32.WaitForSingleObject.restype = ctypes.c_uint32

            kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
            kernel32.CloseHandle.restype = ctypes.c_bool

            self._advapi32 = advapi32
            self._kernel32 = kernel32
            return True
        except OSError:
            return False

    def _open_target_key(self) -> bool:
        if self._key_obj is not None:
            try:
                self._key_obj.Close()
            except OSError:
                pass
            self._key_obj = None
        self._armed = False

        if winreg is None:
            return False

        access = winreg.KEY_READ | _KEY_NOTIFY
        try:
            self._key_obj = winreg.OpenKey(winreg.HKEY_CURRENT_USER, self.root_path, 0, access)
            self._watching_parent = False
            return True
        except OSError:
            try:
                self._key_obj = winreg.OpenKey(winreg.HKEY_CURRENT_USER, self.parent_path, 0, access)
                self._watching_parent = True
                return True
            except OSError:
                return False

    def _arm(self) -> bool:
        if self._key_obj is None or not self._event_handle:
            return False
        notify_filter = (
            REG_NOTIFY_CHANGE_NAME
            if self._watching_parent
            else (REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET)
        )
        watch_subtree = not self._watching_parent
        hkey = int(self._key_obj.handle)
        rc = self._advapi32.RegNotifyChangeKeyValue(
            ctypes.c_void_p(hkey),
            bool(watch_subtree),
            ctypes.c_uint32(notify_filter),
            ctypes.c_void_p(self._event_handle),
            True,
        )
        self._armed = rc == 0
        return self._armed

    def open(self) -> bool:
        if not self._init_win32_apis():
            return False
        if not self._event_handle:
            ev = self._kernel32.CreateEventW(None, False, False, None)
            if not ev:
                return False
            self._event_handle = ev
        if not self._open_target_key():
            self.close()
            return False
        if not self._arm():
            self.close()
            return False
        return True

    def wait_for_change(self, stop_event: threading.Event, timeout_sec: float = 1.0) -> bool:
        """Block up to `timeout_sec` (waking promptly on `stop_event`) returning True on change."""
        if not self._event_handle or self._key_obj is None:
            stop_event.wait(max(0.05, timeout_sec))
            return False

        if not self._armed:
            if not self._open_target_key() or not self._arm():
                stop_event.wait(min(0.25, max(0.05, timeout_sec)))
                return False

        deadline = time.monotonic() + max(0.05, timeout_sec)
        while not stop_event.is_set():
            remaining_ms = int((deadline - time.monotonic()) * 1000)
            if remaining_ms <= 0:
                return False
            slice_ms = min(200, max(20, remaining_ms))
            res = self._kernel32.WaitForSingleObject(
                ctypes.c_void_p(self._event_handle),
                ctypes.c_uint32(slice_ms),
            )
            if res == _WIN32_WAIT_OBJECT_0:
                self._armed = False
                was_parent = self._watching_parent
                if was_parent:
                    self._open_target_key()
                if not self._arm():
                    self._open_target_key()
                    self._arm()
                # Emit change when watching LumaPlay directly or upon parent -> LumaPlay promotion.
                if (not was_parent) or (not self._watching_parent):
                    return True
            elif res != _WIN32_WAIT_TIMEOUT:
                self._armed = False
                return False
        return False

    def close(self) -> None:
        self._armed = False
        if self._key_obj is not None:
            try:
                self._key_obj.Close()
            except OSError:
                pass
            self._key_obj = None
        if self._event_handle and self._kernel32 is not None:
            try:
                self._kernel32.CloseHandle(ctypes.c_void_p(self._event_handle))
            except OSError:
                pass
            self._event_handle = None


class LumaPlayAdapter(BaseAdapter):
    """Read-only LumaPlay Registry adapter (sync_existing + event-driven winreg watcher)."""

    adapter_id = "lumaplay"
    display_name = "LumaPlay (R1 Registry)"
    supported_gen = "R1"
    ROOT_PATH = r"Software\LumaPlay"

    def __init__(
        self,
        backend: Optional[RegistryBackend] = None,
        account_id: Optional[str] = None,
        mappings_dir: Optional[Path] = None,
        on_log: Optional[LogCallback] = None,
        use_event_watcher: bool = True,
        event_watcher: Optional[RegistryEventWatcher] = None,
    ) -> None:
        super().__init__(mappings_dir=mappings_dir, on_log=on_log)
        self.backend: RegistryBackend = backend if backend is not None else WinRegBackend()
        self.account_id = account_id.strip() if account_id else None
        self.use_event_watcher = bool(use_event_watcher)
        self._custom_event_watcher = event_watcher
        self._active_watch_mode: str = "polling"
        self._seen: Set[Tuple[str, str, str]] = set()
        self._polled = False  # what the first poll finds was there before

    @property
    def watch_mode(self) -> str:
        """Current/last live watch mode: 'reg-notify', 'reg-notify-parent', or 'polling'."""
        return self._active_watch_mode

    def reset(self) -> None:
        self._seen.clear()
        self._polled = False

    def _process_registry_bucket(
        self,
        *,
        account: str,
        uid: str,
        reg_path: str,
        key_regex: re.Pattern[str],
        bucket_tag: str,
        game: Dict[str, Any],
        custom_map: Dict[int, str],
        writer: GSESavesWriter,
        steam_appid: str,
        now_ts: int,
        use_dedup: bool,
        relocked: Dict[str, int],
    ) -> List[WriteResult]:
        results: List[WriteResult] = []
        for entry in self.backend.enum_values(reg_path):
            if len(entry) == 3:
                val_name, val_data, val_type = entry
            else:
                val_name, val_data = entry
                val_type = None

            if not isinstance(val_name, str):
                continue
            m = key_regex.match(val_name.strip())
            if not m:
                continue

            if not is_unlocked_registry_value(val_data, val_type=val_type):
                continue

            dedup_key = (account, uid, f"{bucket_tag}:{val_name}")
            if use_dedup and dedup_key in self._seen:
                continue
            self._seen.add(dedup_key)

            # For opt-in Actions\Action_<N> (e.g., Far Cry 5 UplayID 1803), pass the numeric ID
            # so mapper maps it cleanly without tripping the global Action_<N> exclusion guard.
            raw_for_mapper = val_name if bucket_tag == "ach" else m.group(1)
            api_key = map_achievement_id(raw_for_mapper, game, custom_map=custom_map)
            if not api_key or self._is_relocked(relocked, api_key, 0):
                continue
            name, desc = get_achievement_metadata(raw_for_mapper, game)
            res = self._safe_record_unlock(
                writer,
                steam_appid=steam_appid,
                api_key=api_key,
                earned_time=now_ts,
                display_name=name,
                description=desc,
            )
            if res is None:
                self._seen.discard(dedup_key)
                continue
            results.append(res)
            if res.status in ("written", "dry_run"):
                self.log(
                    f"[LumaPlay] {uid}/{val_name} -> {res.api_key} "
                    f"({res.status}: {res.target_path})"
                )
        return results

    def _scan_registry(
        self,
        game: Dict[str, Any],
        writer: GSESavesWriter,
        use_dedup: bool,
    ) -> List[WriteResult]:
        results: List[WriteResult] = []
        steam_appid = str(game.get("steam_appid", "")).strip()
        uplay_ids = game_uplay_ids(game)
        if not steam_appid or not uplay_ids:
            return results

        relocked = self._relock_times(writer, steam_appid)
        if relocked is None:
            return results
        if use_dedup and self._polled:
            relocked = {}  # LumaPlay saves no time, but this came in while we were watching
        custom_map = load_custom_mappings_for_game(game, self.mappings_dir)
        accounts = [self.account_id] if self.account_id else self.backend.enum_subkeys(self.ROOT_PATH)
        now_ts = int(time.time())
        include_actions = bool(game.get("include_actions_key", False))

        for account in accounts:
            for uid in uplay_ids:
                ach_path = f"{self.ROOT_PATH}\\{account}\\{uid}\\Achievements"
                results.extend(
                    self._process_registry_bucket(
                        account=account,
                        uid=uid,
                        reg_path=ach_path,
                        key_regex=_STRICT_ACH_RE,
                        bucket_tag="ach",
                        game=game,
                        custom_map=custom_map,
                        writer=writer,
                        steam_appid=steam_appid,
                        now_ts=now_ts,
                        use_dedup=use_dedup,
                        relocked=relocked,
                    )
                )
                if include_actions:
                    actions_path = f"{self.ROOT_PATH}\\{account}\\{uid}\\Actions"
                    results.extend(
                        self._process_registry_bucket(
                            account=account,
                            uid=uid,
                            reg_path=actions_path,
                            key_regex=_STRICT_ACTION_RE,
                            bucket_tag="action",
                            game=game,
                            custom_map=custom_map,
                            writer=writer,
                            steam_appid=steam_appid,
                            now_ts=now_ts,
                            use_dedup=use_dedup,
                            relocked=relocked,
                        )
                    )
        self._polled = self._polled or use_dedup
        return results

    def sync_existing(
        self,
        game: Dict[str, Any],
        writer: GSESavesWriter,
        game_dir: Optional[Path] = None,
    ) -> List[WriteResult]:
        """Read all already-unlocked ACH_* Registry entries for all game uplay_ids."""
        return self._scan_registry(game, writer, use_dedup=False)

    def poll_once(
        self,
        game: Dict[str, Any],
        writer: GSESavesWriter,
        game_dir: Optional[Path] = None,
    ) -> List[WriteResult]:
        """Incremental live poll for newly added ACH_* Registry values."""
        return self._scan_registry(game, writer, use_dedup=True)

    def watch_live(
        self,
        game: Dict[str, Any],
        writer: GSESavesWriter,
        stop_event: threading.Event,
        game_dir: Optional[Path] = None,
        poll_interval: float = 1.0,
    ) -> None:
        """Event-driven live watcher via Win32 RegNotifyChangeKeyValue (with polling fallback)."""
        watcher: Optional[RegistryEventWatcher] = None
        if self._custom_event_watcher is not None:
            watcher = self._custom_event_watcher
        elif self.use_event_watcher and isinstance(self.backend, WinRegBackend) and sys.platform == "win32":
            watcher = WinRegEventWatcher(root_path=self.ROOT_PATH)

        if watcher is not None and watcher.open():
            self._active_watch_mode = watcher.watch_mode
            self.log(
                f"[{self.display_name}] Event-driven watcher ({self._active_watch_mode}) "
                f"started for {game.get('name', 'Unknown')}."
            )
            try:
                # Perform one initial scan so unlocks present at start are observed cleanly.
                self.poll_once(game, writer, game_dir=game_dir)
                fallback_sec = max(1.0, float(poll_interval) * 3.0)
                while not stop_event.is_set():
                    try:
                        changed = watcher.wait_for_change(stop_event, timeout_sec=fallback_sec)
                        self._active_watch_mode = watcher.watch_mode
                        if stop_event.is_set():
                            break
                        if changed or not stop_event.is_set():
                            self.poll_once(game, writer, game_dir=game_dir)
                    except Exception as exc:  # pragma: no cover - defensive guard
                        self.log(f"[{self.display_name}] Event watcher error: {exc}")
                        stop_event.wait(0.5)
            finally:
                watcher.close()
            self.log(f"[{self.display_name}] Event-driven watcher stopped.")
            return

        self._active_watch_mode = "polling"
        super().watch_live(
            game=game,
            writer=writer,
            stop_event=stop_event,
            game_dir=game_dir,
            poll_interval=poll_interval,
        )

    def prepare_deployment(
        self,
        game: Dict[str, Any],
        game_dir: Path | str,
        *,
        runtime_paths: Optional[RuntimePaths] = None,
        backup_root: Optional[Path | str] = None,
        main_exe: Optional[Path | str] = None,
        player_name: str = "Player",
        language: str = "en-US",
        account_id: str = DEFAULT_LUMAPLAY_ACCOUNT_ID,
        extra_sections: Optional[Dict[str, Dict[str, str]]] = None,
        dry_run: bool = False,
    ) -> "LumaPlayDeploymentReport":
        """Inspect the game EXE, validate runtime binaries, and deploy LumaPlayFiles + clean loader."""
        return deploy_lumaplay_runtime(
            game=game,
            game_dir=game_dir,
            runtime_paths=runtime_paths,
            backup_root=backup_root,
            main_exe=main_exe,
            player_name=player_name,
            language=language,
            account_id=account_id,
            extra_sections=extra_sections,
            dry_run=dry_run,
            on_log=self.on_log,
        )

    def diagnose_log(
        self,
        log_path: Path | str,
        *,
        ini_path: Optional[Path | str] = None,
        expected_uplay_id: Optional[str] = None,
    ) -> "LumaPlayLogReport":
        """Parse a post-launch LumaPlay.log and report UplayID, UbiAPI.dll, and crash anomalies."""
        return parse_lumaplay_log(
            log_path=log_path,
            ini_path=ini_path,
            expected_uplay_id=expected_uplay_id,
        )


# ---------------------------------------------------------------------------
# LumaPlay Runtime Deployment, Loader Selection, INI Generation & Log Parser
# ---------------------------------------------------------------------------

# Game-specific LumaPlay.ini sections keyed by slug or primary UplayGameID.
LUMAPLAY_GAME_SPECIFIC_SECTIONS: Dict[str, Dict[str, Dict[str, str]]] = {
    "ac4_black_flag": {
        "BlackFlag": {
            "DecryptedSaveFiles": "1",
        }
    },
}
_UPLAY_ID_TO_SLUG_FLAGS: Dict[str, str] = {
    "273": "ac4_black_flag",
}

_INI_UPLAY_ID_RE = re.compile(
    r"^\s*(?:UplayGameID|UplayID|GameID)\s*=\s*(\d+)\b",
    re.IGNORECASE,
)
_LOG_STARTUP_CALL_ID_RE = re.compile(
    r"\bUPLAY_(?:Startup|Start|StartCN)\s*\(\s*(?:[A-Za-z_][A-Za-z0-9_]*\s*=\s*)?(\d+)\b",
    re.IGNORECASE,
)
_LOG_STARTUP_KV_ID_RE = re.compile(
    r"\bUPLAY_(?:Startup|Start|StartCN)\b[^\r\n]*?\b(?:uplay_?game_?id|uplay_?id|game_?id|product_?id)\s*(?:-->|[:=])\s*(\d+)\b",
    re.IGNORECASE,
)
_LOG_GENERIC_UPLAY_ID_RE = re.compile(
    r"\b(?:uplay_?game_?id|uplay_?id)\s*(?:-->|[:=])\s*(\d+)\b",
    re.IGNORECASE,
)
_LOG_UPLAY_CALL_RE = re.compile(r"\bUPLAY_[A-Za-z0-9_]+\b")


@dataclass(frozen=True)
class LoaderSelectionResult:
    """Result of auto-selecting and verifying a clean R1 loader from runtime/loaders/."""

    ok: bool
    arch: Optional[str]
    profile: str
    variant: Optional[str]
    source_loader: Optional[Path]
    target_loader_name: Optional[str]
    required_functions: List[str] = field(default_factory=list)
    missing_exports: List[str] = field(default_factory=list)
    loader_export_count: int = 0
    reasons: List[str] = field(default_factory=list)


@dataclass
class LumaPlayDeploymentReport:
    """Outcome of deploying clean R1 loader + validated UbiAPI.dll + LumaPlay.ini."""

    ok: bool
    game_dir: Path
    exe_dir: Optional[Path]
    inspection: GameFolderInspection
    loader_selection: Optional[LoaderSelectionResult] = None
    ubiapi_validation: Optional[UbiAPIValidationResult] = None
    uplay_game_id: Optional[str] = None
    ini_path: Optional[Path] = None
    lumaplay_files_dir: Optional[Path] = None
    launcher_exe: Optional[Path] = None
    reused_existing_clean_loader: bool = False
    backup_root: Optional[Path] = None
    dry_run: bool = False
    deployments: List[DeploymentResult] = field(default_factory=list)
    backups: List[BackupEntry] = field(default_factory=list)
    created_files: List[Path] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)


@dataclass(frozen=True)
class LumaPlayLogReport:
    """Post-launch diagnostic report parsed from LumaPlay.log."""

    log_path: Path
    exists: bool
    healthy: bool
    expected_uplay_id: Optional[str] = None
    observed_uplay_id: Optional[str] = None
    uplay_id_mismatch: bool = False
    bad_ubiapi_suspected: bool = False
    get_last_error_after_next_event_lines: List[int] = field(default_factory=list)
    has_uplay_quit: bool = False
    missing_uplay_quit: bool = False
    saw_startup: bool = False
    total_lines: int = 0
    issues: List[str] = field(default_factory=list)
    error: Optional[str] = None


def resolve_primary_uplay_id(game: Dict[str, Any]) -> str:
    """Return the canonical native UplayGameID for LumaPlay.ini (e.g., '273' for AC4, never '437')."""
    for explicit_key in ("lumaplay_uplay_id", "primary_uplay_id", "uplay_game_id"):
        raw = str(game.get(explicit_key, "") or "").strip()
        if raw and _STRICT_DIGITS_RE.fullmatch(raw):
            return raw

    for uid in game_uplay_ids(game):
        return uid

    raise ValueError(
        f"Game '{game.get('slug') or game.get('name') or 'unknown'}' has no valid numeric UplayGameID."
    )


def _required_r1_functions(exe_report: ExeImportReport) -> List[str]:
    funcs: Set[str] = set()
    for loader_name, fn_list in exe_report.loader_functions.items():
        if loader_name.lower() in UPLAY_R1_LOADER_NAMES:
            for fn in fn_list:
                if fn.startswith("UPLAY_"):
                    funcs.add(fn)
    if not funcs:
        for fn in exe_report.imported_uplay_functions:
            if fn.startswith("UPLAY_"):
                funcs.add(fn)
    return sorted(funcs)


def _evaluate_loader_candidate(
    *,
    source_loader: Path,
    target_loader_name: str,
    variant: str,
    arch: str,
    profile: str,
    required_funcs: List[str],
) -> LoaderSelectionResult:
    reasons: List[str] = []
    if not source_loader.is_file():
        return LoaderSelectionResult(
            ok=False,
            arch=arch,
            profile=profile,
            variant=variant,
            source_loader=source_loader,
            target_loader_name=target_loader_name,
            required_functions=required_funcs,
            missing_exports=list(required_funcs),
            reasons=[f"Clean runtime loader not found: {source_loader}"],
        )

    inspection = inspect_loader_dll(source_loader)
    if inspection.status != DLL_STATUS_CLEAN_ORIGINAL:
        reasons.append(
            f"Runtime loader '{source_loader.name}' is not {DLL_STATUS_CLEAN_ORIGINAL} "
            f"(status={inspection.status}: {'; '.join(inspection.reasons)})"
        )
    if inspection.arch != arch:
        reasons.append(
            f"Runtime loader architecture '{inspection.arch}' does not match EXE architecture '{arch}'."
        )

    pe = parse_pe(source_loader)
    loader_exports = set(pe.export_names) if pe.is_pe else set()
    missing = sorted(fn for fn in required_funcs if fn not in loader_exports)
    if missing:
        reasons.append(
            f"Chosen loader '{source_loader.name}' is missing {len(missing)} required EXE "
            f"import(s): {', '.join(missing)}"
        )

    return LoaderSelectionResult(
        ok=len(reasons) == 0,
        arch=arch,
        profile=profile,
        variant=variant,
        source_loader=source_loader,
        target_loader_name=target_loader_name,
        required_functions=required_funcs,
        missing_exports=missing,
        loader_export_count=pe.export_count if pe.is_pe else 0,
        reasons=reasons,
    )


def select_clean_loader(
    exe_report: ExeImportReport,
    runtime_paths: Optional[RuntimePaths] = None,
) -> LoaderSelectionResult:
    """Auto-select a clean R1 loader (2011/2013/2018/x64) and verify 100% UPLAY_* export coverage."""
    rp = runtime_paths or RuntimePaths.from_root(PROJECT_ROOT)
    required_funcs = _required_r1_functions(exe_report)

    if not exe_report.is_valid_pe or exe_report.arch not in ("x86", "x64"):
        return LoaderSelectionResult(
            ok=False,
            arch=exe_report.arch,
            profile=exe_report.profile,
            variant=None,
            source_loader=None,
            target_loader_name=None,
            required_functions=required_funcs,
            reasons=[exe_report.error or "Game executable is not a valid x86/x64 PE binary."],
        )

    arch = exe_report.arch
    profile = exe_report.profile
    r1_profiles = (PROFILE_R1_2011_ORBIT, PROFILE_R1_2013, PROFILE_R1_2018, PROFILE_R1_UNKNOWN)
    if profile not in r1_profiles:
        return LoaderSelectionResult(
            ok=False,
            arch=arch,
            profile=profile,
            variant=None,
            source_loader=None,
            target_loader_name=None,
            required_functions=required_funcs,
            reasons=[
                f"EXE profile '{profile}' does not use uplay_r1_loader (LumaPlay supports Uplay R1 only)."
            ],
        )

    if arch == "x64":
        default_x64 = rp.loader_path("R1", "x64")
        legacy_x64 = default_x64.parent / "uplay_r1_loader64_2013.dll"
        if profile == PROFILE_R1_2013 and legacy_x64.is_file():
            candidates = [("x64_2013", legacy_x64), ("x64", default_x64)]
        elif legacy_x64.is_file():
            candidates = [("x64", default_x64), ("x64_2013", legacy_x64)]
        else:
            candidates = [("x64", default_x64)]

        last_x64_attempt: Optional[LoaderSelectionResult] = None
        for variant_label, candidate_path in candidates:
            attempt = _evaluate_loader_candidate(
                source_loader=candidate_path,
                target_loader_name="uplay_r1_loader64.dll",
                variant=variant_label,
                arch="x64",
                profile=profile,
                required_funcs=required_funcs,
            )
            if attempt.ok:
                return attempt
            last_x64_attempt = attempt
        assert last_x64_attempt is not None
        return last_x64_attempt

    # x86 R1 selection based on profile (derived from EXE Static & Delay Import Tables)
    profile_to_variant = {
        PROFILE_R1_2011_ORBIT: "2011",
        PROFILE_R1_2013: "2013",
        PROFILE_R1_2018: "2018",
    }
    direct_variant = profile_to_variant.get(profile)
    if direct_variant is not None:
        direct_attempt = _evaluate_loader_candidate(
            source_loader=rp.loader_path("R1", "x86", direct_variant),
            target_loader_name="uplay_r1_loader.dll",
            variant=direct_variant,
            arch="x86",
            profile=profile,
            required_funcs=required_funcs,
        )
        if direct_attempt.ok:
            return direct_attempt
        if direct_attempt.missing_exports:
            for fallback_variant in ("2013", "2018"):
                if fallback_variant == direct_variant:
                    continue
                fallback_attempt = _evaluate_loader_candidate(
                    source_loader=rp.loader_path("R1", "x86", fallback_variant),
                    target_loader_name="uplay_r1_loader.dll",
                    variant=fallback_variant,
                    arch="x86",
                    profile=profile,
                    required_funcs=required_funcs,
                )
                if fallback_attempt.ok:
                    return fallback_attempt
        return direct_attempt

    # PROFILE_R1_UNKNOWN (x86): probe 2018 -> 2013 -> 2011 for the first clean full match
    last_attempt: Optional[LoaderSelectionResult] = None
    for candidate_variant in ("2018", "2013", "2011"):
        attempt = _evaluate_loader_candidate(
            source_loader=rp.loader_path("R1", "x86", candidate_variant),
            target_loader_name="uplay_r1_loader.dll",
            variant=candidate_variant,
            arch="x86",
            profile=profile,
            required_funcs=required_funcs,
        )
        if attempt.ok:
            return attempt
        last_attempt = attempt

    assert last_attempt is not None
    return last_attempt


def generate_lumaplay_ini(
    game: Dict[str, Any],
    *,
    exe_name: Optional[str] = None,
    player_name: str = "LumaPlay",
    language: str = "en-US",
    account_id: str = DEFAULT_LUMAPLAY_ACCOUNT_ID,
    extra_sections: Optional[Dict[str, Dict[str, str]]] = None,
    include_achievements: bool = True,
) -> str:
    """Generate a real LumaPlay v2.2.6 LumaPlayFiles/LumaPlay.ini with primary UplayGameID and game flags."""
    uplay_game_id = resolve_primary_uplay_id(game)
    resolved_exe = (exe_name or str(game.get("exe", "") or "")).strip() or "Game.exe"
    slug = str(game.get("slug", "") or "").strip().lower()
    is_blackflag = slug == "ac4_black_flag" or uplay_game_id in ("273", "437")
    clean_player = player_name.strip() or "LumaPlay"
    clean_lang = language.strip() or "en-US"
    clean_acct = account_id.strip() or DEFAULT_LUMAPLAY_ACCOUNT_ID

    achievements = game.get("achievements")
    ach_lines: List[str] = []
    if isinstance(achievements, dict) and achievements:
        for raw_id, meta in sorted(
            achievements.items(),
            key=lambda item: (0, int(item[0])) if str(item[0]).isdigit() else (1, str(item[0])),
        ):
            if isinstance(meta, dict):
                ach_name = str(meta.get("name", "") or "").strip()
                ach_desc = str(meta.get("desc", "") or "").strip()
                label = f"{ach_name} - {ach_desc}" if ach_desc else ach_name
            else:
                label = str(meta or "").strip()
            if label:
                ach_lines.append(f"Achievement_{raw_id} = {label}")

    numeric_ids = [
        int(k) for k in achievements.keys() if str(k).isdigit()
    ] if isinstance(achievements, dict) else []
    num_achievements = (
        max([len(ach_lines), *numeric_ids])
        if ach_lines
        else int(game.get("achievement_count") or game.get("num_achievements") or 60)
    )

    lines: List[str] = [
        "[LumaPlay]",
        f"GameExe = {resolved_exe}",
        "OnlyOwnThisGame = 0",
        f"UnlockDLC = {2 if is_blackflag else 1}",
        "OfflineMode = 0",
        f"Language = {clean_lang}",
        f"AccountID = {clean_acct}",
        "CDkey = 1111-1111-1111-1111",
        "Email = LumaPlay@LumaPlay.com",
        f"PlayerName = {clean_player}",
        "Password = LumaPlay",
        "Ticket = LumaPlay",
        "",
        "[DLC]",
    ]

    if is_blackflag:
        for dlc_id in ("518", "519", "520", "521", "522", "523", "565", "567", "607", "620"):
            lines.append(f"DLC_{dlc_id} = 1")
        for dlc_id in ("515", "516", "517", "524"):
            lines.append(f"DLC_{dlc_id} = 0")

    lines.extend(
        [
            "",
            "[Chunks]",
            "NumChunks = 0",
            "",
            "[Achievements]",
            "GenerateAchievementReportOnExit = 0",
            f"NumberOfAchievements = {num_achievements}",
            f"UplayGameID = {uplay_game_id}",
        ]
    )
    if include_achievements and ach_lines:
        lines.extend(ach_lines)

    lines.extend(
        [
            "",
            "[Log]",
            "LogFile = 1",
            "",
            "[UplayConnection]",
            f"Achievements = {int(game.get('uplay_connection_ach', 1))}",
            "Avatar = 1",
            "Chat = 1",
            "Friends = 1",
            "Overlay = 1",
            "Party = 1",
            "Win = 1",
            "User = 1",
            "Options = 1",
            "Store = 1",
        ]
    )

    # Merge built-in game-specific sections, optional game-dict sections, and caller overrides
    merged_sections: Dict[str, Dict[str, str]] = {}
    flag_key = slug if slug in LUMAPLAY_GAME_SPECIFIC_SECTIONS else _UPLAY_ID_TO_SLUG_FLAGS.get(uplay_game_id, "")
    if flag_key and flag_key in LUMAPLAY_GAME_SPECIFIC_SECTIONS:
        for sec, kv in LUMAPLAY_GAME_SPECIFIC_SECTIONS[flag_key].items():
            merged_sections.setdefault(sec, {}).update(kv)

    raw_game_extra = game.get("lumaplay_extra_sections")
    if isinstance(raw_game_extra, dict):
        for sec, kv in raw_game_extra.items():
            if isinstance(kv, dict):
                merged_sections.setdefault(str(sec), {}).update(
                    {str(k): str(v) for k, v in kv.items()}
                )

    if extra_sections:
        for sec, kv in extra_sections.items():
            merged_sections.setdefault(str(sec), {}).update(
                {str(k): str(v) for k, v in kv.items()}
            )

    for section_name, kv_map in merged_sections.items():
        if not kv_map:
            continue
        lines.append("")
        lines.append(f"[{section_name}]")
        for key, val in kv_map.items():
            lines.append(f"{key} = {val}")

    return "\n".join(lines) + "\n"


def _atomic_write_text_clearing_readonly(target: Path, content: str) -> None:
    _core_atomic_write_text(target, content, prefix=".lumaplay_")


def deploy_lumaplay_runtime(
    game: Dict[str, Any],
    game_dir: Path | str,
    *,
    runtime_paths: Optional[RuntimePaths] = None,
    backup_root: Optional[Path | str] = None,
    main_exe: Optional[Path | str] = None,
    player_name: str = "LumaPlay",
    language: str = "en-US",
    account_id: str = DEFAULT_LUMAPLAY_ACCOUNT_ID,
    extra_sections: Optional[Dict[str, Dict[str, str]]] = None,
    remove_distribution_steam: bool = True,
    dry_run: bool = False,
    on_log: Optional[LogCallback] = None,
) -> LumaPlayDeploymentReport:
    """Validate and deploy clean R1 loader, verified UbiAPI.dll, LumaPlay launcher, and LumaPlay.ini.

    Performs ALL pre-flight checks (EXE import scan, 100% UPLAY_* export coverage
    on the chosen clean loader, UbiAPI.dll validation, and UplayGameID resolution)
    BEFORE copying or writing a single byte. Every overwritten or removed file is
    backed up via FileDeployer for rollback.
    """
    folder = Path(game_dir)
    rp = runtime_paths or RuntimePaths.from_root(PROJECT_ROOT)
    effective_backup_root = (
        Path(backup_root)
        if backup_root is not None
        else (get_writable_data_dir() / "deploy_backups" / "lumaplay")
    )

    inspection = inspect_game_folder(folder, main_exe=main_exe)
    report = LumaPlayDeploymentReport(
        ok=False,
        game_dir=folder,
        exe_dir=inspection.main_exe.parent if inspection.main_exe else None,
        inspection=inspection,
        backup_root=effective_backup_root,
        dry_run=dry_run,
        warnings=list(inspection.warnings),
    )

    if inspection.main_exe is None or inspection.exe_report is None or not inspection.exe_report.is_valid_pe:
        report.errors.append("Cannot deploy LumaPlay: no valid Ubisoft game executable found.")
        return report

    exe_dir = inspection.main_exe.parent
    blocked = anti_cheat_block_reason(folder, exe_dir)
    if blocked:
        report.errors.append(blocked)
        return report

    arch = inspection.exe_report.arch
    if arch not in ("x86", "x64"):
        report.errors.append(
            f"Cannot deploy LumaPlay: unsupported PE architecture '{arch}' (expected 'x86' or 'x64')."
        )
        return report

    # 1. Auto-select clean loader from runtime/loaders/ (or reuse an already-clean signed loader in game_dir)
    selection = select_clean_loader(inspection.exe_report, runtime_paths=rp)
    reused_existing_loader = False
    if not selection.ok:
        fallback_name = "uplay_r1_loader64.dll" if arch == "x64" else "uplay_r1_loader.dll"
        existing_in_game = exe_dir / fallback_name
        if existing_in_game.is_file():
            existing_eval = _evaluate_loader_candidate(
                source_loader=existing_in_game,
                target_loader_name=fallback_name,
                variant=f"existing_{arch}",
                arch=arch,
                profile=inspection.exe_report.profile,
                required_funcs=_required_r1_functions(inspection.exe_report),
            )
            if existing_eval.ok:
                selection = existing_eval
                reused_existing_loader = True
                report.warnings.append(
                    f"Runtime loader not found; reusing existing clean signed '{fallback_name}' in game folder."
                )

    report.loader_selection = selection
    report.reused_existing_clean_loader = reused_existing_loader
    if not selection.ok or selection.source_loader is None or selection.target_loader_name is None:
        report.errors.extend(selection.reasons)
        return report

    # 2. Validate runtime UbiAPI.dll before copying into LumaPlayFiles/
    lp_files = rp.lumaplay_files(arch)
    source_ubiapi = lp_files["ubiapi"]
    ubiapi_val = validate_ubiapi_dll(source_ubiapi, expected_arch=arch)
    report.ubiapi_validation = ubiapi_val
    if not ubiapi_val.valid:
        report.errors.append(
            f"Runtime UbiAPI.dll validation failed ({source_ubiapi}): {'; '.join(ubiapi_val.reasons)}"
        )
        return report

    # 3. Resolve primary UplayGameID and build LumaPlay.ini content before mutating disk
    try:
        uplay_game_id = resolve_primary_uplay_id(game)
        ini_text = generate_lumaplay_ini(
            game,
            exe_name=inspection.main_exe.name,
            player_name=player_name,
            language=language,
            account_id=account_id,
            extra_sections=extra_sections,
        )
    except ValueError as exc:
        report.errors.append(str(exc))
        return report

    report.uplay_game_id = uplay_game_id
    lp_target_dir = exe_dir / "LumaPlayFiles"
    report.lumaplay_files_dir = lp_target_dir
    ini_target = lp_target_dir / "LumaPlay.ini"
    report.ini_path = ini_target

    deployer = FileDeployer(
        backup_root=effective_backup_root,
        enforce_restrictions=False,
        on_log=on_log,
    )

    def _deploy_single(src: Path, dst: Path) -> Optional[DeploymentResult]:
        existed_before = dst.exists()
        try:
            res = deployer.deploy_file(
                src,
                dst,
                mode="replace" if existed_before else "copy",
                create_backup=True,
                verify_hash=True,
                dry_run=dry_run,
                confirmed=True,
            )
        except OSError as exc:
            report.errors.append(f"Failed to deploy '{dst.name}': {exc}")
            return None
        report.deployments.append(res)
        if res.backup_entry is not None:
            report.backups.append(res.backup_entry)
        if not dry_run and not existed_before and res.status == "completed":
            report.created_files.append(dst)
        if res.status not in ("completed", "skipped", "dry_run"):
            report.errors.append(f"Failed to deploy '{dst.name}': {res.message}")
            return None
        return res

    # Copy verified clean loader into the game executable directory (unless reusing already-clean in-place file)
    target_loader_path = exe_dir / selection.target_loader_name
    if not reused_existing_loader:
        if _deploy_single(selection.source_loader, target_loader_path) is None:
            return report

    # Copy validated UbiAPI.dll into LumaPlayFiles/ (with backup)
    if _deploy_single(source_ubiapi, lp_target_dir / "UbiAPI.dll") is None:
        return report

    # Copy LumaPlay_<arch>.exe beside the game EXE, and LumaPlay_<arch>.dll inside LumaPlayFiles/
    src_exe = lp_files["exe"]
    if src_exe.is_file():
        launcher_dst = exe_dir / src_exe.name
        if _deploy_single(src_exe, launcher_dst) is None:
            return report
        report.launcher_exe = launcher_dst
    else:
        report.warnings.append(f"LumaPlay launcher executable not present: {src_exe}")

    src_dll = lp_files["dll"]
    if src_dll.is_file():
        if _deploy_single(src_dll, lp_target_dir / src_dll.name) is None:
            return report
    else:
        report.warnings.append(f"LumaPlay runtime DLL not present: {src_dll}")

    # Copy optional AchievementUnlocked.wav sound if present in runtime/lumaplay/<arch>/
    src_sound = src_dll.parent / "AchievementUnlocked.wav"
    if src_sound.is_file():
        if _deploy_single(src_sound, lp_target_dir / "LumaPlaySounds" / "AchievementUnlocked.wav") is None:
            return report

    # Back up and remove distribution.steam so native UplayGameID is used without requiring steam_api.dll
    dist_steam = exe_dir / "distribution.steam"
    if remove_distribution_steam and dist_steam.is_file():
        if not dry_run:
            bkp_steam = deployer.backup_file(
                dist_steam,
                operation="lumaplay_remove_distribution_steam",
                note="Backed up distribution.steam so game runs in native Uplay mode for LumaPlay",
            )
            if bkp_steam is not None:
                report.backups.append(bkp_steam)
            try:
                os.chmod(dist_steam, stat.S_IWRITE | stat.S_IREAD)
                dist_steam.unlink()
            except OSError as exc:
                report.warnings.append(f"Could not remove distribution.steam: {exc}")
        report.warnings.append(
            "Backed up and removed distribution.steam so game uses native UplayGameID without steam_api.dll."
        )

    # Write LumaPlayFiles/LumaPlay.ini (with backup if overwriting an existing file)
    if not dry_run:
        ini_existed = ini_target.exists()
        if ini_existed:
            ini_backup = deployer.backup_file(
                ini_target,
                operation="lumaplay_ini_generate",
                note=f"Pre-overwrite backup for UplayGameID={uplay_game_id}",
            )
            if ini_backup is not None:
                report.backups.append(ini_backup)
        _atomic_write_text_clearing_readonly(ini_target, ini_text)
        if not ini_existed:
            report.created_files.append(ini_target)

    if on_log:
        loader_note = (
            f"reused clean {target_loader_path.name}"
            if reused_existing_loader
            else f"deployed {selection.source_loader.name} -> {target_loader_path.name}"
        )
        on_log(
            f"[LumaPlay] {loader_note}, validated UbiAPI.dll, "
            f"launcher={report.launcher_exe.name if report.launcher_exe else 'missing'}, "
            f"and generated LumaPlay.ini (UplayGameID={uplay_game_id})."
        )

    report.ok = True
    return report


def rollback_lumaplay_deployment(
    report: LumaPlayDeploymentReport,
    *,
    on_log: Optional[LogCallback] = None,
) -> List[str]:
    """Roll back a LumaPlayDeploymentReport by restoring backups and removing newly created files."""
    errors: List[str] = []
    backup_root = report.backup_root or (get_writable_data_dir() / "deploy_backups" / "lumaplay")
    deployer = FileDeployer(
        backup_root=backup_root,
        enforce_restrictions=False,
        on_log=on_log,
    )

    for entry in reversed(report.backups):
        try:
            res = deployer.restore_backup(entry.backup_id, confirmed=True)
            if res.status != "completed":
                errors.append(f"Restore failed for {entry.original_path}: {res.message}")
        except Exception as exc:
            errors.append(f"Restore error for {entry.original_path} ({entry.backup_id}): {exc}")

    for created in reversed(report.created_files):
        if created.exists():
            try:
                os.chmod(created, stat.S_IWRITE | stat.S_IREAD)
                created.unlink()
            except OSError as exc:
                errors.append(f"Failed to remove newly created file {created}: {exc}")

    return errors


def _read_uplay_id_from_ini(ini_path: Path) -> Optional[str]:
    if not ini_path.is_file():
        return None
    try:
        text = ini_path.read_text(encoding="utf-8-sig", errors="replace")
    except OSError:
        return None
    for line in text.splitlines():
        m = _INI_UPLAY_ID_RE.match(line)
        if m:
            return m.group(1).strip()
    return None


def parse_lumaplay_log(
    log_path: Path | str,
    *,
    ini_path: Optional[Path | str] = None,
    expected_uplay_id: Optional[str] = None,
) -> LumaPlayLogReport:
    """Parse a post-launch LumaPlay.log for UplayID mismatch, bad UbiAPI.dll, and crash signals."""
    target = Path(log_path)
    resolved_expected = (expected_uplay_id or "").strip() or None
    if resolved_expected is None and ini_path is not None:
        resolved_expected = _read_uplay_id_from_ini(Path(ini_path))
    if resolved_expected is None:
        sibling_ini = target.parent / "LumaPlay.ini"
        if sibling_ini.is_file():
            resolved_expected = _read_uplay_id_from_ini(sibling_ini)

    if not target.is_file():
        return LumaPlayLogReport(
            log_path=target,
            exists=False,
            healthy=False,
            expected_uplay_id=resolved_expected,
            error=f"LumaPlay.log not found: {target}",
            issues=[f"LumaPlay.log not found: {target}"],
        )

    try:
        raw_text = target.read_text(encoding="utf-8-sig", errors="replace")
    except OSError as exc:
        return LumaPlayLogReport(
            log_path=target,
            exists=True,
            healthy=False,
            expected_uplay_id=resolved_expected,
            error=str(exc),
            issues=[str(exc)],
        )

    lines = raw_text.splitlines()
    observed_uplay_id: Optional[str] = None
    generic_uplay_id: Optional[str] = None
    saw_startup = False
    has_uplay_quit = False
    bad_ubiapi_lines: List[int] = []
    prev_uplay_call: Optional[str] = None

    for lineno, line in enumerate(lines, start=1):
        calls = _LOG_UPLAY_CALL_RE.findall(line)
        for call in calls:
            if call in ("UPLAY_Startup", "UPLAY_Start", "UPLAY_StartCN", "UPLAY_Init"):
                saw_startup = True
            if call == "UPLAY_Quit":
                has_uplay_quit = True
            if call == "UPLAY_GetLastError" and prev_uplay_call == "UPLAY_GetNextEvent":
                bad_ubiapi_lines.append(lineno)
            prev_uplay_call = call

        if observed_uplay_id is None:
            m_call = _LOG_STARTUP_CALL_ID_RE.search(line)
            if m_call:
                observed_uplay_id = m_call.group(1)
            else:
                m_kv = _LOG_STARTUP_KV_ID_RE.search(line)
                if m_kv:
                    observed_uplay_id = m_kv.group(1)

        if generic_uplay_id is None:
            m_gen = _LOG_GENERIC_UPLAY_ID_RE.search(line)
            if m_gen:
                generic_uplay_id = m_gen.group(1)

    if observed_uplay_id is None:
        observed_uplay_id = generic_uplay_id

    issues: List[str] = []
    uplay_id_mismatch = bool(
        resolved_expected and observed_uplay_id and observed_uplay_id != resolved_expected
    )
    if uplay_id_mismatch:
        issues.append(
            f"UplayID mismatch: LumaPlay.log observed UplayID {observed_uplay_id} during startup, "
            f"but LumaPlay.ini expects UplayGameID {resolved_expected}."
        )

    bad_ubiapi_suspected = len(bad_ubiapi_lines) > 0
    if bad_ubiapi_suspected:
        line_str = ", ".join(str(n) for n in bad_ubiapi_lines[:5])
        issues.append(
            f"UPLAY_GetLastError immediately followed UPLAY_GetNextEvent (line(s) {line_str}) "
            "— strong sign of a mismatched or broken UbiAPI.dll."
        )

    if lines and prev_uplay_call is None:
        issues.append(
            "Zero UPLAY_* API calls reached LumaPlay — a side-loaded detour DLL "
            "(e.g. binkw64.dll -> codex.dll) likely intercepted Uplay in memory. "
            "Switch to Light Proxy instead."
        )
    else:
        missing_uplay_quit = bool(lines and not has_uplay_quit)
        if missing_uplay_quit:
            issues.append(
                "Missing UPLAY_Quit in LumaPlay.log — game likely crashed or terminated abnormally."
            )
    missing_uplay_quit = bool(lines and not has_uplay_quit)

    healthy = not issues
    return LumaPlayLogReport(
        log_path=target,
        exists=True,
        healthy=healthy,
        expected_uplay_id=resolved_expected,
        observed_uplay_id=observed_uplay_id,
        uplay_id_mismatch=uplay_id_mismatch,
        bad_ubiapi_suspected=bad_ubiapi_suspected,
        get_last_error_after_next_event_lines=bad_ubiapi_lines,
        has_uplay_quit=has_uplay_quit,
        missing_uplay_quit=missing_uplay_quit,
        saw_startup=saw_startup,
        total_lines=len(lines),
        issues=issues,
    )
