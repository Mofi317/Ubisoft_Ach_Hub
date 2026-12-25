"""Atomic GSE Saves (and optional Goldberg SteamEmu Saves mirror) achievements.json writer."""

from __future__ import annotations

import json
import logging
import os
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Callable, Collection, Dict, Iterator, List, Mapping, Optional

from core.achievements_repair import (
    MAX_REPAIR_BYTES,
    RepairPlan,
    Salvage,
    is_earned,
    salvage_entries,
    without_foreign_titles,
)
from core.atomic_io import (
    atomic_write_json as _core_atomic_write_json,
    clear_readonly_attribute,
    interprocess_dir_lock,
    quarantine_corrupt_file,
    read_text_with_retry,
)

_LOGGER = logging.getLogger("ubisoft_ach_hub")
_PATH_LOCKS_GUARD = threading.Lock()
_PATH_LOCKS: Dict[str, threading.RLock] = {}


def _canonical_lock_key(path: Path) -> str:
    return os.path.normcase(os.path.normpath(os.path.abspath(str(path))))


def _get_path_lock(path: Path) -> threading.RLock:
    key = _canonical_lock_key(path)
    with _PATH_LOCKS_GUARD:
        lock = _PATH_LOCKS.get(key)
        if lock is None:
            lock = threading.RLock()
            _PATH_LOCKS[key] = lock
        return lock


@contextmanager
def _locked_target_paths(*paths: Optional[Path]) -> Iterator[None]:
    """Acquire per-file re-entrant locks in deterministic path order to prevent write races."""
    unique_keys = sorted({_canonical_lock_key(p): p for p in paths if p is not None}.items())
    locks = [_get_path_lock(p) for _k, p in unique_keys]
    for lk in locks:
        lk.acquire()
    try:
        yield
    finally:
        for lk in reversed(locks):
            lk.release()


@contextmanager
def _file_update_lock(path: Path, *, dry_run: bool, create_folder: bool = False) -> Iterator[None]:
    """Keep `ach_core` in a running game from replacing `path` while the Hub updates it."""
    if create_folder and not dry_run:
        path.parent.mkdir(parents=True, exist_ok=True)
    if dry_run or not path.parent.is_dir():
        yield
        return
    with interprocess_dir_lock(path.parent):
        yield


class CorruptAchievementsError(ValueError):
    """Raised when an existing achievements.json is corrupt and cannot be safely merged."""

    def __init__(self, path: Path, backup_path: Optional[Path], detail: str) -> None:
        self.path = Path(path)
        self.backup_path = backup_path
        backup_note = f" (backed up to '{backup_path}')" if backup_path else ""
        super().__init__(
            f"Refusing to overwrite corrupt achievements file '{self.path}'{backup_note}: {detail}. "
            "Use 'Repair File' in the Bridge & Diagnostics tab."
        )

# Maximum sane Unix epoch in seconds (2100-01-01T00:00:00Z).
_MAX_VALID_UNIX_SECONDS = 4_102_444_800


def normalize_unix_timestamp(value: Any, fallback: Optional[int] = None) -> int:
    """Normalize a timestamp in seconds, ms, us, or ns into sane Unix seconds.

    Defends against microsecond/nanosecond timestamps reported in AW Next #212
    (e.g. `1795000000000000`) that crash downstream Date formatters.
    """
    default_val = int(time.time()) if fallback is None else int(fallback)
    if value is None or isinstance(value, bool):
        return default_val
    try:
        if isinstance(value, str):
            raw = value.strip()
            if not raw:
                return default_val
            num = float(raw)
        elif isinstance(value, (int, float)):
            num = float(value)
        else:
            return default_val
    except (TypeError, ValueError, OverflowError):
        return default_val

    if num <= 0 or num != num or num == float("inf"):  # NaN / <=0 / inf
        return default_val

    # Scale down nanoseconds -> microseconds -> milliseconds -> seconds
    if num >= 10_000_000_000_000_000:  # >= 1e16 (nanoseconds)
        num = num / 1_000_000_000.0
    elif num >= 10_000_000_000_000:  # >= 1e13 (microseconds)
        num = num / 1_000_000.0
    elif num >= 10_000_000_000:  # >= 1e10 (milliseconds)
        num = num / 1_000.0

    sec = int(num)
    if sec <= 0 or sec > _MAX_VALID_UNIX_SECONDS:
        return default_val
    return sec


def default_appdata_root() -> Path:
    appdata = os.environ.get("APPDATA")
    return Path(appdata) if appdata else Path.home() / "AppData" / "Roaming"


def default_gse_saves_root() -> Path:
    return default_appdata_root() / "GSE Saves"


def default_goldberg_steam_saves_root() -> Path:
    return default_appdata_root() / "Goldberg SteamEmu Saves"


@dataclass(frozen=True)
class WriteResult:
    """Outcome of recording an unlock into GSE Saves."""

    steam_appid: str
    api_key: str
    target_path: Path
    status: str  # "written", "already_earned", "dry_run"
    earned_time: int
    mirrored_path: Optional[Path] = None


class GSESavesWriter:
    """Atomically merges unlocked achievements into GSE Saves/<SteamAppId>/achievements.json.

    - Uses temp-file + os.replace so Achievement Watcher never reads half-written JSON.
    - Preserves original earned_time if already earned: true (unless force=True for Test AW).
    - Optionally mirrors writes to %APPDATA%\\Goldberg SteamEmu Saves\\<SteamAppId>\\achievements.json.
    - With `relock_log`, remembers when the user relocked something, so that an old event journal cannot
      unlock it again. The times stay out of achievements.json, which other programs read.
    """

    def __init__(
        self,
        gse_saves_root: Optional[Path] = None,
        mirror_goldberg_steam: bool = False,
        goldberg_steam_root: Optional[Path] = None,
        dry_run: bool = False,
        relock_log: Optional[Path] = None,
    ) -> None:
        self.relock_log = Path(relock_log) if relock_log else None
        self.gse_saves_root = Path(gse_saves_root) if gse_saves_root else default_gse_saves_root()
        self.mirror_goldberg_steam = mirror_goldberg_steam
        self.goldberg_steam_root = (
            Path(goldberg_steam_root) if goldberg_steam_root else default_goldberg_steam_saves_root()
        )
        self.dry_run = dry_run

    def target_path_for(self, steam_appid: str) -> Path:
        appid = self._validate_appid(steam_appid)
        return self.gse_saves_root / appid / "achievements.json"

    def mirror_path_for(self, steam_appid: str) -> Path:
        appid = self._validate_appid(steam_appid)
        return self.goldberg_steam_root / appid / "achievements.json"

    def _read_relock_log(self) -> Dict[str, Any]:
        """Raises `OSError` if the file stays locked: "cannot read" must not look like "nothing relocked"."""
        if self.relock_log is None or not self.relock_log.is_file():
            return {}
        try:
            data = json.loads(read_text_with_retry(self.relock_log, encoding="utf-8-sig"))
        except ValueError as exc:
            backup = quarantine_corrupt_file(self.relock_log)
            _LOGGER.warning("Damaged '%s' (%s); moved to '%s'.", self.relock_log, exc, backup)
            return {}
        return data if isinstance(data, dict) else {}

    def _relock_scope(self, appid: str) -> str:
        return os.path.normcase(str(self.target_path_for(appid)))

    def _note_relock(self, appid: str, api_key: str, data: Dict[str, Any]) -> None:
        """Remember that `api_key` ("*" = the whole game) was relocked now. `data` was read before the relock."""
        if self.relock_log is None or self.dry_run:
            return
        now = int(time.time())
        scope = data.setdefault(self._relock_scope(appid), {})
        if api_key == "*":
            scope.clear()
        scope[api_key] = now
        try:
            _core_atomic_write_json(self.relock_log, data, prefix=".relock_", sort_keys=True)
        except OSError as exc:
            _LOGGER.warning("Could not save the relock time in '%s': %s", self.relock_log, exc)

    def relock_times(self, steam_appid: str) -> Dict[str, int]:
        """Relock times of a game by api_key; "*" is a reset of the whole game."""
        scope = self._read_relock_log().get(self._relock_scope(steam_appid))
        if not isinstance(scope, dict):
            return {}
        return {str(k): int(v) for k, v in scope.items() if isinstance(v, (int, float))}

    @staticmethod
    def _validate_appid(steam_appid: str) -> str:
        appid = str(steam_appid).strip()
        if not appid:
            raise ValueError("steam_appid must not be empty")
        if "/" in appid or "\\" in appid or ".." in appid or ":" in appid or "\x00" in appid:
            raise ValueError(f"Unsafe steam_appid path segment: {steam_appid!r}")
        return appid

    _is_earned = staticmethod(is_earned)

    @staticmethod
    def _read_existing(path: Path) -> Dict[str, Any]:
        if not path.is_file():
            return {}
        try:
            text = path.read_text(encoding="utf-8-sig").strip()
        except UnicodeDecodeError as exc:
            backup = quarantine_corrupt_file(path, move=False)
            _LOGGER.error(
                "Corrupt achievements file '%s' (UnicodeDecodeError: %s); preserved backup at '%s'.",
                path,
                exc,
                backup,
            )
            raise CorruptAchievementsError(path, backup, str(exc)) from exc

        if not text:
            return {}
        try:
            data = json.loads(text)
        except (json.JSONDecodeError, RecursionError) as exc:
            backup = quarantine_corrupt_file(path, move=False)
            _LOGGER.error(
                "Corrupt achievements file '%s' (%s); preserved backup at '%s'.",
                path,
                exc,
                backup,
            )
            raise CorruptAchievementsError(path, backup, str(exc)) from exc

        if not isinstance(data, dict):
            backup = quarantine_corrupt_file(path, move=False)
            detail = f"expected JSON object, got {type(data).__name__}"
            _LOGGER.error(
                "Corrupt achievements file '%s' (%s); preserved backup at '%s'.",
                path,
                detail,
                backup,
            )
            raise CorruptAchievementsError(path, backup, detail)
        return data

    @staticmethod
    def _mirror_safely(action: str, mirror_path: Path, fn: Callable[[], Any]) -> bool:
        """Run a Goldberg-mirror write; a mirror failure must never undo/abort the primary write.

        The primary GSE Saves file (the one AW Next reads) is already written when this runs.
        """
        try:
            fn()
            return True
        except (CorruptAchievementsError, OSError) as exc:
            _LOGGER.warning(
                "Goldberg mirror %s failed for '%s' (primary GSE Saves write kept): %s",
                action,
                mirror_path,
                exc,
            )
            return False

    @staticmethod
    def _atomic_write_json(path: Path, payload: Dict[str, Any]) -> None:
        _core_atomic_write_json(path, payload, prefix=".ach_", sort_keys=True)

    def _write_single_target(
        self,
        path: Path,
        api_key: str,
        ts: int,
        display_name: Optional[str],
        description: Optional[str],
        force: bool,
    ) -> tuple[str, int]:
        with _file_update_lock(path, dry_run=self.dry_run, create_folder=True):
            existing = self._read_existing(path)
            prev = existing.get(api_key)

            if self._is_earned(prev) and not force:
                raw_prev_ts = prev.get("earned_time", ts)
                kept_ts = normalize_unix_timestamp(raw_prev_ts, fallback=ts)
                return "already_earned", kept_ts

            entry: Dict[str, Any] = dict(prev) if isinstance(prev, dict) else {}
            entry["earned"] = True
            entry["earned_time"] = ts
            if display_name and ("displayName" not in entry or force):
                entry["displayName"] = display_name
            if description and ("description" not in entry or force):
                entry["description"] = description

            if self.dry_run:
                return "dry_run", ts

            existing[api_key] = entry
            self._atomic_write_json(path, existing)
            return "written", ts

    def record_unlock(
        self,
        steam_appid: str,
        api_key: str,
        earned_time: Optional[int] = None,
        display_name: Optional[str] = None,
        description: Optional[str] = None,
        force: bool = False,
    ) -> WriteResult:
        """Record an achievement unlock into GSE Saves (and optional Goldberg SteamEmu mirror)."""
        appid = self._validate_appid(steam_appid)
        key = str(api_key).strip()
        if not key:
            raise ValueError("api_key must not be empty")

        ts = normalize_unix_timestamp(earned_time, fallback=int(time.time()))
        target = self.target_path_for(appid)
        mirror_opt = self.mirror_path_for(appid) if self.mirror_goldberg_steam else None

        with _locked_target_paths(target, mirror_opt):
            # If mirroring is enabled and not forcing, check whether mirror already has a preserved
            # earned_time when primary does not, so both roots always converge on the exact same timestamp.
            effective_ts = ts
            if self.mirror_goldberg_steam and not force and mirror_opt is not None:
                primary_existing = self._read_existing(target).get(key)
                if not self._is_earned(primary_existing):
                    try:
                        mirror_existing = self._read_existing(mirror_opt).get(key)
                    except (CorruptAchievementsError, OSError):
                        mirror_existing = None
                    if self._is_earned(mirror_existing):
                        raw_m_ts = mirror_existing.get("earned_time")
                        norm_m_ts = normalize_unix_timestamp(raw_m_ts, fallback=0)
                        if norm_m_ts > 0:
                            effective_ts = norm_m_ts

            status, final_ts = self._write_single_target(
                target, key, effective_ts, display_name, description, force=force
            )

            mirrored: Optional[Path] = None
            if self.mirror_goldberg_steam and mirror_opt is not None:
                if self._mirror_safely(
                    "record",
                    mirror_opt,
                    lambda: self._write_single_target(
                        mirror_opt, key, final_ts, display_name, description, force=force
                    ),
                ):
                    mirrored = mirror_opt

        return WriteResult(
            steam_appid=appid,
            api_key=key,
            target_path=target,
            status=status,
            earned_time=final_ts,
            mirrored_path=mirrored,
        )

    def simulate_unlock(
        self,
        steam_appid: str,
        api_key: str,
        display_name: Optional[str] = None,
        description: Optional[str] = None,
        force: bool = True,
    ) -> WriteResult:
        """Simulate an unlock (default force=True) to trigger an immediate Achievement Watcher toast."""
        return self.record_unlock(
            steam_appid=steam_appid,
            api_key=api_key,
            earned_time=int(time.time()),
            display_name=display_name or f"Simulated Unlock ({api_key})",
            description=description or "Generated by Ubisoft Achievement Hub Test AW simulator.",
            force=force,
        )

    def read_achievements(self, steam_appid: str, *, goldberg_copy: bool = False) -> Dict[str, Any]:
        """Read current achievements.json payload for `steam_appid` from primary GSE Saves (or from the Goldberg copy)."""
        target = self.mirror_path_for(steam_appid) if goldberg_copy else self.target_path_for(steam_appid)
        with _locked_target_paths(target):
            return self._read_existing(target)

    def relock_achievement(
        self,
        steam_appid: str,
        api_key: str,
        *,
        remove_entry: bool = False,
    ) -> WriteResult:
        """Relock (earned=False, earned_time=0) or remove an achievement entry atomically."""
        appid = self._validate_appid(steam_appid)
        key = str(api_key).strip()
        if not key:
            raise ValueError("api_key must not be empty")

        def _apply(path: Path) -> str:
            with _file_update_lock(path, dry_run=self.dry_run):
                existing = self._read_existing(path)
                if key not in existing:
                    return "not_found"
                if self.dry_run:
                    return "dry_run"
                if remove_entry:
                    del existing[key]
                else:
                    entry = dict(existing[key]) if isinstance(existing[key], dict) else {}
                    entry["earned"] = False
                    entry["earned_time"] = 0
                    existing[key] = entry
                self._atomic_write_json(path, existing)
                return "relocked"

        relock_data = self._read_relock_log()  # first: if it is locked, nothing is changed
        target = self.target_path_for(appid)
        mirror_opt = self.mirror_path_for(appid) if self.mirror_goldberg_steam else None
        with _locked_target_paths(target, mirror_opt):
            status = _apply(target)
            mirrored: Optional[Path] = None
            if self.mirror_goldberg_steam and mirror_opt is not None:
                if self._mirror_safely("relock", mirror_opt, lambda: _apply(mirror_opt)):
                    mirrored = mirror_opt
            self._note_relock(appid, key, relock_data)

        return WriteResult(
            steam_appid=appid,
            api_key=key,
            target_path=target,
            status=status,
            earned_time=0,
            mirrored_path=mirrored,
        )

    def reset_game_achievements(
        self,
        steam_appid: str,
        *,
        remove_file: bool = False,
    ) -> int:
        """Relock all achievements in place (or delete achievements.json) for `steam_appid`.

        Returns the number of achievement entries affected in the primary file.
        """
        appid = self._validate_appid(steam_appid)

        def _reset_target(path: Path) -> int:
            with _file_update_lock(path, dry_run=self.dry_run):
                existing = self._read_existing(path)
                count = len(existing)
                if self.dry_run:
                    return count
                if remove_file:
                    if path.is_file():
                        clear_readonly_attribute(path)
                        path.unlink()
                    return count
                if not existing:
                    return 0
                relocked: Dict[str, Any] = {}
                for k, val in existing.items():
                    entry = dict(val) if isinstance(val, dict) else {}
                    entry["earned"] = False
                    entry["earned_time"] = 0
                    relocked[k] = entry
                self._atomic_write_json(path, relocked)
                return count

        relock_data = self._read_relock_log()  # first: if it is locked, nothing is changed
        target = self.target_path_for(appid)
        mirror_opt = self.mirror_path_for(appid) if self.mirror_goldberg_steam else None
        with _locked_target_paths(target, mirror_opt):
            affected = _reset_target(target)
            if self.mirror_goldberg_steam and mirror_opt is not None:
                self._mirror_safely("reset", mirror_opt, lambda: _reset_target(mirror_opt))
            self._note_relock(appid, "*", relock_data)
        return affected

    def plan_repair(self, steam_appid: str, titles: Optional[Mapping[str, Collection[str]]] = None) -> List[RepairPlan]:
        """Work out what a repair can keep of achievements.json and of its Goldberg copy. Writes nothing.

        Returns one plan for each damaged file. `titles` ({name: its titles} of the game) shows which names are real and
        which unlocks carry the title of another achievement.
        """
        titles = titles or {}
        files = [self.target_path_for(steam_appid)]
        if self.mirror_goldberg_steam:
            files.append(self.mirror_path_for(steam_appid))
        with _locked_target_paths(*files):
            contents = [self._read_for_repair(path) for path in files]
        found = [without_foreign_titles(salvage_entries(raw, titles), titles) for raw in contents]
        if not any(own.damaged for own in found):
            return []
        if len(found) > 1:
            found[1] = self._without_relocked(steam_appid, found[1], found[0].entries)

        plans = []
        for index, own in enumerate(found):
            if not own.damaged:
                continue
            entries = dict(own.entries)
            for other in found:  # the other file may hold what was lost in this one
                for name, entry in other.entries.items():
                    entries.setdefault(name, entry)
            doubtful = tuple(name for name in own.doubtful if name not in entries)
            plans.append(RepairPlan(files[index], contents[index], entries, doubtful))
        return plans

    def _without_relocked(self, steam_appid: str, copy: Salvage, main_entries: Mapping[str, Any]) -> Salvage:
        """The Goldberg copy without unlocks that the user took back: a relock can miss the copy."""
        relocked = self.relock_times(steam_appid)

        def taken_back(name: str, entry: Any) -> bool:
            if not is_earned(entry):
                return False
            if name in main_entries:
                return not is_earned(main_entries[name])
            when = max(relocked.get(name, 0), relocked.get("*", 0))
            return when > 0 and normalize_unix_timestamp(entry.get("earned_time"), fallback=0) <= when

        return replace(copy, entries={name: entry for name, entry in copy.entries.items() if not taken_back(name, entry)})

    @staticmethod
    def _read_for_repair(path: Path) -> bytes:
        if not path.is_file():
            return b""
        if path.stat().st_size > MAX_REPAIR_BYTES:
            raise OSError(f"'{path}' is too large to be an achievements file")
        return path.read_bytes()

    def apply_repair(self, steam_appid: str, plan: RepairPlan) -> Optional[Path]:
        """Write the plan and return the copy of the damaged file. Without that copy nothing is changed.

        Returns None in a dry run.
        """
        target = plan.path
        if target not in (self.target_path_for(steam_appid), self.mirror_path_for(steam_appid)):
            raise ValueError(f"'{target}' does not belong to this game")
        if self.dry_run:
            return None
        with _locked_target_paths(target), _file_update_lock(target, dry_run=False):
            if target.read_bytes() != plan.original:
                raise ValueError(f"'{target}' has changed since it was checked. Try again.")
            written = int(target.stat().st_mtime)
            backup = quarantine_corrupt_file(target, move=False)
            if backup is None or backup.read_bytes() != plan.original:
                raise OSError(f"Could not make a copy of '{target}'")
            entries: Dict[str, Any] = {}
            for key, entry in plan.entries.items():
                if is_earned(entry):  # a time that was lost becomes the time of the damaged file
                    entry = {**entry, "earned_time": normalize_unix_timestamp(entry.get("earned_time"), fallback=written)}
                entries[key] = entry
            self._atomic_write_json(target, entries)
        return backup

    def write_raw_achievements(
        self,
        steam_appid: str,
        payload: Dict[str, Any],
    ) -> Path:
        """Atomically write a complete validated achievements.json dict to GSE Saves (+ mirror)."""
        appid = self._validate_appid(steam_appid)
        if not isinstance(payload, dict):
            raise ValueError("achievements payload must be a JSON object")
        target = self.target_path_for(appid)
        mirror_opt = self.mirror_path_for(appid) if self.mirror_goldberg_steam else None

        def _write(path: Path) -> None:
            with _file_update_lock(path, dry_run=False, create_folder=True):
                self._atomic_write_json(path, payload)

        if not self.dry_run:
            with _locked_target_paths(target, mirror_opt):
                _write(target)
                if self.mirror_goldberg_steam and mirror_opt is not None:
                    self._mirror_safely("raw write", mirror_opt, lambda: _write(mirror_opt))
        return target
