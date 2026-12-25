"""Incremental, crash-resilient JSONL event adapter for `ach_core` (`ach_core_events.jsonl`).

Ingests live and historical telemetry from `ach_core_events.jsonl`:
  - Normalizes Ubisoft R1 (`UPLAY_ACH_EarnAchievement`, `UPLAY_ACH_Write`) and
    Ubisoft Connect R2 (`UPC_AchievementUnlock`) achievement unlock events.
  - Captures runtime `ProductId` discovery records (`{"event": "product_id", ...}`).
  - Handles delayed file creation, truncation/rotation on game relaunch, partial
    unterminated trailing lines (without `\n`), UTF-8 BOM, and malformed JSON lines.
  - Enforces strict channel isolation: NEVER ingests `ach_core_actions.jsonl` or
    Club Action completion events as achievements.
"""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

from core.gse_writer import GSESavesWriter, WriteResult, normalize_unix_timestamp
from core.mapper import (
    load_custom_mappings_for_game,
    load_ini_mapping,
    resolve_ach_core_unlock,
)
from core.watch_runtime import (
    DUPLICATE_UNLOCK_MS,
    RESET_CONFIRM_MS,
    UnlockEventGuard,
    wait_for_file_stable,
)

from .base import BaseAdapter, LogCallback

ACH_CORE_EVENTS_FILENAME = "ach_core_events.jsonl"
ACH_CORE_ACTIONS_FILENAME = "ach_core_actions.jsonl"
ACH_CORE_INI_FILENAME = "ach_core.ini"

R1_UNLOCK_FUNCTIONS: frozenset[str] = frozenset(
    {
        "UPLAY_ACH_EarnAchievement",
        "UPLAY_ACH_Write",
    }
)
R2_UNLOCK_FUNCTIONS: frozenset[str] = frozenset(
    {
        "UPC_AchievementUnlock",
    }
)

_MAX_JSONL_READ_BYTES = 2 * 1024 * 1024  # 2 MiB bounded incremental read per poll
_HEAD_SIGNATURE_BYTES = 64

# Some games keep the EXE deeper than one level (Splinter Cell: Blacklist uses `src/SYSTEM`).
_DEEP_SEARCH_MAX_DEPTH = 4
_DEEP_SEARCH_RETRY_SEC = 5.0

# AW Next drops the popup ("Outatime") when `earned_time` is older than its 10s default, and it
# needs a few seconds itself. A live unlock the Hub sees this late is stamped with the write time.
LIVE_LAG_RESTAMP_MIN_SEC = 3
# Anything older is history (e.g. the watcher was started later) and keeps its original time.
LIVE_LAG_RESTAMP_MAX_SEC = 60


def live_earned_time(event_ts: int, now_ts: int) -> int:
    """Return the `earned_time` to write for an unlock seen by the live watcher."""
    if LIVE_LAG_RESTAMP_MIN_SEC <= now_ts - event_ts <= LIVE_LAG_RESTAMP_MAX_SEC:
        return now_ts
    return event_ts


def _is_actions_channel_path(path: Path) -> bool:
    """Return True if `path` points to the isolated Ubisoft Club Actions journal."""
    return path.name.strip().lower() == ACH_CORE_ACTIONS_FILENAME


def _read_ini_steam_appid(ini_path: Path) -> str:
    """Return `SteamAppId` from an `ach_core.ini`, or an empty string."""
    try:
        text = ini_path.read_text(encoding="utf-8-sig", errors="replace")
    except OSError:
        return ""
    for line in text.splitlines():
        name, sep, value = line.partition("=")
        if sep and name.strip().lower() == "steamappid":
            return value.strip()
    return ""


def _parse_optional_nonneg_int(val: Any) -> Optional[int]:
    if val is None or isinstance(val, bool):
        return None
    if isinstance(val, int):
        return val if val >= 0 else None
    if isinstance(val, str):
        s = val.strip()
        if s.isdigit():
            return int(s)
    return None


def _parse_signed_int(val: Any) -> Optional[int]:
    if val is None or isinstance(val, bool):
        return None
    if isinstance(val, int):
        return val
    if isinstance(val, str):
        s = val.strip()
        if s.lstrip("-").isdigit() and s not in ("", "-"):
            return int(s)
    return None


@dataclass(frozen=True)
class AchCoreEventRecord:
    """Normalized record parsed from `ach_core_events.jsonl`."""

    event: str  # "achievement_unlock" | "product_id"
    generation: str  # "R1" | "R2"
    source_fn: str
    module: str
    product_id: str
    steam_appid: str
    raw_id: Optional[int] = None
    mapped_id: Optional[int] = None
    api_key: str = ""
    status: str = ""
    timestamp: int = 0


@dataclass
class _TailCursor:
    offset: int = 0
    head_sig: bytes = b""


class AchCoreJsonlTailer:
    """Incremental, truncation-aware byte-offset JSONL reader for `ach_core_events.jsonl`."""

    def __init__(self, on_log: Optional[LogCallback] = None) -> None:
        self._on_log = on_log
        self._cursors: Dict[Path, _TailCursor] = {}
        self._rejected_action_paths: Set[Path] = set()

    def _log(self, msg: str) -> None:
        if self._on_log:
            self._on_log(msg)

    def reset(self, path: Optional[Path] = None) -> None:
        if path is None:
            self._cursors.clear()
            self._rejected_action_paths.clear()
        else:
            self._cursors.pop(Path(path), None)

    def read_new_records_with_state(self, events_path: Path) -> Tuple[List[AchCoreEventRecord], bool]:
        """Read newly completed (`\\n`-terminated) JSONL lines and report whether rotation/truncation occurred."""
        target = Path(events_path)
        prev_offset = self.offset_for(target)
        was_rotated = False
        if target.is_file() and prev_offset > 0:
            try:
                st_size = target.stat().st_size
                if st_size < prev_offset:
                    was_rotated = True
                else:
                    cur = self._cursors.get(target)
                    if cur is not None and cur.head_sig:
                        with target.open("rb") as fh:
                            head_now = fh.read(len(cur.head_sig))
                        if head_now != cur.head_sig:
                            was_rotated = True
            except OSError:
                pass
        recs = self.read_new_records(target)
        return recs, was_rotated

    def offset_for(self, path: Path) -> int:
        cur = self._cursors.get(Path(path))
        return cur.offset if cur is not None else 0

    def read_new_records(self, events_path: Path) -> List[AchCoreEventRecord]:
        """Read newly completed (`\\n`-terminated) JSONL lines from `events_path`."""
        target = Path(events_path)
        if _is_actions_channel_path(target):
            if target not in self._rejected_action_paths:
                self._rejected_action_paths.add(target)
                self._log(
                    f"[ach_core] Refusing to ingest isolated Club Actions stream '{target.name}' as achievements."
                )
            return []

        if not target.is_file():
            return []

        try:
            size = target.stat().st_size
        except OSError:
            return []

        cursor = self._cursors.setdefault(target, _TailCursor())
        if size == 0:
            cursor.offset = 0
            cursor.head_sig = b""
            return []

        try:
            with target.open("rb") as fh:
                head_now = fh.read(min(_HEAD_SIGNATURE_BYTES, size))
                # Detect file truncation or file replacement/rotation on game relaunch
                if size < cursor.offset or (
                    cursor.offset > 0
                    and cursor.head_sig
                    and head_now[: len(cursor.head_sig)] != cursor.head_sig
                ):
                    self._log(
                        f"[ach_core] Detected truncation/rotation on '{target.name}' "
                        f"(prev_offset={cursor.offset}, new_size={size}); resetting cursor to 0."
                    )
                    cursor.offset = 0
                    cursor.head_sig = head_now

                if size == cursor.offset:
                    return []

                fh.seek(cursor.offset)
                chunk = fh.read(_MAX_JSONL_READ_BYTES)
                if not chunk:
                    return []

                # Only consume complete newline-terminated lines; leave partial trailing lines
                # untouched at their byte offset until the writer finishes appending '\n'.
                last_nl = chunk.rfind(b"\n")
                if last_nl == -1:
                    return []

                complete = chunk[: last_nl + 1]
                cursor.offset += len(complete)
                if not cursor.head_sig:
                    cursor.head_sig = head_now
        except OSError as exc:
            self._log(f"[ach_core] Failed reading '{target}': {exc}")
            return []

        records: List[AchCoreEventRecord] = []
        now_ts = int(time.time())
        text = complete.decode("utf-8", errors="replace")
        for raw_line in text.splitlines():
            line = raw_line.lstrip("\ufeff").strip()
            if not line:
                continue
            try:
                payload = json.loads(line)
            except json.JSONDecodeError as exc:
                self._log(f"[ach_core] Skipped malformed JSONL line in '{target.name}': {exc}")
                continue

            if not isinstance(payload, dict):
                self._log(f"[ach_core] Skipped non-object JSONL record in '{target.name}'.")
                continue

            rec = self._normalize_payload(payload, fallback_ts=now_ts)
            if rec is not None:
                records.append(rec)

        return records

    def _normalize_payload(
        self,
        payload: Dict[str, Any],
        *,
        fallback_ts: int,
    ) -> Optional[AchCoreEventRecord]:
        event_type = str(payload.get("event") or "").strip().lower()
        # Strict channel isolation: drop action_completed or unknown event types
        if event_type == "action_completed":
            return None

        source_fn = str(payload.get("source_fn") or "").strip()
        raw_gen = str(payload.get("gen") or "").strip().upper()
        if source_fn in R2_UNLOCK_FUNCTIONS or source_fn == "UPC_Init" or raw_gen == "R2":
            generation = "R2"
        elif source_fn in R1_UNLOCK_FUNCTIONS or raw_gen == "R1":
            generation = "R1"
        else:
            generation = raw_gen if raw_gen in ("R1", "R2") else "R1"

        module_name = str(payload.get("module") or "").strip()
        steam_appid = str(payload.get("steam_appid") or "").strip()

        raw_pid = payload.get("product_id")
        if raw_pid is None or isinstance(raw_pid, bool):
            product_id = ""
        elif isinstance(raw_pid, int):
            product_id = str(raw_pid) if raw_pid > 0 else ""
        else:
            pid_str = str(raw_pid).strip()
            product_id = "" if pid_str in ("", "0", "(auto)") else pid_str

        if event_type == "product_id":
            if not product_id:
                return None
            ts = normalize_unix_timestamp(payload.get("timestamp"), fallback=fallback_ts)
            return AchCoreEventRecord(
                event="product_id",
                generation=generation,
                source_fn=source_fn or ("UPC_Init" if generation == "R2" else "UPLAY_Start"),
                module=module_name,
                product_id=product_id,
                steam_appid=steam_appid,
                timestamp=ts,
            )

        if event_type != "achievement_unlock":
            return None

        raw_id = _parse_optional_nonneg_int(payload.get("raw_id"))
        mapped_id = _parse_signed_int(payload.get("mapped_id"))
        api_key = str(payload.get("api_key") or "").strip()
        if raw_id is None and mapped_id is None and not api_key:
            self._log("[ach_core] Skipped achievement_unlock record without raw_id, mapped_id, or api_key.")
            return None

        status = str(payload.get("status") or "").strip()
        raw_earned = payload.get("earned_time")
        if raw_earned is None:
            raw_earned = payload.get("timestamp")
        earned_ts = normalize_unix_timestamp(raw_earned, fallback=fallback_ts)

        return AchCoreEventRecord(
            event="achievement_unlock",
            generation=generation,
            source_fn=source_fn or ("UPC_AchievementUnlock" if generation == "R2" else "UPLAY_ACH_EarnAchievement"),
            module=module_name,
            product_id=product_id,
            steam_appid=steam_appid,
            raw_id=raw_id,
            mapped_id=mapped_id,
            api_key=api_key,
            status=status,
            timestamp=earned_ts,
        )


class AchCoreEventsAdapter(BaseAdapter):
    """Live & one-shot watcher adapter for `ach_core_events.jsonl`."""

    adapter_id = "ach_core_events"
    display_name = "ach_core Universal Hook (JSONL)"
    supported_gen = "R1/R2"

    def __init__(
        self,
        events_path: Optional[Path] = None,
        mappings_dir: Optional[Path] = None,
        on_log: Optional[LogCallback] = None,
        *,
        on_product_id: Optional[Callable[[str, AchCoreEventRecord], None]] = None,
        event_guard: Optional[UnlockEventGuard] = None,
        stability_check: bool = False,
        stability_interval_ms: int = 25,
        stability_max_wait_ms: int = 250,
    ) -> None:
        super().__init__(mappings_dir=mappings_dir, on_log=on_log)
        self.explicit_events_path = Path(events_path) if events_path is not None else None
        self.on_product_id = on_product_id
        self.stability_check = bool(stability_check)
        self.stability_interval_ms = int(stability_interval_ms)
        self.stability_max_wait_ms = int(stability_max_wait_ms)
        self._tailer = AchCoreJsonlTailer(on_log=on_log)
        # Disable copied-in save flood suppression on live JSONL event journals while keeping
        # 15s duplicate-burst suppression and 1s vanished-file reset debounce active.
        self._event_guard = event_guard or UnlockEventGuard(
            copied_in_threshold=1_000_000,
            reset_confirm_ms=RESET_CONFIRM_MS,
            duplicate_window_ms=DUPLICATE_UNLOCK_MS,
        )
        self._known_files: Set[Path] = set()
        # (game folder, steam_appid) -> (deep install folders, time of that search)
        self._deep_dirs: Dict[Tuple[Path, str], Tuple[List[Path], float]] = {}
        self._discovered_product_ids: List[str] = []
        self._latest_product_id: Optional[str] = None
        self._unlocked_by_scope: Dict[str, Set[str]] = {}
        # Unlocks whose GSE write failed (locked/corrupt file); retried on the next poll so a
        # transient write error never drops an unlock the JSONL cursor already moved past.
        self._pending_writes: Dict[Tuple[str, str], Dict[str, Any]] = {}

    @property
    def discovered_product_ids(self) -> Tuple[str, ...]:
        return tuple(self._discovered_product_ids)

    @property
    def latest_product_id(self) -> Optional[str]:
        return self._latest_product_id

    def reset(self) -> None:
        self._tailer.reset()
        self._known_files.clear()
        self._deep_dirs.clear()
        self._discovered_product_ids.clear()
        self._latest_product_id = None
        self._unlocked_by_scope.clear()
        self._pending_writes.clear()
        self._event_guard = UnlockEventGuard(
            copied_in_threshold=1_000_000,
            reset_confirm_ms=RESET_CONFIRM_MS,
            duplicate_window_ms=DUPLICATE_UNLOCK_MS,
        )

    def _record_product_id(self, pid: str, rec: AchCoreEventRecord) -> None:
        clean = pid.strip()
        if not clean:
            return
        self._latest_product_id = clean
        if clean not in self._discovered_product_ids:
            self._discovered_product_ids.append(clean)
            self.log(
                f"[ach_core] Discovered runtime ProductId={clean} "
                f"(gen={rec.generation}, fn={rec.source_fn}, module={rec.module or 'unknown'})."
            )
            if self.on_product_id is not None:
                try:
                    self.on_product_id(clean, rec)
                except Exception:
                    pass

    def _deep_install_dirs(self, root: Path, steam_appid: str) -> List[Path]:
        """Folders 2+ levels below `root` whose `ach_core.ini` belongs to this game.

        The SteamAppId check keeps a folder holding several games (Far Cry 3 Duology) from
        crediting one game's unlocks to another. The INI exists before the game starts, so a
        hit is cached; a miss is searched again only after a pause, to keep polling cheap.
        """
        if not steam_appid:
            return []
        key = (root, steam_appid)
        cached = self._deep_dirs.get(key)
        now = time.monotonic()
        if cached is not None and (cached[0] or now - cached[1] < _DEEP_SEARCH_RETRY_SEC):
            return cached[0]

        found: List[Path] = []
        for current, dirs, files in os.walk(root):
            folder = Path(current)
            depth = len(folder.relative_to(root).parts)
            dirs.sort()
            if depth >= _DEEP_SEARCH_MAX_DEPTH:
                dirs[:] = []
            if depth < 2:
                continue
            ini_name = next((f for f in files if f.lower() == ACH_CORE_INI_FILENAME), None)
            if ini_name and _read_ini_steam_appid(folder / ini_name) == steam_appid:
                found.append(folder)
        self._deep_dirs[key] = (found, now)
        return found

    def _discover_events_files(
        self, game_dir: Optional[Path], steam_appid: str = ""
    ) -> List[Path]:
        """Locate `ach_core_events.jsonl` candidates while strictly excluding `ach_core_actions.jsonl`."""
        if self.explicit_events_path is not None:
            if _is_actions_channel_path(self.explicit_events_path):
                # Delegate to tailer once so the isolation warning is logged consistently
                self._tailer.read_new_records(self.explicit_events_path)
                return []
            return [self.explicit_events_path] if self.explicit_events_path.is_file() else []

        if game_dir is None:
            return []
        root = Path(game_dir)
        if not root.is_dir():
            return []

        candidates: List[Path] = [
            root / ACH_CORE_EVENTS_FILENAME,
            root / "scripts" / ACH_CORE_EVENTS_FILENAME,
            root / "plugins" / ACH_CORE_EVENTS_FILENAME,
        ]
        # Check common 1-level binary subdirectories (e.g. bin/, bin_plus/, x64/)
        try:
            for child in sorted(root.iterdir()):
                if child.is_dir() and child.name.lower() not in ("scripts", "plugins", "lumaplayfiles"):
                    cand = child / ACH_CORE_EVENTS_FILENAME
                    if cand.is_file():
                        candidates.append(cand)
                    for asi_sub in ("scripts", "plugins"):
                        asi_cand = child / asi_sub / ACH_CORE_EVENTS_FILENAME
                        if asi_cand.is_file():
                            candidates.append(asi_cand)
        except OSError:
            pass
        for folder in self._deep_install_dirs(root, steam_appid):
            # The DLL writes the journal beside itself: an .asi carrier sits in scripts/ or plugins/.
            candidates.extend(sub / ACH_CORE_EVENTS_FILENAME for sub in (folder, folder / "scripts", folder / "plugins"))

        found: List[Path] = []
        seen_resolved: Set[Path] = set()
        for cand in candidates:
            if not cand.is_file() or _is_actions_channel_path(cand):
                continue
            try:
                res = cand.resolve()
            except OSError:
                res = cand
            if res not in seen_resolved:
                seen_resolved.add(res)
                found.append(cand)
        return found

    def _record_live_unlock(self, writer: GSESavesWriter, kwargs: Dict[str, Any]) -> Optional[WriteResult]:
        """Record a live unlock, re-stamping it if the Hub noticed it a few seconds late.

        `kwargs` keeps the original event time, so a retried write is judged by its real age.
        """
        event_ts = int(kwargs["earned_time"])
        now_ts = int(time.time())
        effective_ts = live_earned_time(event_ts, now_ts)
        res = self._safe_record_unlock(writer, **{**kwargs, "earned_time": effective_ts})
        if res is not None and res.status in ("written", "dry_run") and now_ts > event_ts:
            note = "; earned_time set to write time" if effective_ts != event_ts else ""
            self.log(f"[ach_core] {res.api_key} reached the Hub {now_ts - event_ts}s after the game event{note}.")
        return res

    def _load_local_ini_map(self, events_file: Path, game_dir: Optional[Path]) -> Dict[int, str]:
        search_dirs: List[Path] = [events_file.parent]
        if events_file.parent.name.lower() in ("scripts", "plugins"):
            search_dirs.append(events_file.parent.parent)
        if game_dir is not None:
            gdir = Path(game_dir)
            if gdir not in search_dirs:
                search_dirs.append(gdir)
        for folder in search_dirs:
            ini_cand = folder / ACH_CORE_INI_FILENAME
            if ini_cand.is_file():
                try:
                    return load_ini_mapping(ini_cand)
                except Exception:
                    return {}
        return {}

    def _ingest_files(
        self,
        files: Sequence[Path],
        game: Dict[str, Any],
        writer: GSESavesWriter,
        *,
        game_dir: Optional[Path],
        incremental: bool,
    ) -> List[WriteResult]:
        results: List[WriteResult] = []
        configured_appid = str(game.get("steam_appid", "") or "").strip()
        custom_map = load_custom_mappings_for_game(game, self.mappings_dir)

        active_set = set(files)
        if incremental:
            for prev_file in list(self._known_files):
                if prev_file not in active_set and not prev_file.is_file():
                    scope = f"ach_core:{prev_file}"
                    if self._event_guard.report_missing(scope):
                        self._tailer.reset(prev_file)
                        self._unlocked_by_scope.pop(scope, None)
                        self._known_files.discard(prev_file)

        tailer = self._tailer if incremental else AchCoreJsonlTailer(on_log=self.on_log)

        for pending_key, kwargs in list(self._pending_writes.items()):
            res = self._record_live_unlock(writer, kwargs)
            if res is None:
                break  # the file cannot be written now: one attempt per poll is enough
            self._pending_writes.pop(pending_key, None)
            results.append(res)
            self.log(f"[ach_core] Retried pending unlock -> {res.api_key} ({res.status})")

        relock_times: Dict[str, Dict[str, int]] = {}
        if files and configured_appid:
            try:
                relock_times[configured_appid] = writer.relock_times(configured_appid)
            except OSError as exc:
                # Without it, relocked achievements would come back. The journal is read again next time.
                self.log(f"[ach_core] Skipped the event journal for now: {exc}")
                return results
        for ev_file in files:
            self._known_files.add(ev_file)
            if incremental and self.stability_check:
                if not wait_for_file_stable(
                    ev_file,
                    interval_ms=self.stability_interval_ms,
                    max_wait_ms=self.stability_max_wait_ms,
                ):
                    continue

            ini_map = self._load_local_ini_map(ev_file, game_dir)
            records, was_rotated = tailer.read_new_records_with_state(ev_file)
            while not incremental:  # one read is limited in size, so a sync reads until the end
                offset = tailer.offset_for(ev_file)
                records.extend(tailer.read_new_records(ev_file))
                if tailer.offset_for(ev_file) == offset:
                    break
            scope_key = f"ach_core:{ev_file}"
            if incremental and was_rotated:
                self._unlocked_by_scope.pop(scope_key, None)
                self._event_guard.seed_baseline(scope_key, ())
            if not records:
                continue

            scope_unlocked = self._unlocked_by_scope.setdefault(scope_key, set())
            synced: Set[str] = set()
            foreign_appids: Set[str] = set()

            for rec in records:
                if configured_appid and rec.steam_appid and rec.steam_appid != configured_appid:
                    if rec.steam_appid not in foreign_appids:
                        foreign_appids.add(rec.steam_appid)
                        self.log(
                            f"[ach_core] Skipped events of another game (SteamAppId {rec.steam_appid}) in '{ev_file}'."
                        )
                    continue
                if rec.product_id:
                    self._record_product_id(rec.product_id, rec)
                if rec.event != "achievement_unlock":
                    continue

                eff_appid = configured_appid or rec.steam_appid
                if not eff_appid:
                    self.log(
                        f"[ach_core] Skipped unlock (raw_id={rec.raw_id}) because SteamAppId is not configured."
                    )
                    continue

                api_key, disp_name, desc = resolve_ach_core_unlock(
                    rec.raw_id,
                    game,
                    mapped_id=rec.mapped_id,
                    record_api_key=rec.api_key,
                    custom_map=custom_map,
                    ini_map=ini_map,
                )
                saved_key = rec.api_key if rec.status in ("written", "already_earned") else ""
                if saved_key and saved_key != api_key and not saved_key.startswith("Achievement_"):
                    # The DLL already saved this unlock under its own key: another one would be a second unlock.
                    api_key, disp_name, desc = saved_key, None, None
                if not api_key:
                    continue

                relocked = relock_times.get(eff_appid, {})
                if rec.timestamp <= max(relocked.get(api_key, 0), relocked.get("*", 0)):
                    continue  # the user relocked it after this event

                if not incremental:
                    if api_key in synced:
                        continue
                    synced.add(api_key)

                if incremental:
                    candidate_set = set(scope_unlocked)
                    candidate_set.add(api_key)
                    eval_res = self._event_guard.evaluate(scope_key, sorted(candidate_set))
                    scope_unlocked.add(api_key)
                    if api_key not in eval_res.newly_unlocked:
                        continue

                write_kwargs: Dict[str, Any] = {
                    "steam_appid": eff_appid,
                    "api_key": api_key,
                    "earned_time": rec.timestamp,
                    "display_name": disp_name,
                    "description": desc,
                }
                if incremental:
                    if self._pending_writes:  # an earlier unlock could not be saved: wait for the next poll
                        self._pending_writes[(eff_appid, api_key)] = write_kwargs
                        continue
                    res = self._record_live_unlock(writer, write_kwargs)
                else:
                    res = self._safe_record_unlock(writer, **write_kwargs)
                if res is None:
                    if incremental:
                        self._pending_writes[(eff_appid, api_key)] = write_kwargs
                    continue
                results.append(res)
                if res.status in ("written", "dry_run"):
                    id_tag = rec.mapped_id if rec.mapped_id is not None else rec.raw_id
                    self.log(
                        f"[ach_core] {rec.generation} {rec.source_fn} (ID={id_tag}) -> {res.api_key} ({res.status})"
                    )
                elif incremental and rec.status == "written":
                    self.log(f"[ach_core] {res.api_key} was already saved by the game DLL.")

        return results

    def sync_existing(
        self,
        game: Dict[str, Any],
        writer: GSESavesWriter,
        game_dir: Optional[Path] = None,
    ) -> List[WriteResult]:
        files = self._discover_events_files(game_dir, str(game.get("steam_appid", "") or "").strip())
        return self._ingest_files(files, game, writer, game_dir=game_dir, incremental=False)

    def poll_once(
        self,
        game: Dict[str, Any],
        writer: GSESavesWriter,
        game_dir: Optional[Path] = None,
    ) -> List[WriteResult]:
        files = self._discover_events_files(game_dir, str(game.get("steam_appid", "") or "").strip())
        return self._ingest_files(files, game, writer, game_dir=game_dir, incremental=True)
