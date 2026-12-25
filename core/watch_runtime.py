"""File-watch runtime primitives: stability polling, atomic baseline cache, flood/reset/dup guards, coalescing.

Constants mirror the battle-tested values verified in Achievement Watcher Next's watchdog:
- wait_for_file_stable: 120ms poll interval, 1200ms max wait, 2 consecutive matching (size, mtime_ns) samples.
- COPIED_IN_UNLOCKS = 10: a newly appearing save with >10 unlocks is treated as copied-in and baselined silently.
- RESET_CONFIRM_MS = 1000: a vanished save file must stay absent for >=1000ms before resetting its baseline.
- DUPLICATE_UNLOCK_MS = 15000: duplicate unlock bursts within 15s are suppressed.
"""

from __future__ import annotations

import json
import logging
import os
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from core.app_logger import log_warning
from core.atomic_io import replace_with_retry

_logger = logging.getLogger(__name__)

DEFAULT_STABLE_INTERVAL_MS = 120
DEFAULT_STABLE_MAX_WAIT_MS = 1200
COPIED_IN_UNLOCKS = 10
RESET_CONFIRM_MS = 1000
DUPLICATE_UNLOCK_MS = 15000


def wait_for_file_stable(
    path: Path,
    interval_ms: int = DEFAULT_STABLE_INTERVAL_MS,
    max_wait_ms: int = DEFAULT_STABLE_MAX_WAIT_MS,
    *,
    sleep_fn: Callable[[float], None] = time.sleep,
    clock_fn: Callable[[], float] = time.monotonic,
) -> bool:
    """Wait until `path` exists as a regular file and yields 2 consecutive identical (size, mtime_ns) samples.

    Returns True as soon as two consecutive polls agree, or False if `max_wait_ms` expires
    (or the file remains missing / unreadable).
    """
    target = Path(path)
    step_s = max(1, int(interval_ms)) / 1000.0
    deadline = clock_fn() + (max(0, int(max_wait_ms)) / 1000.0)
    previous: Optional[Tuple[int, int]] = None

    while True:
        sample: Optional[Tuple[int, int]] = None
        try:
            st = target.stat()
            if target.is_file():
                sample = (st.st_size, st.st_mtime_ns)
        except OSError:
            sample = None

        if sample is not None and previous is not None and sample == previous:
            return True

        previous = sample
        now = clock_fn()
        if now >= deadline:
            return False

        sleep_for = min(step_s, max(0.0, deadline - now))
        if sleep_for > 0:
            sleep_fn(sleep_for)


class BaselineCache:
    """Atomic, corruption-tolerant JSON cache of per-scope baseline unlocked achievement IDs.

    Preserves exact string IDs (including leading-zero identifiers such as '001').
    Never raises on missing or corrupt cache files during reads.
    """

    def __init__(self, cache_path: Path) -> None:
        self.cache_path = Path(cache_path)
        self._lock = threading.RLock()
        self._scopes: Dict[str, Set[str]] = self._load_safe()

    def _load_safe(self) -> Dict[str, Set[str]]:
        if not self.cache_path.is_file():
            return {}
        try:
            raw = self.cache_path.read_text(encoding="utf-8")
            parsed = json.loads(raw)
        except (OSError, ValueError):
            return {}

        if not isinstance(parsed, dict):
            return {}

        raw_scopes = parsed.get("scopes")
        if not isinstance(raw_scopes, dict):
            return {}

        clean: Dict[str, Set[str]] = {}
        for scope_key, ids in raw_scopes.items():
            if not isinstance(scope_key, str) or not scope_key:
                continue
            if not isinstance(ids, list):
                continue
            clean[scope_key] = {str(item) for item in ids if isinstance(item, (str, int)) and not isinstance(item, bool)}
        return clean

    def _persist_scopes_locked(self, scopes: Dict[str, Set[str]]) -> None:
        payload = {
            "version": 1,
            "scopes": {k: sorted(v) for k, v in sorted(scopes.items())},
        }
        serialized = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
        self.cache_path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(
            prefix=".baseline_",
            suffix=".tmp",
            dir=str(self.cache_path.parent),
        )
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(serialized)
                fh.flush()
                os.fsync(fh.fileno())
            replace_with_retry(tmp_path, self.cache_path)
        except Exception:
            if tmp_path.exists():
                try:
                    tmp_path.unlink()
                except OSError:
                    pass
            raise

    def get_baseline(self, scope_key: str) -> Optional[Set[str]]:
        """Return a copy of the stored baseline set for `scope_key`, or None if unseeded."""
        with self._lock:
            existing = self._scopes.get(str(scope_key))
            return set(existing) if existing is not None else None

    def set_baseline(self, scope_key: str, unlocked_ids: Iterable[str]) -> None:
        """Atomically persist the baseline set for `scope_key` before advancing memory state."""
        key = str(scope_key)
        clean_set = {str(item) for item in unlocked_ids if item is not None and not isinstance(item, bool)}
        with self._lock:
            next_scopes = {k: set(v) for k, v in self._scopes.items()}
            next_scopes[key] = clean_set
            self._persist_scopes_locked(next_scopes)
            self._scopes = next_scopes

    def clear_baseline(self, scope_key: str) -> None:
        """Remove `scope_key` from the baseline cache and persist atomically before mutating memory."""
        key = str(scope_key)
        with self._lock:
            if key in self._scopes:
                next_scopes = {k: set(v) for k, v in self._scopes.items()}
                del next_scopes[key]
                self._persist_scopes_locked(next_scopes)
                self._scopes = next_scopes

    def all_scopes(self) -> List[str]:
        with self._lock:
            return sorted(self._scopes.keys())


@dataclass(frozen=True)
class UnlockEvaluation:
    """Outcome of evaluating a scope's current unlocked IDs against UnlockEventGuard."""

    scope_key: str
    newly_unlocked: Tuple[str, ...]
    suppressed_duplicates: Tuple[str, ...] = ()
    seeded_silently: bool = False
    baseline_size: int = 0


class UnlockEventGuard:
    """Guards live unlock emission against copied-in save floods, duplicate bursts, and atomic-swap resets."""

    def __init__(
        self,
        baseline_cache: Optional[BaselineCache] = None,
        *,
        copied_in_threshold: int = COPIED_IN_UNLOCKS,
        reset_confirm_ms: int = RESET_CONFIRM_MS,
        duplicate_window_ms: int = DUPLICATE_UNLOCK_MS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.baseline_cache = baseline_cache
        self.copied_in_threshold = max(0, int(copied_in_threshold))
        self.reset_confirm_ms = max(0, int(reset_confirm_ms))
        self.duplicate_window_ms = max(0, int(duplicate_window_ms))
        self._clock = clock

        self._lock = threading.RLock()
        self._memory_baselines: Dict[str, Set[str]] = {}
        self._cleared_scopes: Set[str] = set()
        self._missing_since: Dict[str, float] = {}
        self._recent_emits: Dict[Tuple[str, str], float] = {}

    def _get_baseline_locked(self, scope_key: str) -> Optional[Set[str]]:
        if scope_key in self._memory_baselines:
            return set(self._memory_baselines[scope_key])
        if scope_key in self._cleared_scopes:
            return None
        if self.baseline_cache is not None:
            loaded = self.baseline_cache.get_baseline(scope_key)
            if loaded is not None:
                self._memory_baselines[scope_key] = set(loaded)
                return set(loaded)
        return None

    def _save_baseline_locked(self, scope_key: str, ids: Set[str]) -> bool:
        self._memory_baselines[scope_key] = set(ids)
        self._cleared_scopes.discard(scope_key)
        if self.baseline_cache is not None:
            try:
                self.baseline_cache.set_baseline(scope_key, ids)
            except OSError as exc:
                msg = f"BaselineCache persistence failed for '{scope_key}' ({self.baseline_cache.cache_path}): {exc}"
                _logger.warning(msg)
                log_warning(msg)
                return False
        return True

    def _clear_baseline_locked(self, scope_key: str) -> bool:
        self._memory_baselines.pop(scope_key, None)
        self._cleared_scopes.add(scope_key)
        if self.baseline_cache is not None:
            try:
                self.baseline_cache.clear_baseline(scope_key)
            except OSError as exc:
                msg = f"BaselineCache clear failed for '{scope_key}' ({self.baseline_cache.cache_path}): {exc}"
                _logger.warning(msg)
                log_warning(msg)
                return False
        return True

    def _prune_duplicates_locked(self, now: float) -> None:
        window_s = self.duplicate_window_ms / 1000.0
        expired = [k for k, ts in self._recent_emits.items() if (now - ts) >= window_s]
        for k in expired:
            del self._recent_emits[k]

    def _filter_duplicates_locked(
        self, scope_key: str, candidates: Sequence[str]
    ) -> Tuple[List[str], List[str]]:
        now = self._clock()
        self._prune_duplicates_locked(now)
        window_s = self.duplicate_window_ms / 1000.0

        emitted: List[str] = []
        suppressed: List[str] = []
        for aid in candidates:
            dup_key = (scope_key, aid)
            last_at = self._recent_emits.get(dup_key)
            if last_at is not None and (now - last_at) < window_s:
                suppressed.append(aid)
            else:
                self._recent_emits[dup_key] = now
                emitted.append(aid)
        return emitted, suppressed

    def seed_baseline(self, scope_key: str, current_ids: Iterable[str]) -> None:
        """Silently seed baseline for `scope_key` (e.g., during initial startup scan)."""
        key = str(scope_key)
        clean = {str(x) for x in current_ids if x is not None and not isinstance(x, bool)}
        with self._lock:
            self._missing_since.pop(key, None)
            self._save_baseline_locked(key, clean)

    def evaluate(self, scope_key: str, current_ids: Iterable[str]) -> UnlockEvaluation:
        """Evaluate the current unlocked IDs for `scope_key` and return newly eligible unlocks."""
        key = str(scope_key)
        ordered: List[str] = []
        seen_local: Set[str] = set()
        for item in current_ids:
            if item is None or isinstance(item, bool):
                continue
            sid = str(item)
            if sid and sid not in seen_local:
                seen_local.add(sid)
                ordered.append(sid)

        with self._lock:
            # File/source is present -> cancel any pending transient-missing debounce timer.
            self._missing_since.pop(key, None)

            baseline = self._get_baseline_locked(key)
            if baseline is None:
                # First sight of this save/scope.
                if len(ordered) > self.copied_in_threshold:
                    self._save_baseline_locked(key, seen_local)
                    return UnlockEvaluation(
                        scope_key=key,
                        newly_unlocked=(),
                        suppressed_duplicates=(),
                        seeded_silently=True,
                        baseline_size=len(seen_local),
                    )
                self._save_baseline_locked(key, seen_local)
                emitted, suppressed = self._filter_duplicates_locked(key, ordered)
                return UnlockEvaluation(
                    scope_key=key,
                    newly_unlocked=tuple(emitted),
                    suppressed_duplicates=tuple(suppressed),
                    seeded_silently=False,
                    baseline_size=len(seen_local),
                )

            diff = [aid for aid in ordered if aid not in baseline]
            if diff:
                updated = baseline | seen_local
                self._save_baseline_locked(key, updated)
                emitted, suppressed = self._filter_duplicates_locked(key, diff)
                return UnlockEvaluation(
                    scope_key=key,
                    newly_unlocked=tuple(emitted),
                    suppressed_duplicates=tuple(suppressed),
                    seeded_silently=False,
                    baseline_size=len(updated),
                )

            return UnlockEvaluation(
                scope_key=key,
                newly_unlocked=(),
                suppressed_duplicates=(),
                seeded_silently=False,
                baseline_size=len(baseline),
            )

    def report_missing(self, scope_key: str) -> bool:
        """Record that `scope_key`'s backing file is currently absent.

        Returns True ONLY once the file has remained missing for at least `reset_confirm_ms`,
        at which point the scope's baseline is cleared. Transient disappearances shorter than
        `reset_confirm_ms` (such as delete-then-rename atomic swaps) return False and preserve
        the existing baseline.
        """
        key = str(scope_key)
        now = self._clock()
        with self._lock:
            first_missing = self._missing_since.get(key)
            if first_missing is None:
                self._missing_since[key] = now
                if self.reset_confirm_ms == 0:
                    self._missing_since.pop(key, None)
                    self._clear_baseline_locked(key)
                    return True
                return False

            elapsed_ms = (now - first_missing) * 1000.0
            if elapsed_ms >= self.reset_confirm_ms:
                self._missing_since.pop(key, None)
                self._clear_baseline_locked(key)
                return True
            return False


class ChangeCoalescer:
    """Thread-safe per-key coalescing executor preventing overlapping watches on the same file.

    - Guarantees at most ONE worker runs for a given `key` at any instant.
    - Coalesces rapid bursts of overlapping triggers on the same `key` into a single
      trailing re-run so no final state is lost and no duplicate races occur.
    - Allows independent keys to execute concurrently.
    """

    def __init__(self, error_handler: Optional[Callable[[str, Exception], None]] = None) -> None:
        self._error_handler = error_handler
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self._running: Set[str] = set()
        self._pending: Dict[str, Callable[[], None]] = {}
        self._active_workers = 0

    def submit(self, key: str, callback: Callable[[], None]) -> bool:
        """Schedule `callback` for `key`.

        Returns True if a new worker thread was started immediately, or False if `key`
        was already active and `callback` was coalesced as the trailing re-run.
        """
        scope = str(key)
        with self._lock:
            if scope in self._running:
                self._pending[scope] = callback
                return False
            self._running.add(scope)
            self._active_workers += 1

        worker = threading.Thread(
            target=self._run_loop,
            args=(scope, callback),
            daemon=True,
            name=f"coalescer-{scope[:24]}",
        )
        worker.start()
        return True

    def _run_loop(self, scope: str, initial_callback: Callable[[], None]) -> None:
        fn: Optional[Callable[[], None]] = initial_callback
        released = False
        try:
            while fn is not None:
                try:
                    fn()
                except Exception as exc:
                    if self._error_handler is not None:
                        try:
                            self._error_handler(scope, exc)
                        except Exception:
                            pass
                with self._lock:
                    fn = self._pending.pop(scope, None)
                    if fn is None:
                        self._running.discard(scope)
                        released = True
        finally:
            with self._cond:
                if not released:
                    self._running.discard(scope)
                self._active_workers = max(0, self._active_workers - 1)
                if self._active_workers == 0:
                    self._cond.notify_all()

    def wait_idle(self, timeout: Optional[float] = None) -> bool:
        """Block until all running and coalesced callbacks have completed."""
        with self._cond:
            if self._active_workers == 0:
                return True
            if timeout is None:
                while self._active_workers > 0:
                    self._cond.wait()
                return True
            deadline = time.monotonic() + max(0.0, float(timeout))
            while self._active_workers > 0:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                self._cond.wait(timeout=remaining)
            return True

    def is_active(self, key: str) -> bool:
        with self._lock:
            return str(key) in self._running


class AchCoreEventWatchPipeline:
    """Coalesced runtime pipeline connecting `ach_core_events.jsonl` -> UnlockEventGuard -> GSESavesWriter."""

    def __init__(
        self,
        game: Dict[str, object],
        writer: object,
        *,
        game_dir: Optional[Path] = None,
        events_path: Optional[Path] = None,
        mappings_dir: Optional[Path] = None,
        baseline_cache: Optional[BaselineCache] = None,
        duplicate_window_ms: int = DUPLICATE_UNLOCK_MS,
        reset_confirm_ms: int = RESET_CONFIRM_MS,
        stability_check: bool = False,
        on_log: Optional[Callable[[str], None]] = None,
        on_product_id: Optional[Callable[[str, object], None]] = None,
    ) -> None:
        from adapters.ach_core_events import AchCoreEventsAdapter

        self.game = game
        self.writer = writer
        self.game_dir = Path(game_dir) if game_dir is not None else None
        self.guard = UnlockEventGuard(
            baseline_cache=baseline_cache,
            copied_in_threshold=1_000_000,
            reset_confirm_ms=reset_confirm_ms,
            duplicate_window_ms=duplicate_window_ms,
        )
        self.adapter = AchCoreEventsAdapter(
            events_path=events_path,
            mappings_dir=mappings_dir,
            on_log=on_log,
            on_product_id=on_product_id,
            event_guard=self.guard,
            stability_check=stability_check,
        )
        self.coalescer = ChangeCoalescer()
        self._results_lock = threading.Lock()
        self._recent_results: List[object] = []

    def poll_once(self) -> List[object]:
        """Run a synchronous poll pass through the guarded `AchCoreEventsAdapter`."""
        from core.gse_writer import GSESavesWriter

        assert isinstance(self.writer, GSESavesWriter)
        res = self.adapter.poll_once(self.game, self.writer, game_dir=self.game_dir)  # type: ignore[arg-type]
        if res:
            with self._results_lock:
                self._recent_results.extend(res)
        return list(res)

    def trigger_coalesced(self, scope_key: str = "ach_core_events") -> bool:
        """Submit a coalesced background poll pass so rapid file-change bursts never overlap."""
        return self.coalescer.submit(scope_key, lambda: self.poll_once())

    def drain_results(self) -> List[object]:
        with self._results_lock:
            out = list(self._recent_results)
            self._recent_results.clear()
            return out


# --- v1.3.0: multi-process launcher tracking -------------------------------------------------

# Splash/launcher EXEs that hand off to a differently named game process. Taken from
# PROJECT_HANDOFF_PLAN.md section 3.2; extend via a profile's `extra_exe_names`.
KNOWN_LAUNCHER_CHAINS: Dict[str, Tuple[str, ...]] = {
    "fcsplash.exe": ("fcprimal.exe",),
    "splashscreen.exe": ("watchdogs2.exe",),
    "farcry3.exe": ("farcry3_d3d11.exe",),
    "fc3_blooddragon.exe": ("fc3_blooddragon_d3d11.exe",),
}
DEFAULT_EXIT_GRACE_SECONDS = 10.0


def expand_exe_group(exe_names: Iterable[str]) -> Set[str]:
    """Lower-case EXE names plus the game EXEs their known splash launchers hand off to."""
    group: Set[str] = set()
    for name in exe_names:
        low = str(name or "").strip().lower()
        if not low:
            continue
        group.add(low)
        group.update(KNOWN_LAUNCHER_CHAINS.get(low, ()))
    return group


@dataclass
class _GroupState:
    active: bool = False
    running_exes: Tuple[str, ...] = ()
    missing_since: Optional[float] = None


@dataclass(frozen=True)
class ProcessGroupUpdate:
    """Result of one `ProcessGroupTracker.update` pass."""

    launched: Tuple[str, ...] = ()
    exited: Tuple[str, ...] = ()
    notes: Tuple[str, ...] = ()


class ProcessGroupTracker:
    """Track a game as a *group* of process names instead of a single EXE.

    - A game is active while ANY name of its group runs (launcher -> splash -> game chains).
    - It is only reported exited after the whole group has been gone for
      `exit_grace_seconds`, so a quick restart or a splash -> game hand-off gap does not
      stop and restart the achievement watcher (no duplicate watchers, no missed unlocks).
    - A game removed from `groups` (unregistered) exits immediately.

    Pure logic with an injectable clock, so it is unit-testable without real processes.
    """

    def __init__(
        self,
        exit_grace_seconds: float = DEFAULT_EXIT_GRACE_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.exit_grace_seconds = max(0.0, float(exit_grace_seconds))
        self._clock = clock
        self._states: Dict[str, _GroupState] = {}

    @property
    def active_keys(self) -> Set[str]:
        return {k for k, st in self._states.items() if st.active}

    def running_exes(self, key: str) -> Tuple[str, ...]:
        st = self._states.get(key)
        return st.running_exes if st else ()

    def update(self, groups: Dict[str, Set[str]], running: Set[str]) -> ProcessGroupUpdate:
        now = self._clock()
        running_low = {str(r).strip().lower() for r in running}
        launched: List[str] = []
        exited: List[str] = []
        notes: List[str] = []

        for key in list(self._states.keys()):
            if key not in groups:
                if self._states[key].active:
                    exited.append(key)
                del self._states[key]

        for key, names in groups.items():
            st = self._states.setdefault(key, _GroupState())
            hits = tuple(sorted(n for n in names if n in running_low))
            if hits:
                if not st.active:
                    st.active = True
                    launched.append(key)
                elif st.missing_since is not None:
                    gone = now - st.missing_since
                    notes.append(
                        f"'{key}' came back after {gone:.1f}s ({', '.join(hits)}); "
                        "keeping the existing watcher (quick restart / launcher hand-off)."
                    )
                elif st.running_exes and hits != st.running_exes:
                    notes.append(
                        f"'{key}' process set changed: {', '.join(st.running_exes)} -> {', '.join(hits)}."
                    )
                st.running_exes = hits
                st.missing_since = None
                continue

            if not st.active:
                continue
            if st.missing_since is None:
                st.missing_since = now
            if now - st.missing_since >= self.exit_grace_seconds:
                st.active = False
                st.running_exes = ()
                st.missing_since = None
                exited.append(key)

        return ProcessGroupUpdate(tuple(launched), tuple(exited), tuple(notes))

    def clear(self) -> List[str]:
        """Forget all state; returns the keys that were active."""
        active = sorted(self.active_keys)
        self._states.clear()
        return active


# LumaPlay may exit a while before the game process shows up, so be more patient than the tray.
LAUNCH_SESSION_EXIT_GRACE_SECONDS = 30.0
LAUNCH_SESSION_START_TIMEOUT_SECONDS = 90.0


def monitor_launch_session(
    game_exe: str,
    watch_exes: Iterable[str],
    process_lister: Callable[[], Set[str]],
    stop_event: threading.Event,
    on_log: Callable[[str], None],
    *,
    poll_interval: float = 2.0,
    exit_grace_seconds: float = LAUNCH_SESSION_EXIT_GRACE_SECONDS,
    start_timeout_seconds: float = LAUNCH_SESSION_START_TIMEOUT_SECONDS,
    clock: Callable[[], float] = time.monotonic,
    wait: Optional[Callable[[float], bool]] = None,
) -> str:
    """Follow a Quick Play launch (`LumaPlay_x64.exe` -> `Watch_Dogs.exe`) until it really ends.

    Returns `"exited"` once the whole process group is gone for the grace period,
    `"not_started"` if nothing of the group ever appeared, or `"stopped"`.
    """
    key = "quick_play"
    game_low = str(game_exe).strip().lower()
    groups = {key: expand_exe_group([game_exe, *watch_exes])}
    tracker = ProcessGroupTracker(exit_grace_seconds=exit_grace_seconds, clock=clock)
    wait_fn = wait or stop_event.wait
    started_at = clock()
    game_seen = False
    warned = False

    while not stop_event.is_set():
        try:
            running = process_lister()
        except Exception as exc:
            on_log(f"[Quick Play Watch] Process check failed: {exc}")
            wait_fn(poll_interval)
            continue
        update = tracker.update(groups, running)
        for note in update.notes:
            on_log(f"[Quick Play Watch] {note}")
        if not game_seen and game_low in tracker.running_exes(key):
            game_seen = True
            on_log(f"[Quick Play Watch] Game process '{game_exe}' is running.")
        if update.exited:
            if not game_seen:
                on_log(f"[Quick Play Watch] WARNING: launcher closed but '{game_exe}' never started.")
            return "exited"
        if not game_seen and clock() - started_at >= start_timeout_seconds:
            if key not in tracker.active_keys:
                on_log(f"[Quick Play Watch] WARNING: '{game_exe}' did not start.")
                return "not_started"
            if not warned:
                warned = True
                on_log(f"[Quick Play Watch] WARNING: launcher is running but '{game_exe}' has not started yet.")
        wait_fn(poll_interval)
    return "stopped"
