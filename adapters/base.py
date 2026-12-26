"""Abstract base interface for achievement watcher adapters."""

from __future__ import annotations

import threading
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from core.game_ids import game_steam_appid, game_uplay_ids
from core.gse_writer import CorruptAchievementsError, GSESavesWriter, WriteResult

LogCallback = Callable[[str], None]


class BaseAdapter(ABC):
    """Base interface for Ubisoft achievement watcher adapters.

    Watcher adapters monitor existing achievement telemetry sources (Windows Registry,
    save JSON files, and log files) and forward normalized unlocks to GSE Saves.
    File deployment, DLL management, and INI configuration are handled separately by
    their dedicated core managers.
    """

    adapter_id: str = "base"
    display_name: str = "Base Adapter"
    supported_gen: str = "R1"

    def __init__(
        self,
        mappings_dir: Optional[Path] = None,
        on_log: Optional[LogCallback] = None,
    ) -> None:
        self.mappings_dir = mappings_dir
        self.on_log = on_log

    def log(self, msg: str) -> None:
        if self.on_log:
            self.on_log(msg)

    def _warn_once(self, key: str, msg: str) -> None:
        warned = self.__dict__.setdefault("_warned_once", set())
        if key in warned:
            return
        warned.add(key)
        self.log(msg)

    def _game_ids(self, game: Dict[str, Any]) -> Tuple[str, List[str]]:
        """Return `(steam_appid, uplay_ids)` validated for safe use as path segments.

        Logs a single warning per game when either is missing, instead of raising on
        every poll (a missing steam_appid would otherwise make `record_unlock` raise).
        """
        label = str(game.get("slug") or game.get("name") or "unknown")
        steam_appid = game_steam_appid(game)
        uplay_ids = game_uplay_ids(game)
        if not steam_appid:
            self._warn_once(
                f"appid:{label}",
                f"[{self.display_name}] '{label}' has no valid steam_appid; skipping GSE writes.",
            )
        if not uplay_ids:
            self._warn_once(
                f"uplay:{label}",
                f"[{self.display_name}] '{label}' has no valid uplay_ids; nothing to watch for this adapter.",
            )
        return steam_appid, uplay_ids

    def _safe_record_unlock(self, writer: GSESavesWriter, **kwargs: Any) -> Optional[WriteResult]:
        """Call `writer.record_unlock`, returning None (and logging) instead of aborting the poll.

        Callers must treat None as "not recorded" and keep the unlock eligible for retry.
        """
        try:
            return writer.record_unlock(**kwargs)
        except (CorruptAchievementsError, OSError, ValueError) as exc:
            self.log(
                f"[{self.display_name}] Could not record '{kwargs.get('api_key')}': {exc} "
                "(will retry on next poll)."
            )
            return None

    def _relock_times(self, writer: GSESavesWriter, steam_appid: str) -> Optional[Dict[str, int]]:
        """What the user relocked, or None if that cannot be read now. Then nothing may be recorded in this pass."""
        try:
            return writer.relock_times(steam_appid)
        except OSError as exc:
            self._warn_once("relock_times", f"[{self.display_name}] Waiting for the list of relocked achievements: {exc}")
            return None

    def _is_relocked(self, relocked: Dict[str, int], api_key: str, earned_time: int) -> bool:
        """True if the user relocked `api_key` after it was earned. `earned_time` is 0 if the source only knows that it was before."""
        when = max(relocked.get(api_key, 0), relocked.get("*", 0))
        if when <= 0 or earned_time > when:
            return False
        self._warn_once(f"relocked:{api_key}", f"[{self.display_name}] '{api_key}' stays locked, because you relocked it.")
        return True

    @abstractmethod
    def sync_existing(
        self,
        game: Dict[str, Any],
        writer: GSESavesWriter,
        game_dir: Optional[Path] = None,
    ) -> List[WriteResult]:
        """One-click read-only sync of already-unlocked achievements into GSE Saves."""

    @abstractmethod
    def poll_once(
        self,
        game: Dict[str, Any],
        writer: GSESavesWriter,
        game_dir: Optional[Path] = None,
    ) -> List[WriteResult]:
        """Single incremental poll pass for live watching."""

    def watch_live(
        self,
        game: Dict[str, Any],
        writer: GSESavesWriter,
        stop_event: threading.Event,
        game_dir: Optional[Path] = None,
        poll_interval: float = 1.0,
    ) -> None:
        """Continuously poll in a background thread until stop_event is set."""
        self.log(f"[{self.display_name}] Live read-only watcher started for {game.get('name', 'Unknown')}.")
        while not stop_event.is_set():
            try:
                self.poll_once(game, writer, game_dir=game_dir)
            except Exception as exc:  # pragma: no cover - defensive guard
                self.log(f"[{self.display_name}] Watcher error: {exc}")
            stop_event.wait(max(0.2, poll_interval))
        self.log(f"[{self.display_name}] Watcher stopped.")
