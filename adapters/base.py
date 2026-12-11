"""Abstract base interface for achievement watcher adapters."""

from __future__ import annotations

import threading
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from core.gse_writer import GSESavesWriter, WriteResult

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
