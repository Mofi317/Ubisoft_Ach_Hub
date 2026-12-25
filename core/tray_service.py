"""Toggleable Windows System Tray & Background Auto-Watcher Service.

Uses pystray, Pillow, and psutil. Controlled by an explicit Enable/Disable toggle
synced with hub_config.json. When enabled, a lightweight background thread polls
running processes every 3 seconds; whenever a registered Ubisoft game executable
launches (from Desktop, Steam, Ubisoft Connect, or Playnite), it automatically
starts the read-only achievement watcher for that game and stops it upon exit.
"""

from __future__ import annotations

import threading
from typing import Any, Callable, Dict, List, Optional, Set

from core.config import RegisteredGameProfile
from core.watch_runtime import ProcessGroupTracker, expand_exe_group

try:
    import psutil  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover
    psutil = None  # type: ignore[assignment]

try:
    from PIL import Image, ImageDraw  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover
    Image = None  # type: ignore[assignment]
    ImageDraw = None  # type: ignore[assignment]

try:
    import pystray  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover
    pystray = None  # type: ignore[assignment]


LogCallback = Callable[[str], None]
ProfilesProvider = Callable[[], List[RegisteredGameProfile]]
GameEventCallback = Callable[[RegisteredGameProfile], None]
ProcessLister = Callable[[], Set[str]]


def list_running_process_names() -> Set[str]:
    """Return lowercase executable names of currently running OS processes via psutil."""
    if psutil is None:
        return set()
    names: Set[str] = set()
    for proc in psutil.process_iter(["name"]):
        try:
            name = proc.info.get("name")
            if name:
                names.add(str(name).strip().lower())
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    return names


def create_tray_icon_image(size: int = 64) -> Any:
    """Create a clean 64x64 Pillow tray icon image without external asset dependencies."""
    if Image is None or ImageDraw is None:
        return None
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    # Dark blue circular badge with gold achievement star/ring accent
    draw.ellipse((2, 2, size - 3, size - 3), fill=(24, 52, 92, 255), outline=(66, 153, 225, 255), width=3)
    draw.ellipse((14, 14, size - 15, size - 15), outline=(246, 201, 69, 255), width=3)
    # Stylized 'U' / trophy cup center
    draw.rectangle((22, 20, 27, 39), fill=(255, 255, 255, 255))
    draw.rectangle((37, 20, 42, 39), fill=(255, 255, 255, 255))
    draw.rectangle((22, 36, 42, 42), fill=(255, 255, 255, 255))
    draw.rectangle((28, 42, 36, 47), fill=(246, 201, 69, 255))
    return img


class TrayAutoWatchService:
    """Manages the toggleable System Tray icon and 3-second process auto-watcher."""

    def __init__(
        self,
        get_registered_games: ProfilesProvider,
        on_game_launched: GameEventCallback,
        on_game_exited: GameEventCallback,
        on_open_hub: Optional[Callable[[], None]] = None,
        on_sync_all: Optional[Callable[[], None]] = None,
        on_quit: Optional[Callable[[], None]] = None,
        on_log: Optional[LogCallback] = None,
        poll_interval: float = 3.0,
        process_lister: Optional[ProcessLister] = None,
        enable_tray_icon: bool = True,
        exit_grace_seconds: float = 0.0,
        clock: Optional[Callable[[], float]] = None,
    ) -> None:
        self._get_registered_games = get_registered_games
        self._on_game_launched = on_game_launched
        self._on_game_exited = on_game_exited
        self._on_open_hub = on_open_hub
        self._on_sync_all = on_sync_all
        self._on_quit = on_quit
        self._on_log = on_log
        self.poll_interval = max(0.05, float(poll_interval))
        self._process_lister = process_lister or list_running_process_names
        self._enable_tray_icon = enable_tray_icon

        self._lock = threading.Lock()
        self._enabled = False
        self._paused = False
        self._stop_event = threading.Event()
        self._monitor_thread: Optional[threading.Thread] = None
        self._tray_icon: Any = None
        self._active_games: Dict[str, RegisteredGameProfile] = {}
        tracker_kwargs: Dict[str, Any] = {"exit_grace_seconds": exit_grace_seconds}
        if clock is not None:
            tracker_kwargs["clock"] = clock
        self._tracker = ProcessGroupTracker(**tracker_kwargs)

    @property
    def is_enabled(self) -> bool:
        with self._lock:
            return self._enabled

    @property
    def is_paused(self) -> bool:
        with self._lock:
            return self._paused

    @property
    def active_game_keys(self) -> Set[str]:
        with self._lock:
            return set(self._active_games.keys())

    @property
    def tray_supported(self) -> bool:
        return pystray is not None and Image is not None

    @property
    def has_active_tray_icon(self) -> bool:
        """Return True only when a live System Tray icon instance is actively running."""
        return self._tray_icon is not None

    def _log(self, msg: str) -> None:
        if self._on_log:
            self._on_log(msg)

    def set_enabled(self, enabled: bool) -> bool:
        """Enable or disable the System Tray and background process auto-watcher live."""
        with self._lock:
            if enabled == self._enabled:
                return self._enabled
            self._enabled = enabled

        if enabled:
            self._start_monitor()
            if self._enable_tray_icon:
                self._start_tray_icon()
            self._log("[Tray & Auto-Watch] Enabled (polling every 3s for registered games).")
        else:
            self._stop_monitor()
            self._stop_tray_icon()
            self._log("[Tray & Auto-Watch] Disabled.")
        return self.is_enabled

    def set_paused(self, paused: bool) -> bool:
        with self._lock:
            self._paused = paused
        state = "paused" if paused else "resumed"
        self._log(f"[Tray & Auto-Watch] Background Auto-Watch {state}.")
        self._refresh_tray_menu()
        return self.is_paused

    def toggle_pause(self) -> bool:
        return self.set_paused(not self.is_paused)

    def poll_once(self) -> None:
        """Run one process-check pass; launch/stop watchers for registered game executables."""
        if not self.is_enabled or self.is_paused:
            return

        running = self._process_lister()
        registered = self._get_registered_games()
        reg_by_key = {g.game_key: g for g in registered if g.game_key and g.exe_name}
        groups = {key: expand_exe_group(p.all_exe_names()) for key, p in reg_by_key.items()}

        launched: List[RegisteredGameProfile] = []
        exited: List[RegisteredGameProfile] = []

        with self._lock:
            update = self._tracker.update(groups, running)
            for key in update.launched:
                profile = reg_by_key[key]
                self._active_games[key] = profile
                launched.append(profile)
            for key in update.exited:
                profile = self._active_games.pop(key, None) or reg_by_key.get(key)
                if profile is not None:
                    exited.append(profile)

        for note in update.notes:
            self._log(f"[Auto-Watch] {note}")

        for profile in launched:
            self._log(f"[Auto-Watch] Detected launch: {profile.game_name or profile.game_key} ({profile.exe_name})")
            self._on_game_launched(profile)

        for profile in exited:
            self._log(f"[Auto-Watch] Detected exit: {profile.game_name or profile.game_key} ({profile.exe_name})")
            self._on_game_exited(profile)

    def _start_monitor(self) -> None:
        if self._monitor_thread and self._monitor_thread.is_alive():
            return
        # Each thread gets its own event: an old one that is still busy must not be woken up again.
        stop = self._stop_event = threading.Event()

        def _loop() -> None:
            while not stop.is_set():
                try:
                    self.poll_once()
                except Exception as exc:
                    self._log(f"[Auto-Watch] Monitor error: {exc}")
                stop.wait(self.poll_interval)

        self._monitor_thread = threading.Thread(
            target=_loop, name="UbiTrayAutoWatch", daemon=True
        )
        self._monitor_thread.start()

    def _stop_monitor(self) -> None:
        self._stop_event.set()
        if self._monitor_thread and self._monitor_thread.is_alive():
            self._monitor_thread.join(timeout=2.0)
        self._monitor_thread = None

        with self._lock:
            remaining = list(self._active_games.values())
            self._active_games.clear()
            self._tracker.clear()
        for profile in remaining:
            try:
                self._on_game_exited(profile)
            except Exception:
                pass

    def _build_tray_menu(self) -> Any:
        if pystray is None:
            return None

        def _open(_icon: Any, _item: Any) -> None:
            if self._on_open_hub:
                self._on_open_hub()

        def _toggle_pause(_icon: Any, _item: Any) -> None:
            self.toggle_pause()

        def _sync_all(_icon: Any, _item: Any) -> None:
            if self._on_sync_all:
                self._on_sync_all()

        def _quit(_icon: Any, _item: Any) -> None:
            if self._on_quit:
                self._on_quit()

        return pystray.Menu(
            pystray.MenuItem("Open Hub", _open, default=True),
            pystray.MenuItem(
                lambda _item: "Resume Auto-Watch" if self.is_paused else "Pause Auto-Watch",
                _toggle_pause,
            ),
            pystray.MenuItem("Sync All Registered Games", _sync_all),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Quit", _quit),
        )

    def _start_tray_icon(self) -> None:
        if not self.tray_supported or self._tray_icon is not None:
            return
        img = create_tray_icon_image()
        icon = pystray.Icon(
            "UniversalUbisoftAchievementsHub",
            img,
            "Universal Ubisoft Achievements Hub",
            menu=self._build_tray_menu(),
        )
        self._tray_icon = icon
        try:
            icon.run_detached()
        except Exception as exc:
            self._tray_icon = None
            self._log(f"[Tray] Could not start system tray icon: {exc}")

    def _refresh_tray_menu(self) -> None:
        if self._tray_icon is not None:
            try:
                self._tray_icon.update_menu()
            except Exception:
                pass

    def _stop_tray_icon(self) -> None:
        icon = self._tray_icon
        self._tray_icon = None
        if icon is not None:
            try:
                icon.stop()
            except Exception:
                pass

    def shutdown(self) -> None:
        """Cleanly stop monitoring and remove the system tray icon."""
        self.set_enabled(False)
