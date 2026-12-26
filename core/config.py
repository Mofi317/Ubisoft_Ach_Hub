"""Persistent JSON configuration manager stored in hub_config.json."""

from __future__ import annotations

import json
import logging
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List

from core.atomic_io import atomic_write_json, quarantine_corrupt_file, read_text_with_retry
from core.runtime_paths import RUNTIME_DIR as DEFAULT_RUNTIME_DIR  # noqa: F401

_LOGGER = logging.getLogger("ubisoft_ach_hub")

DEFAULT_UBISOFT_CACHE_PATH = Path(
    r"C:\Program Files (x86)\Ubisoft\Ubisoft Game Launcher\cache\achievements"
)

VALID_CAPTURE_ENGINES: tuple[str, ...] = ("auto", "ach_core", "legacy_r1_proxy")
VALID_ACH_CORE_CARRIERS: tuple[str, ...] = ("auto", "version.dll", "dinput8.dll", "asi")
DEFAULT_CAPTURE_ENGINE = "auto"
DEFAULT_ACH_CORE_CARRIER = "auto"

_KNOWN_HUB_CONFIG_KEYS: frozenset[str] = frozenset(
    {
        "steam_api_key",
        "ubisoft_cache_path",
        "mirror_goldberg",
        "tray_autowatch_enabled",
        "capture_engine",
        "ach_core_carrier",
        "registered_games",
    }
)


def normalize_capture_engine(value: Any) -> str:
    """Normalize `capture_engine` config field with safe fallback to `'auto'`."""
    if not isinstance(value, str):
        return DEFAULT_CAPTURE_ENGINE
    norm = value.strip().lower()
    if norm in VALID_CAPTURE_ENGINES:
        return norm
    if norm in ("legacy", "r1_proxy", "proxy"):
        return "legacy_r1_proxy"
    return DEFAULT_CAPTURE_ENGINE


def normalize_ach_core_carrier(value: Any) -> str:
    """Normalize `ach_core_carrier` config field with safe fallback to `'auto'`."""
    if not isinstance(value, str):
        return DEFAULT_ACH_CORE_CARRIER
    norm = value.strip().lower()
    if norm in VALID_ACH_CORE_CARRIERS:
        return norm
    if norm == "version":
        return "version.dll"
    if norm == "dinput8":
        return "dinput8.dll"
    if norm in (".asi", "ach_core.asi"):
        return "asi"
    return DEFAULT_ACH_CORE_CARRIER


@dataclass
class RegisteredGameProfile:
    """Registered game entry monitored by Background Auto-Watch."""

    game_key: str
    exe_name: str
    game_dir: str
    adapter_name: str
    game_name: str = ""
    # Other process names of the same game (launcher, splash, alternate EXE), e.g.
    # ["FCSplash.exe"]. The game counts as running while any of them runs.
    extra_exe_names: List[str] = field(default_factory=list)

    def all_exe_names(self) -> List[str]:
        names: List[str] = []
        for raw in [self.exe_name, *self.extra_exe_names]:
            val = str(raw or "").strip()
            if val and val.lower() not in {n.lower() for n in names}:
                names.append(val)
        return names

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "RegisteredGameProfile":
        raw_extra = data.get("extra_exe_names", [])
        if isinstance(raw_extra, str):
            raw_extra = [tok for tok in raw_extra.replace(";", ",").split(",")]
        extra: List[str] = []
        if isinstance(raw_extra, list):
            for item in raw_extra:
                val = str(item or "").strip() if isinstance(item, (str, int)) else ""
                if val and val.lower().endswith(".exe") and "/" not in val and "\\" not in val:
                    extra.append(val)
        return cls(
            game_key=str(data.get("game_key", "")).strip(),
            exe_name=str(data.get("exe_name", "")).strip(),
            game_dir=str(data.get("game_dir", "")).strip(),
            adapter_name=str(data.get("adapter_name", "Mini_Uplay_API_Emu (R1)")).strip(),
            game_name=str(data.get("game_name", "")).strip(),
            extra_exe_names=extra,
        )


@dataclass
class HubConfig:
    """Application settings persisted in hub_config.json."""

    steam_api_key: str = ""
    ubisoft_cache_path: str = ""
    mirror_goldberg: bool = True
    tray_autowatch_enabled: bool = False
    capture_engine: str = DEFAULT_CAPTURE_ENGINE
    ach_core_carrier: str = DEFAULT_ACH_CORE_CARRIER
    registered_games: List[RegisteredGameProfile] = field(default_factory=list)
    extra_fields: Dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    def effective_ubisoft_cache_path(self) -> Path:
        override = self.ubisoft_cache_path.strip()
        return Path(override) if override else DEFAULT_UBISOFT_CACHE_PATH

    def to_dict(self) -> Dict[str, Any]:
        payload: Dict[str, Any] = dict(self.extra_fields)
        payload.update(
            {
                "steam_api_key": self.steam_api_key,
                "ubisoft_cache_path": self.ubisoft_cache_path,
                "mirror_goldberg": bool(self.mirror_goldberg),
                "tray_autowatch_enabled": bool(self.tray_autowatch_enabled),
                "capture_engine": normalize_capture_engine(self.capture_engine),
                "ach_core_carrier": normalize_ach_core_carrier(self.ach_core_carrier),
                "registered_games": [asdict(g) for g in self.registered_games],
            }
        )
        return payload

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "HubConfig":
        raw_games = data.get("registered_games", [])
        profiles: List[RegisteredGameProfile] = []
        if isinstance(raw_games, list):
            for entry in raw_games:
                if isinstance(entry, dict) and entry.get("game_key"):
                    profiles.append(RegisteredGameProfile.from_dict(entry))
        raw_mirror = data.get("mirror_goldberg", True)
        mirror_goldberg = raw_mirror if isinstance(raw_mirror, bool) else True
        extra = {k: v for k, v in data.items() if k not in _KNOWN_HUB_CONFIG_KEYS}
        return cls(
            steam_api_key=str(data.get("steam_api_key", "") or ""),
            ubisoft_cache_path=str(data.get("ubisoft_cache_path", "") or ""),
            mirror_goldberg=mirror_goldberg,
            tray_autowatch_enabled=bool(data.get("tray_autowatch_enabled", False)),
            capture_engine=normalize_capture_engine(data.get("capture_engine")),
            ach_core_carrier=normalize_ach_core_carrier(data.get("ach_core_carrier")),
            registered_games=profiles,
            extra_fields=extra,
        )


class ConfigManager:
    """Atomically loads and saves HubConfig in hub_config.json."""

    def __init__(self, config_path: Path) -> None:
        self.config_path = Path(config_path)
        self._unread = False  # the Hub works with default settings, because the file was in use at the start

    def load(self, *, strict: bool = False) -> HubConfig:
        """Read the settings. `strict` raises when the file stays locked, for callers that save it again."""
        if not self.config_path.is_file():
            return HubConfig()
        try:
            raw = json.loads(read_text_with_retry(self.config_path, encoding="utf-8-sig", timeout=1.0))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            backup = quarantine_corrupt_file(self.config_path, move=True)
            _LOGGER.warning(
                "Corrupt hub_config.json at '%s' (%s); quarantined to '%s' and loaded defaults.",
                self.config_path,
                exc,
                backup,
            )
            return HubConfig()
        except OSError as exc:
            if strict:
                raise
            _LOGGER.warning("Could not read hub_config.json at '%s': %s", self.config_path, exc)
            self._unread = True
            return HubConfig()

        if not isinstance(raw, dict):
            backup = quarantine_corrupt_file(self.config_path, move=True)
            _LOGGER.warning(
                "Invalid hub_config.json root type (%s) at '%s'; quarantined to '%s' and loaded defaults.",
                type(raw).__name__,
                self.config_path,
                backup,
            )
            return HubConfig()
        return HubConfig.from_dict(raw)

    @property
    def unread(self) -> bool:
        return self._unread

    def save(self, config: HubConfig) -> Path:
        """Raises `OSError` if the settings could not be read before: `config` would replace them with defaults."""
        if self._unread:
            raise OSError(
                f"'{self.config_path.name}' was in use when the Hub started, so your settings could not be read. "
                "Nothing was saved, to keep them. Close the Hub and start it again."
            )
        return self._write(config)

    def _write(self, config: HubConfig) -> Path:
        return atomic_write_json(self.config_path, config.to_dict(), prefix=".hubcfg_")

    def register_game(self, profile: RegisteredGameProfile) -> HubConfig:
        """Register or update a game profile for Background Auto-Watch and persist."""
        if not profile.game_key or not profile.exe_name:
            raise ValueError("Registered game profile requires both 'game_key' and 'exe_name'.")
        cfg = self.load(strict=True)
        updated = False
        for idx, existing in enumerate(cfg.registered_games):
            if existing.game_key.lower() == profile.game_key.lower():
                cfg.registered_games[idx] = profile
                updated = True
                break
        if not updated:
            cfg.registered_games.append(profile)
        self._write(cfg)  # what was just read, so nothing is lost
        return cfg

    def unregister_game(self, game_key: str) -> HubConfig:
        """Remove a registered game by game_key and persist."""
        cfg = self.load(strict=True)
        target = game_key.strip().lower()
        cfg.registered_games = [
            g for g in cfg.registered_games if g.game_key.lower() != target
        ]
        self._write(cfg)  # what was just read, so nothing is lost
        return cfg
