"""Redacted Diagnostics ZIP exporter for Ubisoft Achievements Hub.

Bundles:
- `diagnostics_summary.json`: app version, platform, frozen/portable mode, and `RuntimePaths` inventory.
- `logs/ubisoft_ach_hub.log`: persistent rotating app log (personal profile paths redacted).
- `operation_log.json`: `FileDeployer` operation history (personal profile paths redacted).
- `hub_config.redacted.json`: strictly redacted copy of `hub_config.json` (strips `steam_api_key`
  and personal paths).
"""

from __future__ import annotations

import json
import platform
import re
import sys
import time
import zipfile
from pathlib import Path
from typing import Any, Dict, Optional

from core.runtime_paths import RuntimePaths
from core.version import __version__

_WIN_USER_PATH_RE = re.compile(r"(?i)([A-Z]:\\{1,2}Users\\{1,2})([^\\/\r\n\"']+)")
_WIN_USER_FWD_RE = re.compile(r"(?i)([A-Z]:/Users/)([^\\/\r\n\"']+)")
_POSIX_USER_PATH_RE = re.compile(r"(/(?:Users|home)/)([^/\r\n\"']+)")
_STEAM_KEY_QUERY_RE = re.compile(r"(?i)([?&]key=)([^&\s\"']+)")


def redact_sensitive_text(text: str) -> str:
    """Mask personal OS user-profile directory names and Steam Web API query keys in text."""
    out = _WIN_USER_PATH_RE.sub(r"\1<REDACTED>", text)
    out = _WIN_USER_FWD_RE.sub(r"\1<REDACTED>", out)
    out = _POSIX_USER_PATH_RE.sub(r"\1<REDACTED>", out)
    out = _STEAM_KEY_QUERY_RE.sub(r"\1<REDACTED>", out)
    return out


def _redact_obj(value: Any) -> Any:
    if isinstance(value, str):
        return redact_sensitive_text(value)
    if isinstance(value, list):
        return [_redact_obj(item) for item in value]
    if isinstance(value, dict):
        return {str(k): _redact_obj(v) for k, v in value.items()}
    return value


def redact_config_dict(raw: Dict[str, Any]) -> Dict[str, Any]:
    """Return a strictly redacted copy of `hub_config.json` safe for sharing in bug reports."""
    cleaned: Dict[str, Any] = {}
    for k, v in raw.items():
        key_low = str(k).strip().lower()
        if "api_key" in key_low or "secret" in key_low or "token" in key_low or "password" in key_low:
            cleaned[k] = "[REDACTED]" if str(v or "").strip() else ""
        elif key_low in ("ubisoft_cache_path", "game_dir", "gse_saves_root"):
            cleaned[k] = redact_sensitive_text(str(v or ""))
        elif key_low == "registered_games" and isinstance(v, list):
            redacted_games = []
            for entry in v:
                if isinstance(entry, dict):
                    gcopy = dict(entry)
                    if "game_dir" in gcopy:
                        gcopy["game_dir"] = redact_sensitive_text(str(gcopy.get("game_dir") or ""))
                    redacted_games.append(_redact_obj(gcopy))
            cleaned[k] = redacted_games
        else:
            cleaned[k] = _redact_obj(v)
    return cleaned


def export_diagnostics_zip(
    output_dir: Path,
    *,
    app_dir: Path,
    data_dir: Path,
    runtime_paths: Optional[RuntimePaths] = None,
    config_path: Optional[Path] = None,
    log_path: Optional[Path] = None,
    operation_log_path: Optional[Path] = None,
    output_file: Optional[Path] = None,
) -> Path:
    """Create a redacted `diagnostics-<timestamp>.zip` archive and return its path."""
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    if output_file is not None:
        zip_path = Path(output_file)
        zip_path.parent.mkdir(parents=True, exist_ok=True)
    else:
        ts = time.strftime("%Y%m%d_%H%M%S", time.localtime())
        zip_path = out_dir / f"diagnostics-{ts}.zip"
        counter = 1
        while zip_path.exists():
            zip_path = out_dir / f"diagnostics-{ts}_{counter}.zip"
            counter += 1

    rp = runtime_paths or RuntimePaths.from_root(app_dir)
    inventory_raw = rp.check_presence()
    runtime_status: Dict[str, Dict[str, Any]] = {}
    for key, info in inventory_raw.items():
        runtime_status[key] = {
            "exists": bool(info.get("exists")),
            "size": int(info.get("size") or 0),
            "arch": info.get("arch"),
            "category": info.get("category"),
            "optional": bool(info.get("optional")),
            "path": redact_sensitive_text(str(info.get("path", ""))),
        }

    summary = {
        "app_version": __version__,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "python_version": platform.python_version(),
        "os": f"{platform.system()} {platform.release()}",
        "frozen": bool(getattr(sys, "frozen", False)),
        "app_dir": redact_sensitive_text(str(Path(app_dir).resolve())),
        "data_dir": redact_sensitive_text(str(Path(data_dir).resolve())),
        "runtime_root": redact_sensitive_text(str(rp.root_dir)),
        "runtime_inventory": runtime_status,
    }

    eff_log = Path(log_path) if log_path is not None else (Path(data_dir) / "logs" / "ubisoft_ach_hub.log")
    eff_cfg = Path(config_path) if config_path is not None else (Path(data_dir) / "hub_config.json")
    eff_ops = (
        Path(operation_log_path)
        if operation_log_path is not None
        else (Path(data_dir) / "deploy_backups" / "operation_log.json")
    )

    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        zf.writestr(
            "diagnostics_summary.json",
            json.dumps(summary, indent=2, ensure_ascii=False) + "\n",
        )

        if eff_log.is_file():
            try:
                log_text = eff_log.read_text(encoding="utf-8-sig", errors="replace")
                zf.writestr("logs/ubisoft_ach_hub.log", redact_sensitive_text(log_text))
            except OSError:
                pass

        if eff_ops.is_file():
            try:
                ops_text = eff_ops.read_text(encoding="utf-8-sig", errors="replace")
                zf.writestr("operation_log.json", redact_sensitive_text(ops_text))
            except OSError:
                pass

        if eff_cfg.is_file():
            try:
                raw_cfg = json.loads(eff_cfg.read_text(encoding="utf-8-sig"))
                if isinstance(raw_cfg, dict):
                    redacted = redact_config_dict(raw_cfg)
                else:
                    redacted = {"note": "hub_config.json did not contain a JSON object"}
            except (OSError, ValueError):
                redacted = {"note": "hub_config.json could not be parsed"}
            zf.writestr(
                "hub_config.redacted.json",
                json.dumps(redacted, indent=2, ensure_ascii=False) + "\n",
            )

    return zip_path
