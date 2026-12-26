"""Read-only Goldberg Uplay R2 fallback watcher adapter.

For June 2026+ builds configured with AchSaveType=1, AchSavePath, and AchKeyPrefix,
achievements are written natively to GSE Saves.

For pre-June 2026 builds (or default AchSaveType=0 setups), this strictly read-only
fallback adapter monitors:
  - %APPDATA%\\Goldberg UplayEmu Saves\\<UplayId>\\achievements.json (across all game uplay_ids)
  - Optional upc_r2.log tailing for:
      UPC_AchievementUnlock => inId (<N>)
"""

from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from core.gse_writer import GSESavesWriter, WriteResult, default_appdata_root, normalize_unix_timestamp
from core.mapper import get_achievement_metadata, load_custom_mappings_for_game, map_achievement_id

from .base import BaseAdapter, LogCallback

_R2_LOG_RE = re.compile(r"UPC_AchievementUnlock\s*=>\s*inId\s*\((\d+)\)")
_MAX_LOG_CHUNK_BYTES = 2 * 1024 * 1024  # 2 MiB incremental cap per poll
_LARGE_LOG_WARN_BYTES = 25 * 1024 * 1024  # 25 MiB advisory threshold (AW Next uplay-reference.md)


def _is_earned(val: Any) -> bool:
    if isinstance(val, bool):
        return val
    if isinstance(val, (int, float)):
        return val != 0
    if isinstance(val, str):
        return val.strip().lower() in ("1", "true", "yes")
    return False


class GoldbergR2Adapter(BaseAdapter):
    """Read-only fallback watcher for Goldberg Uplay R2 JSON saves and upc_r2.log."""

    adapter_id = "goldberg_r2"
    display_name = "Goldberg Uplay R2 (JSON / Log Fallback)"
    supported_gen = "R2"

    def __init__(
        self,
        saves_root: Optional[Path] = None,
        log_path: Optional[Path] = None,
        mappings_dir: Optional[Path] = None,
        on_log: Optional[LogCallback] = None,
    ) -> None:
        super().__init__(mappings_dir=mappings_dir, on_log=on_log)
        self.saves_root = (
            Path(saves_root) if saves_root else (default_appdata_root() / "Goldberg UplayEmu Saves")
        )
        self.explicit_log_path = Path(log_path) if log_path else None
        self._fingerprints: Dict[Path, Tuple[int, int]] = {}
        self._log_offsets: Dict[Path, int] = {}
        self._warned_large_logs: Set[Path] = set()
        self._seen: Set[Tuple[str, str]] = set()
        self._last_log_sizes: Dict[Path, int] = {}
        self._old_log_bytes: Dict[Path, int] = {}  # what was in the log before the watcher started
        self._retry_log_ids: Set[str] = set()

    def reset(self) -> None:
        self._fingerprints.clear()
        self._log_offsets.clear()
        self._warned_large_logs.clear()
        self._seen.clear()
        self._last_log_sizes.clear()
        self._old_log_bytes.clear()
        self._retry_log_ids.clear()

    def _resolve_log_path(self, game_dir: Optional[Path]) -> Optional[Path]:
        if self.explicit_log_path and self.explicit_log_path.is_file():
            return self.explicit_log_path
        if game_dir:
            candidate = Path(game_dir) / "upc_r2.log"
            if candidate.is_file():
                return candidate
        return None

    def _scan_json_saves(
        self,
        game: Dict[str, Any],
        writer: GSESavesWriter,
        custom_map: Dict[int, str],
        use_dedup: bool,
    ) -> List[WriteResult]:
        results: List[WriteResult] = []
        steam_appid, uplay_ids = self._game_ids(game)
        if not steam_appid:
            return results
        now_ts = int(time.time())

        for uid in uplay_ids:
            ach_file = self.saves_root / uid / "achievements.json"
            if not ach_file.is_file():
                continue
            try:
                stat = ach_file.stat()
            except OSError:
                continue

            fp = (stat.st_mtime_ns, stat.st_size)
            if use_dedup and self._fingerprints.get(ach_file) == fp:
                continue
            relocked = self._relock_times(writer, steam_appid)
            if relocked is None:
                continue

            try:
                raw_text = ach_file.read_text(encoding="utf-8-sig", errors="replace").strip()
                if not raw_text:
                    continue
                data = json.loads(raw_text)
            except (OSError, json.JSONDecodeError) as exc:
                self.log(f"[Goldberg_R2] Skipped malformed JSON {ach_file}: {exc}")
                continue

            self._fingerprints[ach_file] = fp
            if not isinstance(data, dict):
                continue

            for raw_key, payload in data.items():
                if not isinstance(payload, dict) or not _is_earned(payload.get("earned", False)):
                    continue
                dedup_key = (uid, str(raw_key))
                if use_dedup and dedup_key in self._seen:
                    continue
                self._seen.add(dedup_key)

                api_key = map_achievement_id(str(raw_key), game, custom_map=custom_map)
                if not api_key:
                    continue
                db_name, db_desc = get_achievement_metadata(str(raw_key), game)
                raw_ts = payload.get("earned_time")
                earned_ts = normalize_unix_timestamp(raw_ts, fallback=now_ts)
                if self._is_relocked(relocked, api_key, normalize_unix_timestamp(raw_ts, fallback=int(stat.st_mtime))):
                    self._seen.discard(dedup_key)  # it may be earned again
                    continue

                res = self._safe_record_unlock(
                    writer,
                    steam_appid=steam_appid,
                    api_key=api_key,
                    earned_time=earned_ts,
                    display_name=payload.get("displayName") or db_name,
                    description=payload.get("description") or db_desc,
                )
                if res is None:
                    # Keep it retryable: forget the dedup key and force a re-read next poll.
                    self._seen.discard(dedup_key)
                    self._fingerprints.pop(ach_file, None)
                    continue
                results.append(res)
                if res.status in ("written", "dry_run"):
                    self.log(f"[Goldberg_R2] JSON {uid}/{raw_key} -> {res.api_key} ({res.status})")
        return results

    def _tail_log(
        self,
        game: Dict[str, Any],
        writer: GSESavesWriter,
        custom_map: Dict[int, str],
        game_dir: Optional[Path],
    ) -> List[WriteResult]:
        results: List[WriteResult] = []
        log_file = self._resolve_log_path(game_dir)
        if not log_file:
            return results

        try:
            size = log_file.stat().st_size
        except OSError:
            return results

        if size >= _LARGE_LOG_WARN_BYTES and log_file not in self._warned_large_logs:
            self._warned_large_logs.add(log_file)
            mb = size / (1024.0 * 1024.0)
            self.log(
                f"[Goldberg_R2] Advisory: {log_file.name} is {mb:.1f} MB (> 25 MB); reading incrementally."
            )

        steam_appid, _uplay_ids = self._game_ids(game)
        if not steam_appid:
            return results

        offset = self._log_offsets.get(log_file, 0)
        old_bytes = self._old_log_bytes.setdefault(log_file, size)
        if size < offset:
            offset = 0  # log truncated/rotated (game restarted)
            old_bytes = self._old_log_bytes[log_file] = 0
        size_is_stable = self._last_log_sizes.get(log_file) == size
        self._last_log_sizes[log_file] = size
        pending_retry = sorted(self._retry_log_ids)
        if size == offset and not pending_retry:
            return results
        relocked = self._relock_times(writer, steam_appid)
        if relocked is None:
            return results

        chunk = b""
        if size > offset:
            try:
                with log_file.open("rb") as fh:
                    fh.seek(offset)
                    chunk = fh.read(_MAX_LOG_CHUNK_BYTES)
            except OSError:
                return results
            # Only consume whole lines: the game may still be writing the last one. A trailing
            # line without a newline is consumed once the file size stops changing.
            if chunk and not chunk.endswith(b"\n"):
                hit_cap = offset + len(chunk) < size
                if hit_cap or not size_is_stable:
                    last_nl = chunk.rfind(b"\n")
                    if last_nl != -1:
                        chunk = chunk[: last_nl + 1]
                    elif not hit_cap:
                        chunk = b""
            self._log_offsets[log_file] = offset + len(chunk)

        now_ts = int(time.time())
        ach_nums: List[Tuple[str, bool]] = [(num, False) for num in pending_retry]  # (id, from before the start)
        self._retry_log_ids.clear()
        for line in chunk.decode("utf-8", errors="replace").splitlines():
            m = _R2_LOG_RE.search(line)
            if m:
                ach_nums.append((m.group(1), offset < old_bytes))

        for ach_num, from_before in ach_nums:
            dedup_key = ("log", ach_num)
            if dedup_key in self._seen:
                continue
            self._seen.add(dedup_key)

            api_key = map_achievement_id(ach_num, game, custom_map=custom_map)
            if not api_key:
                continue
            if from_before and self._is_relocked(relocked, api_key, 0):
                self._seen.discard(dedup_key)  # it may be earned again
                continue
            name, desc = get_achievement_metadata(ach_num, game)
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
                self._retry_log_ids.add(ach_num)
                continue
            results.append(res)
            if res.status in ("written", "dry_run"):
                self.log(f"[Goldberg_R2] upc_r2.log ID {ach_num} -> {res.api_key} ({res.status})")
        return results

    def sync_existing(
        self,
        game: Dict[str, Any],
        writer: GSESavesWriter,
        game_dir: Optional[Path] = None,
    ) -> List[WriteResult]:
        custom_map = load_custom_mappings_for_game(game, self.mappings_dir)
        return self._scan_json_saves(game, writer, custom_map, use_dedup=False)

    def poll_once(
        self,
        game: Dict[str, Any],
        writer: GSESavesWriter,
        game_dir: Optional[Path] = None,
    ) -> List[WriteResult]:
        custom_map = load_custom_mappings_for_game(game, self.mappings_dir)
        out = self._scan_json_saves(game, writer, custom_map, use_dedup=True)
        out.extend(self._tail_log(game, writer, custom_map, game_dir=game_dir))
        return out
