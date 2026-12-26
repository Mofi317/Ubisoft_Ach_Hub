"""Read-only Official Ubisoft Connect `.spool` Protobuf watcher adapter.

Monitors (strictly read-only):
    %LOCALAPPDATA%\\Ubisoft Game Launcher\\spool\\<accountId>\\<productId>.spool

Wire format (verified against Achievement Watcher Next `ubisoftFiles.js`):
    Repeated outer field 1 (wire type 2, length-delimited) containing:
      - field 1 (wire type 0, varint): achievementId (int)
      - field 2 (wire type 0, varint): earned_time (Unix seconds or milliseconds)

Handles Ubisoft Connect's first-unlock spool creation semantics (AW Next #152):
`<productId>.spool` does not exist while a game is at 0%; watching the parent
`<accountId>` directories detects the spool immediately upon the first unlock.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from core.game_ids import game_uplay_ids
from core.gse_writer import GSESavesWriter, WriteResult, normalize_unix_timestamp
from core.mapper import get_achievement_metadata, load_custom_mappings_for_game, map_achievement_id
from core.watch_runtime import UnlockEventGuard, wait_for_file_stable

from .base import BaseAdapter, LogCallback

MAX_SPOOL_BYTES = 4 * 1024 * 1024  # 4 MiB defensive limit


def default_localappdata_root() -> Path:
    localappdata = os.environ.get("LOCALAPPDATA")
    return Path(localappdata) if localappdata else Path.home() / "AppData" / "Local"


def default_ubisoft_spool_root() -> Path:
    return default_localappdata_root() / "Ubisoft Game Launcher" / "spool"


@dataclass(frozen=True)
class SpoolUnlockRecord:
    """One decoded achievement unlock entry from an official Ubisoft `.spool` file."""

    achievement_id: int
    earned_time: int  # Normalized Unix seconds (0 if absent/invalid)


def _read_varint(buf: bytes, pos: int, end: int) -> Tuple[int, int]:
    """Decode an unsigned base-128 protobuf varint starting at `pos`."""
    result = 0
    shift = 0
    while pos < end:
        byte = buf[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return result, pos
        shift += 7
        if shift > 63:
            raise ValueError("Varint exceeds 64 bits")
    raise ValueError("Truncated varint in protobuf stream")


def _skip_wire_field(buf: bytes, pos: int, end: int, wire_type: int) -> int:
    """Skip an unknown protobuf field according to its wire type."""
    if wire_type == 0:  # varint
        _, pos = _read_varint(buf, pos, end)
        return pos
    if wire_type == 1:  # 64-bit fixed
        if pos + 8 > end:
            raise ValueError("Truncated 64-bit protobuf field")
        return pos + 8
    if wire_type == 2:  # length-delimited
        length, pos = _read_varint(buf, pos, end)
        if length < 0 or pos + length > end:
            raise ValueError("Truncated length-delimited protobuf field")
        return pos + length
    if wire_type == 5:  # 32-bit fixed
        if pos + 4 > end:
            raise ValueError("Truncated 32-bit protobuf field")
        return pos + 4
    raise ValueError(f"Unsupported protobuf wire type: {wire_type}")


def _parse_inner_spool_record(buf: bytes, start: int, end: int) -> Optional[SpoolUnlockRecord]:
    pos = start
    ach_id: Optional[int] = None
    raw_time: Optional[int] = None

    while pos < end:
        tag, pos = _read_varint(buf, pos, end)
        field_num = tag >> 3
        wire_type = tag & 0x07
        if field_num == 1 and wire_type == 0:
            ach_id, pos = _read_varint(buf, pos, end)
        elif field_num == 2 and wire_type == 0:
            raw_time, pos = _read_varint(buf, pos, end)
        else:
            pos = _skip_wire_field(buf, pos, end, wire_type)

    if ach_id is None:
        return None
    norm_time = normalize_unix_timestamp(raw_time, fallback=0) if raw_time else 0
    return SpoolUnlockRecord(achievement_id=ach_id, earned_time=norm_time)


def parse_ubisoft_spool_bytes(data: bytes) -> List[SpoolUnlockRecord]:
    """Decode an official Ubisoft Connect `.spool` payload into deduplicated unlock records.

    When duplicate achievement IDs appear, preserves the earliest positive `earned_time`
    (or `0` if none had a timestamp). Never raises on trailing garbage after valid records
    if the stream truncates cleanly; raises `ValueError` on oversized payloads.
    """
    if len(data) > MAX_SPOOL_BYTES:
        raise ValueError(f"Spool payload exceeds {MAX_SPOOL_BYTES} bytes")
    if not data:
        return []

    by_id: Dict[int, int] = {}
    pos = 0
    end = len(data)
    while pos < end:
        try:
            tag, pos = _read_varint(data, pos, end)
            field_num = tag >> 3
            wire_type = tag & 0x07
            if field_num == 1 and wire_type == 2:
                length, pos = _read_varint(data, pos, end)
                if length < 0 or pos + length > end:
                    break
                rec = _parse_inner_spool_record(data, pos, pos + length)
                pos += length
                if rec is not None:
                    prev = by_id.get(rec.achievement_id)
                    if prev is None:
                        by_id[rec.achievement_id] = rec.earned_time
                    elif rec.earned_time > 0 and (prev == 0 or rec.earned_time < prev):
                        by_id[rec.achievement_id] = rec.earned_time
            else:
                pos = _skip_wire_field(data, pos, end, wire_type)
        except ValueError:
            break

    return [
        SpoolUnlockRecord(achievement_id=aid, earned_time=ts)
        for aid, ts in sorted(by_id.items())
    ]


def read_ubisoft_spool_file(path: Path) -> List[SpoolUnlockRecord]:
    """Read and parse a `.spool` file strictly read-only."""
    target = Path(path)
    if not target.is_file():
        return []
    size = target.stat().st_size
    if size > MAX_SPOOL_BYTES:
        raise ValueError(f"Spool file too large ({size} bytes): {target}")
    return parse_ubisoft_spool_bytes(target.read_bytes())


def is_steam_purchase(
    game_dir: Optional[Path] = None,
    config_metadata: Optional[Mapping[str, Any]] = None,
) -> bool:
    """Return True if a Ubisoft product appears to be a Steam-purchased copy.

    Matches AW Next `ubisoftOfficial.js:isSteamPurchase` heuristics so callers can
    optionally avoid duplicating achievements already tracked natively by Steam.
    """
    if config_metadata:
        tpp = config_metadata.get("third_party_platform")
        if isinstance(tpp, Mapping):
            name = str(tpp.get("name", "")).strip().lower()
            if name == "steam":
                return True
        elif isinstance(tpp, str) and tpp.strip().lower() == "steam":
            return True
    if game_dir is not None:
        normalized = str(game_dir).replace("\\", "/").lower()
        if "/steamapps/common/" in normalized or normalized.endswith("/steamapps/common"):
            return True
    return False


class UbisoftSpoolAdapter(BaseAdapter):
    """Read-only watcher for Official Ubisoft Connect `<productId>.spool` files."""

    adapter_id = "ubisoft_spool"
    display_name = "Official Ubisoft Connect (.spool)"
    supported_gen = "OFFICIAL"

    def __init__(
        self,
        spool_root: Optional[Path] = None,
        mappings_dir: Optional[Path] = None,
        on_log: Optional[LogCallback] = None,
        skip_steam_purchases: bool = False,
        stability_check: bool = True,
    ) -> None:
        super().__init__(mappings_dir=mappings_dir, on_log=on_log)
        self.spool_root = Path(spool_root) if spool_root else default_ubisoft_spool_root()
        self.skip_steam_purchases = bool(skip_steam_purchases)
        self.stability_check = bool(stability_check)
        self._fingerprints: Dict[Path, Tuple[int, int]] = {}
        self._seen: Set[Tuple[str, int]] = set()
        self._event_guard = UnlockEventGuard()

    def reset(self) -> None:
        self._fingerprints.clear()
        self._seen.clear()
        self._event_guard = UnlockEventGuard()

    def _discover_spool_files(self, uplay_ids: Sequence[str]) -> List[Tuple[str, Path]]:
        """Enumerate matching `<accountId>/<uplayId>.spool` files under spool_root."""
        if not self.spool_root.is_dir():
            return []
        wanted = {str(uid).strip() for uid in uplay_ids if str(uid).strip()}
        if not wanted:
            return []

        found: List[Tuple[str, Path]] = []
        try:
            account_dirs = sorted(p for p in self.spool_root.iterdir() if p.is_dir())
        except OSError:
            return []

        for acct_dir in account_dirs:
            for uid in sorted(wanted):
                spool_path = acct_dir / f"{uid}.spool"
                if spool_path.is_file():
                    found.append((uid, spool_path))
        return found

    def _scan_spools(
        self,
        game: Dict[str, Any],
        writer: GSESavesWriter,
        *,
        game_dir: Optional[Path],
        use_dedup: bool,
    ) -> List[WriteResult]:
        results: List[WriteResult] = []
        if self.skip_steam_purchases and is_steam_purchase(game_dir=game_dir):
            return results

        steam_appid = str(game.get("steam_appid", "")).strip()
        uplay_ids = game_uplay_ids(game)
        if not steam_appid or not uplay_ids:
            return results

        custom_map = load_custom_mappings_for_game(game, self.mappings_dir)
        spool_files = self._discover_spool_files(uplay_ids)

        for uid, spool_path in spool_files:
            try:
                st = spool_path.stat()
            except OSError:
                continue

            fp = (st.st_mtime_ns, st.st_size)
            if use_dedup and self._fingerprints.get(spool_path) == fp:
                continue

            if use_dedup and self.stability_check:
                if not wait_for_file_stable(spool_path, interval_ms=50, max_wait_ms=500):
                    continue

            try:
                records = read_ubisoft_spool_file(spool_path)
            except (OSError, ValueError) as exc:
                self.log(f"[UbisoftSpool] Skipped unreadable spool {spool_path}: {exc}")
                continue

            relocked = self._relock_times(writer, steam_appid)
            if relocked is None:
                continue
            self._fingerprints[spool_path] = fp
            if not records:
                continue

            if use_dedup:
                id_set = {str(r.achievement_id) for r in records}
                guard_res = self._event_guard.evaluate(f"spool:{spool_path}", id_set)
                if guard_res.seeded_silently:
                    for rec in records:
                        self._seen.add((uid, rec.achievement_id))
                    self.log(
                        f"[UbisoftSpool] Seeded {len(records)} pre-existing unlock(s) from {spool_path.name} silently."
                    )
                    continue

            for rec in records:
                dedup_key = (uid, rec.achievement_id)
                if use_dedup and dedup_key in self._seen:
                    continue
                self._seen.add(dedup_key)

                raw_id = str(rec.achievement_id)
                api_key = map_achievement_id(raw_id, game, custom_map=custom_map)
                if not api_key:
                    continue
                if self._is_relocked(relocked, api_key, rec.earned_time if rec.earned_time > 0 else int(st.st_mtime)):
                    self._seen.discard(dedup_key)  # it may be earned again
                    continue
                name, desc = get_achievement_metadata(raw_id, game)
                res = self._safe_record_unlock(
                    writer,
                    steam_appid=steam_appid,
                    api_key=api_key,
                    earned_time=rec.earned_time if rec.earned_time > 0 else None,
                    display_name=name,
                    description=desc,
                )
                if res is None:
                    self._seen.discard(dedup_key)
                    self._fingerprints.pop(spool_path, None)
                    continue
                results.append(res)
                if res.status in ("written", "dry_run"):
                    self.log(
                        f"[UbisoftSpool] {spool_path.name} ID {rec.achievement_id} -> {res.api_key} ({res.status})"
                    )
        return results

    def sync_existing(
        self,
        game: Dict[str, Any],
        writer: GSESavesWriter,
        game_dir: Optional[Path] = None,
    ) -> List[WriteResult]:
        return self._scan_spools(game, writer, game_dir=game_dir, use_dedup=False)

    def poll_once(
        self,
        game: Dict[str, Any],
        writer: GSESavesWriter,
        game_dir: Optional[Path] = None,
    ) -> List[WriteResult]:
        return self._scan_spools(game, writer, game_dir=game_dir, use_dedup=True)
