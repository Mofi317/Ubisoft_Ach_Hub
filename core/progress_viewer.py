"""Achievement progress viewer and multi-adapter auto-sync engine."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence

from adapters import BaseAdapter, GoldbergR2Adapter, LumaPlayAdapter, MiniUplayR1Adapter
from core.gse_writer import GSESavesWriter, WriteResult
from core.mapper import load_custom_mappings_for_game, map_achievement_id

LogCallback = Callable[[str], None]


@dataclass(frozen=True)
class AchievementStatus:
    """Single achievement entry combining metadata and current GSE Saves unlock state."""

    slot_id: str
    api_key: str
    display_name: str
    description: str
    earned: bool
    earned_time: int = 0


@dataclass(frozen=True)
class GameProgressReport:
    """Aggregated achievement progress for a game from GSE Saves."""

    game_name: str
    slug: str
    steam_appid: str
    gse_file: Path
    total_count: int
    earned_count: int
    percent: float
    items: List[AchievementStatus] = field(default_factory=list)


@dataclass(frozen=True)
class MultiAdapterSyncSummary:
    """Aggregated outcome of syncing one or more games across applicable adapters."""

    games_processed: int
    written: int
    already_earned: int
    dry_run: int
    results_by_slug: Dict[str, List[WriteResult]] = field(default_factory=dict)


def _read_gse_achievements(gse_file: Path) -> Dict[str, Dict[str, Any]]:
    if not gse_file.is_file():
        return {}
    try:
        data = json.loads(gse_file.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _is_entry_earned(entry: Any) -> bool:
    if isinstance(entry, dict):
        val = entry.get("earned", False)
        return bool(val) and str(val).lower() not in ("0", "false", "")
    return bool(entry)


def _entry_earned_time(entry: Any) -> int:
    if isinstance(entry, dict):
        try:
            return int(entry.get("earned_time", 0) or 0)
        except (TypeError, ValueError):
            return 0
    return 0


def load_game_progress(
    game: Dict[str, Any],
    gse_saves_root: Path,
    mappings_dir: Optional[Path] = None,
    schemas_dir: Optional[Path] = None,
) -> GameProgressReport:
    """Compute earned/locked achievement progress for a game from GSE Saves."""
    steam_appid = str(game.get("steam_appid", "")).strip()
    slug = str(game.get("slug", "")).strip()
    name = str(game.get("name", slug or "Unknown Game"))
    gse_file = Path(gse_saves_root) / steam_appid / "achievements.json"

    gse_data = _read_gse_achievements(gse_file)
    custom_map = load_custom_mappings_for_game(game, mappings_dir)

    items: List[AchievementStatus] = []
    seen_api_keys = set()

    # 1. Explicit achievements in game profile
    explicit = game.get("achievements")
    if isinstance(explicit, dict) and explicit:
        sorted_ids = sorted(explicit.keys(), key=lambda x: int(x) if str(x).isdigit() else 999999)
        for slot in sorted_ids:
            meta = explicit[slot]
            if not isinstance(meta, dict):
                continue
            api_key = map_achievement_id(slot, game, custom_map=custom_map) or str(meta.get("api") or slot)
            seen_api_keys.add(api_key)
            gse_entry = gse_data.get(api_key)
            items.append(
                AchievementStatus(
                    slot_id=str(slot),
                    api_key=api_key,
                    display_name=str(meta.get("name") or f"Achievement {slot}"),
                    description=str(meta.get("desc") or ""),
                    earned=_is_entry_earned(gse_entry),
                    earned_time=_entry_earned_time(gse_entry),
                )
            )
    else:
        # 2. Check for exported schema file in schemas_dir
        schema_data: Dict[str, Any] = {}
        if schemas_dir:
            cand = Path(schemas_dir) / f"{slug}_achievements_schema.json"
            if cand.is_file():
                try:
                    raw_schema = json.loads(cand.read_text(encoding="utf-8"))
                    if isinstance(raw_schema, dict):
                        schema_data = raw_schema
                except (OSError, ValueError):
                    pass

        if schema_data:
            sorted_ids = sorted(schema_data.keys(), key=lambda x: int(x) if str(x).isdigit() else 999999)
            for slot in sorted_ids:
                meta = schema_data[slot]
                if not isinstance(meta, dict):
                    continue
                api_key = map_achievement_id(slot, game, custom_map=custom_map) or str(slot)
                seen_api_keys.add(api_key)
                gse_entry = gse_data.get(api_key)
                items.append(
                    AchievementStatus(
                        slot_id=str(slot),
                        api_key=api_key,
                        display_name=str(meta.get("displayName") or f"Achievement {slot}"),
                        description=str(meta.get("description") or ""),
                        earned=_is_entry_earned(gse_entry),
                        earned_time=_entry_earned_time(gse_entry),
                    )
                )
        else:
            # 3. Synthesize slots 1..achievement_count
            count = int(game.get("achievement_count", 0) or 0)
            for idx in range(1, count + 1):
                api_key = map_achievement_id(idx, game, custom_map=custom_map) or str(idx)
                seen_api_keys.add(api_key)
                gse_entry = gse_data.get(api_key)
                items.append(
                    AchievementStatus(
                        slot_id=str(idx),
                        api_key=api_key,
                        display_name=(
                            str(gse_entry.get("name"))
                            if isinstance(gse_entry, dict) and gse_entry.get("name")
                            else f"Achievement {idx}"
                        ),
                        description=(
                            str(gse_entry.get("description"))
                            if isinstance(gse_entry, dict) and gse_entry.get("description")
                            else ""
                        ),
                        earned=_is_entry_earned(gse_entry),
                        earned_time=_entry_earned_time(gse_entry),
                    )
                )

    # 4. Append any extra keys recorded in GSE Saves not covered above
    for api_key, gse_entry in sorted(gse_data.items()):
        if api_key in seen_api_keys:
            continue
        items.append(
            AchievementStatus(
                slot_id="-",
                api_key=api_key,
                display_name=(
                    str(gse_entry.get("name"))
                    if isinstance(gse_entry, dict) and gse_entry.get("name")
                    else api_key
                ),
                description=(
                    str(gse_entry.get("description"))
                    if isinstance(gse_entry, dict) and gse_entry.get("description")
                    else ""
                ),
                earned=_is_entry_earned(gse_entry),
                earned_time=_entry_earned_time(gse_entry),
            )
        )

    total = len(items)
    earned = sum(1 for item in items if item.earned)
    pct = round((earned / total) * 100.0, 1) if total > 0 else 0.0

    return GameProgressReport(
        game_name=name,
        slug=slug,
        steam_appid=steam_appid,
        gse_file=gse_file,
        total_count=total,
        earned_count=earned,
        percent=pct,
        items=items,
    )


class MultiAdapterSyncEngine:
    """Runs all applicable Ubisoft achievement adapters for one or all games."""

    def build_adapters_for_game(
        self,
        game: Dict[str, Any],
        mappings_dir: Optional[Path] = None,
        log_path: Optional[Path] = None,
        on_log: Optional[LogCallback] = None,
    ) -> List[BaseAdapter]:
        gen = str(game.get("generation", "R1")).strip().upper()
        if gen == "R2":
            return [GoldbergR2Adapter(log_path=log_path, mappings_dir=mappings_dir, on_log=on_log)]
        if gen == "R1":
            return [
                MiniUplayR1Adapter(log_path=log_path, mappings_dir=mappings_dir, on_log=on_log),
                LumaPlayAdapter(mappings_dir=mappings_dir, on_log=on_log),
            ]
        return [
            MiniUplayR1Adapter(log_path=log_path, mappings_dir=mappings_dir, on_log=on_log),
            LumaPlayAdapter(mappings_dir=mappings_dir, on_log=on_log),
            GoldbergR2Adapter(log_path=log_path, mappings_dir=mappings_dir, on_log=on_log),
        ]

    def sync_game_all_adapters(
        self,
        game: Dict[str, Any],
        writer: GSESavesWriter,
        mappings_dir: Optional[Path] = None,
        game_dir: Optional[Path] = None,
        log_path: Optional[Path] = None,
        adapters: Optional[Sequence[BaseAdapter]] = None,
        on_log: Optional[LogCallback] = None,
    ) -> List[WriteResult]:
        active_adapters = (
            list(adapters)
            if adapters is not None
            else self.build_adapters_for_game(
                game=game,
                mappings_dir=mappings_dir,
                log_path=log_path,
                on_log=on_log,
            )
        )
        results: List[WriteResult] = []
        for adapter in active_adapters:
            results.extend(adapter.sync_existing(game, writer, game_dir=game_dir))
        return results

    def sync_all_games(
        self,
        games: Sequence[Dict[str, Any]],
        writer: GSESavesWriter,
        mappings_dir: Optional[Path] = None,
        adapters_factory: Optional[Callable[[Dict[str, Any]], Sequence[BaseAdapter]]] = None,
        on_log: Optional[LogCallback] = None,
    ) -> MultiAdapterSyncSummary:
        results_by_slug: Dict[str, List[WriteResult]] = {}
        written = 0
        already_earned = 0
        dry_run = 0

        for game in games:
            slug = str(game.get("slug", "unknown"))
            custom_adapters = adapters_factory(game) if adapters_factory else None
            res_list = self.sync_game_all_adapters(
                game=game,
                writer=writer,
                mappings_dir=mappings_dir,
                adapters=custom_adapters,
                on_log=on_log,
            )
            results_by_slug[slug] = res_list
            written += sum(1 for r in res_list if r.status == "written")
            already_earned += sum(1 for r in res_list if r.status == "already_earned")
            dry_run += sum(1 for r in res_list if r.status == "dry_run")

        if on_log:
            on_log(
                f"[Auto-Sync] Processed {len(games)} game(s): "
                f"{written} written, {already_earned} already earned, {dry_run} dry-run."
            )

        return MultiAdapterSyncSummary(
            games_processed=len(games),
            written=written,
            already_earned=already_earned,
            dry_run=dry_run,
            results_by_slug=results_by_slug,
        )
