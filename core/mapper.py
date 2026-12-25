"""Achievement ID normalization, explicit/prefix mapping, and safe JSON schema generator."""

from __future__ import annotations

import configparser
import json
import os
import re
import tempfile
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple, Union

from core.gse_writer import normalize_unix_timestamp

_LUMAPLAY_REPORT_RE = re.compile(r"^ACH_\d+_Report$", re.IGNORECASE)
_LUMAPLAY_ACTION_RE = re.compile(r"^Action_\d+$", re.IGNORECASE)
_LUMAPLAY_ACH_RE = re.compile(r"^ACH_(\d+)$", re.IGNORECASE)
_PURE_DIGITS_RE = re.compile(r"^0*(\d+)$")
_EXACT_DIGITS_RE = re.compile(r"^\d+$")
_PREFIXED_DIGITS_RE = re.compile(r"^(.*?)(\d+)$")
_TRAILING_DIGITS_RE = re.compile(r"(\d+)$")
_TITLE_PUNCT_RE = re.compile(r"[^\w\s]", re.UNICODE)
_TITLE_WS_RE = re.compile(r"\s+")
_MAP_SECTIONS = ("Achievements", "Map", "AchievementMap")


def normalize_numeric_id(raw_id: Union[int, str], key_prefix: str = "") -> Optional[int]:
    """Normalize an achievement ID (1, '1', 'ACH_1', '001', '<prefix>1') into an int.

    Strictly ignores LumaPlay exit-report tracking keys (`ACH_<N>_Report`)
    and Uplay Action keys (`Action_<N>`).
    """
    if isinstance(raw_id, bool):
        return None
    if isinstance(raw_id, int):
        return raw_id if raw_id >= 0 else None

    key = str(raw_id).strip()
    if not key:
        return None
    if _LUMAPLAY_REPORT_RE.match(key) or _LUMAPLAY_ACTION_RE.match(key):
        return None

    m = _LUMAPLAY_ACH_RE.match(key)
    if m:
        return int(m.group(1))

    m = _PURE_DIGITS_RE.match(key)
    if m:
        return int(m.group(1))

    if key_prefix and key.startswith(key_prefix):
        suffix = key[len(key_prefix) :]
        m = _PURE_DIGITS_RE.match(suffix)
        if m:
            return int(m.group(1))

    return None


def load_ini_mapping(path: Path) -> Dict[int, str]:
    """Load numeric-ID -> Steam/GSE API name mappings from ach_core.ini / uplay_ach_map.ini."""
    parser = configparser.ConfigParser(interpolation=None)
    parser.optionxform = str
    parser.read(path, encoding="utf-8-sig")

    mapping: Dict[int, str] = {}
    for section in parser.sections():
        if section not in _MAP_SECTIONS:
            continue
        for k, v in parser.items(section):
            num = normalize_numeric_id(k)
            val = v.strip()
            if num is not None and val:
                mapping[num] = val
    return mapping


def load_custom_mappings_for_game(game: Dict[str, Any], mappings_dir: Optional[Path]) -> Dict[int, str]:
    """Load optional per-game INI/JSON mapping overrides from mappings_dir."""
    if not mappings_dir or not mappings_dir.is_dir():
        return {}

    merged: Dict[int, str] = {}
    slug = str(game.get("slug", "")).strip()
    steam_appid = str(game.get("steam_appid", "")).strip()
    # Apply global defaults first, then per-appid / per-slug overrides
    candidates = [
        mappings_dir / "uplay_ach_map.ini",
        mappings_dir / "ach_core.ini",
        mappings_dir / f"{steam_appid}.ini",
        mappings_dir / f"{slug}.ini",
        mappings_dir / f"{slug}.json",
    ]
    for path in candidates:
        if not path.is_file():
            continue
        try:
            if path.suffix.lower() == ".ini":
                merged.update(load_ini_mapping(path))
            elif path.suffix.lower() == ".json":
                data = json.loads(path.read_text(encoding="utf-8-sig"))
                if isinstance(data, dict):
                    for k, v in data.items():
                        num = normalize_numeric_id(k)
                        if num is not None and isinstance(v, str) and v.strip():
                            merged[num] = v.strip()
        except (OSError, ValueError, configparser.Error):
            pass
    return merged


def map_achievement_id(
    raw_id: Union[int, str],
    game: Dict[str, Any],
    custom_map: Optional[Dict[int, str]] = None,
) -> Optional[str]:
    """Map any incoming ID (1, '1', 'ACH_1', '001') to its exact Steam/GSE API key.

    Priority:
      1. Optional custom_map override (from mappings/ INI or JSON).
      2. Explicit game['achievements'] map (api field for numeric ID).
      3. Fallback: game['key_prefix'] + zero-padded numeric ID (game['zero_pad']).
    """
    key_prefix = str(game.get("key_prefix", ""))
    zero_pad = int(game.get("zero_pad", 0) or 0)

    if isinstance(raw_id, str):
        raw_str = raw_id.strip()
        if not raw_str:
            return None
        if _LUMAPLAY_REPORT_RE.match(raw_str) or _LUMAPLAY_ACTION_RE.match(raw_str):
            return None

    num = normalize_numeric_id(raw_id, key_prefix=key_prefix)
    if num is None:
        # Preserve already-named non-numeric Steam API keys (if not a report/action key)
        if isinstance(raw_id, str) and raw_id.strip():
            return raw_id.strip()
        return None

    if custom_map and num in custom_map:
        return custom_map[num]

    explicit = game.get("achievements")
    if isinstance(explicit, dict):
        # Preserve exact raw string keys (e.g. leading-zero "001") before canonical str(num) lookup.
        raw_key = raw_id.strip() if isinstance(raw_id, str) else str(raw_id)
        entry = explicit.get(raw_key)
        if entry is None:
            entry = explicit.get(str(num))
        if isinstance(entry, dict) and entry.get("api"):
            return str(entry["api"]).strip()
        if isinstance(entry, str) and entry.strip():
            return entry.strip()

    formatted_num = f"{num:0{zero_pad}d}" if zero_pad > 0 else str(num)
    return f"{key_prefix}{formatted_num}" if key_prefix else formatted_num


def get_achievement_metadata(raw_id: Union[int, str], game: Dict[str, Any]) -> Tuple[Optional[str], Optional[str]]:
    """Return (name, desc) from game['achievements'] if available."""
    explicit = game.get("achievements")
    if isinstance(explicit, dict):
        if isinstance(raw_id, str) and raw_id.strip() in explicit:
            exact_entry = explicit[raw_id.strip()]
            if isinstance(exact_entry, dict):
                return exact_entry.get("name"), exact_entry.get("desc")
    key_prefix = str(game.get("key_prefix", ""))
    num = normalize_numeric_id(raw_id, key_prefix=key_prefix)
    if num is None:
        return None, None
    if isinstance(explicit, dict):
        entry = explicit.get(str(num))
        if isinstance(entry, dict):
            return entry.get("name"), entry.get("desc")
    return None, None


def _metadata_for_key(
    api_key: str, num: int, game: Dict[str, Any]
) -> Tuple[Optional[str], Optional[str]]:
    """Name and description of `api_key`; those of id `num` only if games_db does not give it another key."""
    explicit = game.get("achievements")
    entries = explicit if isinstance(explicit, dict) else {}
    for meta in entries.values():
        if isinstance(meta, dict) and str(meta.get("api") or "").strip() == api_key:
            return meta.get("name"), meta.get("desc")
    own = entries.get(str(num))
    if isinstance(own, dict) and own.get("api"):
        return None, None
    return get_achievement_metadata(num, game)


def resolve_ach_core_unlock(
    raw_id: Optional[Union[int, str]],
    game: Dict[str, Any],
    *,
    mapped_id: Optional[Union[int, str]] = None,
    record_api_key: str = "",
    custom_map: Optional[Dict[int, str]] = None,
    ini_map: Optional[Dict[int, str]] = None,
) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """Collision-safe mapping from an `ach_core_events.jsonl` unlock record to `(api_key, name, desc)`.

    - Rejects Club Action (`Action_<N>`) and exit-report (`ACH_<N>_Report`) keys.
    - Detects leading-zero collisions in `game['achievements']` (e.g. `'01'` vs `'1'`) so
      ambiguous canonical buckets are never guessed silently.
    - Prefers `mapped_id` (which already incorporates `IdOffset` from `ach_core.ini`),
      falling back to `raw_id`, then non-placeholder `record_api_key`.
    """
    rec_key = str(record_api_key or "").strip()
    if rec_key and (_LUMAPLAY_REPORT_RE.match(rec_key) or _LUMAPLAY_ACTION_RE.match(rec_key)):
        return None, None, None

    eff_id: Optional[Union[int, str]] = mapped_id if (mapped_id is not None and not isinstance(mapped_id, bool)) else raw_id
    if eff_id is not None and not isinstance(eff_id, bool):
        eff_str = str(eff_id).strip()
        if _LUMAPLAY_REPORT_RE.match(eff_str) or _LUMAPLAY_ACTION_RE.match(eff_str):
            return None, None, None

    key_prefix = str(game.get("key_prefix", ""))
    num = normalize_numeric_id(eff_id, key_prefix=key_prefix) if (eff_id is not None and not isinstance(eff_id, bool)) else None

    if num is not None and custom_map and num in custom_map:
        name, desc = get_achievement_metadata(num, game)
        return custom_map[num], name, desc

    # The [Map] of ach_core.ini comes before games_db: the DLL saves with it, so any other key would unlock a
    # second achievement.
    if num is not None and ini_map and num in ini_map:
        name, desc = _metadata_for_key(ini_map[num], num, game)
        return ini_map[num], name, desc

    explicit = game.get("achievements")
    if isinstance(explicit, dict) and explicit:
        # Build collision-checked canonical integer table across explicit entries
        canonical_api: Dict[int, Optional[str]] = {}
        canonical_meta: Dict[int, Tuple[Optional[str], Optional[str]]] = {}
        exact_api: Dict[str, str] = {}
        exact_meta: Dict[str, Tuple[Optional[str], Optional[str]]] = {}
        for k_raw, meta_val in explicit.items():
            k_str = str(k_raw).strip()
            if isinstance(meta_val, dict):
                api_val = str(meta_val.get("api") or "").strip()
                nm_val = meta_val.get("name")
                ds_val = meta_val.get("desc")
            elif isinstance(meta_val, str):
                api_val = meta_val.strip()
                nm_val, ds_val = None, None
            else:
                continue
            if not api_val:
                continue
            exact_api[k_str] = api_val
            exact_meta[k_str] = (nm_val, ds_val)
            k_num = normalize_numeric_id(k_str, key_prefix=key_prefix)
            if k_num is not None:
                if k_num not in canonical_api:
                    canonical_api[k_num] = api_val
                    canonical_meta[k_num] = (nm_val, ds_val)
                elif canonical_api[k_num] != api_val:
                    # Poison ambiguous canonical bucket on collision (e.g., '01' vs '1' with distinct APIs)
                    canonical_api[k_num] = None

        if isinstance(eff_id, str) and eff_id.strip() in exact_api:
            raw_exact = eff_id.strip()
            nm, ds = exact_meta.get(raw_exact, (None, None))
            return exact_api[raw_exact], nm, ds

        if num is not None and num in canonical_api:
            resolved_explicit = canonical_api[num]
            if resolved_explicit is None:
                # Ambiguous collision on canonical integer without exact string disambiguation
                return None, None, None
            nm, ds = canonical_meta.get(num, (None, None))
            return resolved_explicit, nm, ds

    if rec_key:
        is_cpp_placeholder = num is not None and rec_key == f"Achievement_{num}"
        if not is_cpp_placeholder:
            name, desc = (get_achievement_metadata(num, game) if num is not None else (None, None))
            return rec_key, name, desc

    if eff_id is not None and not isinstance(eff_id, bool):
        mapped_key = map_achievement_id(eff_id, game, custom_map=custom_map)
        if mapped_key:
            name, desc = get_achievement_metadata(eff_id, game)
            return mapped_key, name, desc

    return None, None, None


def generate_achievements_schema_json(
    game: Dict[str, Any],
    use_prefixed_keys: bool = False,
) -> str:
    """Generate strictly valid achievements_schema.json text using json.dumps(..., ensure_ascii=False).

    Guarantees proper JSON escaping (preventing malformed/double-escaped quote crashes).
    """
    schema: Dict[str, Dict[str, Any]] = {}
    explicit = game.get("achievements")
    if isinstance(explicit, dict) and explicit:
        sorted_ids = sorted(explicit.keys(), key=lambda x: int(x) if str(x).isdigit() else 999999)
        for num_str in sorted_ids:
            entry = explicit[num_str]
            if not isinstance(entry, dict):
                continue
            key = map_achievement_id(num_str, game) if use_prefixed_keys else str(num_str)
            if not key:
                continue
            schema[key] = {
                "displayName": str(entry.get("name", f"Achievement {num_str}")),
                "description": str(entry.get("desc", "")),
                "earned": 0,
            }
    else:
        count = int(game.get("achievement_count", 0) or 0)
        for idx in range(1, count + 1):
            key = map_achievement_id(idx, game) if use_prefixed_keys else str(idx)
            if not key:
                continue
            schema[key] = {
                "displayName": f"Achievement {idx}",
                "description": "",
                "earned": 0,
            }

    return json.dumps(schema, indent=2, ensure_ascii=False) + "\n"


def export_achievements_schema(
    game: Dict[str, Any],
    output_path: Path,
    use_prefixed_keys: bool = False,
) -> Path:
    """Atomically write a strictly valid achievements_schema.json file to output_path."""
    payload = generate_achievements_schema_json(game, use_prefixed_keys=use_prefixed_keys)
    # Round-trip validate before writing
    json.loads(payload)

    target = Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".schema_", suffix=".tmp", dir=str(target.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(payload)
        os.replace(tmp_path, target)
    except Exception:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise
    return target


# --- Collision-Safe Objective Resolver & Title-Join Fallback (P3) ---


@dataclass(frozen=True)
class PrefixedIdConvention:
    """Validated shared `<prefix><digits>` convention derived from a schema's API names."""

    prefix: str
    count: int
    ids: Tuple[int, ...]
    raw_names: Tuple[str, ...]
    has_leading_zeros: bool = False


def derive_prefixed_ids(achievement_list: Sequence[Any]) -> Optional[PrefixedIdConvention]:
    """Verify every achievement API name matches one shared `<prefix><digits>` with zero collisions.

    Returns a `PrefixedIdConvention` only when the entire list shares a single prefix AND
    stripping leading zeros produces strictly distinct integer IDs. If any two API names
    differ only by leading zeros (e.g. `ACH_01` and `ACH_1`), returns `None` rather than
    silently merging distinct achievements.
    """
    if not achievement_list:
        return None

    prefix: Optional[str] = None
    ids: List[int] = []
    raw_names: List[str] = []
    seen_names: set[str] = set()
    has_leading_zeros = False

    for item in achievement_list:
        if isinstance(item, Mapping):
            raw_val = item.get("name")
            if raw_val is None:
                raw_val = item.get("api")
            nm = str(raw_val) if raw_val is not None else ""
        elif isinstance(item, str):
            nm = item
        else:
            return None

        if not nm or nm in seen_names:
            return None
        seen_names.add(nm)

        m = _PREFIXED_DIGITS_RE.match(nm)
        if not m:
            return None
        item_prefix, digits = m.group(1), m.group(2)
        if prefix is None:
            prefix = item_prefix
        elif prefix != item_prefix:
            return None

        if len(digits) > 1 and digits.startswith("0"):
            has_leading_zeros = True
        ids.append(int(digits))
        raw_names.append(nm)

    if len(set(ids)) != len(ids):
        return None

    return PrefixedIdConvention(
        prefix=prefix or "",
        count=len(ids),
        ids=tuple(ids),
        raw_names=tuple(raw_names),
        has_leading_zeros=has_leading_zeros,
    )


def normalize_title_for_join(title: str) -> str:
    """Normalize an achievement display title for conservative 1-to-1 title joining."""
    text = unicodedata.normalize("NFKC", str(title or ""))
    text = text.replace("™", "").replace("®", "").replace("©", "")
    text = _TITLE_PUNCT_RE.sub(" ", text)
    text = _TITLE_WS_RE.sub(" ", text).strip().casefold()
    return text


def build_title_join_map(
    ubisoft_loc_titles: Mapping[str, str],
    steam_display_names: Mapping[str, str],
) -> Tuple[Dict[str, str], Tuple[str, ...]]:
    """Build a strictly 1-to-1 `ubisoft_raw_id -> steam_api_name` map by normalized display title.

    Any normalized title that maps to multiple Ubisoft IDs OR multiple Steam API names is
    refused (never guessed) and recorded in the returned warnings tuple.
    """
    ubi_by_norm: Dict[str, List[str]] = {}
    for raw_id, title in ubisoft_loc_titles.items():
        norm = normalize_title_for_join(title)
        if not norm:
            continue
        ubi_by_norm.setdefault(norm, []).append(str(raw_id).strip())

    steam_by_norm: Dict[str, List[str]] = {}
    for api_name, title in steam_display_names.items():
        norm = normalize_title_for_join(title)
        if not norm:
            continue
        steam_by_norm.setdefault(norm, []).append(str(api_name).strip())

    mapping: Dict[str, str] = {}
    warnings: List[str] = []

    for norm_title, ubi_ids in ubi_by_norm.items():
        steam_apis = steam_by_norm.get(norm_title)
        if not steam_apis:
            continue
        if len(ubi_ids) > 1 or len(steam_apis) > 1:
            warnings.append(
                f"Ambiguous title-join for '{norm_title}' (Ubisoft IDs={ubi_ids}, Steam APIs={steam_apis}); skipped."
            )
            continue
        mapping[ubi_ids[0]] = steam_apis[0]

    return mapping, tuple(warnings)


def _remember_unique(table: Dict[str, Optional[str]], key: str, value: str, warnings: List[str], label: str) -> None:
    """Insert `key -> value`, poisoning key to `None` if a distinct value already occupies it."""
    if key not in table:
        table[key] = value
        return
    existing = table[key]
    if existing == value:
        return
    if existing is not None:
        warnings.append(
            f"Collision in {label} for key '{key}': '{existing}' vs '{value}'; disabled ambiguous lookup."
        )
    table[key] = None


class ObjectiveResolver:
    """Collision-safe resolver from Ubisoft/emulator objective keys to Steam/GSE API names.

    Guarantees:
    - Preserves leading-zero identifiers (`'001'` vs `'1'`) whenever their identity matters.
    - Never silently merges colliding IDs; collisions poison the ambiguous canonical bucket
      while keeping exact-string lookups intact.
    - Supports optional 1-to-1 localized title-join fallback (`_loc.txt` <-> Steam schema).
    """

    def __init__(
        self,
        api_names: Sequence[str],
        *,
        prefix: str = "",
        canonical: bool = False,
        explicit_objective_ids: Optional[Mapping[str, str]] = None,
        ubisoft_loc_titles: Optional[Mapping[str, str]] = None,
        steam_display_names: Optional[Mapping[str, str]] = None,
    ) -> None:
        self.prefix = str(prefix or "")
        self.canonical = bool(canonical)
        self._lower_prefix = self.prefix.lower()

        warnings: List[str] = []
        self._by_exact_name: Dict[str, str] = {}
        self._by_upper_name: Dict[str, Optional[str]] = {}
        self._by_exact_digits: Dict[str, Optional[str]] = {}
        self._by_canonical_derived: Dict[str, Optional[str]] = {}
        self._by_explicit_raw: Dict[str, Optional[str]] = {}
        self._by_explicit_canonical: Dict[str, Optional[str]] = {}
        self._by_title_raw: Dict[str, Optional[str]] = {}
        self._by_title_canonical: Dict[str, Optional[str]] = {}

        known_exact: Dict[str, str] = {}
        known_upper: Dict[str, Optional[str]] = {}

        for raw_name in api_names:
            name = str(raw_name if raw_name is not None else "")
            if not name:
                continue
            self._by_exact_name[name] = name
            known_exact[name] = name
            _remember_unique(self._by_upper_name, name.upper(), name, warnings, "api_names(case)")
            known_upper[name.upper()] = self._by_upper_name[name.upper()]

            m_digits = _TRAILING_DIGITS_RE.search(name)
            if m_digits:
                exact_digits = m_digits.group(1)
                _remember_unique(self._by_exact_digits, exact_digits, name, warnings, "trailing_digits(exact)")
                if self.canonical and not explicit_objective_ids:
                    canon = str(int(exact_digits))
                    _remember_unique(
                        self._by_canonical_derived, canon, name, warnings, "derived_canonical_id"
                    )

        if explicit_objective_ids:
            for raw_obj_id, raw_target in explicit_objective_ids.items():
                obj_key = str(raw_obj_id if raw_obj_id is not None else "").strip()
                target_str = str(raw_target if raw_target is not None else "").strip()
                if not obj_key or not target_str:
                    continue
                resolved_target = target_str
                if known_exact:
                    if target_str in known_exact:
                        resolved_target = known_exact[target_str]
                    elif known_upper.get(target_str.upper()):
                        resolved_target = known_upper[target_str.upper()] or target_str
                    else:
                        continue
                _remember_unique(self._by_explicit_raw, obj_key, resolved_target, warnings, "explicit_raw_id")
                if _EXACT_DIGITS_RE.match(obj_key):
                    canon = str(int(obj_key))
                    _remember_unique(
                        self._by_explicit_canonical, canon, resolved_target, warnings, "explicit_canonical_id"
                    )

        if ubisoft_loc_titles and steam_display_names:
            title_map, title_warnings = build_title_join_map(ubisoft_loc_titles, steam_display_names)
            warnings.extend(title_warnings)
            for raw_obj_id, target_api in title_map.items():
                resolved_target = known_exact.get(target_api) or (
                    known_upper.get(target_api.upper()) if known_exact else target_api
                )
                if not resolved_target:
                    continue
                _remember_unique(self._by_title_raw, raw_obj_id, resolved_target, warnings, "title_join_raw")
                if _EXACT_DIGITS_RE.match(raw_obj_id):
                    canon = str(int(raw_obj_id))
                    _remember_unique(
                        self._by_title_canonical, canon, resolved_target, warnings, "title_join_canonical"
                    )

        self.collision_warnings: Tuple[str, ...] = tuple(warnings)

    @property
    def has_collisions(self) -> bool:
        return bool(self.collision_warnings)

    def _extract_digits(self, key: str) -> Optional[str]:
        if _EXACT_DIGITS_RE.match(key):
            return key
        if self._lower_prefix and key.lower().startswith(self._lower_prefix):
            rest = key[len(self.prefix) :]
            if _EXACT_DIGITS_RE.match(rest):
                return rest
        m_ach = _LUMAPLAY_ACH_RE.match(key)
        if m_ach:
            return m_ach.group(1)
        return None

    def resolve(self, raw_key: Union[int, str]) -> Optional[str]:
        """Resolve an incoming emulator/Ubisoft achievement key to its schema API name."""
        if isinstance(raw_key, bool) or raw_key is None:
            return None
        key = str(raw_key).strip()
        if not key:
            return None
        if _LUMAPLAY_REPORT_RE.match(key) or _LUMAPLAY_ACTION_RE.match(key):
            return None

        # 1. Exact API name match (preserves leading zeros like "001" vs "1" cleanly)
        if key in self._by_exact_name:
            return self._by_exact_name[key]
        upper_hit = self._by_upper_name.get(key.upper())
        if upper_hit:
            return upper_hit

        # 2. Exact prefixed match (`<prefix><key>`)
        if self.prefix:
            prefixed = f"{self.prefix}{key}"
            if prefixed in self._by_exact_name:
                return self._by_exact_name[prefixed]
            prefixed_upper = self._by_upper_name.get(prefixed.upper())
            if prefixed_upper:
                return prefixed_upper

        extracted_digits = self._extract_digits(key)

        # 3. Explicit objective ID map (exact raw key first, then collision-free canonical)
        if self._by_explicit_raw:
            for candidate in (key, extracted_digits):
                if candidate is not None:
                    hit = self._by_explicit_raw.get(candidate)
                    if hit:
                        return hit
            if extracted_digits is not None:
                canon_hit = self._by_explicit_canonical.get(str(int(extracted_digits)))
                if canon_hit:
                    return canon_hit

        # 4. Exact trailing-digit match (keeps "001" separate from "1")
        if extracted_digits is not None:
            exact_digit_hit = self._by_exact_digits.get(extracted_digits)
            if exact_digit_hit:
                return exact_digit_hit

        # 5. Canonical derived lookup (ONLY when `canonical=True` and collision-free)
        if self.canonical and not self._by_explicit_raw and extracted_digits is not None:
            canon_derived = self._by_canonical_derived.get(str(int(extracted_digits)))
            if canon_derived:
                return canon_derived

        # 6. Unique 1-to-1 title-join fallback (`_loc.txt` <-> Steam schema display names)
        if self._by_title_raw:
            for candidate in (key, extracted_digits):
                if candidate is not None:
                    title_hit = self._by_title_raw.get(candidate)
                    if title_hit:
                        return title_hit
            if extracted_digits is not None:
                title_canon_hit = self._by_title_canonical.get(str(int(extracted_digits)))
                if title_canon_hit:
                    return title_canon_hit

        return None


def build_objective_resolver(
    achievement_list: Sequence[Any],
    *,
    explicit_objective_ids: Optional[Mapping[str, str]] = None,
    ubisoft_loc_titles: Optional[Mapping[str, str]] = None,
    steam_display_names: Optional[Mapping[str, str]] = None,
) -> ObjectiveResolver:
    """Build a collision-safe `ObjectiveResolver` automatically inspecting prefix conventions."""
    api_names: List[str] = []
    inferred_steam_titles: Dict[str, str] = {}
    for item in achievement_list:
        if isinstance(item, Mapping):
            raw_name = item.get("name") if item.get("name") is not None else item.get("api")
            if raw_name is None:
                continue
            name = str(raw_name)
            api_names.append(name)
            disp = item.get("displayName") or item.get("title")
            if isinstance(disp, str) and disp.strip():
                inferred_steam_titles[name] = disp.strip()
        elif isinstance(item, str) and item:
            api_names.append(item)

    convention = derive_prefixed_ids(api_names)
    effective_steam_titles = steam_display_names if steam_display_names is not None else (
        inferred_steam_titles or None
    )
    return ObjectiveResolver(
        api_names,
        prefix=convention.prefix if convention else "",
        canonical=convention is not None,
        explicit_objective_ids=explicit_objective_ids,
        ubisoft_loc_titles=ubisoft_loc_titles,
        steam_display_names=effective_steam_titles,
    )


# --- Uplay Achievement Identity & Alias Preservation (P6, inspired by PSerban93/Achievements) ---

_UPLAY_ACH_SUFFIX_RE = re.compile(r"Ach_(.+)$", re.IGNORECASE)
_UPLAY_ALPHA_NUM_RE = re.compile(r"^(.*)_(\d+)$")


def normalize_uplay_achievement_name(name: str) -> str:
    """Extract canonical Uplay achievement suffix while preserving plain strings."""
    value = str(name or "").strip()
    if not value:
        return ""
    m_ach = _UPLAY_ACH_SUFFIX_RE.search(value)
    if m_ach and m_ach.group(1):
        value = m_ach.group(1)
    m_num = _UPLAY_ALPHA_NUM_RE.match(value)
    if m_num and m_num.group(1) and re.search(r"[A-Za-z]", m_num.group(1)):
        value = m_num.group(2)
    return value


def normalize_uplay_schema_with_aliases(entries: Sequence[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    """Normalize Uplay schema entries while retaining original names in `uplayNameAliases`.

    Never collapses two distinct achievements onto the same normalized target ID: if a
    collision occurs, both entries keep their original `name` verbatim.
    """
    names_by_target: Dict[str, set[str]] = {}
    for entry in entries:
        raw_name = str(entry.get("name", "")).strip()
        if not raw_name:
            continue
        target_low = normalize_uplay_achievement_name(raw_name).lower()
        names_by_target.setdefault(target_low, set()).add(raw_name)

    normalized_entries: List[Dict[str, Any]] = []
    for entry in entries:
        out = dict(entry)
        raw_name = out.get("name")
        if not isinstance(raw_name, str) or not raw_name.strip():
            normalized_entries.append(out)
            continue
        original = raw_name.strip()
        target = normalize_uplay_achievement_name(original)
        if len(names_by_target.get(target.lower(), set())) > 1 or not target:
            final_name = original
        else:
            final_name = target

        aliases: List[str] = []
        existing_aliases = out.get("uplayNameAliases")
        if isinstance(existing_aliases, (list, tuple)):
            for alias in existing_aliases:
                if isinstance(alias, str) and alias.strip() and alias.strip() not in aliases:
                    aliases.append(alias.strip())
        if original != final_name and original not in aliases:
            aliases.append(original)

        out["name"] = final_name
        if aliases:
            out["uplayNameAliases"] = aliases
        normalized_entries.append(out)
    return normalized_entries


def merge_uplay_snapshot_entries(
    previous: Optional[Mapping[str, Any]],
    entry: Optional[Mapping[str, Any]],
) -> Dict[str, Any]:
    """Merge two achievement snapshot entries: OR earned, min positive earned_time, max progress."""
    prev_dict = dict(previous) if isinstance(previous, Mapping) else {}
    curr_dict = dict(entry) if isinstance(entry, Mapping) else {}

    def _earned_flag(item: Mapping[str, Any]) -> bool:
        val = item.get("earned")
        if isinstance(val, bool):
            return val
        if isinstance(val, (int, float)):
            return val != 0
        if isinstance(val, str):
            return val.strip().lower() in ("1", "true", "yes")
        return False

    prev_earned = _earned_flag(prev_dict)
    curr_earned = _earned_flag(curr_dict)
    earned = prev_earned or curr_earned

    times: List[int] = []
    for flag, item in ((prev_earned, prev_dict), (curr_earned, curr_dict)):
        if flag:
            ts = normalize_unix_timestamp(item.get("earned_time"), fallback=0)
            if ts > 0:
                times.append(ts)

    merged = {**prev_dict, **curr_dict}
    merged["earned"] = earned
    merged["earned_time"] = min(times) if (earned and times) else 0

    for field_name in ("progress", "max_progress"):
        nums: List[float] = []
        for item in (prev_dict, curr_dict):
            raw_v = item.get(field_name)
            if raw_v is not None and not isinstance(raw_v, bool):
                try:
                    nums.append(float(raw_v))
                except (TypeError, ValueError):
                    pass
        if nums:
            best = max(nums)
            merged[field_name] = int(best) if best.is_integer() else best

    return merged


def align_uplay_snapshot(
    snapshot: Mapping[str, Any],
    resolver: Union[ObjectiveResolver, Any],
) -> Dict[str, Any]:
    """Align raw snapshot keys using an ObjectiveResolver (or callable), merging duplicates safely."""
    resolve_fn = resolver.resolve if isinstance(resolver, ObjectiveResolver) else resolver
    aligned: Dict[str, Any] = {}
    for raw_key, entry in snapshot.items():
        if not isinstance(entry, Mapping):
            continue
        resolved = resolve_fn(raw_key) or str(raw_key).strip()
        if not resolved:
            continue
        if resolved in aligned:
            aligned[resolved] = merge_uplay_snapshot_entries(aligned[resolved], entry)
        else:
            aligned[resolved] = merge_uplay_snapshot_entries(None, entry)
    return aligned
