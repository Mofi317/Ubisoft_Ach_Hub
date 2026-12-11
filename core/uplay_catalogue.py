"""Multi-SKU Ubisoft <-> Steam catalogue, strict zero-false-positive auto-mapper, and circuit breaker.

Strictly read-only on game directories and Windows Registry. Optional online lookups
(Ubisoft+ public vault endpoint) are cached locally for 7 days and guarded by a
30-minute failure circuit breaker.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
import time
import unicodedata
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

UBISOFT_PLUS_VAULT_URL = (
    "https://public-ubiservices.ubi.com/v1/applications/global/webservices/ubisoftplus/vault/products?storefront=ie"
)

CACHE_TTL_SECONDS = 7 * 24 * 3600  # 7 days
CIRCUIT_COOLDOWN_SECONDS = 30 * 60  # 30 minutes

# Curated multi-SKU Ubisoft product ID -> Steam AppID pairings (verified against AW Next / games_db).
BUILTIN_UPLAY_STEAM_PAIRINGS: Tuple[Dict[str, Any], ...] = (
    {"uplay_id": "46", "uplay_name": "Far Cry 3", "steam_appid": "220240", "steam_name": "Far Cry 3"},
    {"uplay_id": "91", "uplay_name": "Tom Clancy's Splinter Cell Blacklist", "steam_appid": "235600", "steam_name": "Tom Clancy's Splinter Cell Blacklist"},
    {"uplay_id": "449", "uplay_name": "Tom Clancy's Splinter Cell Blacklist (Steam)", "steam_appid": "235600", "steam_name": "Tom Clancy's Splinter Cell Blacklist"},
    {"uplay_id": "273", "uplay_name": "Assassin's Creed IV Black Flag", "steam_appid": "242050", "steam_name": "Assassin's Creed IV Black Flag"},
    {"uplay_id": "437", "uplay_name": "Assassin's Creed IV Black Flag (Steam)", "steam_appid": "242050", "steam_name": "Assassin's Creed IV Black Flag"},
    {"uplay_id": "441", "uplay_name": "Assassin's Creed IV Black Flag (RU)", "steam_appid": "242050", "steam_name": "Assassin's Creed IV Black Flag"},
    {"uplay_id": "442", "uplay_name": "Assassin's Creed IV Black Flag (Asia)", "steam_appid": "242050", "steam_name": "Assassin's Creed IV Black Flag"},
    {"uplay_id": "274", "uplay_name": "Watch_Dogs", "steam_appid": "243470", "steam_name": "Watch_Dogs"},
    {"uplay_id": "541", "uplay_name": "Watch_Dogs (Steam)", "steam_appid": "243470", "steam_name": "Watch_Dogs"},
    {"uplay_id": "828", "uplay_name": "Watch_Dogs (Asia Steam)", "steam_appid": "243470", "steam_name": "Watch_Dogs"},
    {"uplay_id": "410", "uplay_name": "Rayman Legends", "steam_appid": "242550", "steam_name": "Rayman Legends"},
    {"uplay_id": "420", "uplay_name": "Far Cry 4", "steam_appid": "298110", "steam_name": "Far Cry 4"},
    {"uplay_id": "856", "uplay_name": "Far Cry 4 (Steam)", "steam_appid": "298110", "steam_name": "Far Cry 4"},
    {"uplay_id": "568", "uplay_name": "Tom Clancy's The Division", "steam_appid": "365590", "steam_name": "Tom Clancy's The Division"},
    {"uplay_id": "720", "uplay_name": "Assassin's Creed Unity", "steam_appid": "289650", "steam_name": "Assassin's Creed Unity"},
    {"uplay_id": "857", "uplay_name": "Assassin's Creed Unity (Steam)", "steam_appid": "289650", "steam_name": "Assassin's Creed Unity"},
    {"uplay_id": "895", "uplay_name": "Assassin's Creed Rogue", "steam_appid": "311560", "steam_name": "Assassin's Creed Rogue"},
    {"uplay_id": "1182", "uplay_name": "Assassin's Creed Rogue (Steam)", "steam_appid": "311560", "steam_name": "Assassin's Creed Rogue"},
    {"uplay_id": "1771", "uplay_name": "Tom Clancy's Ghost Recon Wildlands", "steam_appid": "460930", "steam_name": "Tom Clancy's Ghost Recon Wildlands"},
    {"uplay_id": "3559", "uplay_name": "Tom Clancy's Ghost Recon Wildlands (Steam)", "steam_appid": "460930", "steam_name": "Tom Clancy's Ghost Recon Wildlands"},
    {"uplay_id": "1803", "uplay_name": "Far Cry 5", "steam_appid": "552520", "steam_name": "Far Cry 5"},
    {"uplay_id": "4311", "uplay_name": "Far Cry 5 (Steam)", "steam_appid": "552520", "steam_name": "Far Cry 5"},
    {"uplay_id": "1875", "uplay_name": "Assassin's Creed Syndicate", "steam_appid": "368500", "steam_name": "Assassin's Creed Syndicate"},
    {"uplay_id": "1957", "uplay_name": "Assassin's Creed Syndicate (Steam)", "steam_appid": "368500", "steam_name": "Assassin's Creed Syndicate"},
    {"uplay_id": "2688", "uplay_name": "Watch_Dogs 2", "steam_appid": "447040", "steam_name": "Watch_Dogs 2"},
    {"uplay_id": "3619", "uplay_name": "Watch_Dogs 2 (Steam)", "steam_appid": "447040", "steam_name": "Watch_Dogs 2"},
    {"uplay_id": "3539", "uplay_name": "Assassin's Creed Origins", "steam_appid": "582160", "steam_name": "Assassin's Creed Origins"},
    {"uplay_id": "4923", "uplay_name": "Assassin's Creed Origins (Steam)", "steam_appid": "582160", "steam_name": "Assassin's Creed Origins"},
    {"uplay_id": "4740", "uplay_name": "Avatar: Frontiers of Pandora", "steam_appid": "2840770", "steam_name": "Avatar: Frontiers of Pandora"},
    {"uplay_id": "4932", "uplay_name": "Tom Clancy's The Division 2", "steam_appid": "2221490", "steam_name": "Tom Clancy's The Division 2"},
    {"uplay_id": "5059", "uplay_name": "Assassin's Creed Odyssey", "steam_appid": "812140", "steam_name": "Assassin's Creed Odyssey"},
    {"uplay_id": "5092", "uplay_name": "Assassin's Creed Odyssey (Steam)", "steam_appid": "812140", "steam_name": "Assassin's Creed Odyssey"},
    {"uplay_id": "5210", "uplay_name": "Far Cry New Dawn", "steam_appid": "939960", "steam_name": "Far Cry New Dawn"},
    {"uplay_id": "5211", "uplay_name": "Far Cry New Dawn (Steam)", "steam_appid": "939960", "steam_name": "Far Cry New Dawn"},
    {"uplay_id": "5266", "uplay_name": "Far Cry 6", "steam_appid": "2369390", "steam_name": "Far Cry 6"},
    {"uplay_id": "5405", "uplay_name": "Immortals Fenyx Rising", "steam_appid": "2221920", "steam_name": "Immortals Fenyx Rising"},
    {"uplay_id": "6100", "uplay_name": "Assassin's Creed Mirage", "steam_appid": "3035570", "steam_name": "Assassin's Creed Mirage"},
    {"uplay_id": "6145", "uplay_name": "Prince of Persia The Lost Crown", "steam_appid": "2751000", "steam_name": "Prince of Persia The Lost Crown"},
    {"uplay_id": "7021", "uplay_name": "Prince of Persia The Lost Crown (Complete)", "steam_appid": "2751000", "steam_name": "Prince of Persia The Lost Crown"},
    {"uplay_id": "11903", "uplay_name": "Tom Clancy's Ghost Recon Breakpoint", "steam_appid": "2231380", "steam_name": "Tom Clancy's Ghost Recon Breakpoint"},
    {"uplay_id": "13504", "uplay_name": "Assassin's Creed Valhalla", "steam_appid": "2208920", "steam_name": "Assassin's Creed Valhalla"},
    {"uplay_id": "13505", "uplay_name": "Assassin's Creed Valhalla (Steam)", "steam_appid": "2208920", "steam_name": "Assassin's Creed Valhalla"},
    {"uplay_id": "17903", "uplay_name": "Star Wars Outlaws", "steam_appid": "2842040", "steam_name": "Star Wars Outlaws"},
)

# Titles matching these keywords are non-base products and must never auto-map onto a base game.
_REJECT_PRODUCT_RE = re.compile(
    r"\b(?:demo|trial|beta|alpha|pts|test\s+server|public\s+test|season\s+pass|"
    r"soundtrack|ost|artbook|benchmark|editor|dedicated\s+server|sdk|dlc|pack|starter\s+pack|"
    r"friend(?:'s)?\s+pass|free\s+weekend)\b",
    re.IGNORECASE,
)

# Standalone edition markers that identify a distinct Steam AppID (must NOT be stripped away).
_DISTINCT_EDITION_RE = re.compile(
    r"\b(?:history\s+edition|remastered|resynced|vr|classic|definitive\s+edition|hd)\b",
    re.IGNORECASE,
)

# Storefront / regional / bundle suffixes safe to strip when comparing equivalent base titles.
_STRIP_SUFFIX_RE = re.compile(
    r"(?:\s*[\(\[]\s*(?:steam|uplay|ubisoft\s+connect|epic|egs|ww|eu|us|ru|cis|asia|jp|cn|ww/eu|emea|na|pc)\s*[\)\]])+"
    r"|\s*[-:]?\s*\b(?:standard|deluxe|gold|ultimate|complete|collector(?:'s)?|digital\s+deluxe|"
    r"ubisoft\+|ubisoft\s+connect|pc)\s*(?:edition)?\b\s*$",
    re.IGNORECASE,
)

_NON_ALNUM_RE = re.compile(r"[^\w\s]", re.UNICODE)
_WS_RE = re.compile(r"\s+")


@dataclass(frozen=True)
class CataloguePairing:
    """One verified pairing between a Ubisoft Product ID and a Steam AppID."""

    uplay_id: str
    steam_appid: str
    uplay_name: str = ""
    steam_name: str = ""
    source: str = "builtin"


@dataclass(frozen=True)
class SteamCandidate:
    """Candidate Steam catalog record for strict auto-mapping."""

    steam_appid: str
    name: str


def clean_product_name(name: str) -> str:
    """Normalize a game title for conservative matching without merging distinct editions."""
    text = unicodedata.normalize("NFKC", str(name or ""))
    text = text.replace("™", "").replace("®", "").replace("©", "")
    text = text.replace("_", " ")
    # Iteratively strip trailing storefront/region/bundle tags
    prev = None
    while prev != text:
        prev = text
        text = _STRIP_SUFFIX_RE.sub("", text).strip()
    text = _NON_ALNUM_RE.sub(" ", text)
    text = _WS_RE.sub(" ", text).strip().casefold()
    return text


def is_rejected_product_title(name: str) -> bool:
    """Return True if a title represents a demo, beta, PTS, season pass, or soundtrack."""
    return bool(_REJECT_PRODUCT_RE.search(str(name or "")))


def choose_candidate(
    uplay_name: str,
    steam_candidates: Sequence[SteamCandidate],
) -> Optional[SteamCandidate]:
    """Zero-false-positive strict matcher from a Ubisoft title to a single Steam candidate.

    Rules (aligned with AW Next `uplayAutoMap.js:chooseCandidate`):
    1. Reject non-game products (demos, betas, PTS, season passes, soundtracks, etc.) on
       either side.
    2. Never fold distinct standalone editions (e.g. `History Edition`, `Remastered`, `VR`,
       `Classic`) onto a base title or vice versa.
    3. Require an exact normalized title match (`clean_product_name`).
    4. Refuse ambiguous matches if more than one distinct `steam_appid` matches equally.
    """
    if not uplay_name or is_rejected_product_title(uplay_name):
        return None

    target_norm = clean_product_name(uplay_name)
    if not target_norm:
        return None
    target_editions = {m.group(0).casefold() for m in _DISTINCT_EDITION_RE.finditer(uplay_name)}

    matched: Dict[str, SteamCandidate] = {}
    for cand in steam_candidates:
        if not cand.steam_appid or not cand.name:
            continue
        if is_rejected_product_title(cand.name):
            continue
        cand_editions = {m.group(0).casefold() for m in _DISTINCT_EDITION_RE.finditer(cand.name)}
        if cand_editions != target_editions:
            continue
        if clean_product_name(cand.name) == target_norm:
            matched[str(cand.steam_appid).strip()] = cand

    if len(matched) == 1:
        return next(iter(matched.values()))
    return None


class NetworkCircuitBreaker:
    """Simple time-window circuit breaker preventing repeated hits to unreachable hosts."""

    def __init__(self, cooldown_sec: float = CIRCUIT_COOLDOWN_SECONDS, clock: Callable[[], float] = time.monotonic) -> None:
        self.cooldown_sec = max(1.0, float(cooldown_sec))
        self._clock = clock
        self._open_until: Dict[str, float] = {}

    def is_open(self, host_key: str) -> bool:
        until = self._open_until.get(host_key, 0.0)
        if until <= 0.0:
            return False
        if self._clock() >= until:
            self._open_until.pop(host_key, None)
            return False
        return True

    def record_failure(self, host_key: str) -> None:
        self._open_until[host_key] = self._clock() + self.cooldown_sec

    def record_success(self, host_key: str) -> None:
        self._open_until.pop(host_key, None)


class UplaySteamCatalogue:
    """Unified multi-SKU lookup table combining built-in pairings, games_db.json, and optional cache."""

    def __init__(
        self,
        games_db: Optional[Mapping[str, Any]] = None,
        extra_pairings: Optional[Iterable[Mapping[str, Any]]] = None,
        cache_path: Optional[Path] = None,
        circuit_breaker: Optional[NetworkCircuitBreaker] = None,
    ) -> None:
        self._by_uplay: Dict[str, CataloguePairing] = {}
        self._by_steam: Dict[str, List[str]] = {}
        self.cache_path = Path(cache_path) if cache_path else None
        self.circuit_breaker = circuit_breaker or NetworkCircuitBreaker()

        for row in BUILTIN_UPLAY_STEAM_PAIRINGS:
            self._add_pairing(
                CataloguePairing(
                    uplay_id=str(row["uplay_id"]).strip(),
                    steam_appid=str(row["steam_appid"]).strip(),
                    uplay_name=str(row.get("uplay_name", "")),
                    steam_name=str(row.get("steam_name", "")),
                    source="builtin",
                )
            )

        if games_db:
            games = games_db.get("games", []) if isinstance(games_db, Mapping) else []
            for game in games:
                if not isinstance(game, Mapping):
                    continue
                steam_id = str(game.get("steam_appid", "")).strip()
                gname = str(game.get("name", "")).strip()
                if not steam_id:
                    continue
                for uid in game.get("uplay_ids", []) or []:
                    uid_s = str(uid).strip()
                    if uid_s:
                        self._add_pairing(
                            CataloguePairing(
                                uplay_id=uid_s,
                                steam_appid=steam_id,
                                uplay_name=gname,
                                steam_name=gname,
                                source="games_db",
                            )
                        )

        if extra_pairings:
            for row in extra_pairings:
                uid_s = str(row.get("uplay_id", "")).strip()
                sid_s = str(row.get("steam_appid", "")).strip()
                if uid_s and sid_s:
                    self._add_pairing(
                        CataloguePairing(
                            uplay_id=uid_s,
                            steam_appid=sid_s,
                            uplay_name=str(row.get("uplay_name", "")),
                            steam_name=str(row.get("steam_name", "")),
                            source=str(row.get("source", "custom")),
                        )
                    )

    def _add_pairing(self, pairing: CataloguePairing) -> None:
        self._by_uplay[pairing.uplay_id] = pairing
        siblings = self._by_steam.setdefault(pairing.steam_appid, [])
        if pairing.uplay_id not in siblings:
            siblings.append(pairing.uplay_id)

    def steam_appid_for_uplay(self, uplay_id: str) -> Optional[str]:
        rec = self._by_uplay.get(str(uplay_id).strip())
        return rec.steam_appid if rec else None

    def siblings_for_steam(self, steam_appid: str) -> Tuple[str, ...]:
        return tuple(self._by_steam.get(str(steam_appid).strip(), ()))

    def siblings_for_uplay(self, uplay_id: str) -> Tuple[str, ...]:
        sid = self.steam_appid_for_uplay(uplay_id)
        if not sid:
            uid = str(uplay_id).strip()
            return (uid,) if uid else ()
        return self.siblings_for_steam(sid)

    def get_pairing(self, uplay_id: str) -> Optional[CataloguePairing]:
        return self._by_uplay.get(str(uplay_id).strip())

    def fetch_ubisoft_vault_titles(
        self,
        *,
        fetcher: Optional[Callable[[str, float], bytes]] = None,
        timeout: float = 10.0,
        now_ts: Optional[float] = None,
    ) -> Dict[str, str]:
        """Fetch/read cached `uplay_id -> title` map from Ubisoft+ public vault API.

        Uses 7-day local JSON cache (when `cache_path` is provided) and 30-min circuit breaker.
        """
        current_time = time.time() if now_ts is None else float(now_ts)
        if self.cache_path and self.cache_path.is_file():
            try:
                cached = json.loads(self.cache_path.read_text(encoding="utf-8"))
                fetched_at = float(cached.get("fetched_at", 0.0))
                items = cached.get("titles", {})
                if isinstance(items, dict) and (current_time - fetched_at) < CACHE_TTL_SECONDS:
                    return {str(k): str(v) for k, v in items.items()}
            except (OSError, ValueError, TypeError):
                pass

        host_key = "public-ubiservices.ubi.com"
        if self.circuit_breaker.is_open(host_key):
            return {}

        def _default_fetch(url: str, to: float) -> bytes:
            req = urllib.request.Request(
                url,
                headers={"User-Agent": "UbisoftAchHub/1.0", "Accept": "application/json"},
            )
            with urllib.request.urlopen(req, timeout=to) as resp:
                return resp.read()

        raw_fetcher = fetcher or _default_fetch
        try:
            raw = raw_fetcher(UBISOFT_PLUS_VAULT_URL, timeout)
            payload = json.loads(raw.decode("utf-8", errors="replace"))
        except (OSError, urllib.error.URLError, ValueError):
            self.circuit_breaker.record_failure(host_key)
            return {}

        self.circuit_breaker.record_success(host_key)
        titles: Dict[str, str] = {}
        products = payload if isinstance(payload, list) else payload.get("products", [])
        if isinstance(products, list):
            for prod in products:
                if not isinstance(prod, Mapping):
                    continue
                pid = prod.get("uplayId") or prod.get("productId") or prod.get("id")
                title = prod.get("title") or prod.get("name")
                if pid is not None and str(pid).strip().isdigit() and isinstance(title, str) and title.strip():
                    titles[str(pid).strip()] = title.strip()

        if self.cache_path and titles:
            self._write_cache_atomic(self.cache_path, {"fetched_at": current_time, "titles": titles})
        return titles

    @staticmethod
    def _write_cache_atomic(path: Path, payload: Dict[str, Any]) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=".ucat_", suffix=".tmp", dir=str(path.parent))
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
                json.dump(payload, fh, indent=2, ensure_ascii=False)
                fh.write("\n")
            os.replace(tmp_path, path)
        except Exception:
            if tmp_path.exists():
                try:
                    tmp_path.unlink()
                except OSError:
                    pass
            raise
