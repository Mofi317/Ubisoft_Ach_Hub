"""Read-Only Game Save Backup & Restore Vault.

Creates timestamped backup snapshots of player savegame directories under:
    <HubRoot>\\save_vault\\<game_key>\\<timestamp>\\
with a SHA-256 verified metadata.json manifest. Never deletes or overwrites
game executables (.exe) or DLLs (.dll).
"""

from __future__ import annotations

import hashlib
import json
import ntpath
import os
import re
import shutil
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

from core.atomic_io import (
    atomic_copy_file,
    atomic_write_json as _core_atomic_write_json,
)
from core.gse_writer import default_appdata_root

SKIPPED_BINARY_EXTENSIONS = frozenset({".exe", ".dll"})
IN_FOLDER_SAVE_CANDIDATES = ("Saves", "Profile", "save3dmgames")
_UNSAFE_KEY_CHARS_RE = re.compile(r'[<>:"/\\|?*\x00-\x1f]')


def sanitize_game_key(game_key: str) -> str:
    """Validate and return a safe single-segment directory key for SaveVault."""
    raw = str(game_key or "").strip()
    if not raw:
        return "unknown_game"
    if (
        ".." in raw
        or "/" in raw
        or "\\" in raw
        or ":" in raw
        or _UNSAFE_KEY_CHARS_RE.search(raw)
        or raw in (".", "..")
    ):
        raise ValueError(f"Unsafe game_key for SaveVault: {game_key!r}")
    return raw


def _safe_resolve_under(base_dir: Path, rel_path: str | Path) -> Path:
    """Resolve `rel_path` strictly inside `base_dir`, blocking traversal and absolute paths."""
    raw_str = str(rel_path or "").strip()
    if not raw_str or "\x00" in raw_str:
        raise ValueError(f"Invalid snapshot entry path: {rel_path!r}")
    if ntpath.isabs(raw_str) or raw_str.startswith(("/", "\\")):
        raise ValueError(f"Absolute snapshot entry path blocked: {rel_path!r}")
    rel = Path(raw_str)
    if rel.is_absolute() or ".." in rel.parts:
        raise ValueError(f"Path traversal in snapshot entry blocked: {rel_path!r}")
    base_resolved = Path(base_dir).resolve()
    candidate = (base_resolved / rel).resolve()
    if not candidate.is_relative_to(base_resolved) or candidate == base_resolved:
        raise ValueError(f"Snapshot entry escapes base directory: {rel_path!r}")
    return candidate


@dataclass(frozen=True)
class DetectedSaveFolder:
    """Candidate savegame folder detected for a Ubisoft game."""

    label: str
    path: Path
    exists: bool


@dataclass(frozen=True)
class SnapshotFileEntry:
    """Single file entry tracked in a snapshot's metadata.json."""

    rel_path: str
    size: int
    sha256: str


@dataclass(frozen=True)
class SnapshotMetadata:
    """Manifest metadata for a savegame snapshot stored in save_vault."""

    snapshot_id: str
    game_key: str
    game_name: str
    timestamp: str
    source_dir: str
    snapshot_dir: str
    files_count: int
    total_bytes: int
    note: str = ""
    files: List[SnapshotFileEntry] = field(default_factory=list)


@dataclass(frozen=True)
class RestoreResult:
    """Outcome of restoring a savegame snapshot."""

    snapshot_id: str
    target_dir: Path
    restored_files: int
    skipped_files: int
    message: str
    safety_backup_id: Optional[str] = None


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _atomic_write_json(path: Path, payload: Any) -> None:
    _core_atomic_write_json(path, payload, prefix=".vault_")


def _decode_codex_ini_bytes(raw_bytes: bytes) -> str:
    """Decode `codex.ini` using UTF-8-SIG first, falling back to CP1252 / Windows MBCS."""
    encodings = ("utf-8-sig", "cp1252", "mbcs") if os.name == "nt" else ("utf-8-sig", "cp1252")
    for enc in encodings:
        try:
            return raw_bytes.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
    fallback_enc = "mbcs" if os.name == "nt" else "cp1252"
    return raw_bytes.decode(fallback_enc, errors="replace")


def _resolve_safe_codex_prefix_dir(pref: str, codex_saves_root: Path) -> Optional[Path]:
    """Validate a `codex.ini` prefix strictly as a single safe subdirectory under `codex_saves_root`."""
    cleaned = str(pref or "").strip()
    if not cleaned:
        return None
    if (
        cleaned in (".", "..")
        or ".." in cleaned
        or ":" in cleaned
        or "/" in cleaned
        or "\\" in cleaned
        or ntpath.isabs(cleaned)
        or Path(cleaned).is_absolute()
        or _UNSAFE_KEY_CHARS_RE.search(cleaned)
    ):
        return None
    try:
        root_resolved = codex_saves_root.resolve()
        candidate_path = codex_saves_root / cleaned
        candidate_resolved = candidate_path.resolve()
        if candidate_resolved == root_resolved or not candidate_resolved.is_relative_to(root_resolved):
            return None
    except (OSError, ValueError):
        return None
    return candidate_path


def detect_save_folders(
    game: Dict[str, Any],
    game_dir: Optional[Path] = None,
    appdata_root: Optional[Path] = None,
) -> List[DetectedSaveFolder]:
    """Detect common savegame folders for a game (read-only existence check)."""
    appdata = Path(appdata_root) if appdata_root else default_appdata_root()
    candidates: List[DetectedSaveFolder] = []
    seen = set()

    def _add(label: str, path: Path) -> None:
        key = str(path).lower()
        if key in seen:
            return
        seen.add(key)
        candidates.append(DetectedSaveFolder(label=label, path=path, exists=path.is_dir()))

    # 1. In-folder save directories & side-loaded codex.ini prefix (read-only check)
    codex_saves_root = appdata / "uplay" / "CODEX" / "Saves"
    codex_targets: List[tuple[str, Path]] = []
    seen_prefixes: set[str] = set()
    if game_dir:
        gdir = Path(game_dir)
        for sub in IN_FOLDER_SAVE_CANDIDATES:
            cand = gdir / sub
            if cand.is_dir():
                _add(f"Game Folder / {sub}", cand)
        for ini_dir in (gdir, gdir / "bin", gdir / "bin_plus"):
            for ini_name in ("codex.ini", "CODEX.ini"):
                ini_path = ini_dir / ini_name
                if ini_path.is_file():
                    try:
                        raw_ini = _decode_codex_ini_bytes(ini_path.read_bytes())
                        for ln in raw_ini.splitlines():
                            stripped = ln.strip()
                            if not stripped or stripped.startswith((";", "#")) or "=" not in stripped:
                                continue
                            k_part, v_part = stripped.split("=", 1)
                            if k_part.strip().lower() != "prefix":
                                continue
                            pref = v_part.strip()
                            safe_dir = _resolve_safe_codex_prefix_dir(pref, codex_saves_root)
                            if safe_dir is not None and pref not in seen_prefixes:
                                seen_prefixes.add(pref)
                                codex_targets.append((pref, safe_dir))
                    except OSError:
                        pass

    for pref, safe_dir in codex_targets:
        _add(f"AppData uplay CODEX Saves ({pref})", safe_dir)
    if not codex_targets and codex_saves_root.is_dir():
        _add("AppData uplay CODEX Saves", codex_saves_root)

    # 2. AppData emulator & Uplay save directories across all configured Uplay IDs
    uplay_ids = [str(uid).strip() for uid in game.get("uplay_ids", []) if str(uid).strip()]
    for uid in uplay_ids:
        _add(f"R1 UplayEmu Saves ({uid})", appdata / "R1 UplayEmu Saves" / uid)
        _add(f"Goldberg UplayEmu Saves ({uid})", appdata / "Goldberg UplayEmu Saves" / uid)
        uplay_sub = appdata / "uplay" / uid
        if uplay_sub.is_dir():
            _add(f"AppData uplay ({uid})", uplay_sub)

    _add("AppData uplay (root)", appdata / "uplay")
    return candidates


class SaveVault:
    """Manages timestamped savegame snapshots and verified 1-click restores."""

    def __init__(self, vault_root: Path) -> None:
        self.vault_root = Path(vault_root)

    def create_snapshot(
        self,
        game_key: str,
        source_dir: Path,
        game_name: str = "",
        note: str = "",
    ) -> SnapshotMetadata:
        """Copy save files from source_dir into save_vault/<game_key>/<timestamp>/data/."""
        src = Path(source_dir)
        if not src.is_dir():
            raise FileNotFoundError(f"Save directory does not exist: {src}")

        key_clean = sanitize_game_key(game_key)
        ts = time.strftime("%Y%m%d_%H%M%S", time.localtime())
        snap_dir = _safe_resolve_under(self.vault_root, Path(key_clean) / ts)
        suffix_idx = 1
        while snap_dir.exists():
            snap_dir = _safe_resolve_under(self.vault_root, Path(key_clean) / f"{ts}_{suffix_idx}")
            suffix_idx += 1

        data_dir = snap_dir / "data"
        data_dir.mkdir(parents=True, exist_ok=True)

        entries: List[SnapshotFileEntry] = []
        total_bytes = 0
        for item in sorted(src.rglob("*")):
            if not item.is_file():
                continue
            # Never copy game executables or DLLs into a save snapshot
            if item.suffix.lower() in SKIPPED_BINARY_EXTENSIONS:
                continue
            rel = item.relative_to(src)
            dest = data_dir / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(item, dest)
            size = dest.stat().st_size
            total_bytes += size
            entries.append(
                SnapshotFileEntry(
                    rel_path=rel.as_posix(),
                    size=size,
                    sha256=_sha256_file(dest),
                )
            )

        meta = SnapshotMetadata(
            snapshot_id=f"{key_clean}/{snap_dir.name}",
            game_key=key_clean,
            game_name=game_name or key_clean,
            timestamp=time.strftime("%Y-%m-%d %H:%M:%S", time.localtime()),
            source_dir=str(src.resolve()),
            snapshot_dir=str(snap_dir),
            files_count=len(entries),
            total_bytes=total_bytes,
            note=note,
            files=entries,
        )
        _atomic_write_json(
            snap_dir / "metadata.json",
            {
                **{k: v for k, v in asdict(meta).items() if k != "files"},
                "files": [asdict(f) for f in entries],
            },
        )
        return meta

    def list_snapshots(self, game_key: Optional[str] = None) -> List[SnapshotMetadata]:
        """List all recorded snapshots (newest first), optionally filtered by game_key."""
        if not self.vault_root.is_dir():
            return []

        search_roots = (
            [self.vault_root / game_key]
            if game_key
            else [p for p in self.vault_root.iterdir() if p.is_dir()]
        )

        snapshots: List[SnapshotMetadata] = []
        for g_root in search_roots:
            if not g_root.is_dir():
                continue
            for snap_dir in g_root.iterdir():
                meta_path = snap_dir / "metadata.json"
                if not meta_path.is_file():
                    continue
                try:
                    raw = json.loads(meta_path.read_text(encoding="utf-8"))
                    files = [SnapshotFileEntry(**f) for f in raw.get("files", []) if isinstance(f, dict)]
                    snapshots.append(
                        SnapshotMetadata(
                            snapshot_id=str(raw.get("snapshot_id", f"{g_root.name}/{snap_dir.name}")),
                            game_key=str(raw.get("game_key", g_root.name)),
                            game_name=str(raw.get("game_name", g_root.name)),
                            timestamp=str(raw.get("timestamp", "")),
                            source_dir=str(raw.get("source_dir", "")),
                            snapshot_dir=str(snap_dir),
                            files_count=int(raw.get("files_count", len(files))),
                            total_bytes=int(raw.get("total_bytes", 0)),
                            note=str(raw.get("note", "")),
                            files=files,
                        )
                    )
                except (OSError, ValueError, TypeError):
                    continue

        snapshots.sort(key=lambda s: s.snapshot_dir, reverse=True)
        return snapshots

    def restore_snapshot(
        self,
        snapshot: SnapshotMetadata,
        target_dir_override: Optional[Path] = None,
        verify_hashes: bool = True,
        create_safety_backup: bool = True,
    ) -> RestoreResult:
        """Restore a snapshot into its original save folder (or override) after SHA-256 & path checks.

        Never deletes or overwrites game executables (.exe) or DLLs (.dll), rejects path
        traversal / absolute `rel_path` entries, and creates an automatic pre-restore safety
        snapshot when `target_dir` already contains save files.
        """
        snap_dir = Path(snapshot.snapshot_dir)
        data_dir = snap_dir / "data"
        if not data_dir.is_dir():
            raise FileNotFoundError(f"Snapshot data directory missing: {data_dir}")

        target_dir = Path(target_dir_override) if target_dir_override else Path(snapshot.source_dir)
        target_dir.mkdir(parents=True, exist_ok=True)

        # 1. Validate ALL entry paths strictly inside data_dir and target_dir before touching disk
        validated_entries: List[tuple[SnapshotFileEntry, Path, Path]] = []
        for entry in snapshot.files:
            src_file = _safe_resolve_under(data_dir, entry.rel_path)
            dst_file = _safe_resolve_under(target_dir, entry.rel_path)
            validated_entries.append((entry, src_file, dst_file))

        # 2. Verify snapshot integrity before creating safety backup or restoring any files
        if verify_hashes:
            for entry, src_file, _dst_file in validated_entries:
                if not src_file.is_file():
                    raise FileNotFoundError(f"Snapshot file missing: {src_file}")
                actual = _sha256_file(src_file)
                if actual != entry.sha256:
                    raise IOError(
                        f"Snapshot integrity check failed for '{entry.rel_path}': "
                        f"expected {entry.sha256}, got {actual}"
                    )

        # 3. Pre-restore safety snapshot of existing save files in target_dir
        safety_backup_id: Optional[str] = None
        if create_safety_backup and target_dir.is_dir():
            has_existing_saves = any(
                item.is_file() and item.suffix.lower() not in SKIPPED_BINARY_EXTENSIONS
                for item in target_dir.rglob("*")
            )
            if has_existing_saves:
                safe_key = sanitize_game_key(snapshot.game_key)
                safety_meta = self.create_snapshot(
                    game_key=safe_key,
                    source_dir=target_dir,
                    game_name=snapshot.game_name or safe_key,
                    note=f"Pre-restore safety snapshot before restoring {snapshot.snapshot_id}",
                )
                safety_backup_id = safety_meta.snapshot_id

        restored = 0
        skipped = 0
        for entry, src_file, dst_file in validated_entries:
            if dst_file.suffix.lower() in SKIPPED_BINARY_EXTENSIONS:
                skipped += 1
                continue
            atomic_copy_file(src_file, dst_file, prefix=".restore_")
            restored += 1

        safety_note = f" (pre-restore safety snapshot: {safety_backup_id})" if safety_backup_id else ""
        return RestoreResult(
            snapshot_id=snapshot.snapshot_id,
            target_dir=target_dir,
            restored_files=restored,
            skipped_files=skipped,
            message=f"Restored {restored} save file(s) to '{target_dir}'{safety_note}.",
            safety_backup_id=safety_backup_id,
        )
