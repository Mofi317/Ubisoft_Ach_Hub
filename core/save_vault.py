"""Read-Only Game Save Backup & Restore Vault.

Creates timestamped backup snapshots of player savegame directories under:
    <HubRoot>\\save_vault\\<game_key>\\<timestamp>\\
with a SHA-256 verified metadata.json manifest. Never deletes or overwrites
game executables (.exe) or DLLs (.dll).
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import tempfile
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

from core.gse_writer import default_appdata_root

SKIPPED_BINARY_EXTENSIONS = frozenset({".exe", ".dll"})
IN_FOLDER_SAVE_CANDIDATES = ("Saves", "Profile", "save3dmgames")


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


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _atomic_write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".vault_", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        os.replace(tmp_path, path)
    except Exception:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise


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

    # 1. In-folder save directories (read-only check)
    if game_dir:
        gdir = Path(game_dir)
        for sub in IN_FOLDER_SAVE_CANDIDATES:
            cand = gdir / sub
            if cand.is_dir():
                _add(f"Game Folder / {sub}", cand)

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

        key_clean = game_key.strip() or "unknown_game"
        ts = time.strftime("%Y%m%d_%H%M%S", time.localtime())
        snap_dir = self.vault_root / key_clean / ts
        suffix_idx = 1
        while snap_dir.exists():
            snap_dir = self.vault_root / key_clean / f"{ts}_{suffix_idx}"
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
    ) -> RestoreResult:
        """Restore a snapshot into its original save folder (or override) after SHA-256 checks.

        Never deletes or overwrites game executables (.exe) or DLLs (.dll).
        """
        snap_dir = Path(snapshot.snapshot_dir)
        data_dir = snap_dir / "data"
        if not data_dir.is_dir():
            raise FileNotFoundError(f"Snapshot data directory missing: {data_dir}")

        target_dir = Path(target_dir_override) if target_dir_override else Path(snapshot.source_dir)
        target_dir.mkdir(parents=True, exist_ok=True)

        # Verify snapshot integrity before restoring any files
        if verify_hashes:
            for entry in snapshot.files:
                src_file = data_dir / Path(entry.rel_path)
                if not src_file.is_file():
                    raise FileNotFoundError(f"Snapshot file missing: {src_file}")
                actual = _sha256_file(src_file)
                if actual != entry.sha256:
                    raise IOError(
                        f"Snapshot integrity check failed for '{entry.rel_path}': "
                        f"expected {entry.sha256}, got {actual}"
                    )

        restored = 0
        skipped = 0
        for entry in snapshot.files:
            rel = Path(entry.rel_path)
            if rel.suffix.lower() in SKIPPED_BINARY_EXTENSIONS:
                skipped += 1
                continue
            src_file = data_dir / rel
            dst_file = target_dir / rel
            dst_file.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp_name = tempfile.mkstemp(prefix=".restore_", suffix=".tmp", dir=str(dst_file.parent))
            tmp_path = Path(tmp_name)
            try:
                os.close(fd)
                shutil.copy2(src_file, tmp_path)
                os.replace(tmp_path, dst_file)
            except Exception:
                if tmp_path.exists():
                    try:
                        tmp_path.unlink()
                    except OSError:
                        pass
                raise
            restored += 1

        return RestoreResult(
            snapshot_id=snapshot.snapshot_id,
            target_dir=target_dir,
            restored_files=restored,
            skipped_files=skipped,
            message=f"Restored {restored} save file(s) to '{target_dir}'.",
        )
