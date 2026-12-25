"""General-purpose, architecture-aware file deployment, backup, and restore manager.

Supports copy, update (hash-checked), replace, remove, folder deployment, backup,
and restore operations between user-selected source and destination directories,
with dry-run previews, atomic writes, NTFS read-only clearing, SHA-256 hash
verification, persistent backup manifests, and full operation logging.

Optional filename restriction checking is opt-in via `enforce_restrictions=True`
(default `False`).
"""

from __future__ import annotations

import errno
import hashlib
import json
import logging
import time
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from core.atomic_io import (
    atomic_copy_file as _core_atomic_copy_file,
    atomic_write_json as _core_atomic_write_json,
    clear_readonly_attribute as _clear_readonly_attr,
    quarantine_corrupt_file,
    read_text_with_retry,
)
from core.detector import ORBIT_DLLS, R1_DLLS, R2_DLLS, inspect_pe_file
from core.pe_detector import is_ali213_emulator_dll

_LOGGER = logging.getLogger("ubisoft_ach_hub")

LogCallback = Callable[[str], None]
ConfirmCallback = Callable[[str], bool]

# Isolated restriction: protected Ubisoft DRM/launcher loader filenames.
PROTECTED_DRM_LOADERS = frozenset(name.lower() for name in (*R1_DLLS, *R2_DLLS, *ORBIT_DLLS))

# Proxy original-loader target filenames that must never wrap an anti-rename ALI213 emulator DLL
PROXY_ORIG_LOADER_NAMES = frozenset(
    {
        "uplay_r1_orig32.dll",
        "uplay_r1_orig64.dll",
        "uplay_r2_orig32.dll",
        "uplay_r2_orig64.dll",
    }
)

ARCH_DIR_ALIASES: Dict[str, Tuple[str, ...]] = {
    "x86": ("x86", "win32", "32bit", "32-bit", "i386"),
    "x64": ("x64", "amd64", "win64", "64bit", "64-bit", "x86_64"),
}


class RestrictedTargetError(ValueError):
    """Raised when an isolated restricted target (protected DRM loader) is requested."""


class ConfirmationRequiredError(PermissionError):
    """Raised when a destructive operation is attempted without user confirmation."""


@dataclass(frozen=True)
class BackupEntry:
    """Metadata for a single backed-up file stored in the backup manifest."""

    backup_id: str
    timestamp: str
    original_path: str
    backup_path: str
    sha256: str
    size: int
    operation: str
    note: str = ""


@dataclass(frozen=True)
class OperationRecord:
    """Persistent log record for a file deployment operation."""

    operation_id: str
    timestamp: str
    action: str  # copy | update | replace | remove | backup | restore
    source_path: Optional[str]
    dest_path: str
    status: str  # completed | skipped | dry_run | failed | blocked
    dry_run: bool
    source_sha256: Optional[str] = None
    dest_sha256: Optional[str] = None
    backup_id: Optional[str] = None
    message: str = ""


@dataclass(frozen=True)
class DeploymentResult:
    """Result of a single file deployment, backup, removal, or restore operation."""

    action: str
    status: str  # completed | skipped | dry_run | failed | blocked
    source_path: Optional[Path]
    dest_path: Path
    source_sha256: Optional[str] = None
    dest_sha256: Optional[str] = None
    backup_entry: Optional[BackupEntry] = None
    dry_run: bool = False
    message: str = ""


@dataclass
class BatchDeploymentResult:
    """Aggregated outcome of deploying a directory."""

    source_dir: Path
    dest_dir: Path
    selected_source_dir: Path
    target_arch: Optional[str]
    mode: str
    dry_run: bool
    results: List[DeploymentResult] = field(default_factory=list)
    batch_id: Optional[str] = None

    @property
    def completed_count(self) -> int:
        return sum(1 for r in self.results if r.status == "completed")

    @property
    def skipped_count(self) -> int:
        return sum(1 for r in self.results if r.status == "skipped")

    @property
    def dry_run_count(self) -> int:
        return sum(1 for r in self.results if r.status == "dry_run")

    @property
    def failed_count(self) -> int:
        return sum(1 for r in self.results if r.status in ("failed", "blocked"))


@dataclass(frozen=True)
class BatchDeploymentRecord:
    """Persistent record of a recursive `deploy_folder` operation for full 1-click rollback."""

    batch_id: str
    timestamp: str
    source_dir: str
    dest_dir: str
    created_files: List[str] = field(default_factory=list)
    replaced_files: List[Dict[str, str]] = field(default_factory=list)  # [{original_path, backup_id}]
    created_dirs: List[str] = field(default_factory=list)
    restored: bool = False
    restored_at: Optional[str] = None
    status: str = "completed"  # in_progress | completed | partial | failed
    created_file_hashes: Dict[str, str] = field(default_factory=dict)  # {path: sha256_at_deploy}


@dataclass(frozen=True)
class BatchRestoreReport:
    """Detailed outcome of restoring a `deploy_folder` batch."""

    batch_id: str
    status: str  # completed | partial | failed | dry_run
    restored_files: List[str] = field(default_factory=list)
    deleted_files: List[str] = field(default_factory=list)
    removed_dirs: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    dry_run: bool = False
    message: str = ""
    preserved_modified_files: List[str] = field(default_factory=list)


def compute_sha256(file_path: Path, chunk_size: int = 65536) -> str:
    """Compute the lowercase hex SHA-256 digest of a file."""
    digest = hashlib.sha256()
    with Path(file_path).open("rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def is_protected_drm_loader(path: Path) -> bool:
    """Return True if path's filename matches an isolated protected DRM loader DLL."""
    return Path(path).name.lower() in PROTECTED_DRM_LOADERS


def _utc_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _atomic_write_json(path: Path, payload: Any) -> None:
    _core_atomic_write_json(path, payload, prefix=".json_")


def _atomic_copy_file(source: Path, dest: Path) -> None:
    """Atomically copy source to dest via a temp file with fsync + retry."""
    _core_atomic_copy_file(source, dest, prefix=".deploy_")


def select_arch_source(source_dir: Path, target_arch: Optional[str]) -> Path:
    """Resolve an architecture-specific subdirectory (e.g. x86/ or x64/) if present."""
    base = Path(source_dir)
    if not target_arch or not base.is_dir():
        return base

    norm = target_arch.strip().lower()
    aliases = ARCH_DIR_ALIASES.get(norm, (norm,))
    try:
        subdirs = {p.name.lower(): p for p in base.iterdir() if p.is_dir()}
    except OSError:
        return base

    for alias in aliases:
        if alias in subdirs:
            return subdirs[alias]
    return base


def _other_arch(arch: Optional[str]) -> Optional[str]:
    if not arch:
        return None
    norm = arch.strip().lower()
    if norm == "x86":
        return "x64"
    if norm == "x64":
        return "x86"
    return None


def filter_files_for_arch(
    source_dir: Path,
    target_arch: Optional[str],
    recursive: bool = True,
) -> Tuple[Path, List[Tuple[Path, Path]]]:
    """Select files from source_dir compatible with target_arch.

    - If source_dir contains a matching architecture subdirectory (e.g. x86/ or x64/),
      that subdirectory is used as the deployment root.
    - Otherwise, if target_arch is specified, opposite-architecture subdirectories
      and opposite-architecture PE binaries (.dll/.exe) are skipped while matching PE
      binaries and non-PE assets (e.g. .ini, .json, .txt) are included.
    """
    selected_root = select_arch_source(Path(source_dir), target_arch)
    opposite = _other_arch(target_arch)
    opposite_dir_names = set(ARCH_DIR_ALIASES.get(opposite, ())) if opposite else set()

    files: List[Tuple[Path, Path]] = []
    iterator = selected_root.rglob("*") if recursive else selected_root.iterdir()
    for item in sorted(iterator):
        if not item.is_file():
            continue
        rel = item.relative_to(selected_root)
        # Skip opposite-arch subdirectories when deploying from a mixed root
        if opposite_dir_names and any(part.lower() in opposite_dir_names for part in rel.parts[:-1]):
            continue
        # If target_arch is known and file is a PE binary, verify its architecture matches
        if target_arch and item.suffix.lower() in (".dll", ".exe"):
            pe = inspect_pe_file(item)
            if pe.is_pe and pe.arch and pe.arch.lower() != target_arch.lower():
                continue
        files.append((item, rel))

    return selected_root, files


class FileDeployer:
    """Manages file deployment, backup, restore, and persistent operation logging."""

    def __init__(
        self,
        backup_root: Path,
        log_path: Optional[Path] = None,
        on_log: Optional[LogCallback] = None,
        enforce_restrictions: bool = False,
    ) -> None:
        self.backup_root = Path(backup_root)
        self.manifest_path = self.backup_root / "manifest.json"
        self.batches_path = self.backup_root / "batch_deployments.json"
        self.log_path = Path(log_path) if log_path else self.backup_root / "operation_log.json"
        self._on_log = on_log
        self.enforce_restrictions = bool(enforce_restrictions)

    def _emit_log(self, msg: str) -> None:
        if self._on_log:
            self._on_log(msg)

    def _load_json_list_safe(self, path: Path, label: str) -> List[Dict[str, Any]]:
        if not path.is_file():
            return []
        try:
            data = json.loads(read_text_with_retry(path, encoding="utf-8-sig"))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            backup = quarantine_corrupt_file(path, move=True)
            warn_msg = (
                f"[FileDeployer] Corrupt {label} at '{path}' ({exc}); "
                f"quarantined to '{backup}' to prevent silent data loss."
            )
            _LOGGER.warning(warn_msg)
            self._emit_log(warn_msg)
            return []
        except OSError as exc:
            warn_msg = f"[FileDeployer] Could not read {label} at '{path}': {exc}"
            _LOGGER.warning(warn_msg)
            self._emit_log(warn_msg)
            raise

        if not isinstance(data, list):
            backup = quarantine_corrupt_file(path, move=True)
            warn_msg = (
                f"[FileDeployer] Invalid {label} root type ({type(data).__name__}) at '{path}'; "
                f"quarantined to '{backup}'."
            )
            _LOGGER.warning(warn_msg)
            self._emit_log(warn_msg)
            return []
        return data

    def _load_manifest(self) -> List[Dict[str, Any]]:
        return self._load_json_list_safe(self.manifest_path, "backup manifest")

    def _save_manifest(self, entries: List[Dict[str, Any]]) -> None:
        _atomic_write_json(self.manifest_path, entries)

    def _load_batches_raw(self) -> List[Dict[str, Any]]:
        return self._load_json_list_safe(self.batches_path, "batch deployments journal")

    def _save_batches_raw(self, entries: List[Dict[str, Any]]) -> None:
        _atomic_write_json(self.batches_path, entries)

    def _upsert_batch_record(self, record: BatchDeploymentRecord) -> None:
        batches = self._load_batches_raw()
        rec_dict = asdict(record)
        for idx, existing in enumerate(batches):
            if existing.get("batch_id") == record.batch_id:
                batches[idx] = rec_dict
                self._save_batches_raw(batches)
                return
        batches.append(rec_dict)
        self._save_batches_raw(batches)

    def _remove_batch_record(self, batch_id: str) -> None:
        batches = self._load_batches_raw()
        filtered = [b for b in batches if b.get("batch_id") != batch_id]
        if len(filtered) != len(batches):
            self._save_batches_raw(filtered)

    def list_folder_deployments(self, include_restored: bool = True) -> List[BatchDeploymentRecord]:
        """Return persisted `deploy_folder` batch records sorted oldest-to-newest."""
        records = [BatchDeploymentRecord(**entry) for entry in self._load_batches_raw()]
        if not include_restored:
            records = [r for r in records if not r.restored]
        records.sort(key=lambda r: (r.timestamp, r.batch_id))
        return records

    def get_folder_deployment(self, batch_id: str) -> Optional[BatchDeploymentRecord]:
        for rec in self.list_folder_deployments(include_restored=True):
            if rec.batch_id == batch_id:
                return rec
        return None

    def get_batch_backup_ids(self) -> Set[str]:
        """Return all `backup_id`s belonging to persisted `deploy_folder` batches."""
        ids: Set[str] = set()
        for rec in self.list_folder_deployments(include_restored=True):
            for item in rec.replaced_files:
                bid = item.get("backup_id")
                if bid:
                    ids.add(bid)
        return ids

    def _load_operations(self) -> List[Dict[str, Any]]:
        return self._load_json_list_safe(self.log_path, "operation log")

    def _record_operation(self, rec: OperationRecord) -> None:
        """The log is only information: a locked log must not stop a setup whose files are already in place."""
        try:
            ops = self._load_operations()
            ops.append(asdict(rec))
            _atomic_write_json(self.log_path, ops)
        except OSError as exc:
            _LOGGER.warning("Could not add operation %s to the log: %s", rec.operation_id, exc)
        self._emit_log(
            f"[FileDeployer] {rec.action.upper()} ({rec.status}): {rec.dest_path}"
            + (f" — {rec.message}" if rec.message else "")
        )

    def list_backups(self) -> List[BackupEntry]:
        """Return all recorded backups sorted deterministically oldest-to-newest."""
        entries = [BackupEntry(**entry) for entry in self._load_manifest()]
        entries.sort(key=lambda e: (e.timestamp, e.backup_id))
        return entries

    def get_backup(self, backup_id: str) -> Optional[BackupEntry]:
        for entry in self.list_backups():
            if entry.backup_id == backup_id:
                return entry
        return None

    def list_operations(self) -> List[OperationRecord]:
        """Return all logged deployment operations in chronological order."""
        return [OperationRecord(**entry) for entry in self._load_operations()]

    def _check_confirmation(
        self,
        prompt: str,
        confirmed: bool,
        confirm_callback: Optional[ConfirmCallback],
    ) -> None:
        if confirmed:
            return
        if confirm_callback is not None and confirm_callback(prompt):
            return
        raise ConfirmationRequiredError(prompt)

    def _enforce_target_policy(self, dest_path: Path, action: str) -> None:
        if not self.enforce_restrictions:
            return
        if is_protected_drm_loader(dest_path):
            msg = (
                f"Isolated restriction: {action} on protected DRM loader "
                f"'{dest_path.name}' is not permitted."
            )
            self._record_operation(
                OperationRecord(
                    operation_id=uuid.uuid4().hex[:12],
                    timestamp=_utc_iso(),
                    action=action,
                    source_path=None,
                    dest_path=str(dest_path),
                    status="blocked",
                    dry_run=False,
                    message=msg,
                )
            )
            raise RestrictedTargetError(msg)

    def backup_file(
        self,
        target_path: Path,
        operation: str = "backup",
        note: str = "",
        dry_run: bool = False,
    ) -> Optional[BackupEntry]:
        """Create a SHA-256 verified backup of target_path and register it in manifest.json."""
        target = Path(target_path)
        if not target.is_file():
            return None

        file_hash = compute_sha256(target)
        size = target.stat().st_size
        backup_id = f"{time.strftime('%Y%m%d_%H%M%S', time.gmtime())}_{uuid.uuid4().hex[:8]}"
        backup_file_path = self.backup_root / "files" / f"{backup_id}_{target.name}.bak"

        entry = BackupEntry(
            backup_id=backup_id,
            timestamp=_utc_iso(),
            original_path=str(target.resolve()),
            backup_path=str(backup_file_path),
            sha256=file_hash,
            size=size,
            operation=operation,
            note=note,
        )

        if dry_run:
            self._emit_log(f"[FileDeployer] DRY-RUN BACKUP: {target} -> {backup_file_path}")
            return entry

        _atomic_copy_file(target, backup_file_path)
        copied_hash = compute_sha256(backup_file_path)
        if copied_hash != file_hash:
            try:
                backup_file_path.unlink()
            except OSError:
                pass
            raise IOError(f"Backup hash verification failed for {target}")

        manifest = self._load_manifest()
        manifest.append(asdict(entry))
        self._save_manifest(manifest)

        if operation == "backup":
            self._record_operation(
                OperationRecord(
                    operation_id=uuid.uuid4().hex[:12],
                    timestamp=_utc_iso(),
                    action="backup",
                    source_path=str(target),
                    dest_path=str(backup_file_path),
                    status="completed",
                    dry_run=False,
                    source_sha256=file_hash,
                    dest_sha256=copied_hash,
                    backup_id=backup_id,
                    message=note or "Standalone backup created.",
                )
            )
        return entry

    def deploy_file(
        self,
        source_path: Path,
        dest_path: Path,
        mode: str = "copy",
        create_backup: bool = True,
        verify_hash: bool = True,
        dry_run: bool = False,
        confirmed: bool = True,
        confirm_callback: Optional[ConfirmCallback] = None,
    ) -> DeploymentResult:
        """Deploy a single file using mode='copy', 'update', or 'replace'."""
        src = Path(source_path)
        dst = Path(dest_path)
        mode_norm = mode.strip().lower()
        if mode_norm not in ("copy", "update", "replace"):
            raise ValueError(f"Unsupported deployment mode: {mode!r}")

        self._enforce_target_policy(dst, mode_norm)

        if not src.is_file():
            msg = f"Source file does not exist: {src}"
            self._record_operation(
                OperationRecord(
                    operation_id=uuid.uuid4().hex[:12],
                    timestamp=_utc_iso(),
                    action=mode_norm,
                    source_path=str(src),
                    dest_path=str(dst),
                    status="failed",
                    dry_run=dry_run,
                    message=msg,
                )
            )
            return DeploymentResult(
                action=mode_norm,
                status="failed",
                source_path=src,
                dest_path=dst,
                dry_run=dry_run,
                message=msg,
            )

        if dst.name.lower() in PROXY_ORIG_LOADER_NAMES:
            is_ali213, ali_hits = is_ali213_emulator_dll(src)
            if is_ali213:
                details = "; ".join(ali_hits) if ali_hits else "ALI213 signature"
                msg = (
                    f"Blocked renaming ALI213 loader '{src.name}' -> '{dst.name}' ({details}). "
                    "ALI213 refuses module renaming and exits with a blank Error dialog before "
                    "the proxy loads. Use LumaPlay mode (if imports are compatible) or switch "
                    "to a proxy-compatible loader (e.g., CODEX) in Full_AIO."
                )
                self._emit_log(f"[FileDeployer] BLOCKED: {msg}")
                self._record_operation(
                    OperationRecord(
                        operation_id=uuid.uuid4().hex[:12],
                        timestamp=_utc_iso(),
                        action=mode_norm,
                        source_path=str(src),
                        dest_path=str(dst),
                        status="failed",
                        dry_run=dry_run,
                        message=msg,
                    )
                )
                return DeploymentResult(
                    action=mode_norm,
                    status="failed",
                    source_path=src,
                    dest_path=dst,
                    dry_run=dry_run,
                    message=msg,
                )

        exists = dst.is_file()
        if mode_norm == "replace" and not exists:
            msg = f"Cannot replace non-existent target file: {dst}"
            self._record_operation(
                OperationRecord(
                    operation_id=uuid.uuid4().hex[:12],
                    timestamp=_utc_iso(),
                    action=mode_norm,
                    source_path=str(src),
                    dest_path=str(dst),
                    status="failed",
                    dry_run=dry_run,
                    message=msg,
                )
            )
            return DeploymentResult(
                action=mode_norm,
                status="failed",
                source_path=src,
                dest_path=dst,
                dry_run=dry_run,
                message=msg,
            )

        src_hash = compute_sha256(src)
        dst_hash = compute_sha256(dst) if exists else None

        if mode_norm == "update" and exists and dst_hash == src_hash:
            msg = "Destination already matches source SHA-256; skipped."
            self._record_operation(
                OperationRecord(
                    operation_id=uuid.uuid4().hex[:12],
                    timestamp=_utc_iso(),
                    action="update",
                    source_path=str(src),
                    dest_path=str(dst),
                    status="skipped",
                    dry_run=dry_run,
                    source_sha256=src_hash,
                    dest_sha256=dst_hash,
                    message=msg,
                )
            )
            return DeploymentResult(
                action="update",
                status="skipped",
                source_path=src,
                dest_path=dst,
                source_sha256=src_hash,
                dest_sha256=dst_hash,
                dry_run=dry_run,
                message=msg,
            )

        if exists and not dry_run:
            self._check_confirmation(
                f"Overwrite existing file '{dst}'?",
                confirmed=confirmed,
                confirm_callback=confirm_callback,
            )

        backup_entry: Optional[BackupEntry] = None
        if exists and create_backup:
            backup_entry = self.backup_file(
                dst,
                operation=f"pre_{mode_norm}",
                note=f"Automatic backup before {mode_norm} from {src.name}",
                dry_run=dry_run,
            )

        if dry_run:
            msg = (
                f"Dry-run: would {mode_norm} '{src.name}' -> '{dst}'"
                + (" (overwriting existing with backup)" if exists and create_backup else "")
            )
            self._emit_log(f"[FileDeployer] {msg}")
            return DeploymentResult(
                action=mode_norm,
                status="dry_run",
                source_path=src,
                dest_path=dst,
                source_sha256=src_hash,
                dest_sha256=dst_hash,
                backup_entry=backup_entry,
                dry_run=True,
                message=msg,
            )

        wrote_ok = False
        try:
            _atomic_copy_file(src, dst)
            wrote_ok = True
            verified_hash = compute_sha256(dst) if verify_hash else src_hash
        except OSError as exc:
            is_av_block = (
                exc.errno == errno.EINVAL
                or getattr(exc, "winerror", None) == 225
                or (
                    isinstance(exc, FileNotFoundError)
                    and wrote_ok
                    and src.is_file()
                    and not dst.exists()
                )
            )
            if is_av_block:
                msg = (
                    f"Antivirus / Windows Defender blocked or quarantined '{dst.name}' ({exc}). "
                    f"Add an exclusion for '{dst.parent}' in Windows Security, or use LumaPlay "
                    "(signed official Ubisoft DLLs)."
                )
            else:
                msg = f"Failed to write/verify '{dst.name}': {exc}"
            if wrote_ok and backup_entry is not None:
                try:
                    _atomic_copy_file(Path(backup_entry.backup_path), dst)
                    msg += " The original file was put back."
                except OSError as restore_exc:
                    msg += f" Could not put the original file back: {restore_exc}."
            self._record_operation(
                OperationRecord(
                    operation_id=uuid.uuid4().hex[:12],
                    timestamp=_utc_iso(),
                    action=mode_norm,
                    source_path=str(src),
                    dest_path=str(dst),
                    status="failed",
                    dry_run=False,
                    source_sha256=src_hash,
                    dest_sha256=None,
                    backup_id=backup_entry.backup_id if backup_entry else None,
                    message=msg,
                )
            )
            return DeploymentResult(
                action=mode_norm,
                status="failed",
                source_path=src,
                dest_path=dst,
                source_sha256=src_hash,
                dest_sha256=None,
                backup_entry=backup_entry,
                dry_run=False,
                message=msg,
            )
        if verify_hash and verified_hash != src_hash:
            restore_note = ""
            if backup_entry is not None:
                try:
                    bak_path = Path(backup_entry.backup_path)
                    _atomic_copy_file(bak_path, dst)
                    restore_note = f" Automatically restored backup '{backup_entry.backup_id}'."
                    self._emit_log(
                        f"[FileDeployer] Post-write SHA-256 mismatch for '{dst}';"
                        f" auto-restored backup '{backup_entry.backup_id}'."
                    )
                except Exception as restore_exc:
                    restore_note = f" Automatic backup restore failed: {restore_exc}."
                    _LOGGER.error(
                        "Failed to auto-restore backup '%s' for '%s' after hash mismatch: %s",
                        backup_entry.backup_id,
                        dst,
                        restore_exc,
                    )
            else:
                try:
                    if dst.exists():
                        _clear_readonly_attr(dst)
                        dst.unlink()
                        restore_note = " Removed corrupted newly-written destination file."
                except OSError:
                    pass
            err_msg = (
                f"Post-write SHA-256 mismatch for {dst} "
                f"(expected {src_hash[:12]}..., got {verified_hash[:12]}...).{restore_note}"
            )
            self._record_operation(
                OperationRecord(
                    operation_id=uuid.uuid4().hex[:12],
                    timestamp=_utc_iso(),
                    action=mode_norm,
                    source_path=str(src),
                    dest_path=str(dst),
                    status="failed",
                    dry_run=False,
                    source_sha256=src_hash,
                    dest_sha256=verified_hash,
                    backup_id=backup_entry.backup_id if backup_entry else None,
                    message=err_msg,
                )
            )
            raise IOError(err_msg)

        msg = f"{mode_norm.capitalize()} succeeded (SHA-256 verified: {verified_hash[:12]}...)."
        self._record_operation(
            OperationRecord(
                operation_id=uuid.uuid4().hex[:12],
                timestamp=_utc_iso(),
                action=mode_norm,
                source_path=str(src),
                dest_path=str(dst),
                status="completed",
                dry_run=False,
                source_sha256=src_hash,
                dest_sha256=verified_hash,
                backup_id=backup_entry.backup_id if backup_entry else None,
                message=msg,
            )
        )
        return DeploymentResult(
            action=mode_norm,
            status="completed",
            source_path=src,
            dest_path=dst,
            source_sha256=src_hash,
            dest_sha256=verified_hash,
            backup_entry=backup_entry,
            dry_run=False,
            message=msg,
        )

    def remove_file(
        self,
        target_path: Path,
        create_backup: bool = True,
        dry_run: bool = False,
        confirmed: bool = True,
        confirm_callback: Optional[ConfirmCallback] = None,
    ) -> DeploymentResult:
        """Remove a file, optionally creating a verified backup first."""
        dst = Path(target_path)
        self._enforce_target_policy(dst, "remove")

        if not dst.is_file():
            msg = f"Target file does not exist: {dst}"
            return DeploymentResult(
                action="remove",
                status="skipped",
                source_path=None,
                dest_path=dst,
                dry_run=dry_run,
                message=msg,
            )

        if not dry_run:
            self._check_confirmation(
                f"Remove file '{dst}'?",
                confirmed=confirmed,
                confirm_callback=confirm_callback,
            )

        existing_hash = compute_sha256(dst)
        backup_entry: Optional[BackupEntry] = None
        if create_backup:
            backup_entry = self.backup_file(
                dst,
                operation="pre_remove",
                note="Automatic backup before file removal",
                dry_run=dry_run,
            )

        if dry_run:
            msg = f"Dry-run: would remove '{dst}'" + (" (with backup)" if create_backup else "")
            self._emit_log(f"[FileDeployer] {msg}")
            return DeploymentResult(
                action="remove",
                status="dry_run",
                source_path=None,
                dest_path=dst,
                dest_sha256=existing_hash,
                backup_entry=backup_entry,
                dry_run=True,
                message=msg,
            )

        _clear_readonly_attr(dst)
        dst.unlink()
        msg = "File removed cleanly."
        self._record_operation(
            OperationRecord(
                operation_id=uuid.uuid4().hex[:12],
                timestamp=_utc_iso(),
                action="remove",
                source_path=None,
                dest_path=str(dst),
                status="completed",
                dry_run=False,
                dest_sha256=existing_hash,
                backup_id=backup_entry.backup_id if backup_entry else None,
                message=msg,
            )
        )
        return DeploymentResult(
            action="remove",
            status="completed",
            source_path=None,
            dest_path=dst,
            dest_sha256=existing_hash,
            backup_entry=backup_entry,
            dry_run=False,
            message=msg,
        )

    def restore_backup(
        self,
        backup_id: str,
        dest_override: Optional[Path] = None,
        verify_hash: bool = True,
        dry_run: bool = False,
        confirmed: bool = True,
        confirm_callback: Optional[ConfirmCallback] = None,
    ) -> DeploymentResult:
        """Restore a previously backed-up file after verifying backup integrity."""
        entry = self.get_backup(backup_id)
        if entry is None:
            raise KeyError(f"Unknown backup_id: {backup_id}")

        bak_path = Path(entry.backup_path)
        if not bak_path.is_file():  # the portable Hub folder was moved or renamed
            bak_path = self.backup_root / "files" / bak_path.name
        dst = Path(dest_override) if dest_override else Path(entry.original_path)
        self._enforce_target_policy(dst, "restore")

        if not bak_path.is_file():
            raise FileNotFoundError(f"Backup file missing on disk: {bak_path}")

        bak_hash = compute_sha256(bak_path)
        if verify_hash and bak_hash != entry.sha256:
            raise IOError(
                f"Backup integrity check failed for {backup_id}: "
                f"expected {entry.sha256}, got {bak_hash}"
            )

        if not dry_run:
            self._check_confirmation(
                f"Restore backup '{backup_id}' to '{dst}'?",
                confirmed=confirmed,
                confirm_callback=confirm_callback,
            )

        if dry_run:
            msg = f"Dry-run: would restore backup {backup_id} -> '{dst}'"
            self._emit_log(f"[FileDeployer] {msg}")
            return DeploymentResult(
                action="restore",
                status="dry_run",
                source_path=bak_path,
                dest_path=dst,
                source_sha256=bak_hash,
                backup_entry=entry,
                dry_run=True,
                message=msg,
            )

        _atomic_copy_file(bak_path, dst)
        restored_hash = compute_sha256(dst)
        if verify_hash and restored_hash != entry.sha256:
            raise IOError(f"Post-restore SHA-256 verification failed for {dst}")

        msg = f"Restored backup {backup_id} (SHA-256 verified: {restored_hash[:12]}...)."
        self._record_operation(
            OperationRecord(
                operation_id=uuid.uuid4().hex[:12],
                timestamp=_utc_iso(),
                action="restore",
                source_path=str(bak_path),
                dest_path=str(dst),
                status="completed",
                dry_run=False,
                source_sha256=bak_hash,
                dest_sha256=restored_hash,
                backup_id=backup_id,
                message=msg,
            )
        )
        return DeploymentResult(
            action="restore",
            status="completed",
            source_path=bak_path,
            dest_path=dst,
            source_sha256=bak_hash,
            dest_sha256=restored_hash,
            backup_entry=entry,
            dry_run=False,
            message=msg,
        )

    def deploy_directory(
        self,
        source_dir: Path,
        dest_dir: Path,
        target_arch: Optional[str] = None,
        mode: str = "copy",
        recursive: bool = True,
        create_backup: bool = True,
        verify_hash: bool = True,
        dry_run: bool = False,
        confirmed: bool = True,
        confirm_callback: Optional[ConfirmCallback] = None,
    ) -> BatchDeploymentResult:
        """Deploy files from source_dir into dest_dir with architecture-aware selection."""
        src_root = Path(source_dir)
        dst_root = Path(dest_dir)
        if not src_root.is_dir():
            raise FileNotFoundError(f"Source directory does not exist: {src_root}")

        selected_root, file_pairs = filter_files_for_arch(
            src_root, target_arch=target_arch, recursive=recursive
        )
        batch = BatchDeploymentResult(
            source_dir=src_root,
            dest_dir=dst_root,
            selected_source_dir=selected_root,
            target_arch=target_arch,
            mode=mode,
            dry_run=dry_run,
        )

        # Single batch confirmation if any target file already exists and we are not in dry-run
        will_overwrite = [dst_root / rel for _src, rel in file_pairs if (dst_root / rel).is_file()]
        if will_overwrite and not dry_run:
            self._check_confirmation(
                f"Deploy ({mode}) will overwrite {len(will_overwrite)} existing file(s) in '{dst_root}'. Continue?",
                confirmed=confirmed,
                confirm_callback=confirm_callback,
            )

        for src_file, rel_path in file_pairs:
            dst_file = dst_root / rel_path
            try:
                res = self.deploy_file(
                    source_path=src_file,
                    dest_path=dst_file,
                    mode=mode,
                    create_backup=create_backup,
                    verify_hash=verify_hash,
                    dry_run=dry_run,
                    confirmed=True,  # Already confirmed at batch level above
                )
            except RestrictedTargetError as exc:
                res = DeploymentResult(
                    action=mode,
                    status="blocked",
                    source_path=src_file,
                    dest_path=dst_file,
                    dry_run=dry_run,
                    message=str(exc),
                )
            batch.results.append(res)

        return batch

    def deploy_folder(
        self,
        source_dir: Path,
        dest_dir: Path,
        create_backup: bool = True,
        dry_run: bool = False,
        confirmed: bool = True,
        confirm_callback: Optional[ConfirmCallback] = None,
        verify_hash: bool = True,
    ) -> BatchDeploymentResult:
        """Recursively deploy all files and subfolders from source_dir into dest_dir with per-file backups.

        Uses a write-ahead journal in `batch_deployments.json`: persists the batch record with
        `status='in_progress'` BEFORE copying any files and updates it incrementally after each
        file so interrupted deployments remain cleanly rollback-capable.
        """
        src_root = Path(source_dir)
        dst_root = Path(dest_dir)
        if not src_root.is_dir():
            raise FileNotFoundError(f"Source directory does not exist: {src_root}")

        dst_root_resolved = dst_root.resolve()
        selected_root, file_pairs = filter_files_for_arch(src_root, target_arch=None, recursive=True)

        # Snapshot pre-existing files and newly needed subdirectories BEFORE deployment
        pre_existing_files: Set[str] = set()
        candidate_new_dirs: Set[Path] = set()
        for _src_file, rel_path in file_pairs:
            dst_file = (dst_root_resolved / rel_path).resolve()
            if dst_file.exists():
                pre_existing_files.add(str(dst_file))
            cur_dir = dst_file.parent
            while cur_dir != dst_root_resolved and dst_root_resolved in cur_dir.parents:
                if not cur_dir.exists():
                    candidate_new_dirs.add(cur_dir)
                cur_dir = cur_dir.parent

        batch = BatchDeploymentResult(
            source_dir=src_root,
            dest_dir=dst_root,
            selected_source_dir=selected_root,
            target_arch=None,
            mode="copy",
            dry_run=dry_run,
        )

        # Single batch confirmation before writing any journal record or touching files
        will_overwrite = [dst_root / rel for _src, rel in file_pairs if (dst_root / rel).is_file()]
        if will_overwrite and not dry_run:
            self._check_confirmation(
                f"Deploy (copy) will overwrite {len(will_overwrite)} existing file(s) in '{dst_root}'. Continue?",
                confirmed=confirmed,
                confirm_callback=confirm_callback,
            )

        if dry_run:
            for src_file, rel_path in file_pairs:
                dst_file = dst_root / rel_path
                try:
                    res = self.deploy_file(
                        source_path=src_file,
                        dest_path=dst_file,
                        mode="copy",
                        create_backup=create_backup,
                        verify_hash=verify_hash,
                        dry_run=True,
                        confirmed=True,
                    )
                except RestrictedTargetError as exc:
                    res = DeploymentResult(
                        action="copy",
                        status="blocked",
                        source_path=src_file,
                        dest_path=dst_file,
                        dry_run=True,
                        message=str(exc),
                    )
                batch.results.append(res)
            return batch

        if not file_pairs:
            return batch

        # Write-ahead journal: persist batch record with status="in_progress" BEFORE copying
        batch_id = f"batch_{time.strftime('%Y%m%d_%H%M%S', time.gmtime())}_{uuid.uuid4().hex[:8]}"
        batch_ts = _utc_iso()
        created_files: List[str] = []
        created_file_hashes: Dict[str, str] = {}
        replaced_files: List[Dict[str, str]] = []

        def _current_created_dirs() -> List[str]:
            return sorted(
                (str(d) for d in candidate_new_dirs if d.is_dir()),
                key=lambda s: (len(Path(s).parts), s),
                reverse=True,
            )

        def _make_record(status_val: str) -> BatchDeploymentRecord:
            return BatchDeploymentRecord(
                batch_id=batch_id,
                timestamp=batch_ts,
                source_dir=str(src_root.resolve()),
                dest_dir=str(dst_root_resolved),
                created_files=list(created_files),
                replaced_files=list(replaced_files),
                created_dirs=_current_created_dirs(),
                restored=False,
                restored_at=None,
                status=status_val,
                created_file_hashes=dict(created_file_hashes),
            )

        batch.batch_id = batch_id
        self._upsert_batch_record(_make_record("in_progress"))

        aborted = False
        try:
            for src_file, rel_path in file_pairs:
                dst_file = dst_root / rel_path
                try:
                    res = self.deploy_file(
                        source_path=src_file,
                        dest_path=dst_file,
                        mode="copy",
                        create_backup=create_backup,
                        verify_hash=verify_hash,
                        dry_run=False,
                        confirmed=True,
                    )
                except RestrictedTargetError as exc:
                    res = DeploymentResult(
                        action="copy",
                        status="blocked",
                        source_path=src_file,
                        dest_path=dst_file,
                        dry_run=False,
                        message=str(exc),
                    )
                batch.results.append(res)
                if res.status == "completed":
                    dst_str = str(res.dest_path.resolve())
                    if dst_str in pre_existing_files:
                        if res.backup_entry is not None:
                            replaced_files.append(
                                {"original_path": dst_str, "backup_id": res.backup_entry.backup_id}
                            )
                    else:
                        created_files.append(dst_str)
                        if res.dest_sha256:
                            created_file_hashes[dst_str] = res.dest_sha256
                    self._upsert_batch_record(_make_record("in_progress"))
        except Exception:
            aborted = True
            fail_status = "partial" if (created_files or replaced_files or _current_created_dirs()) else "failed"
            self._upsert_batch_record(_make_record(fail_status))
            raise

        if not aborted:
            created_dirs = _current_created_dirs()
            if created_files or replaced_files or created_dirs:
                final_status = "partial" if batch.failed_count > 0 else "completed"
                self._upsert_batch_record(_make_record(final_status))
            else:
                self._remove_batch_record(batch_id)
                batch.batch_id = None

        return batch

    def restore_folder_deployment(
        self,
        batch_id: str,
        *,
        verify_hash: bool = True,
        dry_run: bool = False,
        confirmed: bool = True,
        confirm_callback: Optional[ConfirmCallback] = None,
        force_delete_modified: bool = False,
    ) -> BatchRestoreReport:
        """Fully roll back a `deploy_folder` batch: restore replaced files, delete unmodified created files, remove empty created dirs.

        Files created by this batch that were later modified by the user (SHA-256 differs from
        `created_file_hashes`) are automatically backed up and preserved in place unless
        `force_delete_modified=True`. Per-file failures are captured in `report.errors`.
        """
        record = self.get_folder_deployment(batch_id)
        if record is None:
            raise KeyError(f"Unknown batch_id: {batch_id}")

        if not dry_run:
            self._check_confirmation(
                f"Restore folder deployment '{batch_id}' ({len(record.replaced_files)} file(s) to restore, "
                f"{len(record.created_files)} newly added file(s) to delete)?",
                confirmed=confirmed,
                confirm_callback=confirm_callback,
            )

        restored_files: List[str] = []
        deleted_files: List[str] = []
        preserved_modified_files: List[str] = []
        removed_dirs: List[str] = []
        errors: List[str] = []

        # 1. Restore all replaced files from their SHA-256 verified backups (atomic + RO clear)
        for item in record.replaced_files:
            orig_str = str(item.get("original_path", ""))
            bid = str(item.get("backup_id", ""))
            try:
                if not orig_str or not bid:
                    raise ValueError(f"Invalid replaced_files record: {item!r}")
                self.restore_backup(
                    backup_id=bid,
                    dest_override=Path(orig_str),
                    verify_hash=verify_hash,
                    dry_run=dry_run,
                    confirmed=True,
                )
                restored_files.append(orig_str)
            except Exception as exc:
                msg = f"Failed to restore '{orig_str}' (backup {bid}): {exc}"
                errors.append(msg)
                self._emit_log(f"[FileDeployer] {msg}")

        # 2. Delete ONLY newly created files added by this deployment (preserve user-modified files)
        for file_str in record.created_files:
            p = Path(file_str)
            try:
                if not p.is_file():
                    continue
                expected_hash = record.created_file_hashes.get(file_str)
                if expected_hash:
                    actual_hash = compute_sha256(p)
                    if actual_hash != expected_hash:
                        if not force_delete_modified:
                            if not dry_run:
                                self.backup_file(
                                    p,
                                    operation="pre_rollback_modified",
                                    note=f"Preserved user-modified created file during rollback of {batch_id}",
                                )
                            preserved_modified_files.append(file_str)
                            self._emit_log(
                                f"[FileDeployer] Preserved user-modified file '{p.name}' "
                                f"(hash changed since deploy; safety backup recorded)."
                            )
                            continue
                        if not dry_run:
                            self.backup_file(
                                p,
                                operation="pre_rollback_force_delete_modified",
                                note=f"Backup of user-modified file before forced rollback delete ({batch_id})",
                            )
                if not dry_run:
                    _clear_readonly_attr(p)
                    p.unlink()
                deleted_files.append(file_str)
            except Exception as exc:
                msg = f"Failed to delete created file '{file_str}': {exc}"
                errors.append(msg)
                self._emit_log(f"[FileDeployer] {msg}")

        # 3. Remove newly created subdirectories deepest-first ONLY if empty
        sorted_dirs = sorted(
            record.created_dirs,
            key=lambda s: (len(Path(s).parts), s),
            reverse=True,
        )
        deleted_set = {str(Path(f).resolve()) for f in deleted_files}
        removed_dir_set: Set[str] = set()
        for dir_str in sorted_dirs:
            d = Path(dir_str)
            try:
                if not d.is_dir():
                    continue
                if dry_run:
                    remaining = [
                        c
                        for c in d.iterdir()
                        if str(c.resolve()) not in deleted_set and str(c.resolve()) not in removed_dir_set
                    ]
                    if not remaining:
                        removed_dirs.append(dir_str)
                        removed_dir_set.add(str(d.resolve()))
                else:
                    if not any(d.iterdir()):
                        _clear_readonly_attr(d)
                        d.rmdir()
                        removed_dirs.append(dir_str)
                        removed_dir_set.add(str(d.resolve()))
            except Exception as exc:
                msg = f"Failed to remove empty directory '{dir_str}': {exc}"
                errors.append(msg)
                self._emit_log(f"[FileDeployer] {msg}")

        if dry_run:
            status = "dry_run"
        elif not errors:
            status = "completed"
        elif restored_files or deleted_files or removed_dirs:
            status = "partial"
        else:
            status = "failed"

        if not dry_run and status == "completed":
            batches = self._load_batches_raw()
            now_iso = _utc_iso()
            for entry in batches:
                if entry.get("batch_id") == batch_id:
                    entry["restored"] = True
                    entry["restored_at"] = now_iso
                    break
            self._save_batches_raw(batches)

        summary_msg = (
            f"Batch {batch_id} ({status}): restored {len(restored_files)} file(s), "
            f"deleted {len(deleted_files)} created file(s), removed {len(removed_dirs)} empty folder(s)"
            + (f", preserved {len(preserved_modified_files)} user-modified file(s)" if preserved_modified_files else "")
            + (f", {len(errors)} error(s)." if errors else ".")
        )
        if not dry_run:
            self._record_operation(
                OperationRecord(
                    operation_id=uuid.uuid4().hex[:12],
                    timestamp=_utc_iso(),
                    action="restore_batch",
                    source_path=record.source_dir,
                    dest_path=record.dest_dir,
                    status="completed" if status == "completed" else "failed",
                    dry_run=False,
                    backup_id=batch_id,
                    message=summary_msg,
                )
            )
        return BatchRestoreReport(
            batch_id=batch_id,
            status=status,
            restored_files=restored_files,
            deleted_files=deleted_files,
            removed_dirs=removed_dirs,
            errors=errors,
            dry_run=dry_run,
            message=summary_msg,
            preserved_modified_files=preserved_modified_files,
        )
