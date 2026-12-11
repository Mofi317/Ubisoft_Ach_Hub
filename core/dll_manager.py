"""DLL management subsystem for user-provided DLLs.

Provides PE x86/x64 detection, compatibility validation against target game
executables, atomic install/replacement with automatic backups and NTFS
read-only clearing, restore and rollback, SHA-256 hash verification, persistent
deployment history, dry-run previews, and user confirmation guards.

Optional filename restriction checking is opt-in via `enforce_restrictions=True`
(default `False`).
"""

from __future__ import annotations

import json
import logging
import time
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

from core.atomic_io import quarantine_corrupt_file
from core.detector import detect_pe_arch, inspect_pe_file, scan_game_folder
from core.file_deployer import (
    ConfirmCallback,
    ConfirmationRequiredError,
    FileDeployer,
    LogCallback,
    RestrictedTargetError,
    _atomic_write_json,
    compute_sha256,
    is_protected_drm_loader,
)

_LOGGER = logging.getLogger("ubisoft_ach_hub")


class DLLValidationError(ValueError):
    """Raised when a user-provided DLL fails compatibility or integrity validation."""


@dataclass(frozen=True)
class DLLValidationResult:
    """Detailed result of validating a user-provided DLL against a target folder."""

    source_dll: Path
    target_path: Path
    compatible: bool
    dll_arch: Optional[str]
    target_arch: Optional[str]
    is_valid_pe: bool
    is_dll: bool
    source_sha256: Optional[str]
    will_overwrite: bool
    existing_sha256: Optional[str] = None
    existing_arch: Optional[str] = None
    restricted: bool = False
    issues: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)


@dataclass(frozen=True)
class DLLDeploymentRecord:
    """Persistent deployment history entry for DLL install/replace/remove/rollback."""

    deployment_id: str
    timestamp: str
    action: str  # install | replace | remove | rollback | restore
    source_path: Optional[str]
    target_path: str
    dll_arch: Optional[str]
    target_arch: Optional[str]
    deployed_sha256: Optional[str]
    previous_sha256: Optional[str]
    backup_id: Optional[str]
    status: str  # completed | dry_run | rolled_back | failed
    notes: str = ""


@dataclass(frozen=True)
class HashVerificationResult:
    """Result of verifying an installed DLL's SHA-256 against an expected hash."""

    target_path: Path
    expected_sha256: str
    actual_sha256: Optional[str]
    exists: bool
    matches: bool
    message: str


def _utc_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def detect_target_directory_arch(
    target_dir: Path,
    games_db: Optional[Dict[str, Any]] = None,
) -> Optional[str]:
    """Detect the primary PE architecture (x86/x64) of a target game directory."""
    folder = Path(target_dir)
    if not folder.is_dir():
        return None
    if games_db:
        scan = scan_game_folder(folder, games_db)
        if scan.arch:
            return scan.arch
    try:
        exes = sorted(
            (p for p in folder.iterdir() if p.is_file() and p.suffix.lower() == ".exe"),
            key=lambda p: p.stat().st_size,
            reverse=True,
        )
        for exe in exes:
            arch = detect_pe_arch(exe)
            if arch:
                return arch
    except OSError:
        return None
    return None


class DLLManager:
    """Manages validation, deployment, backup, verification, and rollback of user DLLs."""

    def __init__(
        self,
        state_dir: Path,
        games_db: Optional[Dict[str, Any]] = None,
        on_log: Optional[LogCallback] = None,
        enforce_restrictions: bool = False,
    ) -> None:
        self.state_dir = Path(state_dir)
        self.games_db = games_db
        self._on_log = on_log
        self.enforce_restrictions = bool(enforce_restrictions)
        self.history_path = self.state_dir / "dll_history.json"
        self.deployer = FileDeployer(
            backup_root=self.state_dir / "backups",
            log_path=self.state_dir / "file_operations.json",
            on_log=on_log,
            enforce_restrictions=self.enforce_restrictions,
        )

    def _emit_log(self, msg: str) -> None:
        if self._on_log:
            self._on_log(msg)

    def _load_history_raw(self) -> List[Dict[str, Any]]:
        if not self.history_path.is_file():
            return []
        try:
            data = json.loads(self.history_path.read_text(encoding="utf-8-sig"))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            backup = quarantine_corrupt_file(self.history_path, move=True)
            warn = (
                f"[DLLManager] Corrupt dll_history.json at '{self.history_path}' ({exc}); "
                f"quarantined to '{backup}'."
            )
            _LOGGER.warning(warn)
            self._emit_log(warn)
            return []
        except OSError as exc:
            warn = f"[DLLManager] Could not read dll_history.json at '{self.history_path}': {exc}"
            _LOGGER.warning(warn)
            self._emit_log(warn)
            return []
        if not isinstance(data, list):
            backup = quarantine_corrupt_file(self.history_path, move=True)
            warn = (
                f"[DLLManager] Invalid dll_history.json root type ({type(data).__name__}); "
                f"quarantined to '{backup}'."
            )
            _LOGGER.warning(warn)
            self._emit_log(warn)
            return []
        return data

    def _append_history(self, rec: DLLDeploymentRecord) -> None:
        history = self._load_history_raw()
        history.append(asdict(rec))
        _atomic_write_json(self.history_path, history)

    def list_history(self) -> List[DLLDeploymentRecord]:
        """Return all persisted DLL deployment records in chronological order."""
        return [DLLDeploymentRecord(**item) for item in self._load_history_raw()]

    def get_deployment(self, deployment_id: str) -> Optional[DLLDeploymentRecord]:
        for rec in self.list_history():
            if rec.deployment_id == deployment_id:
                return rec
        return None

    def validate_dll(
        self,
        source_dll: Path,
        target_dir: Path,
        target_name: Optional[str] = None,
        target_arch: Optional[str] = None,
        expected_sha256: Optional[str] = None,
        require_target_arch_match: bool = True,
    ) -> DLLValidationResult:
        """Validate a user-provided DLL for PE structure, DLL flag, x86/x64 match, and hash."""
        src = Path(source_dll)
        dst_dir = Path(target_dir)
        final_name = (target_name or src.name).strip()
        dst_path = dst_dir / final_name

        issues: List[str] = []
        warnings: List[str] = []
        restricted = False

        if self.enforce_restrictions and (is_protected_drm_loader(dst_path) or is_protected_drm_loader(src)):
            restricted = True
            issues.append(
                f"Isolated restriction: deploying or replacing protected DRM loader "
                f"'{final_name}' is not permitted."
            )

        if not src.is_file():
            issues.append(f"Source DLL not found: {src}")
            return DLLValidationResult(
                source_dll=src,
                target_path=dst_path,
                compatible=False,
                dll_arch=None,
                target_arch=target_arch,
                is_valid_pe=False,
                is_dll=False,
                source_sha256=None,
                will_overwrite=dst_path.is_file(),
                restricted=restricted,
                issues=issues,
                warnings=warnings,
            )

        if src.suffix.lower() != ".dll":
            issues.append(f"Source file must have a .dll extension (got '{src.suffix or 'none'}').")

        pe = inspect_pe_file(src)
        if not pe.is_pe:
            issues.append(f"Source file is not a valid Windows PE binary: {pe.error}")
        elif not pe.is_dll:
            issues.append("Source PE file does not have IMAGE_FILE_DLL (0x2000) characteristic set.")
        if pe.is_pe and pe.arch is None:
            issues.append(pe.error or "Unsupported PE architecture (only x86 and x64 are supported).")

        src_sha256 = compute_sha256(src)
        if expected_sha256:
            norm_expected = expected_sha256.strip().lower()
            if src_sha256 != norm_expected:
                issues.append(
                    f"SHA-256 mismatch: expected {norm_expected}, got {src_sha256}."
                )

        resolved_target_arch = (
            target_arch.strip().lower()
            if target_arch
            else detect_target_directory_arch(dst_dir, games_db=self.games_db)
        )

        if not dst_dir.is_dir():
            warnings.append(f"Target directory does not currently exist and will be created: {dst_dir}")

        if resolved_target_arch:
            if pe.arch and pe.arch != resolved_target_arch:
                issues.append(
                    f"Architecture mismatch: DLL is {pe.arch}, but target game directory is {resolved_target_arch}."
                )
        else:
            msg = "Could not detect target executable PE architecture in target directory."
            if require_target_arch_match:
                warnings.append(msg + " Proceeding without target executable match.")
            else:
                warnings.append(msg)

        will_overwrite = dst_path.is_file()
        existing_sha256: Optional[str] = None
        existing_arch: Optional[str] = None
        if will_overwrite:
            existing_sha256 = compute_sha256(dst_path)
            existing_arch = detect_pe_arch(dst_path)
            if existing_arch and pe.arch and existing_arch != pe.arch:
                issues.append(
                    f"Existing target DLL '{dst_path.name}' is {existing_arch}, "
                    f"incompatible with replacement {pe.arch}."
                )
            elif existing_sha256 == src_sha256:
                warnings.append("Target already contains an identical DLL (same SHA-256).")
            else:
                warnings.append(f"Will replace existing '{dst_path.name}' (automatic backup will be created).")

        return DLLValidationResult(
            source_dll=src,
            target_path=dst_path,
            compatible=len(issues) == 0,
            dll_arch=pe.arch,
            target_arch=resolved_target_arch,
            is_valid_pe=pe.is_pe,
            is_dll=pe.is_dll,
            source_sha256=src_sha256,
            will_overwrite=will_overwrite,
            existing_sha256=existing_sha256,
            existing_arch=existing_arch,
            restricted=restricted,
            issues=issues,
            warnings=warnings,
        )

    def install_dll(
        self,
        source_dll: Path,
        target_dir: Path,
        target_name: Optional[str] = None,
        target_arch: Optional[str] = None,
        expected_sha256: Optional[str] = None,
        dry_run: bool = False,
        confirmed: bool = False,
        confirm_callback: Optional[ConfirmCallback] = None,
        require_confirmation_on_overwrite: bool = True,
        notes: str = "",
    ) -> DLLDeploymentRecord:
        """Validate, back up (if overwriting), install/replace, and SHA-256 verify a DLL."""
        validation = self.validate_dll(
            source_dll=source_dll,
            target_dir=target_dir,
            target_name=target_name,
            target_arch=target_arch,
            expected_sha256=expected_sha256,
        )

        if self.enforce_restrictions and validation.restricted:
            raise RestrictedTargetError("; ".join(validation.issues))

        if not validation.compatible:
            raise DLLValidationError("; ".join(validation.issues))

        action = "replace" if validation.will_overwrite else "install"
        if validation.will_overwrite and require_confirmation_on_overwrite and not dry_run:
            prompt = (
                f"Replace existing DLL '{validation.target_path}' "
                f"({validation.dll_arch})? An automatic backup will be saved."
            )
            if not confirmed and not (confirm_callback is not None and confirm_callback(prompt)):
                raise ConfirmationRequiredError(prompt)

        deploy_res = self.deployer.deploy_file(
            source_path=validation.source_dll,
            dest_path=validation.target_path,
            mode="replace" if validation.will_overwrite else "copy",
            create_backup=True,
            verify_hash=True,
            dry_run=dry_run,
            confirmed=True,  # Confirmation enforced above with DLL-specific prompt
        )

        if not dry_run and deploy_res.status != "completed":
            fail_rec = DLLDeploymentRecord(
                deployment_id=f"dll_{time.strftime('%Y%m%d_%H%M%S', time.gmtime())}_{uuid.uuid4().hex[:8]}",
                timestamp=_utc_iso(),
                action=action,
                source_path=str(validation.source_dll.resolve()),
                target_path=str(validation.target_path),
                dll_arch=validation.dll_arch,
                target_arch=validation.target_arch,
                deployed_sha256=None,
                previous_sha256=validation.existing_sha256,
                backup_id=deploy_res.backup_entry.backup_id if deploy_res.backup_entry else None,
                status="failed",
                notes=deploy_res.message or f"Deployment failed with status={deploy_res.status}",
            )
            self._append_history(fail_rec)
            self._emit_log(
                f"[DLLManager] FAILED {action.upper()} {validation.target_path.name}: {fail_rec.notes}"
            )
            raise OSError(fail_rec.notes)

        rec = DLLDeploymentRecord(
            deployment_id=f"dll_{time.strftime('%Y%m%d_%H%M%S', time.gmtime())}_{uuid.uuid4().hex[:8]}",
            timestamp=_utc_iso(),
            action=action,
            source_path=str(validation.source_dll.resolve()),
            target_path=str(validation.target_path),
            dll_arch=validation.dll_arch,
            target_arch=validation.target_arch,
            deployed_sha256=deploy_res.dest_sha256 if not dry_run else validation.source_sha256,
            previous_sha256=validation.existing_sha256,
            backup_id=deploy_res.backup_entry.backup_id if deploy_res.backup_entry else None,
            status="dry_run" if dry_run else "completed",
            notes=notes or deploy_res.message,
        )

        if not dry_run:
            self._append_history(rec)
            self._emit_log(
                f"[DLLManager] {action.upper()} {validation.target_path.name} "
                f"({validation.dll_arch}) -> {validation.target_path.parent} "
                f"[SHA-256 {(rec.deployed_sha256 or '')[:12]}...]"
            )
        else:
            self._emit_log(f"[DLLManager] DRY-RUN {action.upper()}: {validation.target_path}")
        return rec

    def remove_dll(
        self,
        target_path: Path,
        dry_run: bool = False,
        confirmed: bool = False,
        confirm_callback: Optional[ConfirmCallback] = None,
        notes: str = "",
    ) -> DLLDeploymentRecord:
        """Remove a deployed DLL with automatic backup and user confirmation."""
        dst = Path(target_path)
        if self.enforce_restrictions and is_protected_drm_loader(dst):
            raise RestrictedTargetError(
                f"Isolated restriction: removing protected DRM loader '{dst.name}' is not permitted."
            )
        if not dst.is_file():
            raise FileNotFoundError(f"DLL not found: {dst}")

        if not dry_run:
            prompt = f"Remove DLL '{dst}'? An automatic backup will be saved first."
            if not confirmed and not (confirm_callback is not None and confirm_callback(prompt)):
                raise ConfirmationRequiredError(prompt)

        prev_arch = detect_pe_arch(dst)
        prev_hash = compute_sha256(dst)
        res = self.deployer.remove_file(
            target_path=dst,
            create_backup=True,
            dry_run=dry_run,
            confirmed=True,
        )

        rec = DLLDeploymentRecord(
            deployment_id=f"dll_{time.strftime('%Y%m%d_%H%M%S', time.gmtime())}_{uuid.uuid4().hex[:8]}",
            timestamp=_utc_iso(),
            action="remove",
            source_path=None,
            target_path=str(dst),
            dll_arch=prev_arch,
            target_arch=prev_arch,
            deployed_sha256=None,
            previous_sha256=prev_hash,
            backup_id=res.backup_entry.backup_id if res.backup_entry else None,
            status="dry_run" if dry_run else "completed",
            notes=notes or res.message,
        )
        if not dry_run:
            self._append_history(rec)
            self._emit_log(f"[DLLManager] REMOVED {dst.name} (backup_id={rec.backup_id})")
        return rec

    def verify_file_hash(self, target_path: Path, expected_sha256: str) -> HashVerificationResult:
        """Verify a file on disk against an expected SHA-256 hash."""
        dst = Path(target_path)
        exp = expected_sha256.strip().lower()
        if not dst.is_file():
            return HashVerificationResult(
                target_path=dst,
                expected_sha256=exp,
                actual_sha256=None,
                exists=False,
                matches=False,
                message=f"File is missing on disk: {dst}",
            )
        actual = compute_sha256(dst)
        matches = actual == exp
        msg = (
            f"SHA-256 verified ({actual[:12]}...)."
            if matches
            else f"SHA-256 mismatch: expected {exp[:12]}..., found {actual[:12]}...."
        )
        return HashVerificationResult(
            target_path=dst,
            expected_sha256=exp,
            actual_sha256=actual,
            exists=True,
            matches=matches,
            message=msg,
        )

    def verify_deployment(self, deployment_id: str) -> HashVerificationResult:
        """Verify that a recorded deployment on disk still matches its deployed SHA-256."""
        rec = self.get_deployment(deployment_id)
        if rec is None:
            raise KeyError(f"Unknown deployment_id: {deployment_id}")
        if not rec.deployed_sha256:
            raise ValueError(f"Deployment {deployment_id} ({rec.action}) has no deployed hash to verify.")
        return self.verify_file_hash(Path(rec.target_path), rec.deployed_sha256)

    def rollback_deployment(
        self,
        deployment_id: str,
        dry_run: bool = False,
        confirmed: bool = False,
        confirm_callback: Optional[ConfirmCallback] = None,
    ) -> DLLDeploymentRecord:
        """Roll back a previous deployment (restoring backup if replaced, or removing if fresh install)."""
        orig = self.get_deployment(deployment_id)
        if orig is None:
            raise KeyError(f"Unknown deployment_id: {deployment_id}")

        target = Path(orig.target_path)
        if self.enforce_restrictions and is_protected_drm_loader(target):
            raise RestrictedTargetError(
                f"Isolated restriction: rollback on protected DRM loader '{target.name}' is not permitted."
            )

        if not dry_run:
            action_desc = (
                f"restore backup '{orig.backup_id}' to '{target}'"
                if orig.backup_id
                else f"remove freshly installed DLL '{target}'"
            )
            prompt = f"Roll back deployment '{deployment_id}' ({action_desc})?"
            if not confirmed and not (confirm_callback is not None and confirm_callback(prompt)):
                raise ConfirmationRequiredError(prompt)

        current_hash = compute_sha256(target) if target.is_file() else None
        if orig.backup_id:
            res = self.deployer.restore_backup(
                backup_id=orig.backup_id,
                dest_override=target,
                verify_hash=True,
                dry_run=dry_run,
                confirmed=True,
            )
            restored_hash = res.dest_sha256 if not dry_run else orig.previous_sha256
            note = f"Rolled back {deployment_id} by restoring backup {orig.backup_id}."
        else:
            res = self.deployer.remove_file(
                target_path=target,
                create_backup=True,
                dry_run=dry_run,
                confirmed=True,
            )
            restored_hash = None
            note = f"Rolled back fresh install {deployment_id} by removing {target.name}."

        rec = DLLDeploymentRecord(
            deployment_id=f"rb_{time.strftime('%Y%m%d_%H%M%S', time.gmtime())}_{uuid.uuid4().hex[:8]}",
            timestamp=_utc_iso(),
            action="rollback",
            source_path=str(res.source_path) if res.source_path else None,
            target_path=str(target),
            dll_arch=orig.dll_arch,
            target_arch=orig.target_arch,
            deployed_sha256=restored_hash,
            previous_sha256=current_hash,
            backup_id=orig.backup_id or (res.backup_entry.backup_id if res.backup_entry else None),
            status="dry_run" if dry_run else "completed",
            notes=note,
        )
        if not dry_run:
            self._append_history(rec)
            self._emit_log(f"[DLLManager] ROLLBACK {deployment_id}: {note}")
        return rec

    def restore_backup(
        self,
        backup_id: str,
        dest_override: Optional[Path] = None,
        dry_run: bool = False,
        confirmed: bool = False,
        confirm_callback: Optional[ConfirmCallback] = None,
    ) -> DLLDeploymentRecord:
        """Directly restore a backup entry by backup_id and record it in DLL history."""
        entry = self.deployer.get_backup(backup_id)
        if entry is None:
            raise KeyError(f"Unknown backup_id: {backup_id}")

        dst = Path(dest_override) if dest_override else Path(entry.original_path)
        if self.enforce_restrictions and is_protected_drm_loader(dst):
            raise RestrictedTargetError(
                f"Isolated restriction: restore to protected DRM loader '{dst.name}' is not permitted."
            )

        if not dry_run:
            prompt = f"Restore backup '{backup_id}' to '{dst}'?"
            if not confirmed and not (confirm_callback is not None and confirm_callback(prompt)):
                raise ConfirmationRequiredError(prompt)

        prev_hash = compute_sha256(dst) if dst.is_file() else None
        res = self.deployer.restore_backup(
            backup_id=backup_id,
            dest_override=dst,
            verify_hash=True,
            dry_run=dry_run,
            confirmed=True,
        )
        rec = DLLDeploymentRecord(
            deployment_id=f"rs_{time.strftime('%Y%m%d_%H%M%S', time.gmtime())}_{uuid.uuid4().hex[:8]}",
            timestamp=_utc_iso(),
            action="restore",
            source_path=entry.backup_path,
            target_path=str(dst),
            dll_arch=detect_pe_arch(dst) if (not dry_run and dst.is_file()) else None,
            target_arch=None,
            deployed_sha256=res.dest_sha256 if not dry_run else entry.sha256,
            previous_sha256=prev_hash,
            backup_id=backup_id,
            status="dry_run" if dry_run else "completed",
            notes=f"Restored backup {backup_id}.",
        )
        if not dry_run:
            self._append_history(rec)
            self._emit_log(f"[DLLManager] RESTORED backup {backup_id} -> {dst}")
        return rec
