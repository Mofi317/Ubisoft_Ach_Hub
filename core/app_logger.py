"""Persistent rotating file logger and global crash hooks for Ubisoft Achievements Hub.

Writes UTF-8 session diagnostics, runtime actions, and unhandled exception
tracebacks (main thread, background worker threads, and Tkinter UI callbacks)
to `<APP_DIR>/logs/ubisoft_ach_hub.log` so troubleshooting works identically
in both Python script mode and standalone `--windowed` PyInstaller `.exe` mode.
"""

from __future__ import annotations

import logging
import platform
import sys
import threading
import traceback
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any, Callable, Optional

from core.runtime_paths import BUNDLE_ROOT, PROJECT_ROOT, resolve_runtime_root
from core.version import __version__ as APP_VERSION

LOGGER_NAME = "ubisoft_ach_hub"

_LOG_FILE_PATH: Path = PROJECT_ROOT / "logs" / "ubisoft_ach_hub.log"
_INITIALIZED = False


def get_log_file_path() -> Path:
    """Return the active persistent log file path."""
    return _LOG_FILE_PATH


def get_logger() -> logging.Logger:
    return logging.getLogger(LOGGER_NAME)


def setup_app_logger(log_dir: Optional[Path | str] = None) -> Path:
    """Initialize rotating UTF-8 file logging and global exception hooks (idempotent)."""
    global _LOG_FILE_PATH, _INITIALIZED

    target_dir = Path(log_dir) if log_dir is not None else (PROJECT_ROOT / "logs")
    target_dir.mkdir(parents=True, exist_ok=True)
    log_path = target_dir / "ubisoft_ach_hub.log"
    _LOG_FILE_PATH = log_path

    logger = logging.getLogger(LOGGER_NAME)
    logger.setLevel(logging.INFO)
    logger.propagate = False

    # Avoid duplicate handlers if re-initialized with the same path
    has_same = any(
        isinstance(h, RotatingFileHandler) and Path(getattr(h, "baseFilename", "")) == log_path.resolve()
        for h in logger.handlers
    )
    if not has_same:
        for h in list(logger.handlers):
            logger.removeHandler(h)
            try:
                h.close()
            except Exception:
                pass
        handler = RotatingFileHandler(
            filename=str(log_path),
            maxBytes=2 * 1024 * 1024,
            backupCount=3,
            encoding="utf-8",
        )
        formatter = logging.Formatter(
            fmt="%(asctime)s [%(levelname)s] [%(threadName)s] %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )
        handler.setFormatter(formatter)
        logger.addHandler(handler)

    if not _INITIALIZED:
        _INITIALIZED = True
        mode = "FROZEN_EXE" if getattr(sys, "frozen", False) else "PYTHON_SCRIPT"
        logger.info("=" * 72)
        logger.info(
            "Ubisoft Achievements Hub v%s started | mode=%s | python=%s | os=%s %s",
            APP_VERSION,
            mode,
            platform.python_version(),
            platform.system(),
            platform.release(),
        )
        logger.info("Executable: %s", sys.executable)
        logger.info(
            "Paths | APP_DIR=%s | BUNDLE_DIR=%s | RUNTIME_ROOT=%s",
            PROJECT_ROOT,
            BUNDLE_ROOT,
            resolve_runtime_root(),
        )

        # Global main-thread uncaught exception hook
        prev_sys_hook = sys.excepthook

        def _sys_excepthook(exc_type: Any, exc_value: Any, exc_tb: Any) -> None:
            if issubclass(exc_type, KeyboardInterrupt):
                prev_sys_hook(exc_type, exc_value, exc_tb)
                return
            tb_text = "".join(traceback.format_exception(exc_type, exc_value, exc_tb))
            logger.error("UNHANDLED MAIN-THREAD EXCEPTION:\n%s", tb_text)
            try:
                prev_sys_hook(exc_type, exc_value, exc_tb)
            except Exception:
                pass

        sys.excepthook = _sys_excepthook

        # Global background-thread uncaught exception hook
        if hasattr(threading, "excepthook"):
            prev_thread_hook = threading.excepthook

            def _thread_excepthook(args: Any) -> None:
                tb_text = "".join(
                    traceback.format_exception(args.exc_type, args.exc_value, args.exc_traceback)
                )
                tname = getattr(args.thread, "name", "unknown")
                logger.error("UNHANDLED THREAD EXCEPTION (%s):\n%s", tname, tb_text)
                try:
                    prev_thread_hook(args)
                except Exception:
                    pass

            threading.excepthook = _thread_excepthook

    return log_path


def log_info(message: str) -> None:
    get_logger().info("%s", message)


def log_warning(message: str) -> None:
    get_logger().warning("%s", message)


def log_error(message: str, *, exc_info: bool = False) -> None:
    get_logger().error("%s", message, exc_info=exc_info)


def shutdown_app_logger() -> None:
    """Flush and close all active file handlers cleanly."""
    logger = get_logger()
    for handler in list(logger.handlers):
        try:
            handler.flush()
            handler.close()
        except Exception:
            pass
        logger.removeHandler(handler)


def install_tk_exception_hook(
    root: Any,
    *,
    on_ui_log: Optional[Callable[[str], None]] = None,
    show_dialog: bool = True,
) -> None:
    """Route all Tkinter callback exceptions to the persistent log + clean error dialog."""
    logger = get_logger()

    def _report_callback_exception(exc_type: Any, exc_value: Any, exc_tb: Any) -> None:
        tb_text = "".join(traceback.format_exception(exc_type, exc_value, exc_tb))
        logger.error("UNHANDLED TKINTER CALLBACK EXCEPTION:\n%s", tb_text)
        short_err = f"{exc_type.__name__}: {exc_value}"
        if on_ui_log:
            try:
                on_ui_log(f"[ERROR] {short_err} (full details saved to {_LOG_FILE_PATH})")
            except Exception:
                pass
        if show_dialog:
            try:
                from tkinter import messagebox

                messagebox.showerror(
                    "Unexpected Error (Logged)",
                    f"An unexpected error occurred:\n\n{short_err}\n\n"
                    f"Full diagnostic traceback has been saved to:\n{_LOG_FILE_PATH}",
                )
            except Exception:
                pass

    root.report_callback_exception = _report_callback_exception
