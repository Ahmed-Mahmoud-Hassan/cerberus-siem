"""Cerberus SIEM entrypoint — ``python -m src.main`` (plan §4.7).

Environment:
  CERBERUS_DEBUG=1   verbose logging + hard failure if SQLite is touched on the GUI thread.
  CERBERUS_DB=path   alternate database file (tests / demos).
"""
from __future__ import annotations

import logging
import os
import sys
import threading
import time
import traceback
from logging.handlers import RotatingFileHandler
from typing import Any

from PySide6.QtCore import QtMsgType, Qt, qInstallMessageHandler
from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import QApplication, QMessageBox

from src.core import paths
from src.core.config_loader import ConfigRulesLoader
from src.core.database import Database
from src.core.event_bus import bus
from src.core.seed import seed_if_empty
from src.ui import theme
from src.ui.main_window import AppContext, MainWindow, connect_bus_debug_logging
from src.ui.workers import run_db

log = logging.getLogger("cerberus")
DEBUG = os.environ.get("CERBERUS_DEBUG", "") == "1"


# ---------------------------------------------------------------------------------- logging
def configure_logging(debug: bool) -> None:
    paths.ensure_runtime_dirs()
    fmt = logging.Formatter("%(asctime)s %(levelname)-7s [%(threadName)s] %(name)s: %(message)s")
    root = logging.getLogger()
    root.setLevel(logging.DEBUG if debug else logging.INFO)
    fh = RotatingFileHandler(paths.APP_LOG_PATH, maxBytes=2_000_000, backupCount=3, encoding="utf-8")
    fh.setFormatter(fmt)
    root.addHandler(fh)
    if debug:
        sh = logging.StreamHandler(sys.stderr)
        sh.setFormatter(fmt)
        root.addHandler(sh)


def _qt_message_handler(mode: QtMsgType, context: Any, message: str) -> None:
    qt_log = logging.getLogger("qt")
    level = {QtMsgType.QtDebugMsg: logging.DEBUG, QtMsgType.QtInfoMsg: logging.INFO,
             QtMsgType.QtWarningMsg: logging.WARNING, QtMsgType.QtCriticalMsg: logging.ERROR,
             QtMsgType.QtFatalMsg: logging.CRITICAL}.get(mode, logging.WARNING)
    qt_log.log(level, message)


def install_exception_hooks() -> None:
    def gui_hook(exc_type: type[BaseException], exc: BaseException, tb: Any) -> None:
        log.critical("Unhandled exception", exc_info=(exc_type, exc, tb))
        app = QApplication.instance()
        if app is not None and threading.current_thread() is threading.main_thread():
            box = QMessageBox(QMessageBox.Icon.Critical, "Cerberus SIEM — unexpected error",
                              f"{exc_type.__name__}: {exc}\n\nDetails were written to logs/app.log.")
            box.setDetailedText("".join(traceback.format_exception(exc_type, exc, tb)))
            box.exec()

    def thread_hook(args: threading.ExceptHookArgs) -> None:
        log.critical("Unhandled exception in thread %s", args.thread.name if args.thread else "?",
                     exc_info=(args.exc_type, args.exc_value, args.exc_traceback))

    sys.excepthook = gui_hook
    threading.excepthook = thread_hook


# ---------------------------------------------------------------------------------- backend bootstrap
def bootstrap_backend(ctx: AppContext) -> dict[str, Any]:
    """Runs on a QThreadPool worker: migrate → integrity check → thresholds → seed → hashes → YARA."""
    t0 = time.perf_counter()
    db, config = ctx.db, ctx.config
    version = db.migrate()
    integrity = db.quick_check()
    if integrity != "ok":
        log.error("SQLite quick_check reported: %s", integrity)
    cfg = config.load_thresholds()
    seeded = seed_if_empty(db, enabled=bool(cfg["app"]["seed_demo_data"]))
    hashes_added = config.sync_hash_lists()
    rules = config.compile_active_rules()
    info = {
        "schema_version": version, "journal_mode": db.journal_mode(), "integrity": integrity,
        "seeded": seeded, "hashes_added": hashes_added, "rules": rules,
        "log_rows": db.count_logs(), "elapsed_s": round(time.perf_counter() - t0, 3),
    }
    return info


# ---------------------------------------------------------------------------------- app
def build(argv: list[str]) -> tuple[QApplication, MainWindow, AppContext]:
    configure_logging(DEBUG)
    qInstallMessageHandler(_qt_message_handler)
    install_exception_hooks()
    if sys.platform == "win32":
        try:
            import ctypes
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("Cerberus.SIEM.Workstation")
        except Exception:  # pragma: no cover
            pass
    QGuiApplication.setHighDpiScaleFactorRoundingPolicy(Qt.HighDpiScaleFactorRoundingPolicy.PassThrough)
    app = QApplication.instance() or QApplication(argv)
    app.setApplicationName("Cerberus SIEM")
    app.setOrganizationName("Cerberus")
    bus()  # create the signal hub on the GUI thread
    theme.apply(app)

    db = Database(paths.DB_PATH)
    if DEBUG:
        gui_ident = threading.get_ident()
        db.set_thread_guard(lambda: threading.get_ident() == gui_ident)
        connect_bus_debug_logging()
    db.audit_listeners.append(lambda entry: bus().audit_appended.emit(entry))
    config = ConfigRulesLoader(db)
    ctx = AppContext(db=db, config=config, debug=DEBUG)

    window = MainWindow(ctx)
    log.info("Cerberus SIEM starting (debug=%s, db=%s)", DEBUG, paths.DB_PATH)
    return app, window, ctx


def start_backend(window: MainWindow, ctx: AppContext) -> None:
    run_db(bootstrap_backend, ctx, on_result=window.on_backend_ready, on_error=window.on_backend_failed,
           owner=window)


def main(argv: list[str] | None = None) -> int:
    app, window, ctx = build(list(argv if argv is not None else sys.argv))
    window.show_for_screen()
    start_backend(window, ctx)
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
