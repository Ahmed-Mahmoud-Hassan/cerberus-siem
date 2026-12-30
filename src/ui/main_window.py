"""Application shell: sidebar + top bar + QStackedWidget routing (plan §3.2, §4.7)."""
from __future__ import annotations

import logging
import os
from dataclasses import dataclass, field
from typing import Any

from PySide6.QtCore import QThreadPool, Slot
from PySide6.QtGui import QCloseEvent, QGuiApplication, QKeySequence, QShortcut
from PySide6.QtWidgets import (
    QFileDialog, QHBoxLayout, QMainWindow, QMessageBox, QStackedWidget, QVBoxLayout, QWidget,
)

from src.core.alert_controller import AlertIncidentController
from src.core.config_loader import ConfigRulesLoader
from src.core.database import Database
from src.core.event_bus import bus
from src.engines.collectors import expand_watch_paths
from src.engines.detection_engine import DetectionCoordinator, DetectionEngine
from src.engines.malware_scanner import MalwareScannerEngine
from src.engines.pipeline import LogPipelineManager
from src.engines.remote_listener import ListenerService
from src.engines.retention import RetentionManager
from src.ui.dialogs.quick_scan_dialog import QuickScanDialog
from src.ui.theme import enable_dark_titlebar
from src.ui.widgets.common import PlaceholderPage, show_toast
from src.ui.widgets.icons import logo_icon
from src.ui.widgets.sidebar import Sidebar
from src.ui.widgets.top_bar import TopBar
from src.ui.views.alerts_view import AlertsView
from src.ui.views.coverage_view import CoverageView
from src.ui.views.dashboard_view import DashboardView
from src.ui.views.file_scanner_view import FileScannerView
from src.ui.views.investigation_view import InvestigationView
from src.ui.views.log_explorer_view import LogExplorerView
from src.ui.views.settings_view import SettingsView
from src.ui.workers import MonitorThread, run_db

log = logging.getLogger(__name__)

# key, nav label, icon, page title, delivering pass, description
PAGE_SPECS: list[tuple[str, str, str, str, int, str]] = [
    ("dashboard", "Dashboard", "dashboard", "Dashboard Overview", 5,
     "Live KPI cards, the log activity & threat trend chart, alerts by category and the real-time alerts feed."),
    ("logs", "Log Explorer", "logs-search", "Log Explorer & Search", 2,
     "Paginated forensic search, Live Tail and the parsed vs. raw log event inspector."),
    ("scanner", "File Scanner", "scanner", "Malware File Scanner", 3,
     "Isolated raw-byte YARA + SHA-256 batch scanning with verdicts and byte-offset matches."),
    ("alerts", "Alerts", "bell", "Security Alerts & Incidents", 4,
     "Alert lifecycle triage queue with multi-facet filters, manual incidents and export."),
    ("investigation", "Investigation", "shield-search", "Alert / Incident Detail", 4,
     "Correlated evidence, the status workflow and the persistent investigation notes timeline."),
    ("coverage", "Threat Coverage", "shield-check", "Threat Coverage", 4,
     "Telemetry sources and the ATT&CK matrix of what the loaded rules can detect."),
    ("settings", "Settings", "gear", "System Settings & Detection Rules", 5,
     "Hot-reload thresholds, YARA / hash imports, retention cleanup and the admin audit log."),
]


@dataclass
class AppContext:
    db: Database
    config: ConfigRulesLoader
    debug: bool = False
    extras: dict[str, Any] = field(default_factory=dict)


class MainWindow(QMainWindow):
    def __init__(self, ctx: AppContext) -> None:
        super().__init__()
        self.ctx = ctx
        self.setWindowTitle("Cerberus SIEM")
        self.setWindowIcon(logo_icon())
        self.setMinimumSize(1200, 760)
        self.resize(1440, 960)

        central = QWidget(self)
        central.setObjectName("CentralWidget")
        root = QHBoxLayout(central)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        self.sidebar = Sidebar([(k, label, icon) for k, label, icon, *_ in PAGE_SPECS], central)
        root.addWidget(self.sidebar)

        right = QWidget(central)
        rl = QVBoxLayout(right)
        rl.setContentsMargins(0, 0, 0, 0)
        rl.setSpacing(0)
        self.top_bar = TopBar(right)
        rl.addWidget(self.top_bar)
        self.stack = QStackedWidget(right)
        self.stack.setObjectName("PageStack")
        rl.addWidget(self.stack, 1)
        root.addWidget(right, 1)
        self.setCentralWidget(central)

        self.controller = AlertIncidentController(ctx.db, self,
                                                  scoring_weights=ctx.config.thresholds.get("scoring"))
        bus().thresholds_changed.connect(self.controller.configure_scoring)
        # Isolated raw-byte scanner on its own QThread (plan §6.1); independent of the pipeline.
        self.scanner = MalwareScannerEngine(ctx.db, ctx.config, self.controller, self)
        bus().thresholds_changed.connect(self.scanner.auto_policy.configure)   # thread-safe (own lock)
        ctx.extras["auto_scan_stats"] = self.scanner.auto_scan_stats
        # Detection rule inventory (Rule Inspector); uses the pipeline's engine once it exists.
        from src.engines.rule_registry import RuleRegistry
        self.rule_registry = RuleRegistry(ctx.db, ctx.config, lambda: ctx.extras.get("detection_engine"))
        ctx.extras["rule_registry"] = self.rule_registry
        bus().thresholds_changed.connect(lambda _th: self._sync_rules())
        self.pipeline: LogPipelineManager | None = None
        # Remote listener (off unless the analyst enabled it); events go to the pipeline queue.
        self.remote = ListenerService(
            ctx.db, lambda recs: self.pipeline.offer_many(recs) if self.pipeline is not None else False)
        ctx.extras["remote_listener"] = self.remote
        self.detection: DetectionCoordinator | None = None
        self.retention = RetentionManager(ctx.db, ctx.config)          # started once the DB is ready (ASR-06)
        ctx.extras.setdefault("pipeline_stats", lambda: self.pipeline.stats() if self.pipeline else {})
        self.backend_ready = False
        self.pages: dict[str, QWidget] = {}
        for key, _label, icon, title, pass_no, desc in PAGE_SPECS:
            page = self._create_page(key, title, pass_no, desc, icon)
            self.pages[key] = page
            self.stack.addWidget(page)

        self.sidebar.navigate_requested.connect(self.navigate)
        self.top_bar.quick_scan_requested.connect(self.quick_file_scan)
        pill = self.top_bar.collector_pill
        pill.reconnect_requested.connect(lambda: self._collector_action("reconnect", "Reconnecting collectors…"))
        pill.pause_requested.connect(lambda: self._collector_action("pause_collectors", "Log collection paused"))
        pill.resume_requested.connect(lambda: self._collector_action("resume_collectors", "Log collection resumed"))
        ctx.extras["collector_states"] = pill.states
        ctx.extras["collector_action"] = {
            "reconnect": pill.reconnect_requested.emit, "pause": pill.pause_requested.emit,
            "resume": pill.resume_requested.emit}
        for i, (key, *_rest) in enumerate(PAGE_SPECS, start=1):
            QShortcut(QKeySequence(f"Ctrl+{i}"), self, activated=lambda k=key: self.navigate(k))
        QShortcut(QKeySequence("F11"), self, activated=self.toggle_full_screen)
        # Esc leaves full screen; only enabled while full screen so it never steals Esc elsewhere.
        self._esc_full_screen = QShortcut(QKeySequence("Esc"), self, activated=self._leave_full_screen)
        self._esc_full_screen.setEnabled(False)

        self.monitor: MonitorThread | None = None
        self.current_page = ""
        self.navigate("dashboard")

    # ------------------------------------------------------------------ page factory
    def _create_page(self, key: str, title: str, pass_no: int, desc: str, icon: str) -> QWidget:
        """Real views are plugged in here by later passes; until then a C9 placeholder."""
        if key == "logs":
            view = LogExplorerView(self.ctx, self.controller)
            view.request_scan.connect(self.open_file_scanner)
            view.request_investigation.connect(self.open_investigation)
            view.request_alerts.connect(self.open_alerts)
            return view
        if key == "scanner":
            scanner_view = FileScannerView(self.ctx, self.controller, self.scanner)
            scanner_view.request_investigation.connect(self.open_investigation)
            return scanner_view
        if key == "alerts":
            alerts = AlertsView(self.ctx, self.controller)
            alerts.request_investigation.connect(self.open_investigation)
            alerts.request_logs.connect(self.open_log_explorer)
            return alerts
        if key == "investigation":
            inv = InvestigationView(self.ctx, self.controller)
            inv.request_alerts.connect(self.open_alerts)
            inv.request_logs.connect(self.open_log_explorer)
            inv.request_scan_result.connect(self.open_scan_result)
            return inv
        if key == "dashboard":
            dash = DashboardView(self.ctx)
            dash.request_logs.connect(self.open_log_explorer)
            dash.request_alerts.connect(self.open_alerts)
            dash.request_investigation.connect(self.open_investigation)
            dash.request_scan.connect(self.open_file_scanner)
            return dash
        if key == "coverage":
            cov = CoverageView(self.ctx)
            cov.request_alerts.connect(self.open_alerts)
            return cov
        if key == "settings":
            return SettingsView(self.ctx, self.retention)
        return PlaceholderPage(title, pass_no, desc, icon)

    # ------------------------------------------------------------------ lifecycle
    def show_for_screen(self) -> None:
        """Open at the design size (1440×960) when it fits, otherwise maximized
        (e.g. a 1080p display at 125 % scaling is only 1536×864 logical pixels)."""
        screen = self.screen() or QGuiApplication.primaryScreen()
        avail = screen.availableGeometry() if screen else None
        if avail is not None and (avail.width() < 1480 or avail.height() < 1000):
            self.showMaximized()
        else:
            self.show()

    @Slot()
    def toggle_full_screen(self) -> None:
        if self.isFullScreen():
            self._leave_full_screen()
        else:
            self.showFullScreen()
            self._esc_full_screen.setEnabled(True)

    @Slot()
    def _leave_full_screen(self) -> None:
        self._esc_full_screen.setEnabled(False)
        if self.isFullScreen():
            self.showMaximized()

    def showEvent(self, event) -> None:  # noqa: N802
        super().showEvent(event)
        enable_dark_titlebar(self)

    @Slot(object)
    def on_backend_ready(self, info: dict[str, Any]) -> None:
        log.info("Backend ready: %s", {k: v for k, v in info.items() if k != "rules"})
        self.backend_ready = True
        if self.monitor is None:
            self.monitor = MonitorThread(self.ctx.db, self.ctx.config)
            self.monitor.start()
        if self.pipeline is None and not self.ctx.extras.get("disable_pipeline"):
            # Detection runs inside the pipeline consumer, before each batch is stored (ASR-03, plan §7.1).
            self.detection = DetectionCoordinator(DetectionEngine(self.ctx.config.thresholds, defer_sigma=True), self.ctx.db,
                                                  self.controller, self.scanner)
            self.ctx.extras["detection_engine"] = self.detection.engine
            self.pipeline = LogPipelineManager(self.ctx.db, self.ctx.config, detection=self.detection,
                                               scanner=self.scanner, parent=self)
            self.pipeline.start()
            self.retention.start()
            self._sync_rules()
            self.top_bar.collector_pill.set_controls_enabled(True)
            run_db(self.remote.autostart, on_result=self._on_remote_autostart, owner=self)
        rules = info.get("rules", {})
        seeded = info.get("seeded")
        msg = (f"siem_logs.db ready (schema v{info.get('schema_version')}) · "
               f"{rules.get('yara_rules', 0)} YARA rules · {rules.get('hash_count', 0)} hashes")
        if seeded:
            msg += f" · demo data seeded ({seeded['logs']:,} logs, {seeded['alerts']} alerts)"
        show_toast(self, msg, "success" if rules.get("ok", True) else "warning", 5000)
        if rules.get("invalid_files"):
            show_toast(self, "Invalid YARA files skipped: " + ", ".join(rules["invalid_files"]), "warning", 7000)
        self.refresh_current()

    def _on_remote_autostart(self, st: dict[str, Any]) -> None:
        if st.get("enabled") and st.get("error"):
            show_toast(self, "Remote listener did not start: " + st["error"], "warning", 8000)

    def _sync_rules(self) -> None:
        """Refresh the detection_rules inventory on a worker and broadcast the summary."""
        if not self.backend_ready:
            return
        run_db(self.rule_registry.sync, on_result=lambda summary: bus().detection_rules_changed.emit(summary),
               owner=self)

    @Slot(str)
    def on_backend_failed(self, message: str) -> None:
        log.error("Backend bootstrap failed: %s", message)
        QMessageBox.critical(self, "Cerberus SIEM — startup failed",
                             "The database or rule configuration could not be initialized.\n\n"
                             + message.splitlines()[0] + "\n\nSee logs/app.log for details.")

    def closeEvent(self, event: QCloseEvent) -> None:  # noqa: N802
        log.info("Shutting down")
        self.retention.stop()
        self.scanner.stop()
        self.remote.shutdown()
        if self.pipeline is not None:
            self.pipeline.stop()
        if self.monitor is not None:
            self.monitor.stop()
        QThreadPool.globalInstance().waitForDone(3000)
        self.ctx.db.close_all()
        super().closeEvent(event)

    def refresh_current(self) -> None:
        page = self.pages.get(self.current_page)
        if page is not None and self.backend_ready and hasattr(page, "on_activated"):
            page.on_activated()

    def _collector_action(self, method: str, message: str) -> None:
        if self.pipeline is None:
            return
        run_db(getattr(self.pipeline, method), on_result=lambda _r: show_toast(self, message, "info"),
               on_error=lambda m: show_toast(self, "Collector action failed: " + m.splitlines()[0], "error"),
               owner=self)

    # ------------------------------------------------------------------ routing slots (plan §3.2)
    @Slot(str)
    def navigate(self, page: str) -> None:
        widget = self.pages.get(page)
        if widget is None:
            log.warning("Unknown page %r", page)
            return
        current = self.pages.get(self.current_page)
        guard = getattr(current, "confirm_leave", None)
        if current is not None and current is not widget and callable(guard) and not guard():
            self.sidebar.set_current(self.current_page)    # e.g. unsaved thresholds → Cancel keeps the page
            return
        self.sidebar.set_current(page)
        if self.stack.currentWidget() is not widget:
            self.stack.setCurrentWidget(widget)
        self.current_page = page
        if self.backend_ready and hasattr(widget, "on_activated"):
            widget.on_activated()

    def _route(self, page: str, method: str, *args: Any) -> bool:
        self.navigate(page)
        handler = getattr(self.pages[page], method, None)
        if callable(handler):
            handler(*args)
            return True
        return False

    @Slot(dict)
    def open_log_explorer(self, filters: dict) -> None:
        self._route("logs", "apply_filters", filters)

    @Slot(dict)
    def open_alerts(self, filters: dict) -> None:
        self._route("alerts", "apply_filters", filters)

    @Slot(int)
    def open_investigation(self, alert_id: int) -> None:
        self._route("investigation", "load_alert", alert_id)

    @Slot(list, bool)
    def open_file_scanner(self, paths: list, auto_start: bool) -> None:
        if not self._route("scanner", "enqueue", paths, auto_start):
            show_toast(self, f"Queued for the File Scanner (Pass 3): {', '.join(paths)}", "info", 5000)

    @Slot(int)
    def open_scan_result(self, scan_id: int) -> None:
        self._route("scanner", "show_scan", scan_id)

    @Slot()
    def quick_file_scan(self) -> None:
        """Native QFileDialog → QuickScanDialog (1E) → open_file_scanner(checked, True) (C1, US-USA-03)."""
        view = self.pages.get("scanner")
        start = getattr(view, "last_dir", "") or self._default_scan_dir()
        files, _ = QFileDialog.getOpenFileNames(self, "Select File(s) for Isolated YARA & SHA-256 Scan", start)
        if not files:
            return
        if view is not None:
            view.last_dir = os.path.dirname(files[0])
        checked = QuickScanDialog.pick(self, files)
        if checked:
            self.open_file_scanner(checked, True)

    def _default_scan_dir(self) -> str:
        """First existing temp-drop watch path (thresholds temp_drops.watch_paths), else the home folder."""
        try:
            watch = self.ctx.config.thresholds.get("temp_drops", {}).get("watch_paths", [])
            dirs = [d for d in expand_watch_paths(watch) if "*" not in d]
        except Exception:  # noqa: BLE001
            dirs = []
        return dirs[0] if dirs else os.path.expanduser("~")


def connect_bus_debug_logging() -> None:
    """Log every bus emission when CERBERUS_DEBUG=1 (cheap tracing aid)."""
    b = bus()
    b.rules_reloaded.connect(lambda s: log.debug("bus.rules_reloaded %s", {k: v for k, v in s.items() if k != "files"}))
    b.thresholds_changed.connect(lambda _c: log.debug("bus.thresholds_changed"))
    b.audit_appended.connect(lambda e: log.debug("bus.audit_appended %s", e.get("details")))
