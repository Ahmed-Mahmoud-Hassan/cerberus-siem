# Cerberus SIEM — Project Rules & Architecture

## Tech Stack
- **Language & UI:** Python 3.14, PySide6 (`QMainWindow`, `QStackedWidget`, `QTableView` + `QAbstractTableModel`), `pyqtgraph` + `numpy` for dashboard charts.
- **Database:** Local SQLite (`siem_logs.db`) configured with `PRAGMA journal_mode=WAL;` and `PRAGMA synchronous=NORMAL;`.
- **Malware & Telemetry:** `yara_x` (NEVER `yara`), `hashlib` (SHA-256), `watchdog`, `psutil`, `PyYAML`, `fpdf2`, and `pywin32` (Windows Event Log).

## Critical API & Concurrency Rules
1. **YARA Syntax (`yara-x`):** Always `import yara_x`. Compile rules via:
   `compiler = yara_x.Compiler(); compiler.add_source(rule_text); rules = compiler.build()`
   Scan raw bytes via `results = rules.scan(file_bytes)` and inspect `results.matching_rules`.
2. **Thread Safety:** Never run SQLite queries, file scans, or OS log collection on the main GUI thread. Use `QThread` / `QThreadPool` workers communicating exclusively via Qt `Signal` and `Slot`.
3. **No Stubs or Hardcoded Data:** Every view must read/write against `siem_logs.db` via `src/core/database.py`.
4. **UI Palette:** Deep Slate `#0F172A` background, `#1E293B` surface cards, `#334155` borders, `#3B82F6` Cyber Blue primary accent, `#EF4444` Critical, `#F59E0B` High/Warning, `#10B981` Clean/Connected.
5. **Reference Specs & Visuals:** Follow `docs/Phase2_Architecture_Report.pdf`, `docs/UI_SPEC.md`, the screen state layouts in `docs/screenshots/` (`Dashboard/`, `Logexplorer/`, `Filescanner/`, `Alerts/`, `Investigation/`, `Settings/`), and recreate `docs/screenshots/Logo.png` as a clean, transparent-background vector SVG at `src/ui/assets/cerberus_logo.svg` (and as the window icon).