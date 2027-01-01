Below is a clean, self-contained **UI Specification & Screen Behavior Reference**

---

# Cerberus SIEM — UI Architecture & Screen Specification

## 1. Global Application Shell & Theme (`MainWindow`)

* **Framework & Architecture:** Python 3 + **PySide6** desktop application backed by a local **SQLite** database (`siem_logs.db`), using `QStackedWidget` for instant screen switching and `QThread` / `QThreadPool` workers so background ingestion, scanning, and SQL queries never block the GUI.
* **Color Palette:**
* Window Background: `#0F172A` (Deep Slate)
* Card / Panel Surface: `#1E293B` with `1px solid #334155` border
* Primary Brand Accent: `#3B82F6` (Cyber Blue)
* Severity & Status Semantics: Critical `#EF4444` (with `#450A0A` row tint), High/Warning `#F59E0B`, Clean/Connected `#10B981`, Primary Text `#F8FAFC`, Secondary Text `#94A3B8`


* **Persistent Left Sidebar (`220px`):**
* Top branding: Recolored Cyber Blue hexagon **Cerberus** logo (`#3B82F6` hexagon, `#60A5FA` inner telemetry bars, `#F8FAFC` wordmark).
* Navigation buttons: **Dashboard**, **Log Explorer**, **File Scanner**, **Alerts** (with live red badge synced to unacknowledged `Open` alerts), **Investigation**, and **Settings**.
* Bottom system telemetry footer: Live SQLite `DB Storage` progress bar (`rows / 500k` cap) and host `CPU` / `RAM` usage gauges.


* **Persistent Top Status Bar:**
* `Windows Event Stream: Active` collector health pill (hover shows collector status; click opens reconnect/pause controls).
* `Queue: XX ev/s` real-time ingestion rate badge updating every `500ms`.
* `+ Quick File Scan` global action button: opens a native `QFileDialog` immediately from any screen and routes selected files directly to **File Scanner** to begin scanning.



---

## 2. Screen-by-Screen Functional Descriptions

### Screen 1: Dashboard Overview (`DashboardView`)

* **Purpose:** Real-time SOC situational awareness and one-click triage launcher.
* **Components & Behavior:**
* **Header & Time Range Filter:** `Time Range` dropdown (`Last 15 Mins`, `Last 1 Hour`, `24 Hours`, `7 Days`) dynamically re-queries SQLite time buckets to update both charts and category bars.
* **KPI Summary Cards (Clickable):**
1. *Total Logs Ingested:* Live counter; clicking navigates to **Log Explorer** with `Live Tail: ON`.
2. *Active Alerts:* Shows total active count (`Open` + `In Progress`); clicking navigates to **Alerts**.
3. *Critical Threats:* Pulses its red border within `< 1s` when a new `CRITICAL` alert fires; clicking navigates to **Alerts** pre-filtered to `Severity = CRITICAL`.


* **Log Activity & Threat Trends Chart:** Dual-series line/area chart (`Logs/min` vs. `Alerts`) with interactive hover crosshair tooltips, clickable legend toggles, and click-to-drill-down into **Log Explorer** for that time slice.
* **Alerts by Category:** Progress breakdown across core rules (`Password Brute-Force`, `Encoded Commands`, `Suspicious Temp Downloads`, `YARA / Hash Malware Hits`); clicking any category row opens **Alerts** filtered to that category.
* **Live Security Alerts Feed:** Real-time table prepending new alerts in `< 1s` with `Filter` dropdown (`All`, `Critical`, `High`, `Medium`) and `View All` button. Clicking **`Investigate >`** (or double-clicking a row) opens that case in **Investigation**; clicking **`Inspect File`** on file alerts sends the path straight to **File Scanner**.



### Screen 2: Log Explorer & Search (`LogExplorerView`)

* **Purpose:** High-speed forensic search, live tailing, and raw-vs-parsed inspection of ingested Windows and Linux logs.
* **Components & Behavior:**
* **Search & Filter Bar:** Keyword `QLineEdit` (matches IP, username, process, file path, or message) paired with `Severity`, `Source` (`Windows` / `Linux`), and `Time` (`Last 24 Hours` / `Custom Range`) dropdowns, plus `Search` and `Reset` buttons.
* **Live Tail Toggle (`ON` / `PAUSED`):** Streams incoming events into the top of the table in `< 500ms` when `ON`; automatically switches to amber `PAUSED` whenever the analyst clicks a row or enters a search query so rows do not shift underfoot.
* **Indexed Log Table (`QTableView` + `QAbstractTableModel`):** Sortable by `TIMESTAMP`, paginated (`50` / `100` / `250` rows per page via `< Prev` / `Next >`), displaying live query execution time (`Query: 0.18s`). Supports right-click context actions (`Filter by Source IP`, `Filter by Username`, `Escalate to Incident`).
* **Log Event Inspector Drawer:** Updates live on row selection. Includes `Parsed Fields` vs. `Raw Log Payload` (with `Copy Raw Log`) tabs.
* **Context-Aware Actions:** **`Scan Referenced File`** stays disabled when `File Path` is `None` and lights up in Cyber Blue when a file event is selected (passing the path to **File Scanner**); **`Escalate to Incident`** creates an `Open` alert in `siem_logs.db` and opens **Investigation**.



### Screen 3: Malware File Scanner (`FileScannerView`)

* **Purpose:** Offline, raw-byte static malware inspection using local YARA signatures and SHA-256 threat hash matching without executing binaries.
* **Components & Behavior:**
* **Drag-and-Drop & Picker Zone:** Accepts dropped files or folders (`setAcceptDrops(True)`) as well as `Select File(s)` and `Select Folder` dialogs, enforcing a 50-file batch ceiling and running scans on an isolated raw-byte `QThread` worker (`open(path, "rb")`).
* **Scan Queue & Batch Results (Left Pane):** Displays live batch progress (`Scanning X of Y...` + progress bar), an active `Cancel Scan` button during execution, and a results table (`File Name`, `Verdict`, `Scan Time`) with `Clear Queue` and `Re-Scan Selected` controls.
* **Scan Verdict & Forensic Details (Right Pane):** Updates dynamically when clicking any row in the queue:
* Color-coded verdict banner (`MALICIOUS` crimson, `SUSPICIOUS` amber, `CLEAN` emerald).
* Computed 64-character **SHA-256 Hash** with one-click clipboard copy and threat database match badge.
* **Matched YARA Rules** list showing rule name, severity, byte offset (`Offset 0x04A0`), and matched strings (expandable on click for hex/ASCII preview).
* **`Create Incident`** (creates/opens the linked alert in **Investigation**) and **`Export Scan Report`** (`PDF` / `JSON` via `ReportExporter`).





### Screen 4A: Security Alerts & Incidents (`AlertsView`)

* **Purpose:** Centralized alert triage queue and incident lifecycle management.
* **Components & Behavior:**
* **Header & Manual Incident Creation:** `+ Log Manual Incident` opens a modal `QDialog` allowing analysts to log manual incidents directly into `siem_logs.db`.
* **Lifecycle Tabs:** `Unacknowledged Alerts` (`Open`), `Active Incidents` (`In Progress`), and `Resolved History` (`Resolved`) with live synchronized badge counts.
* **Multi-Facet Filter & Export Bar:** Debounced keyword search (`ID`, rule, host, IP), `Category`, `Source`, `Time Range`, and `Severity` dropdowns, `Reset` button, and `Export` menu (`PDF` / `CSV` summary export of the active filtered view).
* **Triage Table:** Highlights `CRITICAL` rows in crimson, supports right-click quick actions (`Open in Investigation`, `Claim & Mark In Progress`, `Mark as Resolved...`), and opens **Investigation** when clicking **`Investigate >`** or double-clicking a row.



### Screen 4B: Investigation Detail (`InvestigationView`)

* **Purpose:** Deep-dive forensic case workspace for inspecting correlated evidence, documenting analyst findings, and resolving incidents.
* **Components & Behavior:**
* **Case Header Controls:** `<- Back to Alerts` navigation button, single **`Status` Dropdown** (`Open` | `In Progress` | `Resolved` — changing from `Open` to `In Progress` claims the incident; selecting `Resolved` triggers a `QMessageBox` confirmation dialog before committing), `Export Case` (`PDF` / `JSON` dossier), and `Delete` (with destructive confirmation prompt).
* **Alert Summary Banner:** Displays severity, rule matched, detection timestamp, OS source, and affected host.
* **Forensic Evidence & Trigger Data (Left Pane):** Displays trigger summary, interactive **Correlated Log Events** list (clicking an event updates the `Raw Evidence Payload` JSON viewer below; `Open All in Log Explorer >` pivots to **Log Explorer** pre-filtered to that IP/event), and adapts to display SHA-256 + YARA hits with `Open in File Scanner >` for malware alerts.
* **Investigation Notes Timeline (Right Pane):** Chronological feed distinguishing `Tier 1 Analyst` notes from `System Auto-Log` status audit entries, synced immediately to `siem_logs.db`. Bottom composer supports `Save Note` button and `Ctrl+Enter` shortcut.



### Screen 5: System Settings & Detection Rules (`SettingsView`)

* **Purpose:** Live runtime configuration of detection thresholds, YARA/SHA-256 rule ingestion, database retention, and immutable admin audit logging.
* **Components & Behavior:**
* **Global `Reload Active Rules` Button:** Hot-reloads thresholds and `.yar` rules into `ConfigRulesLoader` without restarting the application or interrupting ingestion.
* **Active Thresholds (`FR-21`):** Read-only summary of the live detection thresholds (brute force, spraying, valid accounts, encoded PowerShell, Sigma, watched folders, auto-scan, scoring) and a `Rule Tuning…` button. The Rule Tuning dialog has tabs Authentication · Execution & Sigma · Files & Persistence · Auto-Scan · Scoring · Raw YAML (read-only preview of the file that will be written), with `Reset to Defaults`, `Cancel` (asks before discarding) and `Save & Apply` (enabled once something changes). Values are validated as they are edited; a save is written atomically, audited per change and hot-reloaded.
* **YARA Rules & Hash Lists (`FR-22`):** Displays active rule and SHA-256 counts (clickable to inspect loaded signature files), `+ Import .yar Rule File` (runs pre-load `yara.compile()` syntax validation and shows green success or crimson syntax-error feedback banner), and `+ Import SHA-256 Hash List`.
* **Log Storage & Retention (`ASR-06`):** Live SQLite row usage bar (`500,000` max cap), `80%` disk auto-cleanup indicator, and `Run Manual Cleanup Now` (with confirmation prompt to purge oldest `INFO` logs).
* **Internal Admin Audit Log (`US-SEC-04`):** Read-only, tamper-evident chronological list recording every threshold change, rule import, manual cleanup, and collector reconnect event.