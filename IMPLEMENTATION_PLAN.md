# Cerberus SIEM — Implementation Plan (5 Incremental Passes)

> **Status:** all 5 passes built and verified (2026-12-09). Changes made after the build — packaging as a Windows exe, the collector resume fix, the retention disk guard and others — are recorded in **§11**, and the sections they affect have been updated. Open items are in **§12**.
>
> **Sources reviewed:** `CLAUDE.md`, `docs/UI_SPEC.md`, `docs/Phase2_Architecture_Report.pdf` (42 pp — FR-01…FR-22, US-*, ASR-01…08, module/C&C/sequence design), `docs/screenshots/Logo.png`, and all 33 screen states (Dashboard 1A–1E, Log Explorer 2A–2E, File Scanner 3A–3E, Alerts 4A–4H, Investigation 5A–5E, Settings 6A–6E).
>
> **Environment verified:** Python 3.14.0 venv · PySide6 6.12.1 · pyqtgraph 0.14.0 · numpy 2.5 · yara_x 1.25.0 · SQLite 3.50.4 (FTS5 + `trigram` tokenizer available) · psutil 7.2 · watchdog 7.1 · PyYAML 6.0 · fpdf2 2.9 · pywin32 312.
>
> **Repository state (at planning time):** the `src/` tree existed but every file was 0 bytes; `config/rules/` and `tests/` were empty. The plan filled the existing files and added the files marked **(new)**. The project folder has since been renamed from `cerberus-siem-claude` to `cerberus-siem` and put under Git (§11.1).

---

## 0. Cross-Cutting Decisions

### 0.1 Layering (from Report §9.2 / §9.3 — strictly downward dependencies)

| Layer | Modules | May import |
|---|---|---|
| Presentation | `src/ui/**` | Domain, Data, `event_bus`, `models` |
| Domain / Business | `src/engines/pipeline.py`, `detection_engine.py`, `malware_scanner.py`, `parsers.py`, `src/core/alert_controller.py`, `report_exporter.py` | Data, Integration, `models` |
| Data / Repository | `src/core/database.py`, `config_loader.py`, `seed.py` | `models`, stdlib |
| Integration | `src/engines/collectors.py` (OS logs, syslog tail, watchdog temp folders) | `models`, pywin32, watchdog |

Engines never import PySide6 widgets. They may use `QObject`/`Signal`/`QThread` from `PySide6.QtCore`, but the *pure logic* (parsers, detection rules, scan function, DB repository) stays Qt-free so it can be unit-tested headless (Report §10.8).

### 0.2 Threading model (CLAUDE.md rule 2)

| Thread | Owner | Work |
|---|---|---|
| GUI (main) | `QApplication` | Widgets only. **No SQL, file I/O, psutil or OS log calls.** |
| `QThreadPool.globalInstance()` | `src/ui/workers.py` `DbTask` | All view-initiated SQL reads/writes (search, paging, KPI queries, status changes, notes, exports). |
| `SystemMonitorWorker` (QThread) | MainWindow | psutil CPU/RAM and DB row count every 1 s → signals. |
| Collector threads (one per source) | `LogPipelineManager` | Producers: Windows Event Log, Linux syslog tail, watchdog temp folders → `queue.Queue`. |
| `PipelineConsumer` (QThread) | `LogPipelineManager` | Drains queue in batches → parse → `DetectionEngine` → batch insert → signals. |
| `ScannerWorker` (QThread) | `MalwareScannerEngine` | Isolated raw-byte YARA + SHA-256 scans (one dedicated thread; ASR-04). |
| `RetentionWorker` (QThread timer) | `RetentionManager` | Row-cap / disk-80% auto cleanup (Pass 5). |

**SQLite connection strategy:** `Database` holds one connection per thread via `threading.local()` (no cross-thread sharing). All writes go through a process-wide `threading.Lock` (`_write_lock`) and explicit `BEGIN IMMEDIATE … COMMIT` transactions; WAL lets readers run concurrently with the writer.

### 0.3 Theme & visual tokens (CLAUDE.md rule 4 + UI_SPEC §1)

| Token | Value | Use |
|---|---|---|
| `bg` | `#0F172A` | window, sidebar, inputs-on-card |
| `surface` | `#1E293B` | cards / panels |
| `border` | `#334155` | 1 px borders, dividers |
| `primary` | `#3B82F6` | primary buttons, active nav, links, focus rings |
| `primary_light` | `#60A5FA` | logo bars, secondary links |
| `critical` | `#EF4444` / row tint `#450A0A` | CRITICAL badges, critical rows, destructive actions |
| `warning` | `#F59E0B` | HIGH/WARNING badges, Unsaved/PAUSED states |
| `success` | `#10B981` | CLEAN, Connected, Resolved, Validated |
| `medium` | `#3B82F6` on `#1E3A8A` | MEDIUM / INFO badges |
| `text` / `text_muted` | `#F8FAFC` / `#94A3B8` | primary / secondary text |

Fonts: UI `"Inter", "Segoe UI", sans-serif`; monospace (timestamps, IDs, hashes, payloads, counters) `"JetBrains Mono", "Cascadia Mono", "Consolas", monospace`. Section headers are uppercase, bold, ~20 px, matching the screenshots.

Styling is selector-driven so Python never hardcodes colors: widgets get dynamic properties (`variant="primary|secondary|danger|ghost"`, `severity="CRITICAL|HIGH|MEDIUM|LOW|WARNING|INFO"`, `state="dirty|live|paused|valid|invalid"`, `role="card|badge|kpi|pill"`), and the QSS targets them (`QPushButton[variant="primary"]`, `QLabel[role="badge"][severity="CRITICAL"]`). Colors needed in code (pyqtgraph pens, delegate painting) come from one `src/ui/theme.py` `PALETTE` dict that mirrors the QSS.

### 0.4 Display conventions taken from the screenshots

* **Alert IDs:** one `alerts.id` sequence (AUTOINCREMENT, starting at 1000). The display prefix depends on status: `ALT-####` while `Open`, `INC-####` once `In Progress`/`Resolved`. Investigation header always shows `#1042`.
* **Status labels:** DB `Open` → table text "New Alert"; `In Progress` → amber pill; `Resolved` → green pill.
* **Alert action button text:** `Investigate >` (Open) · `Open Case >` (In Progress) · `View Case >` (Resolved).
* **Log severities:** `CRITICAL`, `HIGH`, `WARNING`, `INFO`. **Alert severities:** `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`.
* **Rule refs:** `BRUTE_FORCE_01 (FR-05)`, `ENCODED_PS_01 (FR-06)`, `TEMP_EXEC_01 (FR-07)`, `YARA_<RULE> (FR-10)`, `HASH_MATCH_01 (FR-11)`, `MANUAL (FR-17)`.
* **Categories (shared by Dashboard bars, Alerts filter and the Manual Incident dialog):** `Brute-Force Login`, `Encoded Command`, `Temp Executable`, `Malware (YARA)`, `Malware (Hash)`, `Auth Anomaly`, `Manual / Other`. The dashboard's 4 bars group them as *Password Brute-Force* (Brute-Force Login + Auth Anomaly), *Encoded Commands*, *Suspicious Temp Downloads*, *YARA / Hash Malware Hits*.
* **Alert sources:** `Windows` (filter label "Windows Event Log"), `Linux` ("Linux Syslog"), `File Scanner` ("Malware File Scanner"), `Manual`.

### 0.5 Spec conflicts and how this plan resolves them (please confirm)

| # | Conflict | Resolution in this plan |
|---|---|---|
| C1 | UI_SPEC says `+ Quick File Scan` "opens a native `QFileDialog` immediately"; screenshot 1E shows a custom in-app picker modal. | Clicking **+ Quick File Scan** opens the native `QFileDialog.getOpenFileNames` right away (as the spec says, and it keeps US-USA-03's 2-click target). The **1E modal** (`QuickScanDialog`) is used as the confirm step: it lists the selected files with sizes and checkboxes and has a **Scan Selected (n)** button. Cancel on the native dialog aborts. |
| C2 | Log Explorer screenshots show `Rows: 5`; UI_SPEC says `50 / 100 / 250`. | Options `50 / 100 / 250`, default 50 (the 5 in the screenshots is only for the image). |
| C3 | UI_SPEC Settings mentions `yara.compile()`. | Overridden by CLAUDE.md rule 1: `yara_x.Compiler().add_source(...)`/`.build()` only. |
| C4 | Report says Python 3.11; CLAUDE.md and the venv use 3.14. | Python 3.14. |
| C5 | "Seed data if empty" vs. CLAUDE.md rule 3 "No stubs or hardcoded data". | Seed rows are **written into `siem_logs.db` once** by `src/core/seed.py` (only when the DB is brand new and `app.seed_demo_data: true`). Every view still reads them from SQLite. Seeded rows carry `origin='seed'` so they can be purged. |
| C6 | Sidebar "RAM: 180M" (looks like process memory) vs. UI_SPEC "host CPU / RAM gauges". | CPU = host `psutil.cpu_percent()`. RAM = Cerberus process RSS (`180M` format). The tooltip shows host RAM %. |
| C7 | Screenshot 5E labels the YARA rule `(FR-07)`. | Use `(FR-10)` for YARA and `(FR-11)` for hash matches, which matches the FR table. |
| C8 | Windows `Security` channel (Event 4625) needs admin rights. | If access is denied, the Windows collector reads System/Application/PowerShell, the status pill turns amber **"Windows Event Stream: Degraded"**, and the tooltip says "Run as Administrator for Security log". |
| C9 | Before Pass 4/5, the Investigation/Settings/Dashboard pages don't exist yet, but earlier passes navigate to them. | During the build, pages not yet implemented show one "Available after Pass N" panel (no fake data). Each panel is replaced in its pass. |

---

## 1. Final File Map

```
cerberus-siem/                            (renamed from cerberus-siem-claude, §11.1)
├── IMPLEMENTATION_PLAN.md
├── README.md                             post-build (§11.6)
├── .gitignore                            post-build (§11.6) — keeps the DB, logs, venv and build output out of Git
├── requirements.txt                      (unchanged; tests use stdlib unittest)
├── siem_logs.db                          (runtime, created on first launch; + -wal/-shm; never committed)
├── config/
│   ├── thresholds.yaml                   P1
│   ├── rules/
│   │   ├── core_ransomware.yar           P1
│   │   ├── powershell_obfuscation.yar    P1
│   │   └── custom_dropper.yar            P1
│   └── hashes/
│       └── malicious_sha256.txt          P1 (new)
├── logs/                                 runtime: app.log, parser_errors.log (US-REL-03)
├── exports/                              default export dir (QFileDialog starts here)
├── src/
│   ├── main.py                           P1  entrypoint: `python -m src.main`
│   ├── core/
│   │   ├── paths.py                      P1 (new) ROOT (writable data) + RES_ROOT (bundled UI files), §11.5
│   │   ├── models.py                     P1  dataclasses + enums
│   │   ├── database.py                   P1  Database repository (+ methods added each pass)
│   │   ├── config_loader.py              P1  ConfigRulesLoader
│   │   ├── event_bus.py                  P1 (new) EventBus QObject singleton (signals)
│   │   ├── seed.py                       P1 (new) first-run demo dataset
│   │   ├── alert_controller.py           P2 (new) AlertIncidentController
│   │   └── report_exporter.py            P3  ReportExporter (PDF/CSV/JSON)
│   ├── engines/
│   │   ├── parsers.py                    P2 (new) BaseLogParser, WindowsLogParser, LinuxLogParser
│   │   ├── collectors.py                 P2  WindowsChannelCollector, SyslogFileCollector, TempFolderWatcher
│   │   ├── pipeline.py                   P2  LogPipelineManager + PipelineConsumer
│   │   ├── malware_scanner.py            P3  MalwareScannerEngine + ScannerWorker
│   │   ├── detection_engine.py           P4  DetectionEngine (+ rules)
│   │   └── retention.py                  P5 (new) RetentionManager
│   └── ui/
│       ├── theme.qss                     P1
│       ├── theme.py                      P1 (new) PALETTE, fonts, qss loader
│       ├── workers.py                    P1 (new) DbTask/run_db(), SystemMonitorWorker
│       ├── main_window.py                P1  MainWindow + routing
│       ├── assets/
│       │   ├── cerberus_logo.svg         P1
│       │   └── icons/*.svg               P1 (new) stroke icons (currentColor tinted at load)
│       ├── widgets/                      (new package)
│       │   ├── __init__.py
│       │   ├── sidebar.py                P1  Sidebar, NavButton, AlertBadge, TelemetryFooter
│       │   ├── top_bar.py                P1  CollectorPill, RateBadge, QuickScanButton
│       │   ├── common.py                 P1  Card, SectionHeader, SeverityBadge, StatusPill, Banner, Toast, CopyButton, EmptyState, JsonViewer
│       │   ├── icons.py                  P1  load_icon(name, color) → QIcon (SVG tint)
│       │   └── delegates.py              P2  BadgeDelegate, ButtonDelegate, MonoDelegate, RowTintDelegate
│       ├── models/                       (new package)
│       │   ├── __init__.py
│       │   ├── log_table_model.py        P2
│       │   ├── scan_queue_model.py       P3
│       │   └── alert_table_model.py      P4
│       ├── dialogs/                      (new package)
│       │   ├── __init__.py
│       │   ├── confirm_dialog.py         P1  styled modal (5D / 6E look)
│       │   ├── custom_range_dialog.py    P2
│       │   ├── quick_scan_dialog.py      P3  (1E)
│       │   ├── manual_incident_dialog.py P4  (4C)
│       │   └── signature_inspector_dialog.py P5 (6D)
│       └── views/
│           ├── dashboard_view.py         P5
│           ├── log_explorer_view.py      P2
│           ├── file_scanner_view.py      P3
│           ├── alerts_view.py            P4
│           ├── investigation_view.py     P4
│           └── settings_view.py          P5
├── packaging/                            post-build (§11.5)
│   ├── cerberus.spec                     PyInstaller one-folder build → dist/Cerberus/Cerberus.exe
│   ├── launcher.py                       exe entry point (calls src.main.main)
│   ├── make_icon.py                      renders cerberus_logo.svg → cerberus.ico
│   └── cerberus.ico
├── build/, dist/                         PyInstaller output (not committed)
└── tests/
    ├── __init__.py
    ├── run_parallel.py                   post-build (§11.3) parallel runner, ~25 s
    ├── load_fixture.py                   P2 synthetic load for the search/dashboard timing checks
    ├── fixtures/                         sample Windows XML events, syslog lines, test files (EICAR string written at test time)
    ├── test_database.py                  P1
    ├── test_config_loader.py             P1
    ├── test_parsers.py                   P2
    ├── test_pipeline.py                  P2
    ├── test_malware_scanner.py           P3
    ├── test_report_exporter.py           P3
    ├── test_detection_engine.py          P4
    ├── test_alert_controller.py          P4
    └── test_retention.py                 P5
```

Tests use stdlib `unittest` (`python -m unittest discover -s tests -v`) so nothing new needs installing. Qt-dependent tests use `QT_QPA_PLATFORM=offscreen`. For the < 30 s target use `python -m tests.run_parallel` (§11.3).

---

## 2. Data Layer Specification (`src/core/database.py`)

### 2.1 Connection setup (every connection)

```sql
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;
PRAGMA temp_store = MEMORY;
PRAGMA cache_size = -16000;      -- ~16 MB
-- on DB creation only, before any table:
PRAGMA auto_vacuum = INCREMENTAL;
```

Migrations (US-MOD-05) use `PRAGMA user_version`. `MIGRATIONS: list[str]` is applied in order inside one transaction each, so later schema changes never drop data. Crash recovery (ASR-08, US-AVA-04) relies on WAL plus short transactions. Startup runs `PRAGMA quick_check` and logs the result.

### 2.2 Schema (migration v1)

```sql
CREATE TABLE logs (
  id           INTEGER PRIMARY KEY,
  ts           REAL    NOT NULL,          -- event time, epoch seconds UTC (ms precision)
  ingested_at  REAL    NOT NULL,
  severity     TEXT    NOT NULL CHECK (severity IN ('CRITICAL','HIGH','WARNING','INFO')),
  os_source    TEXT    NOT NULL CHECK (os_source IN ('Windows','Linux')),
  channel      TEXT,                      -- 'Security','System','Microsoft-Windows-PowerShell/Operational','auth.log','watchdog',...
  event_id     TEXT,                      -- '4625', 'SYSMON-11', 'sshd'
  event_label  TEXT,                      -- 'Failed Logon', 'FileCreate'
  category     TEXT    NOT NULL,          -- 'Auth Failure','Process Execution','File System','System','Authentication','Network Share','Firewall'
  host         TEXT,
  host_os      TEXT,                      -- 'Windows 11'
  source_ip    TEXT,
  username     TEXT,
  process      TEXT,                      -- process / command line
  file_path    TEXT,
  summary      TEXT    NOT NULL,          -- normalized summary
  raw          TEXT    NOT NULL,          -- raw payload (JSON for Windows, original line for Linux)
  rule_match   TEXT,                      -- e.g. 'Brute-Force (>5/1m)' set by DetectionEngine
  origin       TEXT    NOT NULL DEFAULT 'live'   -- 'live' | 'seed'
);
CREATE INDEX ix_logs_ts           ON logs(ts DESC, id DESC);
CREATE INDEX ix_logs_sev_ts       ON logs(severity, ts DESC);
CREATE INDEX ix_logs_src_ts       ON logs(os_source, ts DESC);
CREATE INDEX ix_logs_ip           ON logs(source_ip);
CREATE INDEX ix_logs_user         ON logs(username);
CREATE INDEX ix_logs_category_ts  ON logs(category, ts DESC);

-- Keyword search (FR-13, US-PERF-02 <2 s @100k): external-content FTS5 with trigram => substring match on IP, user, process, path, summary
CREATE VIRTUAL TABLE logs_fts USING fts5(
  summary, source_ip, username, process, file_path, host,
  content='logs', content_rowid='id', tokenize='trigram'
);
-- + AFTER INSERT / AFTER DELETE / AFTER UPDATE triggers keeping logs_fts in sync

CREATE TABLE alerts (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,   -- seeded sqlite_sequence => starts at 1000
  created_at    REAL NOT NULL,
  updated_at    REAL NOT NULL,
  severity      TEXT NOT NULL CHECK (severity IN ('CRITICAL','HIGH','MEDIUM','LOW')),
  category      TEXT NOT NULL,
  rule_id       TEXT NOT NULL,          -- 'BRUTE_FORCE_01'
  rule_ref      TEXT NOT NULL,          -- 'FR-05'
  title         TEXT NOT NULL,          -- 'Password Brute-Force Attempt Detected'
  summary       TEXT NOT NULL,          -- trigger summary
  source        TEXT NOT NULL CHECK (source IN ('Windows','Linux','File Scanner','Manual')),
  host          TEXT,
  source_ip     TEXT,
  username      TEXT,
  file_path     TEXT,
  status        TEXT NOT NULL DEFAULT 'Open' CHECK (status IN ('Open','In Progress','Resolved')),
  assignee      TEXT,                   -- 'Tier 1 Analyst' when claimed
  resolved_at   REAL,
  evidence_json TEXT NOT NULL DEFAULT '{}',  -- raw evidence payload shown in Investigation
  scan_id       INTEGER REFERENCES scan_results(id) ON DELETE SET NULL,
  dedup_key     TEXT,                   -- detection suppression key
  origin        TEXT NOT NULL DEFAULT 'live'
);
CREATE INDEX ix_alerts_status_created ON alerts(status, created_at DESC);
CREATE INDEX ix_alerts_sev            ON alerts(severity, created_at DESC);
CREATE INDEX ix_alerts_cat            ON alerts(category, created_at DESC);
CREATE INDEX ix_alerts_src            ON alerts(source);
CREATE INDEX ix_alerts_dedup          ON alerts(dedup_key, created_at DESC);

CREATE TABLE alert_log_links (                       -- correlated log evidence
  alert_id INTEGER NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
  log_id   INTEGER NOT NULL,                         -- no FK: retention may purge, UI shows "purged"
  PRIMARY KEY (alert_id, log_id)
);
CREATE INDEX ix_links_log ON alert_log_links(log_id);

CREATE TABLE incident_notes (
  id          INTEGER PRIMARY KEY,
  alert_id    INTEGER NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
  created_at  REAL NOT NULL,
  author_role TEXT NOT NULL CHECK (author_role IN ('Tier 1 Analyst','System Auto-Log')),
  body        TEXT NOT NULL
);
CREATE INDEX ix_notes_alert ON incident_notes(alert_id, created_at DESC);

CREATE TABLE scan_results (
  id            INTEGER PRIMARY KEY,
  batch_id      TEXT NOT NULL,
  scanned_at    REAL NOT NULL,
  file_path     TEXT NOT NULL,
  file_name     TEXT NOT NULL,
  file_size     INTEGER NOT NULL,
  file_type     TEXT NOT NULL,          -- 'PE32 Executable (x86)', 'Office Macro Document', 'Plain Text'
  sha256        TEXT NOT NULL,
  verdict       TEXT NOT NULL CHECK (verdict IN ('MALICIOUS','SUSPICIOUS','CLEAN','ERROR')),
  hash_match_id INTEGER REFERENCES malicious_hashes(id),   -- 'Match: Threat DB #4091'
  yara_matches  TEXT NOT NULL DEFAULT '[]',  -- JSON list of YaraMatch (incl. offset + hex/ascii preview)
  duration_ms   INTEGER NOT NULL,
  error         TEXT,
  alert_id      INTEGER REFERENCES alerts(id) ON DELETE SET NULL
);
CREATE INDEX ix_scan_sha ON scan_results(sha256);
CREATE INDEX ix_scan_time ON scan_results(scanned_at DESC);

CREATE TABLE malicious_hashes (
  id          INTEGER PRIMARY KEY,
  sha256      TEXT NOT NULL UNIQUE CHECK (length(sha256) = 64),
  label       TEXT,
  source_file TEXT NOT NULL,
  imported_at REAL NOT NULL
);

CREATE TABLE yara_rule_files (
  id               INTEGER PRIMARY KEY,
  file_name        TEXT NOT NULL UNIQUE,
  path             TEXT NOT NULL,
  rule_count       INTEGER NOT NULL,
  status           TEXT NOT NULL CHECK (status IN ('Valid','Invalid')),
  error            TEXT,
  last_compiled_at REAL NOT NULL,
  imported_at      REAL               -- NULL for bundled starter files
);

CREATE TABLE collector_state (                       -- resume point after crash/restart (ASR-08)
  collector TEXT NOT NULL,
  channel   TEXT NOT NULL,
  cursor    TEXT NOT NULL,                           -- last EventRecordID / file inode:offset
  updated_at REAL NOT NULL,
  PRIMARY KEY (collector, channel)
);

CREATE TABLE audit_log (                             -- US-SEC-04, tamper-evident
  id         INTEGER PRIMARY KEY,
  ts         REAL NOT NULL,
  action     TEXT NOT NULL,      -- 'THRESHOLD_UPDATE','RULE_IMPORT','HASH_IMPORT','RULES_RELOAD','MANUAL_CLEANUP','AUTO_CLEANUP','COLLECTOR_RECONNECT','INCIDENT_DELETE','STATUS_CHANGE'
  actor      TEXT NOT NULL,      -- OS username (getpass.getuser()) or 'system'
  details    TEXT NOT NULL,      -- 'Threshold updated (Brute-Force: 5 → 6)'
  prev_hash  TEXT NOT NULL,
  entry_hash TEXT NOT NULL       -- sha256(prev_hash|ts|action|actor|details)
);
CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit_log BEGIN SELECT RAISE(ABORT,'audit_log is append-only'); END;
CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit_log BEGIN SELECT RAISE(ABORT,'audit_log is append-only'); END;
```

### 2.3 `Database` repository API

Every method is synchronous and thread-safe, and none may be called from the GUI thread. Return types are `models.py` dataclasses or plain dicts. Methods are listed under the pass that adds them.

**Pass 1 — core / infra**
| Method | Notes |
|---|---|
| `Database(path: Path = paths.DB_PATH)` / `connect()` / `close_all()` | thread-local connections, PRAGMAs, migrations |
| `migrate() -> int` | applies `MIGRATIONS[user_version:]`, returns new version |
| `is_empty() -> bool` | no rows in `logs` and `alerts` |
| `transaction()` | context manager: `_write_lock` + `BEGIN IMMEDIATE` |
| `count_logs() -> int` | fast `SELECT count(*)` (covering index) |
| `db_file_size() -> int` | main + wal |
| `count_open_alerts() -> int` | sidebar badge |
| `append_audit(action, details, actor=None) -> AuditEntry` | computes hash chain |
| `list_audit(limit=200) -> list[AuditEntry]` / `verify_audit_chain() -> bool` | |
| `upsert_hashes(rows: Iterable[tuple[sha, label]], source_file) -> int` / `count_hashes()` / `lookup_hash(sha) -> int \| None` | |
| `upsert_rule_file(...)` / `list_rule_files()` / `sum_active_rules() -> int` | |
| `get_collector_cursor(collector, channel)` / `set_collector_cursor(...)` | |
| `insert_logs(events: list[LogEvent]) -> list[int]` | `executemany` in one transaction; returns ids |
| `insert_alert(alert: SecurityAlert) -> int` | commits immediately (Report §10.5 B) |

**Pass 2 — log explorer**
| `search_logs(q: LogQuery) -> LogPage` | `LogQuery{keyword, severity, os_source, ts_from, ts_to, sort_desc, page_size, cursor/after_id, page_index}`. If the keyword is ≥3 chars: `id IN (SELECT rowid FROM logs_fts WHERE logs_fts MATCH ?)` with a quoted phrase. If shorter: `LIKE` fallback. Returns `rows, total, elapsed_s` |
| `get_log(log_id) -> LogEvent` | inspector |
| `get_logs(ids) -> list[LogEvent]` | correlated evidence |
| `set_rule_match(log_ids, label, severity=None)` | detection back-annotation |
| `link_logs(alert_id, log_ids)` | |

**Pass 3 — scanner**
| `insert_scan_result(r: ScanResult) -> int` / `get_scan_result(id)` / `latest_scan_for_path(path)` / `attach_scan_alert(scan_id, alert_id)` |

**Pass 4 — alerts & investigation**
| `query_alerts(f: AlertFilter) -> list[SecurityAlert]` | `AlertFilter{status, keyword (matches 'ALT-'/'INC-' id, title, rule, host, ip), category, source, severity, ts_from, ts_to, limit}` |
| `alert_status_counts(f_without_status) -> dict[str,int]` | tab badges |
| `get_alert(id)` / `update_alert_status(id, status, assignee=None) -> (old,new)` / `delete_alert(id)` |
| `add_note(alert_id, role, body) -> Note` / `list_notes(alert_id)` |
| `correlated_logs(alert_id) -> list[LogEvent]` |
| `recent_failed_auth(key, since_ts) -> list[int]` | brute-force evidence backfill |

**Pass 5 — dashboard & retention**
| `kpis(range_s) -> Kpis` | total logs, logs last hr, active (open/in-progress split), critical active count + latest critical title |
| `trend_buckets(range_s, bucket_s) -> TrendSeries` | `GROUP BY CAST(ts/bucket_s AS INT)` on logs and alerts; alerts split per category (for tooltip) |
| `alerts_by_category(range_s) -> dict[str,int]` |
| `recent_alerts(limit, severity=None) -> list[SecurityAlert]` |
| `purge_oldest_logs(n, severities=('INFO',)) -> int` | never deletes logs referenced in `alert_log_links`; then `PRAGMA incremental_vacuum` |
| `count_logs_by_severity()` |

### 2.4 Data models (`src/core/models.py`)

`Severity`, `LogSeverity`, `AlertStatus`, `Verdict` (`StrEnum`) · `LogEvent` · `SecurityAlert` (with `display_id` property → `ALT-`/`INC-`) · `Note` · `ScanResult` · `YaraMatch{rule, namespace, severity, author, description, offset, length, strings: list[str], preview_hex, preview_ascii}` · `AuditEntry` · `LogQuery`, `LogPage`, `AlertFilter`, `Kpis`, `TrendSeries`. All are `@dataclass(slots=True)` with `to_dict()` for signals/JSON.

---

## 3. Signal / Slot Contracts

### 3.1 `EventBus` (`src/core/event_bus.py`): a process-wide `QObject` singleton (`bus()`)

Engines emit from their worker threads. Qt queues the signal to GUI receivers automatically (AutoConnection across threads). Payloads are plain `dict`/`list`/`int`/`str`, so they cross threads without sharing objects.

| Signal | Payload | Emitted by | Consumed by |
|---|---|---|---|
| `logs_ingested(list)` | list of new log row dicts (post-commit, with ids), ≤ batch size | PipelineConsumer | LogExplorerView (live tail), Dashboard (counter) |
| `ingest_rate(float)` | events/s, every 500 ms | LogPipelineManager | TopBar RateBadge |
| `collector_status(str, str, str)` | name, state (`Active`/`Reconnecting`/`Degraded`/`Paused`/`Stopped`), detail | collectors | TopBar CollectorPill, audit on reconnect |
| `alert_created(dict)` | full alert dict | AlertIncidentController | Sidebar badge, Dashboard (KPI, pulse, feed), AlertsView, FileScannerView (link button) |
| `alert_updated(int, str, str)` | id, old_status, new_status | AlertIncidentController | Sidebar, AlertsView, Dashboard, InvestigationView |
| `alert_deleted(int)` | id | AlertIncidentController | AlertsView, Dashboard, InvestigationView |
| `note_added(int, dict)` | alert_id, note | AlertIncidentController | InvestigationView |
| `scan_progress(str, int, int, str)` | batch_id, index, total, file_name | ScannerWorker | FileScannerView |
| `scan_file_done(dict)` | ScanResult dict | ScannerWorker | FileScannerView |
| `scan_batch_done(str, int, float, bool)` | batch_id, count, total_s, cancelled | ScannerWorker | FileScannerView |
| `rules_reloaded(dict)` | `{yara_rules, hash_count, files:[...], ok, error}` | ConfigRulesLoader | FileScannerView header, SettingsView, Dashboard footer |
| `thresholds_changed(dict)` | new thresholds | ConfigRulesLoader | DetectionEngine, TempFolderWatcher, SettingsView |
| `audit_appended(dict)` | audit entry | Database wrapper via ConfigRulesLoader/controllers | SettingsView |
| `db_stats(int, int, float)` | rows, cap, disk_used_pct | SystemMonitorWorker | Sidebar footer, SettingsView |
| `system_stats(float, int, float)` | cpu_pct, rss_bytes, host_ram_pct | SystemMonitorWorker | Sidebar footer |
| `cleanup_done(int, str)` | purged rows, reason (`manual`/`auto-cap`/`auto-disk`) | RetentionManager | SettingsView, Sidebar |

### 3.2 Navigation / routing: `MainWindow` public slots

```python
@Slot(str)        navigate(page: str)                          # 'dashboard'|'logs'|'scanner'|'alerts'|'investigation'|'settings'
@Slot(dict)       open_log_explorer(filters: dict)             # {keyword?, severity?, source?, ts_from?, ts_to?, live_tail?: bool, alert_id?}
@Slot(dict)       open_alerts(filters: dict)                   # {tab?: 'Open'|'In Progress'|'Resolved', severity?, category?, source?}
@Slot(int)        open_investigation(alert_id: int)
@Slot(list, bool) open_file_scanner(paths: list[str], auto_start: bool)
@Slot(int)        open_scan_result(scan_id: int)               # show a stored result in the scanner pane
@Slot()           quick_file_scan()                            # native QFileDialog → QuickScanDialog → open_file_scanner(paths, True)
```

Each view only **emits requests**. MainWindow wires them to the slots above, so views never import each other:

| View | Request signals |
|---|---|
| `DashboardView` | `request_logs(dict)`, `request_alerts(dict)`, `request_investigation(int)`, `request_scan(list, bool)` |
| `LogExplorerView` | `request_scan(list, bool)`, `request_investigation(int)` |
| `FileScannerView` | `request_investigation(int)` |
| `AlertsView` | `request_investigation(int)`, `request_logs(dict)` |
| `InvestigationView` | `request_alerts(dict)` (Back), `request_logs(dict)`, `request_scan_result(int)`, `request_scan(list, bool)` |
| `SettingsView` | none (works via EventBus + ConfigRulesLoader) |

Inbound slots each view exposes: `LogExplorerView.apply_filters(dict)`, `FileScannerView.enqueue(list, bool)` / `.show_scan(int)`, `AlertsView.apply_filters(dict)`, `InvestigationView.load_alert(int)`, and `on_activated()` on every view (refresh when shown; heavy refresh happens only while the view is visible).

### 3.3 Worker helper (`src/ui/workers.py`)

```python
class DbTask(QRunnable):          # runs fn(*args) on QThreadPool; emits result(object) / error(str) via DbTaskSignals(QObject)
def run_db(fn, *args, on_result=None, on_error=None, owner: QObject = None) -> DbTask
class SystemMonitorWorker(QObject) # moved to its own QThread; QTimer 1 s → bus().system_stats / bus().db_stats
```

`owner` guards against callbacks reaching a destroyed widget. Every view keeps a monotonically increasing request token and drops stale results (e.g. fast typing in search).

---

## 4. Pass 1: Core Foundation & Application Shell

**Goal:** a launchable, themed app shell backed by a real, migrated, seeded `siem_logs.db`, with live system telemetry and validated config/rules loading. FRs: groundwork for FR-04, FR-21/22, US-SEC-04/05, US-MOD-02/03/05, ASR-05/07/08.

### 4.1 `config/thresholds.yaml`

```yaml
version: 1
app:
  seed_demo_data: true
  engine_version: "2.4"            # "Rule Engine v2.4" footer
  db_row_cap: 500000
brute_force:                       # FR-05 / FR-21
  failed_logins: 5                 # QSpinBox 1–100
  window_seconds: 60               # QSpinBox 10–3600
  critical_count: 7                # escalate HIGH → CRITICAL at this count
  cooldown_seconds: 300            # one alert per key per cooldown
  windows_event_ids: [4625, 4771, 4776]
  linux_patterns: ["Failed password", "authentication failure", "Invalid user"]
encoded_command:                   # FR-06
  enabled: true
  min_b64_length: 16
  critical_keywords: ["IEX", "Invoke-Expression", "DownloadString", "Net.WebClient", "FromBase64String", "VirtualAlloc"]
temp_drops:                        # FR-07
  enabled: true
  watch_paths: ["C:\\Users\\*\\Downloads", "C:\\Windows\\Temp", "%TEMP%", "/tmp", "/var/tmp"]
  risky_extensions: [".exe", ".dll", ".scr", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".hta", ".msi", ".jar", ".xlsm", ".docm"]
  auto_scan: true                  # hand new risky files to MalwareScannerEngine
scanner:
  max_batch_files: 50              # US-SCA-03
  max_file_size_mb: 128            # larger => verdict ERROR "exceeds size limit"
  preview_bytes: 16                # hex/ASCII preview at match offset
retention:                         # ASR-06
  disk_cleanup_percent: 80
  target_fill_ratio: 0.90          # auto-cleanup purges down to 90 % of cap
  manual_purge_batch: 25000
  check_interval_seconds: 60
pipeline:                          # ASR-02
  queue_max: 100000
  batch_size: 500
  flush_interval_ms: 250
collectors:
  windows_channels: ["Security", "System", "Application", "Microsoft-Windows-PowerShell/Operational", "Microsoft-Windows-Sysmon/Operational"]
  linux_files: ["/var/log/auth.log", "/var/log/secure", "/var/log/syslog", "/var/log/messages", "/var/log/ufw.log"]
  poll_interval_ms: 250
  reconnect_max_seconds: 5         # US-AVA-02
```

### 4.2 Starter YARA rules (`config/rules/*.yar`, yara_x syntax)

Each rule carries `meta: author = "Cerberus Threat Lab"`, `severity = "CRITICAL|HIGH|MEDIUM|LOW"`, `description`, `category`. Only constructs yara_x supports (string modifiers `ascii wide nocase`, hex strings, `uint16(0) == 0x5A4D`, `filesize`; no deprecated modules).

* `custom_dropper.yar`: `Win32_Trojan_Downloader` (CRITICAL: MZ header + `URLDownloadToFileA` + `CreateProcessA`/`WinExec`), `Suspicious_PowerShell_Dropper` (HIGH: `-enc`/`-EncodedCommand` + `VirtualAlloc`/`FromBase64String`), `EICAR_Test_Signature` (HIGH: the standard EICAR test string, so testing needs no real malware).
* `powershell_obfuscation.yar`: `PS_Invoke_Expression_Download` (HIGH), `PS_Char_Join_Obfuscation` (MEDIUM), `PS_Hidden_Window_Bypass` (MEDIUM: `-w hidden` + `-ep bypass`).
* `core_ransomware.yar`: `Ransom_Note_Indicators` (HIGH), `Shadow_Copy_Deletion` (CRITICAL: `vssadmin delete shadows`, `wmic shadowcopy delete`), `Office_Macro_AutoExec` (MEDIUM: OLE/OOXML `vbaProject.bin` + `AutoOpen`/`Document_Open`). This last rule gives the screenshots' `invoice_doc_macro.xlsm` a SUSPICIOUS verdict.

`config/hashes/malicious_sha256.txt`: `sha256  label` lines. Starts with the real EICAR test-file hash `275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f  EICAR-Test-File`; more are added via Settings import. No invented hashes.

### 4.3 `ConfigRulesLoader` (`src/core/config_loader.py`): QObject, thread-safe (RLock)

| Member | Behavior |
|---|---|
| `load_thresholds() -> dict` | `yaml.safe_load`, schema/range validation (`ConfigError` with field path), defaults merged |
| `save_thresholds(new: dict, actor) -> dict` | validate → atomic write (`.tmp` + `os.replace`) → audit diff ("Threshold updated (Brute-Force: 5 → 6)") → emit `thresholds_changed` |
| `reload_thresholds()` / `reload_yara_rules()` | Report §10.6 B; `reload_all()` used by "Reload Active Rules" |
| `validate_yara_source(text, name) -> ValidationResult{ok, rule_count, error, line}` | `yara_x.Compiler(); add_source(text)`; catches `yara_x.CompileError`, extracts `--> line:N:` for the banner |
| `compile_active_rules() -> yara_x.Rules` | one `Compiler`, `new_namespace(file_stem)` per file, `add_source` each **validated** file, then `build()`. A file that fails is recorded `Invalid` and skipped, and the last good `Rules` object stays active (6C: "48 active rules unchanged") |
| `import_yara_file(path) -> ValidationResult` | validate first (US-SEC-05). On success copy into `config/rules/`, recompile, write audit, emit `rules_reloaded`. On failure nothing is copied |
| `import_hash_list(path) -> (added, skipped)` | accepts `.txt/.csv`, one 64-hex per line (optional label), lowercases, ignores invalid lines with a count |
| `rules` (property) | current immutable `yara_x.Rules` (swapped atomically under the lock; scanners hold a reference per batch) |
| `rule_meta: dict[str, dict]` | `identifier → {severity, author, description, category, file}`. `yara_x.Rules` can't list its rules up front, so this index is built by a lightweight regex over each validated source (used by the Settings inspector). At scan time, metadata comes straight from `Rule.metadata` |
| `summary() -> dict` | `{yara_rules, hash_count, files}` for headers and the Settings cards |

Rule count per file: count `rule <ident>` declarations in the validated source (regex that handles `private`/`global` prefixes), because `yara_x.Rules` exposes no count.

### 4.4 `src/core/seed.py`: first-run dataset (only if `db.is_empty()` and `seed_demo_data`)

Uses a deterministic `random.Random(1337)`. The same generator functions are reused by the tests as the mock log generator (US-TST-03).
* ~6,000 logs spread over the last 7 days with a daily curve (so all four time ranges show trends). Realistic Windows 4624/4625/4688/4104/Sysmon-11 JSON payloads and Linux sshd/sudo/CRON/UFW lines.
* ~37 alerts across the lifecycle (5 Open / 8 In Progress / 24 Resolved), mirroring the screenshot scenarios (brute-force on LAB-PC-04, encoded PowerShell, `C:\Temp\payload_dropper.exe`, YARA hit, SSH probe from 10.0.4.22), each with `alert_log_links` to matching seeded logs and evidence JSON.
* Notes: System Auto-Log entries for every status transition, plus a few Tier 1 Analyst notes.
* `sqlite_sequence` set so alert ids begin at 1000.
* Rule files and hashes are **not** seeded. They come from the real `config/` files through `ConfigRulesLoader`.
* All rows are `origin='seed'`. One audit entry: "Demo dataset seeded (N logs, M alerts)".

### 4.5 Logo: `src/ui/assets/cerberus_logo.svg`

A clean vector redraw of `docs/screenshots/Logo.png` with a transparent background (no `<rect>` fill):
* `viewBox="0 0 64 64"`. Pointy-top regular hexagon centered at (32,32) with circumradius ≈ 26: points `32,6 54.5,19 54.5,45 32,58 9.5,45 9.5,19`. `fill="none" stroke="#3B82F6" stroke-width="5" stroke-linejoin="round"`.
* Three rounded "telemetry" bars in `#60A5FA`: center `x=30 y=20.5 w=4 h=23 rx=2`, sides `x=22.5 / 37.5, y=24.5, w=4, h=15, rx=2`. Ratios measured from the PNG: side bar ≈ 0.55 × center height, bars vertically centered, gaps ≈ 1.9 × bar width.
* Used as the window/taskbar icon (`QIcon` from `QSvgRenderer` rendered at 16/32/48/256) and in the sidebar at 28 px next to the `Cerberus` wordmark, which is a QLabel in `#F8FAFC` (the spec's wordmark).

Icons (`src/ui/assets/icons/`): ~30 hand-authored 24×24 stroke SVGs (`stroke="currentColor"`, 1.75 px) for dashboard, logs-search, scanner, bell, shield, gear, database, alert-triangle, search, filter, user, copy, download, upload, folder, file, file-text, terminal, trash, refresh, x, check, chevron-*, arrow-left, plus, broom, inbox, save, external-link, clock, monitor. `icons.load_icon(name, color)` swaps `currentColor` and caches the `QIcon`.

### 4.6 `src/ui/theme.qss` + `theme.py`

Covers: `QMainWindow`, sidebar (`#Sidebar`, `NavButton:checked` = filled `#3B82F6` with radius 8), top bar, `Card` (`#1E293B`, 1 px `#334155`, radius 10), headers, inputs (`QLineEdit`, `QComboBox` + popup list with check-mark row, `QSpinBox`, `QPlainTextEdit`), buttons (primary/secondary/danger/ghost, `:disabled`, `:focus` ring), `QTableView` + `QHeaderView` (uppercase 11 px muted headers, 44–52 px rows, selection `#1E3A8A`), `QTabBar` (underline indicator), `QProgressBar` (6 px rounded, chunk colors by `[severity]`), `QMenu` (context menus as in 2E/4E, with a destructive item in red), `QToolTip`, `QScrollBar` (thin), `QDialog` (modal header/footer split as in 4C/5D/6E), badges/pills by property, banners (`[state="valid"]` green tint, `[state="invalid"]` crimson tint).

`theme.apply(app)` loads the QSS, sets the application font and palette (so native dialogs inherit dark colors), and on Windows sets the dark title bar through `DwmSetWindowAttribute` (pywin32/ctypes, best-effort).

### 4.7 `MainWindow` shell (`src/ui/main_window.py` + `widgets/sidebar.py`, `widgets/top_bar.py`)

* Layout: `QHBoxLayout`[ `Sidebar` (fixed 220 px) | `QVBoxLayout`[ `TopBar` (52 px) | `QStackedWidget` ] ].
* **Sidebar:** logo + wordmark; six checkable `NavButton`s in a `QButtonGroup` (Dashboard, Log Explorer, File Scanner, Alerts + red `AlertBadge`, Investigation, Settings); `TelemetryFooter` showing `DB Storage 142k / 500k` + progress bar and a mono box `CPU: 6%   RAM: 180M`. Keyboard shortcuts `Ctrl+1…6`.
* **TopBar:** `CollectorPill` (green/amber/red dot + text; hover tooltip lists every collector's state; click opens a `QMenu` with Reconnect / Pause / Resume, wired in Pass 2), `RateBadge` (`Queue: 42 ev/s`, mono), right-aligned primary `+ Quick File Scan`.
* **Routing:** `pages: dict[str, QWidget]`, the `navigate()` slot syncs the nav button state and calls `view.on_activated()`.
* **Startup sequence (`src/main.py`):** set `QT_ENABLE_HIGHDPI_SCALING`, create `QApplication`, apply the theme, show the window right away with a "Initializing database…" status. Then on a worker: `Database.migrate()` → `seed` if empty → `ConfigRulesLoader.load_thresholds()` + `compile_active_rules()` + sync the hash list into the DB. Then start `SystemMonitorWorker`. Then (Pass 2+) start the pipeline. Exceptions go to `logs/app.log` through `logging` (`RotatingFileHandler`) plus a `sys.excepthook` that shows an error dialog instead of crashing silently.
* **Shutdown:** `closeEvent` stops the pipeline, scanner and monitor threads (`quit()` + `wait(3000)`), flushes the queue, and calls `db.close_all()`.
* Pages not yet built show the C9 placeholder.

### 4.8 Pass 1 verification checklist

- [ ] `python -m src.main` launches in < 3 s (US-AVA-05) with no console errors. The window icon and sidebar logo render the hexagon SVG crisply at 100 % and 150 % scaling.
- [ ] `siem_logs.db` is created. `PRAGMA journal_mode` → `wal`; `PRAGMA user_version` → `1`; all tables, indexes, the FTS table and triggers exist (`.schema`).
- [ ] On first run the seed data is inserted once. A second launch does **not** re-seed (row counts unchanged).
- [ ] Alert ids start at ≥ 1000. `audit_log` UPDATE/DELETE raise `audit_log is append-only`; `verify_audit_chain()` → True.
- [ ] `ConfigRulesLoader` compiles all three starter `.yar` files with `yara_x` (zero CompileErrors), reports the rule count and loads the EICAR hash. An invalid temp `.yar` gives `ok=False` with the right line number and leaves the active rules unchanged.
- [ ] Sidebar CPU/RAM refresh every ~1 s. DB Storage shows the real row count against 500k. The Alerts badge equals `SELECT count(*) FROM alerts WHERE status='Open'`.
- [ ] Nav buttons switch pages instantly; the active button is filled Cyber Blue. Ctrl+1…6 work.
- [ ] Profiling (`QT_LOGGING_RULES` or a temporary timing decorator) shows no DB/psutil calls on the GUI thread.
- [ ] Colors match the palette tokens (spot-check against screenshot 1A).
- [ ] `python -m unittest tests.test_database tests.test_config_loader -v` passes.

---

## 5. Pass 2: Ingestion Pipeline & Log Explorer

**Goal:** real Windows/Linux log collection feeding SQLite through an asynchronous, burst-tolerant queue, plus the full Log Explorer (2A–2E). FRs: FR-01, 02, 03, 04, 13, 17 (escalate). QAs: US-PERF-01/02, US-SCA-01/05, US-AVA-01/02/03, US-REL-03, ASR-01/02.

### 5.1 Parsers (`src/engines/parsers.py`): Strategy pattern (Report §10.6)

```python
class BaseLogParser(ABC):
    source: str                                   # 'Windows' | 'Linux'
    @abstractmethod
    def parse(self, raw: RawRecord) -> LogEvent | None    # None = intentionally skipped
class WindowsLogParser(BaseLogParser)   # input: rendered event XML (EvtRender) → dict → LogEvent
class LinuxLogParser(BaseLogParser)     # input: syslog line (RFC3164/5424) → regex table → LogEvent
class FileEventParser(BaseLogParser)    # input: watchdog FileCreatedEvent → 'File System' LogEvent (SYSMON-11-like)
PARSERS: dict[str, BaseLogParser]       # registry: adding a format = one class + one registry entry (US-MOD-01)
```

* Windows mappings: 4624 Logon (INFO), 4625 Failed Logon (HIGH, extracts `TargetUserName`, `IpAddress`, `Status`, `SubStatus`, `LogonType`), 4688 Process Creation (`NewProcessName`, `CommandLine`), 4104 PowerShell ScriptBlock (`ScriptBlockText`), Sysmon 1/11, 7036/7045 services, plus generic fallback (`Level` → severity). `raw` = the JSON of the System + EventData fields (2D shows exactly this shape).
* Linux regex table: sshd `Failed password for (invalid user )?(\S+) from (\S+)`, `Invalid user`, `Accepted password|publickey`, `sudo: … authentication failure`, `CRON[pid]: (user) CMD (...)`, UFW `[UFW (ALLOW|BLOCK)] … SRC= DPT=`, generic fallback (INFO, category `System`).
* Malformed input: the parser raises `ParseError`. The pipeline catches it, appends `ts | source | repr(raw)[:2000] | error` to `logs/parser_errors.log` (rotating) and keeps going (US-REL-03).

### 5.2 Collectors (`src/engines/collectors.py`), producers → `queue.Queue(maxsize=queue_max)`

| Class | Platform | Mechanism |
|---|---|---|
| `WindowsChannelCollector` | `sys.platform == 'win32'` | One thread per configured channel. A live `win32evtlog.EvtSubscribe` with a signal event → `EvtNext` batches → `EvtRender(EvtRenderEventXml)`. The last record ID is persisted to `collector_state` every flush (resume after crash). **Resume uses an event-log bookmark** (`EvtCreateBookmark` + `EvtSubscribeStartAfterBookmark`), not an `EventRecordID > N` XPath filter: on modern channels (PowerShell/Operational, Security) that filter delivered the backlog and then never signalled new events (§11.4). The first run (no cursor) starts at "now minus 15 min" so it doesn't backfill the whole log. Channels that don't exist (Sysmon not installed) are skipped quietly. `Access denied` on Security → `Degraded` (C8). |
| `SyslogFileCollector` | `sys.platform.startswith('linux')` | Tails each existing file in `linux_files`. Detects rotation by inode/size and reopens. Cursor = `inode:offset`. Missing permission → `Degraded`. |
| `TempFolderWatcher` | both | `watchdog.observers.Observer` over expanded `watch_paths` (glob for `*`, `os.path.expandvars`). `on_created`/`on_moved` → `RawRecord(kind='file')`. Restarts itself on `thresholds_changed`. |

Common `BaseCollector(threading.Thread)`: `start()/pause()/resume()/stop()/reconnect()`, a supervised loop, and on exception sets the state to `Reconnecting` and retries with backoff 0.5 → 1 → 2 → 4 → 5 s, capped at `reconnect_max_seconds` (US-AVA-02). Each recovery writes the audit entry "Windows Event Stream collector reconnected" and updates `collector_status`. If the queue is full, `put(timeout=…)` blocks the producer (backpressure), so logs are never dropped silently (ASR-02); the high-water mark is logged.

### 5.3 `LogPipelineManager` (`src/engines/pipeline.py`)

```python
class LogPipelineManager(QObject):
    def __init__(self, db, config: ConfigRulesLoader, detection: DetectionEngine | None, scanner: MalwareScannerEngine | None)
    def start(self) / stop(self) / pause_collectors(self) / resume_collectors(self) / reconnect(self)
    def submit_raw(self, rec: RawRecord)          # used by tests & mock generator
    status() -> dict[str, CollectorState]
class PipelineConsumer(QObject)  # moveToThread(QThread)
    # loop: drain up to batch_size or flush_interval_ms → parse → detection.evaluate(events) (P4)
    #       → db.insert_logs(batch) → apply detection outputs (alerts/back-annotations) → bus().logs_ingested(rows)
```

* Composition (Report §9.4): the manager owns the collectors and the consumer, and starts and stops them together.
* Rate meter: a `collections.deque` of `(t, n)` arrivals. A `QTimer(500 ms)` in the consumer thread emits `ingest_rate`.
* Latency: `ingested_at - received_at` is tracked as a p95, which feeds the dashboard's "< 500ms latency" text (Pass 5).
* In Pass 2 the `detection` hook is a no-op pass-through (`None`). Pass 4 plugs in the real engine without touching the pipeline.

### 5.4 `AlertIncidentController` (`src/core/alert_controller.py`, introduced here, extended in P3/P4)

```python
class AlertIncidentController(QObject):
    def create_alert(self, alert: SecurityAlert, log_ids=(), auto_note: str | None = None) -> int  # commit + System Auto-Log note + bus().alert_created
    def escalate_log(self, log_id: int) -> int      # Log Explorer "Escalate to Incident"
```
`escalate_log` maps log severity to alert severity (CRITICAL→CRITICAL, HIGH→HIGH, WARNING→MEDIUM, INFO→LOW) and log category to alert category (Auth Failure/Authentication → Auth Anomaly, Process Execution → Encoded Command when an `-enc` pattern is present, otherwise Manual / Other; File System → Temp Executable). It sets `status='Open'`, `rule_id='MANUAL_ESCALATION'`, `rule_ref='FR-17'`, links the log and copies its `raw` into `evidence_json`. Auto-note: "Alert ALT-#### escalated by analyst from log #N (Log Explorer)." All controller calls run through `run_db`.

### 5.5 `LogTableModel` (`src/ui/models/log_table_model.py`)

`QAbstractTableModel` with columns `TIMESTAMP | SEVERITY | OS SOURCE | EVENT CATEGORY | NORMALIZED SUMMARY`. Rows are tuples, not QObjects. `data()` returns display text, `Qt.UserRole` = log id, `Qt.UserRole+1` = severity (for `BadgeDelegate`), and an OS icon in `DecorationRole` (monitor icon for Windows, terminal icon for Linux, folder icon for File System). Methods: `set_page(rows)`, `prepend_live(rows, page_size)` (`beginInsertRows(0..n)` then trims overflow with `beginRemoveRows`), `row_dict(i)`. Sorting is server-side: clicking the TIMESTAMP header toggles `sort_desc` and re-queries, and the ↓/↑ indicator follows.

### 5.6 `LogExplorerView` (2A–2E)

* **Header:** `LOG EXPLORER & SEARCH`, right side `Showing 1-50 of 142,850 logs` (mono, muted).
* **Filter card:** search `QLineEdit` with a search icon, clear button and placeholder "Search keywords, IP, user, process, or file path…"; `Search` (primary) and `Reset`. Row 2: `Severity` (All Severities / Critical / High / Warning / Info), `Source` (All Sources / Windows / Linux), `Time` (Last 15 Minutes / Last 1 Hour / Last 24 Hours (default) / Last 7 Days / All Time / Custom Range… → `CustomRangeDialog` with two `QDateTimeEdit`). Right side: **Live Tail toggle** (`QPushButton` checkable; ON = green pill "● Live Tail: ON", PAUSED = amber "● Live Tail: PAUSED").
* **Live Tail rules:**
  * ON + page 1 + no keyword: `logs_ingested` rows that pass the active severity/source/time predicates (checked client-side) are prepended within one event-loop tick (< 500 ms end-to-end, US-PERF-01).
  * Auto-switches to PAUSED when the analyst clicks a row, types in the search box, runs Search, or moves off page 1. While paused, a muted "+N new" counter builds up on the toggle.
  * Clicking back to ON clears the keyword, jumps to page 1 and re-queries.
  * `apply_filters({'live_tail': True})` (from the dashboard KPI) forces ON.
* **Table:** `QTableView` with `BadgeDelegate` on Severity and `MonoDelegate` on Timestamp. Selection behavior = rows, single selection, alternating off, no grid, stretch on the last column, hover row tint.
* **Footer:** `Query: 0.18s` green mono chip (measured in the worker), `142,850 matching records`, `Rows: [50|100|250]`, `< Prev`, `Page 1 / 2,857`, `Next >`. Paging is keyset-based (`(ts,id) < (last_ts,last_id)`) for Next, with a cursor stack for Prev, so deep pages stay fast on 500k rows. The total count runs as a second, cancellable DbTask, so rows show first and the count follows.
* **Context menu (2E)** on a row: `Filter by Source IP (x.x.x.x)` (disabled when there is no IP), `Filter by Username (name)` (disabled when there is none), `Copy Normalized Summary`, separator, red `Escalate to Incident`. The filter actions put the value in the keyword box and run the search (Live Tail → PAUSED).
* **Log Event Inspector card:** title `LOG EVENT INSPECTOR` + chip `Selected Row: #<log id>`. Buttons:
  * **Scan Referenced File** (secondary): **disabled** (muted) when `file_path` is NULL/'None'. When a file event is selected it lights up with a Cyber Blue border and text (2C), and emits `request_scan([path], True)`.
  * **Escalate to Incident** (primary): `controller.escalate_log` → `request_investigation(new_id)`.
* Tabs: **Parsed Fields** shows a 3-column grid of label/value pairs (TIMESTAMP with ms, HOST "LAB-PC-04 (Windows 11)", EVENT ID "4625 (Failed Logon)", SOURCE IP (blue link-style), USERNAME (blue), RULE MATCH (red when set, otherwise "—"), PROCESS / COMMAND (mono), FILE PATH (blue mono when set, otherwise muted "None")). **Raw Log Payload** shows a read-only `JsonViewer` (mono, pretty-printed, `#0F172A` box) with a `Copy Raw Log` button that flashes "Copied ✓" for 1.5 s.
* Empty states: "No logs match the current filters" and "Select a row to inspect".

### 5.7 TopBar wiring

`CollectorPill` follows `collector_status`: the text is the primary collector's name per platform ("Windows Event Stream" / "Linux Syslog Stream") plus the aggregate state. Its menu offers Reconnect / Pause Collection / Resume Collection, mapped to `LogPipelineManager`, and each action writes audit. `RateBadge` follows `ingest_rate` (rounded, mono).

### 5.8 Pass 2 verification checklist

- [ ] Windows, elevated: `Windows Event Stream: Active`. A failed logon (`runas /user:nosuchuser cmd` with a wrong password) appears in Log Explorer as `4625 (Failed Logon)` within < 500 ms while Live Tail is ON.
- [ ] Windows, not elevated: the pill shows **Degraded** with an explanatory tooltip, and System/Application events still stream in.
- [ ] Creating `%TEMP%\cerb_test.exe` produces a `File System` row whose inspector FILE PATH is set and whose **Scan Referenced File** button turns Cyber Blue. Selecting a 4625 row disables it again.
- [ ] Linux parser unit tests cover sshd fail/accept, invalid user, sudo, CRON and UFW samples. Malformed lines land in `logs/parser_errors.log` and the pipeline keeps running.
- [ ] Burst test (`tests/test_pipeline.py`): 60,000 synthetic records submitted at ≥ 1,000 ev/s → exactly 60,000 rows in the DB, no exceptions, GUI-free run.
- [ ] Killing a collector thread mid-stream (test hook) → state `Reconnecting` → `Active` again within ≤ 5 s, plus an audit entry.
- [ ] After a restart the collector resumes from `collector_state`: no duplicates and no gaps (spot-check by EventRecordID).
- [ ] Keyword search for `192.168.1.45` over ≥ 100k rows returns in < 2 s (shown in the Query chip). Seed + synthetic load helper: `python -m tests.load_fixture 100000`.
- [ ] Typing in search or clicking a row → **PAUSED** (amber). Toggling back → ON, page 1, the newest rows stream in.
- [ ] Pagination: Prev/Next and the 50/100/250 selector are correct at the boundaries. Sorting by TIMESTAMP toggles ↓/↑.
- [ ] The context menu matches 2E. The filter actions pre-fill the search. Copy puts the summary on the clipboard.
- [ ] Escalate to Incident inserts an `Open` alert with a linked log and an auto-note. The sidebar badge goes up by 1 immediately. Navigation lands on Investigation (placeholder until Pass 4).
- [ ] CPU stays < 15 % at steady state (US-PERF-03), checked with the sidebar gauge and Task Manager.
- [ ] `python -m unittest tests.test_parsers tests.test_pipeline -v` passes in < 30 s (US-TST-01).

---

## 6. Pass 3: Isolated Malware Scanner

**Goal:** a raw-byte YARA + SHA-256 scanner on its own thread, batch UI (3A–3E), Quick Scan modal (1E), scan-to-incident linkage, report export. FRs: FR-09, 10, 11, 12, 20 (partial). QAs: US-PERF-04, US-SEC-03, US-SCA-03, US-USA-03, US-REL-02, ASR-04.

### 6.1 `MalwareScannerEngine` (`src/engines/malware_scanner.py`)

```python
def scan_bytes(data: bytes, rules: yara_x.Rules, rule_meta: dict, hash_lookup: Callable[[str], int|None],
               preview_bytes=16) -> tuple[str, list[YaraMatch], int|None, str]   # pure, Qt-free, unit-testable
def scan_path(path: Path, ...) -> ScanResult      # open(path, "rb").read() — never executes, never imports, never shell-opens
class ScannerWorker(QObject)                      # lives on a dedicated QThread
    @Slot(str, list) run_batch(batch_id, paths)   # sequential; checks self._cancel between files
    def cancel(self)
class MalwareScannerEngine(QObject)
    def scan_files(self, paths: list[str]) -> str  # returns batch_id; enforces max_batch_files
    def cancel(self)
    is_busy: bool
```

* **Hashing:** `hashlib.sha256(data).hexdigest()` → `db.lookup_hash` (exact match, zero false negatives, US-REL-02) → `hash_match_id`.
* **YARA:** `results = rules.scan(data)` (CLAUDE.md rule 1). For each `results.matching_rules` rule: `identifier`, `namespace`, `metadata` (tuple pairs → dict: `severity`, `author`, `description`), and per pattern `p.identifier` with `m.offset`/`m.length` for each `m in p.matches`. The first match offset is the reported `Offset 0x04A0`. The matched strings list = the distinct decoded bytes `data[m.offset:m.offset+m.length]` (ASCII-safe, truncated to 48 chars). Preview = `data[offset:offset+preview_bytes]` formatted as hex (`55 52 4C …`) and ASCII. **Previews are stored in `yara_matches` JSON**, so the expanded view never re-reads the file.
* **Verdict:** `MALICIOUS` if there is a hash match or any matched rule has severity CRITICAL/HIGH; `SUSPICIOUS` if only MEDIUM/LOW rules match; `CLEAN` if nothing matches; `ERROR` for unreadable files, oversized files, or `yara_x.ScanError`/`TimeoutError`.
* **File type:** magic-byte sniffing without executing anything. `MZ` + PE header machine field → `PE32 Executable (x86)` / `PE32+ Executable (x64)`; `\x7fELF` → ELF; `%PDF`; `PK\x03\x04` + `[Content_Types].xml` → OOXML (an `.xlsm`/`.docm` containing `vbaProject.bin` → "Office Macro Document"); `D0 CF 11 E0` → OLE; a UTF-8 decode succeeding over the first 4 KB → `Plain Text`; otherwise `Binary Data`.
* **Isolation (US-SEC-03):** bytes only. No `os.startfile`, `subprocess`, or imports of scanned content. The worker catches every exception per file, so one malformed binary can't kill the batch or the app (ASR-04). The scanner thread is separate from the pipeline, so ingestion keeps running during scans (US-AVA-03).
* **Persistence and alerting:** each file → `db.insert_scan_result`. For `MALICIOUS`, the controller is called with `create_from_scan(scan)`: a `Malware (YARA)` or `Malware (Hash)` alert, severity = max matched severity (CRITICAL for a hash match), `source='File Scanner'`, `rule_id='YARA_<FIRST_RULE>'`/`HASH_MATCH_01`, evidence JSON as in 5E, plus the auto-note "Alert ALT-#### generated by File Scanner (YARA match: …; Status: Open)". The scan row gets its `alert_id`. A repeat scan of the same SHA-256 with an alert still open re-links to that alert instead of creating a duplicate.
* **Auto-scan hook:** `LogPipelineManager` may call `scan_files([path])` for risky temp drops (aggregation relation from Report §9.4). Enabled in Pass 4 when DetectionEngine flags FR-07.

### 6.2 `AlertIncidentController` additions

`create_from_scan(scan: ScanResult) -> int` and `create_incident_from_scan(scan_id) -> int` (the manual "Create Incident" button for SUSPICIOUS results; MEDIUM severity, status `Open`).

### 6.3 `ReportExporter` (`src/core/report_exporter.py`), pure functions with fpdf2

| Method | Output |
|---|---|
| `export_scan_report(scan_results: list[ScanResult], path, fmt: 'pdf'\|'json')` | cover header (logo PNG rendered from the SVG via `QSvgRenderer` on the worker into a temp PNG, or text-only when headless), batch summary table, per-file verdict / hash / YARA matches with offsets |
| `export_alerts(alerts, filters_desc, path, fmt: 'pdf'\|'csv')` | (used in P4) |
| `export_case(alert, notes, logs, scan, path, fmt: 'pdf'\|'json')` | (used in P4) |

PDF style: dark-slate header band, severity-colored badges, `Courier` for hashes. fpdf2 core fonts are Latin-1 only, so text goes through `pdf_safe()` (e.g. `→` → `->`, `·` → `-`, unknown → `?`). JSON exports use `ensure_ascii=False, indent=2`. CSV uses `csv.DictWriter` with `utf-8-sig` (Excel-friendly). All exports run on the pool via `run_db` and end with a toast that has an "Open folder" link.

### 6.4 `ScanQueueModel` + `FileScannerView` (3A–3E)

* **Header:** `MALWARE FILE SCANNER`, info pill `Active Rules: 48 YARA | 12,400 Hashes` (live from `ConfigRulesLoader.summary()` / `rules_reloaded`), and the green pill `● Isolated Raw-Byte Mode: Active`.
* **Drop zone** (dashed 2 px `#3B82F6` border, shield icon tile): `setAcceptDrops(True)`; `dragEnterEvent` accepts local URLs and highlights the zone; `dropEvent` expands folders recursively. "Drag & Drop Suspicious Files or Folder Here (Max 50 Files)", "Offline Raw-Byte Mode · Zero internet calls and zero risk of binary execution". Buttons `Select File(s)` (primary, `QFileDialog.getOpenFileNames`) and `Select Folder` (secondary, `getExistingDirectory`). More than 50 files → the first 50 are queued and an amber toast explains the cap.
* **Left card "SCAN QUEUE & BATCH RESULTS"** + `n / 50` chip (during a scan it reads `done / total`):
  * progress strip: "Idle — ready for isolated raw-byte ingestion 0%" → "Scanning file 2 of 3 (invoice_doc_macro.xlsm)… 66%" → "Batch Complete (3 of 3 files scanned) 100% · 1.8s total".
  * `Cancel Scan`: red-outlined and enabled only while a scan runs. Cancelling finishes the current file and marks the remaining rows `CANCELLED`.
  * table `FILE NAME | VERDICT | SCAN TIME`, with a file-type icon and verdict badges `QUEUED` (muted outline), `SCANNING…` (blue + spinner glyph), `MALICIOUS`, `SUSPICIOUS`, `CLEAN`, `ERROR`. The empty state uses the inbox icon.
  * footer `Clear Queue` (disabled while scanning) and `Re-Scan Selected`.
* **Right card "SCAN VERDICT & FORENSIC DETAILS"** (the empty state shows "No File Selected"):
  * verdict banner (crimson/amber/emerald tint): `VERDICT: MALICIOUS`, `File: <path>` (mono), `Size: 412 KB · Type: PE32 Executable (x86)`.
  * `SHA-256 HASH` label + badge `Match: Threat DB #4091` (red) / `No Threat DB Match` (green). The 64-char hash wraps in a mono box with a copy button that becomes `✓ Copied` (3E).
  * `MATCHED YARA RULES (n)`: an accordion of `YaraMatchCard`s (chevron, rule name mono, severity badge, `Offset 0x04A0 · Strings: …`). Expanded (3E): a blue border plus `Author: … · Rule Severity: …`, `(description)` and the hex preview line `0x04A0: 55 52 4C 44 …` (+ ASCII on hover/tooltip). For zero matches: "✓ 0 YARA signatures matched — file passed local static inspection".
  * footer: for MALICIOUS with an alert, primary **`Open Alert #1042 >`** → `request_investigation`. For SUSPICIOUS, **`Create Incident`** (enabled) → `create_incident_from_scan`, after which the label becomes `Open Alert #N >`. For CLEAN/ERROR, `Create Incident` is disabled. **`Export Scan Report`** offers a PDF / JSON menu covering the whole batch, or the selection if rows are selected.
* `enqueue(paths, auto_start)` (from Quick Scan, Log Explorer, Dashboard "Inspect File", Investigation) appends to the queue and starts the scan when `auto_start` is set. `show_scan(scan_id)` loads a stored result (Investigation "Open in File Scanner >").

### 6.5 `QuickScanDialog` (1E) + TopBar wiring (resolution C1)

`+ Quick File Scan` → native `QFileDialog.getOpenFileNames` (starting in the last used dir, defaulting to the first existing temp watch path) → `QuickScanDialog` "Select File(s) for Isolated YARA & SHA-256 Scan". The dialog shows a `Directory: C:\Temp` row with an `Offline Raw-Byte Mode` link-label, a checkable list (icon, path mono, size right-aligned, all pre-checked) and `Cancel` / `Scan Selected (n)`. It then calls `MainWindow.open_file_scanner(checked, True)`. That's two clicks after choosing files, per US-USA-03.

### 6.6 Pass 3 verification checklist

- [ ] An EICAR test file written by the test into a temp dir → verdict **MALICIOUS**, with both the hash match (`Match: Threat DB #<id>`) and the YARA rule `EICAR_Test_Signature` at offset `0x0000`. An alert appears and the sidebar badge goes up within 1 s.
- [ ] A benign `.txt` → **CLEAN**, `No Threat DB Match`, "0 YARA signatures matched", Create Incident disabled.
- [ ] A crafted `.xlsm` containing `vbaProject.bin` + `AutoOpen` → **SUSPICIOUS**. Create Incident creates an Open MEDIUM alert and the button changes to `Open Alert #N >`.
- [ ] Byte offsets and hex previews equal `data[offset:offset+16]` (asserted in `test_malware_scanner.py`).
- [ ] Batch of 50 mixed files: the UI stays responsive (drag the window, switch pages mid-scan). Progress text and % update per file. A 51st file is rejected with a toast.
- [ ] Cancel mid-batch → current file completes, the rest show CANCELLED, `scan_batch_done(cancelled=True)`.
- [ ] A ~5 MB PE scans in < 3 s (US-PERF-04), timed in the test.
- [ ] Log ingestion continues during a 50-file scan: the RateBadge stays non-zero and Live Tail keeps streaming (US-AVA-03).
- [ ] Unreadable/locked file → `ERROR` with the message, and the batch continues.
- [ ] Quick File Scan: native dialog → 1E modal → scanner page auto-starts. Log Explorer "Scan Referenced File" also auto-starts.
- [ ] Export Scan Report PDF opens in a viewer (no Latin-1 errors), and the JSON matches the DB rows.
- [ ] Code inspection: there is no `subprocess`, `os.startfile`, `exec` or `importlib` on scanned paths, and files are only ever read with `open(path, "rb")`.
- [ ] `python -m unittest tests.test_malware_scanner tests.test_report_exporter -v` passes.

---

## 7. Pass 4: Detection Engine, Alerts Queue & Investigation

**Goal:** real-time rule evaluation inside the pipeline, the full alert lifecycle UI (4A–4H) and the investigation workspace (5A–5E). FRs: FR-05, 06, 07, 08, 14, 17, 18, 19, 20. QAs: US-REL-01/04/05, US-USA-01/02/04, US-TST-02, ASR-03.

### 7.1 `DetectionEngine` (`src/engines/detection_engine.py`)

Pure Python and Qt-free. It runs inside `PipelineConsumer` **before** the batch is written to disk (ASR-03, Report §10.5).

```python
@dataclass class DetectionOutput:
    alerts: list[SecurityAlert]                 # to create (with correlated event refs)
    annotations: list[tuple[LogEvent, str, str|None]]   # (event, rule_match label, escalated severity)
    scan_requests: list[str]                    # temp-drop auto-scan paths
class DetectionRule(ABC):
    rule_id: str; rule_ref: str
    def evaluate(self, ev: LogEvent, now: float) -> DetectionOutput | None
class BruteForceRule(DetectionRule)          # FR-05
class EncodedPowerShellRule(DetectionRule)   # FR-06
class SuspiciousTempDropRule(DetectionRule)  # FR-07
class DetectionEngine:
    def __init__(self, thresholds: dict)
    def update_thresholds(self, thresholds: dict)   # hot reload (FR-21), keeps window state
    def evaluate(self, events: list[LogEvent]) -> DetectionOutput
```

* **BruteForceRule (sliding window).**
  * Key = `(host, source_ip or '-', username or '-')`. Failed auth = Windows `event_id in windows_event_ids` or a Linux line matching `linux_patterns`.
  * Per key, a `deque[(ts, event_ref)]`, evicting entries older than `window_seconds` on each event. Every failed-auth event is evaluated, with no sampling (US-REL-01).
  * When `len >= failed_logins` and the key is not in cooldown: emit a HIGH `Brute-Force Login` alert. Summary: "N failed login attempts (Event ID 4625) for user 'X' within Ts seconds (configured threshold: 5 attempts in 60s)". Title: "Password Brute-Force Attempt Detected". All events in the window are linked as correlated evidence, and the triggering event's `rule_match` is set to `Brute-Force (>5/1m)` with the summary suffix "(N attempts in Ts)".
  * If the count reaches `critical_count` while the alert is still Open in cooldown, the existing alert is **escalated** to CRITICAL (an UPDATE plus an auto-note) instead of creating a duplicate.
  * Event-time based, so replays and bursts give the same results deterministically. Correlated events from before this batch are fetched via `db.recent_failed_auth`.
* **EncodedPowerShellRule.** Inputs: 4688 `CommandLine`, 4104 `ScriptBlockText`, Sysmon-1 `CommandLine`, and Linux `pwsh` lines.
  * Regex `(?i)\b(powershell|pwsh)(\.exe)?\b.*\s-(e|ec|en|enc|enco|encodedcommand)\s+([A-Za-z0-9+/=]{min_b64_length,})`.
  * Decode base64 → UTF-16LE (falling back to UTF-8) and put the decoded text in the evidence.
  * Severity is CRITICAL if the decoded text contains any `critical_keywords`, otherwise HIGH. Category `Encoded Command`, rule `ENCODED_PS_01 (FR-06)`. Dedup on `(host, sha1(b64))`.
* **SuspiciousTempDropRule.** A `File System` create event whose path is under a watch path and whose extension is in `risky_extensions` → MEDIUM `Temp Executable` alert `TEMP_EXEC_01 (FR-07)`, summary "`<path>` created". If `auto_scan` is set, the path goes into `scan_requests` → `MalwareScannerEngine.scan_files`. A MALICIOUS result creates its own Malware alert and adds a cross-reference note on the Temp Executable alert (via `scan.alert_id`).
* **Rule count accounting** for the Dashboard footer comes from `engine.active_rules()`.

Pipeline integration: `PipelineConsumer` calls `engine.evaluate(batch)` → applies `annotations` to the events → `db.insert_logs(batch)` → for each alert, `controller.create_alert(alert, log_ids=resolved_ids, auto_note=…)` (committed immediately, US-REL-04) → `bus().alert_created` reaches the GUI well within 1 s. `thresholds_changed` → `engine.update_thresholds` (queued to the consumer thread).

### 7.2 `AlertIncidentController` (complete API)

```python
create_alert(alert, log_ids=(), auto_note=None) -> int
escalate_log(log_id) -> int
create_from_scan(scan) -> int / create_incident_from_scan(scan_id) -> int
create_manual_incident(title, severity, category, source, notes) -> int    # status 'In Progress', assignee 'Tier 1 Analyst';
        # notes → Tier 1 note; auto-log "Manual incident logged by analyst"
set_status(alert_id, new_status) -> None   # writes System Auto-Log:
        # Open→In Progress  "Alert promoted to Tracked Incident (Status: Open → In Progress)."
        # *→Resolved        "Incident resolved by analyst (Status: In Progress → Resolved)."
        # Resolved→Open/In Progress "Incident reopened (…)."
        # + audit STATUS_CHANGE, bus().alert_updated
add_note(alert_id, body) -> Note          # 'Tier 1 Analyst', strip, non-empty, ≤ 5,000 chars; bus().note_added
delete_alert(alert_id) -> None            # cascade notes/links, audit INCIDENT_DELETE, bus().alert_deleted
```

### 7.3 `AlertTableModel` + `AlertsView` (4A–4H)

* **Header** `SECURITY ALERTS & INCIDENTS` + primary `+ Log Manual Incident`.
* **Lifecycle tabs** (custom `QTabBar` in a card): `Unacknowledged Alerts [5]` (red count), `Active Incidents [8]` (blue count), `Resolved History [24]` (green count). The counts come from `alert_status_counts` with the current non-status filters applied, and refresh on every `alert_*` bus signal.
* **Filter card:** search "Search alert ID, rule, host, IP…" (300 ms debounce `QTimer`; accepts `ALT-1042`, `INC-1042`, `1042`); `Category` (All Categories + the §0.4 list); `Source` (All Sources / Windows Event Log / Linux Syslog / Malware File Scanner, plus Manual); `Time Range` (Last 15 Minutes / Last 1 Hour / Last 24 Hours / Last 7 Days / All Time); `Severity` (All Severities / Critical / High / Medium / Low); `Reset`; `Export ▾` menu → `Export Filtered View as PDF` / `Export Filtered View as CSV` (exactly the rows and filters on screen, with the filter description in the PDF header). Active non-default combos get the blue focus border (4D/4H).
* **Table** columns `ID | SEVERITY | THREAT CATEGORY | TRIGGER SUMMARY | SOURCE | STATUS | DETECTED AT | ACTION`:
  * `ID` mono `ALT-/INC-`; severity badge; summary in mono when it is a command or path (heuristic: starts with a drive letter, `/`, or contains `.exe`/` -enc`); status text/pill; detected-at mono `YYYY-MM-DD HH:MM:SS`.
  * The ACTION column is drawn by `ButtonDelegate` (painted, with clicks handled in `editorEvent`, so no per-row widgets). The label depends on status (§0.4). The button is filled blue on the selected or CRITICAL row.
  * `RowTintDelegate`: CRITICAL rows get the `#450A0A` background and a 3 px `#EF4444` left accent (US-USA-01).
  * Double-click or the action button → `request_investigation(id)`.
* **Context menu (4E):**
  * `Open in Investigation`
  * `Claim & Mark In Progress` (hidden unless Open)
  * `Mark as Resolved…` (→ the same confirm modal as 5D)
  * separator, `View Source Logs in Log Explorer` (→ `request_logs({'alert_id': id})`. Log Explorer then filters on the linked log ids, or on source_ip/username when there are no links.)
* **Live updates:** a new alert that matches the current filters is inserted at the top without a full reload. Status changes move rows between tabs.
* `apply_filters(dict)` supports `tab`, `severity`, `category`, `source` (Dashboard drill-downs).

### 7.4 `ManualIncidentDialog` (4C)

Modal `QDialog` "Log Manual Security Incident" with a bell icon and an × close button. Fields: `INCIDENT TITLE` (required; the primary button stays disabled while it is empty), `SEVERITY` (Critical/High/Medium/Low), `THREAT CATEGORY` (§0.4 list), `OS SOURCE` (Windows/Linux/File Scanner/Manual), `INITIAL INVESTIGATION NOTES` (`QPlainTextEdit`). Buttons `Cancel` / primary `Create & Open Case >` → `controller.create_manual_incident` (on a worker) → close → `request_investigation(new_id)`. Target: a first-time user can do this in < 10 min (US-USA-02).

### 7.5 `InvestigationView` (5A–5E)

* **Header row:**
  * `← Back to Alerts` (→ `request_alerts({'tab': <status of current case>})`).
  * Title `ALERT / INCIDENT DETAIL: #1042`.
  * `Status:` single `QComboBox` with colored dot icons (Open blue, In Progress amber, Resolved green) and a check mark on the current item (5C).
  * `Export Case ▾` (PDF / JSON dossier via `ReportExporter.export_case`).
  * Red-outlined `Delete`.
* **Status logic:**
  * Open → In Progress: applied immediately (claims the case, `assignee='Tier 1 Analyst'`), and the auto-log note appears.
  * → Resolved: a `ConfirmDialog` (5D) "Confirm Incident Resolution", with the text "Are you sure you want to mark `Case #1042` as **Resolved**? Ensure all final remediation findings and investigation notes are documented before closing." and buttons `Cancel` / primary `✓ Confirm & Resolve`. Cancel reverts the combo without emitting (signals blocked) (US-USA-04).
  * Reopen is allowed.
* **Delete:** a danger `ConfirmDialog` ("Permanently delete Case #1042 and all N investigation notes? This cannot be undone.") → `controller.delete_alert` → `request_alerts({})`.
* **Alert summary banner** (tinted by severity): severity badge, title, then a mono meta line `Detected: 2026-12-03 00:58:12   Rule: BRUTE_FORCE_01 (FR-05)   Source: Windows Event Log   Host: LAB-PC-04`.
* **Left card `FORENSIC EVIDENCE & TRIGGER DATA`.** Its content depends on the alert type:
  * **Log-evidence variant (5A):**
    * `TRIGGER SUMMARY` box.
    * `CORRELATED LOG EVENTS (7)` with the link `Open All in Log Explorer >` (→ `request_logs({'alert_id': id})`, or else `{keyword: source_ip}`).
    * A selectable list of rows `00:58:12 · Event 4625 · 10.0.0.14   Status: 0xC000006A` (the selected row gets a blue left accent).
    * `RAW EVIDENCE PAYLOAD` `JsonViewer` with `Copy JSON`. It shows the selected correlated log's raw JSON, defaulting to `evidence_json`.
    * Logs already purged by retention show as "log #N purged by retention".
  * **Malware variant (5E)**, used when `category` starts with `Malware` or `scan_id` is set:
    * `TRIGGER SUMMARY`.
    * A `TARGET ARTIFACT & YARA EVIDENCE` card with the link `Open in File Scanner >` (→ `request_scan_result(scan_id)`). The card shows the target file path (mono) with `412 KB · PE32 Executable`, a SHA-256 box with `Copy`, and `Matched YARA Rules` chips outlined in their severity color, e.g. `Win32_Trojan_Downloader (Offset 0x04A0)`.
    * `RAW SCANNER PAYLOAD` JSON with `Copy JSON`.
* **Right card `INVESTIGATION NOTES TIMELINE`:**
  * Header status text `Synced to siem_logs.db` (green). After a save it changes to the pill `✓ Saved to siem_logs.db` for 3 s (5B).
  * A scrollable feed, **newest first**. `Tier 1 Analyst` entries are cards with a blue author name and the newest one outlined in blue. `System Auto-Log` entries have a muted author. Each entry has an `HH:MM:SS` mono timestamp (full date in the tooltip).
  * Composer at the bottom: `ADD INVESTIGATION NOTE` with a `QPlainTextEdit` (placeholder "Write investigation note or remediation action taken…"), the hint `Ctrl+Enter to commit` and a `Save Note` button. Ctrl+Enter is handled by a `QShortcut` scoped to the editor. Empty notes are ignored. Saving commits immediately (US-REL-04) and the note is prepended on `note_added`.
* **Empty state:** when opened from the sidebar with no case, it shows "No case selected" plus a list of the 5 most recent Open/In-Progress alerts to choose from (read from the DB).
* `load_alert(id)` loads the alert, notes, correlated logs and scan in one `DbTask`. Live: `alert_updated`/`alert_deleted` for the open case refresh the view or route back to Alerts.

### 7.6 Pass 4 verification checklist

- [ ] `test_detection_engine.py` (US-TST-02):
  * 5 failed logins within 60 s → exactly one HIGH alert.
  * 4 → none.
  * 5 spread over 61 s → none.
  * 7 → escalated to CRITICAL, still one alert.
  * Burst of 10,000 mixed events containing 3 attack keys → exactly 3 alerts (100 % accuracy, zero misses).
- [ ] Live Windows test: 6 bad `runas` attempts within a minute → a CRITICAL/HIGH alert appears in Alerts and the sidebar badge within ≤ 1 s, and the triggering log shows `RULE MATCH: Brute-Force (>5/1m)`.
- [ ] `powershell -enc <base64 of "Write-Host hi">` (with 4688 command-line auditing or 4104 enabled) → HIGH `Encoded Command`. A payload containing `IEX` → CRITICAL. The decoded text appears in the evidence.
- [ ] Dropping `test.exe` into `%TEMP%` → MEDIUM `Temp Executable` + automatic scan. With the EICAR content, a linked Malware alert appears as well.
- [ ] Settings-free hot reload: editing `thresholds.yaml` then `reload_thresholds()` → the new window size is used by the next event, with no restart.
- [ ] Alerts tabs show correct counts that match SQL. Every filter combination narrows correctly, Reset restores the defaults, and the search accepts `ALT-1042`/`INC-1042`/`1042`.
- [ ] CRITICAL rows have the crimson tint. The action label changes with status. Double-click opens Investigation.
- [ ] Context menu "Claim & Mark In Progress" moves the row to Active Incidents with the ID prefix `INC-` and adds an auto-log note.
- [ ] `+ Log Manual Incident`: title validation works. Create & Open Case lands on Investigation, where the Tier 1 note plus the auto-log are visible.
- [ ] Export Filtered View PDF/CSV contains only the visible rows, and the CSV opens cleanly in Excel.
- [ ] Investigation: Open → In Progress writes the 5A auto-log text. Choosing Resolved shows the 5D modal, and Cancel reverts the combo. Confirm resolves, sets `resolved_at` and moves the case to Resolved History.
- [ ] Notes: Ctrl+Enter saves, the "Saved to siem_logs.db" pill shows, and after killing the app (Task Manager) and relaunching, the note is still there (US-REL-04).
- [ ] The malware variant (from the Pass 3 EICAR alert) shows the SHA-256, YARA chips and raw scanner payload, and `Open in File Scanner >` shows the stored scan.
- [ ] Delete asks for confirmation, then removes the alert and its notes. An audit entry is written.
- [ ] `python -m unittest tests.test_detection_engine tests.test_alert_controller -v` passes. Optional: `coverage run -m unittest` ≥ 80 % on `src/engines` (US-TST-05).

---

## 8. Pass 5: System Settings & Real-Time Dashboard

**Goal:** the runtime configuration console (6A–6E), automatic retention, and the live SOC dashboard (1A–1E). FRs: FR-15, 16, 21, 22. QAs: US-PERF-05, US-SCA-02/04, US-SEC-02/04/05, US-USA-05, US-MOD-02/03/04, ASR-06.

### 8.1 `RetentionManager` (`src/engines/retention.py`)

A QThread with a timer every `check_interval_seconds`:
* If `count_logs() > db_row_cap` → purge the oldest INFO logs (then WARNING if still needed) down to `target_fill_ratio × cap`, reason `auto-cap`.
* If `psutil.disk_usage(db_dir).percent ≥ disk_cleanup_percent` **and `siem_logs.db` takes up at least 1 % of the volume** → purge in batches of `manual_purge_batch` until the disk is below the threshold or nothing is purgeable, reason `auto-disk`. If the database is smaller than that, purging can't free meaningful space, so the run only logs a warning (§11.2).
* Never deletes alerts, notes, scan results, audit entries, or logs referenced by `alert_log_links`. Each purge runs `PRAGMA incremental_vacuum`.
* Each run writes an audit entry and emits `cleanup_done`.
* `run_manual(n)` is the API behind the button.

### 8.2 `SettingsView` (6A–6E)

* **Header** `SYSTEM SETTINGS & DETECTION RULES` + secondary `⟳ Reload Active Rules` → `ConfigRulesLoader.reload_all()` on a worker → toast + audit "Active rules reloaded (N YARA, M hashes)". Ingestion keeps running because the rules swap atomically.
* **Card `DETECTION THRESHOLDS (FR-21)`** + state badge `Live Config` (blue) / `Unsaved Changes` (amber):
  * `Brute-Force Failed Logins` `QSpinBox` (1–100) and `Time Window (Seconds)` `QSpinBox` (10–3600). Edited fields get an amber border (6B).
  * `TEMP FOLDER WATCH PATHS` list (folder icon, mono path, × remove) with `+ Add Folder` (`QFileDialog.getExistingDirectory`; duplicates rejected).
  * Footer hint "Applies immediately without restart" → in the dirty state, amber "Pending changes — click Save to apply without restart".
  * Primary `Save & Apply Thresholds`: validate → `save_thresholds` → `thresholds_changed` (DetectionEngine + TempFolderWatcher update live) → audit diff → badge back to `Live Config`. The dirty state is computed by comparing against the last saved snapshot, so typing a value back to its original clears the badge.
  * Leaving the page with unsaved changes prompts Save / Discard / Cancel.
* **Card `YARA RULES & HASH LISTS (FR-22)`** + badge `Validated` (green) / `Validation Failed` (red):
  * Stat tiles `LOADED YARA RULES — 48 Active` and `MALICIOUS HASHES — 12,400 SHA-256`. Both are clickable and open the `SignatureInspectorDialog`.
  * `+ Import .yar Rule File`: `QFileDialog` (`*.yar *.yara`) → `import_yara_file` on a worker. This is the pre-load yara_x syntax validation (US-SEC-05).
    * Success: a green banner `✓ Status: custom_dropper.yar validated & loaded (0 errors)`.
    * Failure: a crimson banner `ⓘ Error: Syntax error on line 14 of corrupt_sig.yar — import aborted (48 active rules unchanged)` (6C, US-USA-05).
  * `+ Import SHA-256 Hash List` → `import_hash_list` → banner "Imported N hashes (M invalid lines skipped)".
  * The banner persists until the next action. Every import is audited.
* **`SignatureInspectorDialog` (6D)** "Active Detection Signatures": search box ("Search loaded .yar files or signatures…", filters by file name or rule identifier) and a list of `yara_rule_files`. Each row shows the file name (mono), `18 rules · Last compiled 00:12:04` or `· Imported 00:42:08`, and a `Valid`/`Invalid` badge (with the error in the tooltip). Expanding a row lists its rule identifiers with severity. Footer `48 active rules · 12,400 SHA-256 hashes` + `Close`.
* **Card `LOG STORAGE & RETENTION (ASR-06)`** + mono `siem_logs.db`:
  * `DB Usage: 142,850 / 500,000 rows` with the right-aligned blue `28.5%` and a progress bar (amber ≥ 70 %, red ≥ 90 %).
  * An inset row `Auto-Cleanup Trigger … 80% Disk Capacity` (the tooltip shows the current disk %).
  * Hint "Purges oldest INFO logs first" + `🧹 Run Manual Cleanup Now` → `ConfirmDialog` (6E) "Confirm Log Database Cleanup": "Purge the oldest `25,000` archived `INFO` logs from `siem_logs.db` to reclaim disk space? Active alerts, incidents, and investigation notes will remain untouched." The count is `min(manual_purge_batch, purgeable INFO rows)`, computed live. Buttons `Cancel` / primary `Purge Oldest INFO Logs` → `RetentionManager.run_manual` → toast "Purged N logs", the bars refresh, audit entry.
* **Card `INTERNAL ADMIN AUDIT LOG (US-SEC)`** + `Read-Only`: a `QListView` over `list_audit` (newest first; `details` on the left, `HH:MM:SS` mono on the right, full timestamp/actor/hash in the tooltip). There are no edit affordances. It updates live on `audit_appended`. A small footer chip `Chain verified ✓` / `Chain broken ✗` comes from `verify_audit_chain()`.
* US-SEC-02 note: config files are written atomically, and on Windows the app warns if `config/` is writable by non-admin users (best-effort ACL check via pywin32). Full ACL hardening is out of scope and should be done by the deployer.

### 8.3 `DashboardView` (1A–1E)

* **Header** `DASHBOARD OVERVIEW` + `Time Range:` combo (`Last 15 Minutes`, `Last 1 Hour`, `24 Hours` (default), `Last 7 Days`; popup with a check mark, 1B). Changing it re-queries the chart and category bars.
* **KPI cards** (clickable `QFrame`s with hover border and pointer cursor):
  1. `TOTAL LOGS INGESTED` (database icon, blue): a big number `142,850` that increments live from `logs_ingested`, with a reconciled true count every 10 s. Subtitle `+1,240 last hr · < 500ms latency` (p95 latency from the pipeline). Click → `request_logs({'live_tail': True})`.
  2. `ACTIVE ALERTS` (shield icon, amber): `18`, subtitle `5 Open · 13 In Progress`. Click → `request_alerts({'tab': 'Open'})`.
  3. `CRITICAL THREATS` (triangle icon, red; the title text and number are red, and the card has a permanent red border while the count is > 0): `3`, subtitle = the latest active critical alert title. **Pulse:** on `alert_created` with `severity == 'CRITICAL'`, a `QVariantAnimation` (600 ms × 3 loops) animates the border color/width `#EF4444` ↔ `#FCA5A5` and the glow (`QGraphicsDropShadowEffect` blur radius). It starts in the same event-loop turn as the signal, so the pulse begins in < 1 s (US-PERF-05). Click → `request_alerts({'severity': 'CRITICAL'})`.
* **Card `Log Activity & Threat Trends`** (subtitle "Normal OS log volume (logs/min) vs. detected security alerts"):
  * `pyqtgraph.PlotWidget` with the `#0F172A` inner box, dotted horizontal grid, and axis tick text in mono 11 px muted (`0, 1.0k, 2.0k, 3.0k`; x-axis `HH:MM` or day labels).
  * Series 1 **Logs / min**: blue `#3B82F6` 2 px line plus a fill-to-zero vertical-gradient brush (blue 45 % → 0 %).
  * Series 2 **Alerts**: red `#EF4444` 2 px line plus a red gradient fill, drawn in a **secondary linked ViewBox** (hidden right axis) so a small alert count stays visible next to thousands of logs. The peak point gets a red dot marker.
  * Buckets per range: 15 m → 1-min × 15; 1 h → 5-min × 12; 24 h → 1 h × 24; 7 d → 6 h × 28. Logs/min = bucket count ÷ bucket minutes. Data comes from `trend_buckets` → numpy arrays → `setData`, with no item re-creation.
  * **Hover crosshair (1C):** a `SignalProxy(sigMouseMoved, rateLimit=60)` snaps to the nearest bucket. It shows a dashed vertical `InfiniteLine`, highlights the alert point, and shows a floating dark `QFrame` tooltip (child of the plot, repositioned and kept inside the plot bounds) with `21:00 — Peak Window` (the "Peak Window" suffix only on the max bucket), `● Logs / min: 2,480`, `● Alerts: 6 (4 Brute-Force, 2 Encoded Cmd)` (per-category breakdown from the bucket query). It hides on leave.
  * **Legend toggles:** clickable legend chips top-right; clicking hides or shows a series (the chip dims).
  * **Click to drill down:** clicking a bucket → `request_logs({'ts_from': b0, 'ts_to': b1, 'live_tail': False})`.
* **Card `Alerts by Category`** (subtitle "18 active detections across core rules"): four rows (label left, count right, a 6 px bar underneath colored red/amber/blue/muted in the order of §0.4's dashboard grouping; the bar width is relative to the max). Clicking a row → `request_alerts({'category': …})`. A divider, then a footer `Rule Engine v2.4` (muted) and on the right `All Rules Active` (green) or `N Rule Files Invalid` (red) from `rules_reloaded`.
* **Card `LIVE SECURITY ALERTS FEED`** + blue outline chip `Real-Time`:
  * Right side: `Filter:` combo (All / Critical / High / Medium) and `View All` (→ Alerts).
  * Table columns `TIMESTAMP (HH:MM:SS mono) | SEVERITY | THREAT CATEGORY | OS SOURCE | SUMMARY / RULE MATCHED | STATUS | QUICK ACTION`. OS source detail comes from the evidence (e.g. "Windows Security", "PowerShell 5.1", "Sysmon Event 11"). Shows the last 10 alerts.
  * On `alert_created` the row is **prepended** with a 400 ms highlight fade-in (< 1 s), and CRITICAL rows get the crimson tint.
  * QUICK ACTION: `Investigate >` (→ `request_investigation`), or **`Inspect File`** for alerts that have a `file_path` (→ `request_scan([path], True)`). Double-clicking a row → Investigation. The filter is applied client-side and also re-queried.
* **Refresh strategy:** event-driven updates through bus signals, plus a 5 s fallback `QTimer` that only runs while the dashboard is visible. All queries go through `run_db`, and results are coalesced (at most one in-flight query of each kind).
* 1D (Filter: Critical) and 1E (Quick Scan modal over the dashboard) are covered by the feed filter and Pass 3's `QuickScanDialog`.

### 8.4 Pass 5 verification checklist

- [ ] Change the brute-force threshold 5 → 6: `Unsaved Changes` badge, amber fields and pending hint (6B). Save → `Live Config`, `thresholds.yaml` updated atomically, audit entry "Threshold updated (Brute-Force: 5 → 6)", and the very next simulated burst uses 6 with no restart.
- [ ] Add/remove a watch folder → TempFolderWatcher re-subscribes (create an exe in the new folder → event).
- [ ] Import a valid `.yar` → green banner with the rule count, the tiles update, the File Scanner header count updates, the inspector lists the file as `Valid`. Import a broken `.yar` → red banner with the correct line number, `Validation Failed` badge, active rules unchanged (a scan still matches the old rules), and the file is **not** copied into `config/rules/`.
- [ ] Import a hash list with 3 valid and 2 junk lines → "Imported 3 … 2 skipped". Scanning a file whose hash was just imported → MALICIOUS by hash.
- [ ] Reload Active Rules while Live Tail streams → no gap in ingestion, toast and audit entry.
- [ ] Manual cleanup: the modal shows the real purgeable count. Confirm → the row count drops by exactly that number, alert-linked logs survive, and the audit entry plus sidebar bar update.
- [ ] Auto-retention: with a temporary `db_row_cap: 10000` and synthetic load → the count is trimmed to ≈ 9,000 within one check interval. Only INFO (then WARNING) rows are removed.
- [ ] The audit log is read-only in the UI, `verify_audit_chain()` passes, and a manual `UPDATE audit_log …` in the sqlite3 shell fails.
- [ ] Dashboard KPIs match SQL (`count(*)`, status split, active critical count). The Time Range dropdown re-buckets the chart and the bars.
- [ ] Trigger a CRITICAL brute-force → the Critical Threats card pulses, the count goes up, and the feed prepends the row **within 1 s** (stopwatch / timestamp log).
- [ ] Chart hover shows the crosshair and a tooltip with the per-category breakdown. The legend toggles hide/show series. Clicking a bucket opens Log Explorer filtered to that time slice.
- [ ] Category row click → Alerts filtered to that category. KPI clicks route as specified. `Inspect File` routes to the scanner and starts the scan.
- [ ] Dashboard load time stays < 2 s with 500,000 rows (US-SCA-02): `python -m tests.load_fixture 500000` and time `kpis` + `trend_buckets`.
- [ ] End-to-end regression: the full checklists of Passes 1–4 still pass, and the test suite is green in < 30 s (`python -m tests.run_parallel`; the serial `unittest discover` run takes ~38 s, §11.3).

---

## 9. Requirements Traceability

| Requirement | Pass | Where |
|---|---|---|
| FR-01/02 Windows/Linux ingestion | 2 | `collectors.py` |
| FR-03 parsing | 2 | `parsers.py` |
| FR-04 storage | 1–2 | `database.py` (`logs`, FTS) |
| FR-05/06/07 detection | 4 | `detection_engine.py` (+ watcher P2) |
| FR-08 real-time alerts | 4 | Pipeline → controller → EventBus |
| FR-09/10/11/12 scanning | 3 | `malware_scanner.py`, `file_scanner_view.py` |
| FR-13 log search | 2 | `search_logs`, `LogExplorerView` |
| FR-14 alert filters | 4 | `AlertsView` |
| FR-15/16 dashboard & charts | 5 | `DashboardView` |
| FR-17/18/19 incidents, status, notes | 2/4 | `alert_controller.py`, `InvestigationView` |
| FR-20 reports | 3/4 | `report_exporter.py` |
| FR-21/22 thresholds, YARA import | 1/5 | `config_loader.py`, `SettingsView` |
| ASR-01/02 background, burst queue | 2 | `pipeline.py` |
| ASR-03 in-memory pre-persist evaluation | 4 | `DetectionEngine` in consumer |
| ASR-04 isolated scanning | 3 | `ScannerWorker` |
| ASR-05 local SQLite + indexes | 1 | schema §2.2 |
| ASR-06 retention | 5 | `retention.py` |
| ASR-07 decoupled parsers/rules | 1–4 | `BaseLogParser`, `DetectionRule`, YAML/`.yar` |
| ASR-08 crash recovery | 1–2 | WAL, transactions, `collector_state` |
| US-SEC-04 audit | 1/5 | `audit_log` hash chain + triggers |

## 10. Risks & Mitigations

| Risk | Mitigation |
|---|---|
| Security log needs admin rights; Sysmon/4688 command-line auditing may be off | Degraded state + tooltip guidance (C8); FR-06 also uses 4104 (PowerShell Operational is usually readable); verification steps note the required audit policy. |
| FTS5 trigram index roughly doubles text storage | Acceptable at a 500k cap; retention keeps it bounded; keywords under 3 chars fall back to `LIKE`. |
| fpdf2 core fonts are Latin-1 only | `pdf_safe()` transliteration; optionally embed a TTF later. |
| pyqtgraph redraw cost | Reuse items via `setData`, rate-limited mouse proxy, refresh only while visible. |
| yara_x `Rules` doesn't expose rule counts/meta lists | Regex over the already-validated source for counts; per-match metadata comes from `Rule.metadata`. |
| GUI freezes from accidental main-thread I/O | `run_db` everywhere; a debug assertion (`assert QThread.currentThread() is not app.thread()`) inside `Database._conn()` while `CERBERUS_DEBUG=1`. |
| *(post-build)* Disk already > 80 % full from unrelated data, so retention would wipe the logs for nothing | Disk-pressure purge only runs when the DB is ≥ 1 % of the volume (§11.2). |
| *(post-build)* A live collector can stop receiving events without raising an error | Bookmark-based resume (§11.4) plus a regression test that restarts a collector and checks that new events still arrive. |
| *(post-build)* Exe is not code-signed | Windows SmartScreen warns on first launch ("More info → Run anyway"); documented in the README. Removing the warning needs a code-signing certificate. |
| *(post-build)* EICAR test string in `tests/` | Antivirus may flag the test files after a clone; Defender quarantines the on-disk EICAR file, so that test skips and the in-memory scan test covers it. |

---

## 11. Post-Build Changes (after Pass 5)

### 11.1 Folder rename and Git
* The project folder was renamed from `cerberus-siem-claude` to `cerberus-siem`. All paths in code are relative, so nothing in the app depended on the name. The old `.venv` was replaced with a new one (`py -3.14 -m venv .venv`).
* The project is now a Git repository (initial commit `c9b3ae9`).

### 11.2 Retention disk-pressure guard (`src/engines/retention.py`)
* **Problem:** on a drive already over 80 % full from other data, the disk-pressure rule deleted almost all INFO logs at startup, without freeing any meaningful space.
* **Change:** the `auto-disk` purge only runs when `siem_logs.db` is at least 1 % of the volume; otherwise it logs *"Disk usage N % ≥ 80 % but siem_logs.db is only X % of the volume — not purging logs"*. The row-cap purge and manual cleanup are unchanged. §8.1 is updated.

### 11.3 Parallel test runner (`tests/run_parallel.py`)
* The serial suite takes ~38 s, mostly because of the 60k-record burst test (~16 s, dominated by FTS5 trigram inserts at ~200 µs/row on this disk).
* `python -m tests.run_parallel` runs each test class in its own process, which takes ~25 s and meets the < 30 s target. It runs the same tests as `unittest discover`. The burst test was not shrunk.

### 11.4 Windows collector resume fix (`src/engines/collectors.py`)
* **Symptom:** after any restart, the PowerShell and Security collectors read their backlog and then never ingested another event. A brute-force burst run after a restart produced no alert. The first-ever run was unaffected because it had no stored cursor.
* **Cause:** resuming with an `*[System[EventRecordID > N]]` XPath filter on a live `EvtSubscribe`. On modern channels the subscription never signals new events. Classic logs (Application, System) were not affected.
* **Fix:** resume with an event-log bookmark (`EvtCreateBookmark` + `EvtSubscribeStartAfterBookmark`). If the bookmarked record has been overwritten, Windows starts at the oldest record. The first-run 15-minute lookback is unchanged. §5.2 is updated.
* **Test:** `test_pipeline.WindowsCollectorTests.test_resumed_collector_still_receives_live_events` restarts a PowerShell/Operational collector from its stored cursor and checks that new events arrive. It fails on the old code and passes on the fix. The full suite passes (146 tests).
* **Not yet verified:** the Security channel specifically, because that needs a session run as Administrator (§12).

### 11.5 Windows executable (`packaging/`)
* **Build:** `.venv\Scripts\python.exe -m PyInstaller packaging\cerberus.spec --noconfirm` → `dist\Cerberus\Cerberus.exe` (one-folder build, ~204 MB, windowed, logo icon). PyInstaller is installed in the venv but not added to `requirements.txt`, because the app does not need it at run time.
* **Paths (`src/core/paths.py`):** `ROOT` holds writable data (database, `config/`, `logs/`, `exports/`). `RES_ROOT` holds the read-only UI files (`theme.qss`, icons, logo). From source both are the project folder. In the exe, `ROOT` is the folder containing `Cerberus.exe` and `RES_ROOT` is the bundle's `_internal` folder.
* **First run of the exe:** the bundled `default_config/` is copied to `config/` next to the exe only if `config/` does not exist yet, so analyst edits are never overwritten. The exe starts with its own database, which is seeded with demo data.
* **Shipping:** distribute the whole `dist\Cerberus` folder (zip). Rebuilding wipes `dist\Cerberus`, so back up any `siem_logs.db`, `config/` and `logs/` kept there first.
* **Options considered, not adopted:** a single-file exe (several seconds slower to start, because it unpacks ~200 MB on every launch), and an always-elevate manifest (UAC prompt on every launch).

### 11.6 Repository files
* `README.md`: features, built-in detections, download/run instructions, configuration, tests, build steps.
* `.gitignore`: excludes `siem_logs.db*` (it contains real event logs from the machine), `logs/`, `exports/`, `.venv/`, `build/`, `dist/`, `*.zip`, profiler output and editor files.

### 11.7 UI fixes found during verification
* Word-wrapped empty-state subtitles were clipped to one line in stretched layouts. They now use `WrapLabel` (`src/ui/widgets/common.py`), which measures text with `fontMetrics().boundingRect`.
* The page-background QSS rule is scoped to `QStackedWidget#PageStack`. Other stacks are transparent, so panels inside cards no longer paint the darker page colour.
* Requirement codes such as "(FR-21)" were removed from the Settings screen (see §12 for the other screens).

### 11.8 Manual detection checks
* **Encoded PowerShell (no admin needed):** run `powershell.exe -NoProfile -EncodedCommand <literal Base64>` in Windows PowerShell 5.1. Script block logging records the command line as event 4104, which raises HIGH, or CRITICAL if the decoded text contains a critical keyword such as `IEX`. The Base64 must be written out literally; `-EncodedCommand $var` is logged as `$var`. Verified.
* **Brute force (admin needed to read the Security log):** `1..7 | % { net use \\localhost\IPC$ /user:<unused-name> WrongPassword123; net use \\localhost\IPC$ /delete }` → 4625 events → HIGH at 5 attempts, CRITICAL at 7. Detected on the first admin run (ALT-1047); recheck after the §11.4 fix is pending.
* **File scanner:** harmless text samples in `D:\Cerberus V2\scan-samples\` (outside the repo) match `Shadow_Copy_Deletion` (CRITICAL) and `Ransom_Note_Indicators` (HIGH); `clean_sample.txt` scans clean.

---

## 12. Open Items

- [ ] **Commit the collector fix** (§11.4: `src/engines/collectors.py`, `tests/test_pipeline.py`) together with this plan update.
- [ ] **Verify the Security channel after the fix:** run the exe as Administrator, restart it once so it resumes from a stored cursor, run the brute-force burst with a new username, and expect HIGH → CRITICAL.
- [ ] **Requirement codes on other screens:** alert summaries still end in "(FR-06)", and Investigation shows "Rule: … (FR-05)". Decide whether to remove them as was done for Settings.
- [ ] **GitHub publication:** decide whether `docs/`, `CLAUDE.md` and this plan stay public, and choose a license. Then push and publish `Cerberus-v1.0.0-win64.zip` as a GitHub Release (rebuild the exe from the committed code first).
- [ ] Optional: add a real dashboard screenshot to the README, taken without personal paths showing.
