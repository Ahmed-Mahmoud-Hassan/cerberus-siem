# Cerberus SIEM — Feature Expansion Plan (Passes 6–11)

> **Superseded by `PROGRESS_PLAN.md`**, which merges this plan with the upgrade implementation prompt. Kept for reference: its §4–5 detection lists feed `PROGRESS_PLAN.md` §6.
>
> **Status (original):** awaiting approval. No code has been written. Pass 6 starts only after sign-off, and each pass stops for review against its checklist.
>
> **Scope:** the features in `docs/Cerberus SIEM App Report.pdf` that the current build does not cover, plus **detection across the MITRE ATT&CK framework** (beyond brute force, encoded commands and temp-folder drops).
>
> **Baseline:** the app as built by `IMPLEMENTATION_PLAN.md` Passes 1–5 and its §11 post-build changes. Schema version 1, 3 detection rules, 146 passing tests.

---

## 0. Summary

### 0.1 What this plan adds

| # | Feature | App Report FR | Pass |
|---|---|---|---|
| F1 | Detection rule language (YAML) so detections are data, not code | FR-31 (part) | 6 |
| F2 | MITRE ATT&CK tactic/technique tag on every alert | FR-12 | 6 |
| F3 | Risk-based severity scoring | FR-31 (part) | 6 |
| F4 | ATT&CK detection library on telemetry the app already collects (~17 rules) | FR-08, FR-09 | 7 |
| F5 | Process-, Sysmon- and Defender-based detections (~12 rules) | FR-08, FR-09 | 8 |
| F6 | Automatic file scan on suspicious **execution**, not only file creation | FR-17 | 8 |
| F7 | Telemetry coverage: which detections are blind on this machine, and why | (new) | 8 |
| F8 | ATT&CK coverage screen: tactics × techniques, alert counts | (new) | 8 |
| F9 | Filter alerts by tactic/technique; choose visible Log Explorer columns | FR-21 | 9 |
| F10 | Group related alerts into one incident case | FR-27 | 9 |
| F11 | Per-rule "what happened / what to do" guidance (offline, deterministic) | FR-18 (alternative) | 9 |
| F12 | Offline log import: `.evtx`, `.log`, `.csv`, `.json` | FR-04 | 10 |
| F13 | Sigma rule import (supported subset) | FR-31 (part) | 11 |
| — | Remote agents over TLS (FR-03) and a local language model (FR-18) | FR-03, FR-18 | **§9: decisions needed first** |

### 0.2 Decisions to confirm before Pass 6

| # | Question | Proposed answer |
|---|---|---|
| D1 | The App Report numbers requirements differently from the Phase 2 report the code cites (e.g. encoded commands: FR-09 vs FR-06). | New code comments cite the **App Report** numbering. Requirement codes are **removed from all on-screen text** (as already done in Settings), so the mismatch never reaches the UI. Existing `rule_ref` values are kept in the database for compatibility but no longer displayed. |
| D2 | Where MITRE ATT&CK data comes from. | A **curated local catalogue** (`config/mitre/techniques.yaml`) holding only the tactics and techniques the rules use: ID, name, tactic(s), one-line description, mitigation hint. No network access, no 40 MB STIX bundle. The ATT&CK version is recorded in the file header. |
| D3 | Rule language. | Cerberus's own YAML format (§2). Sigma is **translated into it** (Pass 11), so there is one engine. |
| D4 | What happens to the 3 existing Python rules. | They stay in Python (they hold state: sliding windows, escalation) and gain MITRE tags. Stateless and simple-threshold detections are written in YAML. Sequence detections (e.g. "failures then success") are Python rules. |
| D5 | Where ATT&CK coverage is shown. | A **new sidebar page "Threat Coverage"**, so the Dashboard keeps matching its approved screenshots. The Dashboard gets only a small "Top tactics (24 h)" strip if you want it (optional, D5b). |
| D6 | Grouping model. | A merged alert points to its case alert (`merged_into`); the case alert becomes the incident. No separate cases table (§2.4). |
| D7 | AI triage (FR-18). | Ship deterministic per-rule guidance first (F11). A bundled language model is a separate decision (§9.2). |
| D8 | Admin-only telemetry. | Rules that need the Security log, Sysmon or command-line auditing are still shipped. They show as **Blind** in Threat Coverage with the exact step to enable them, rather than being hidden. |

### 0.3 What the app can see (sets the limits of detection)

| Source | Needs | Status on a default Windows 10/11 workstation |
|---|---|---|
| Security log (logons, accounts, services, audit changes) | Run as Administrator | Readable as admin. Some events need audit categories that are off by default (noted per rule). |
| System log (services, log cleared) | — | Readable |
| PowerShell/Operational (4104 script blocks) | — | Readable. Full logging needs a policy; suspicious blocks are auto-logged regardless. |
| Process creation with command line (4688) | Admin: enable "Audit Process Creation" + "Include command line" | **Off by default** |
| Sysmon (process, network, registry, LSASS access) | Admin: install Sysmon with a config | **Not installed by default** |
| Windows Defender/Operational | — (readability by non-admins to verify) | Present |
| Temp/Downloads file watcher | — | Running |
| Linux auth.log / syslog | Read permission on the files | Linux builds only |

**Consequence:** about half of the ATT&CK detections in this plan need Sysmon or command-line auditing. Without them, Cerberus mainly sees logons, account and group changes, services, log clearing, PowerShell script blocks and file drops. F7/F8 make that gap visible to the analyst.

---

## 1. File Map (new and changed files)

```
cerberus-siem/
├── FEATURE_EXPANSION_PLAN.md               (this file)
├── config/
│   ├── thresholds.yaml                     P6  + scoring:, detections:, import: sections
│   ├── mitre/
│   │   └── techniques.yaml                 P6  (new) curated ATT&CK catalogue (D2)
│   └── detections/                         (new)
│       ├── builtin/                        shipped rule packs, one file per tactic
│       │   ├── credential_access.yaml      P7
│       │   ├── persistence.yaml            P7
│       │   ├── privilege_escalation.yaml   P7
│       │   ├── defense_evasion.yaml        P7/P8
│       │   ├── execution.yaml              P7/P8
│       │   ├── discovery.yaml              P8
│       │   ├── lateral_movement.yaml       P7/P8
│       │   ├── impact.yaml                 P8
│       │   └── linux.yaml                  P7
│       └── custom/                         analyst rules + converted Sigma rules (P6 import, P11 Sigma)
├── src/
│   ├── core/
│   │   ├── mitre.py                        P6  (new) catalogue loader + lookups
│   │   ├── database.py                     P6  migration v2 (§2.4) + new repository methods
│   │   ├── models.py                       P6  MitreTag, RuleDefinition; new categories
│   │   ├── config_loader.py                P6  load/validate/hot-reload detection rules (like YARA)
│   │   └── alert_controller.py             P6/P9 MITRE tags on create; merge/unmerge
│   ├── engines/
│   │   ├── rule_language.py                P6  (new) YAML rule parser, validator, compiler
│   │   ├── detection_engine.py             P6  rule dispatch index, YamlRule, MITRE on Python rules, scoring
│   │   ├── scoring.py                      P6  (new) risk score + severity band
│   │   ├── parsers.py                      P7/P8 new event handlers (104, 4719, 4698, Sysmon 3/10/13, Defender)
│   │   ├── telemetry.py                    P8  (new) telemetry probes → coverage
│   │   ├── exec_scan.py                    P8  (new) execution-triggered scan policy (F6)
│   │   ├── log_importer.py                 P10 (new) .evtx/.log/.csv/.json readers
│   │   └── sigma_converter.py              P11 (new) Sigma → Cerberus rule
│   └── ui/
│       ├── views/coverage_view.py          P8  (new) Threat Coverage page (D5)
│       ├── views/alerts_view.py            P9  tactic/technique filters, MITRE column, merge action
│       ├── views/investigation_view.py     P6/P9 MITRE panel, guidance, grouped alerts timeline
│       ├── views/log_explorer_view.py      P9/P10 column picker, Import Logs button
│       ├── views/settings_view.py          P6/P11 Detection Rules card
│       ├── dialogs/rule_inspector_dialog.py P6 (new) list/validate/enable rules
│       ├── dialogs/merge_alerts_dialog.py  P9  (new)
│       ├── dialogs/import_logs_dialog.py   P10 (new)
│       └── widgets/column_picker.py        P9  (new)
└── tests/
    ├── test_rule_language.py               P6
    ├── test_scoring.py                     P6
    ├── test_mitre_rules.py                 P7/P8 fixture-driven: every rule has true-positive and benign samples
    ├── test_telemetry.py                   P8
    ├── test_alert_grouping.py              P9
    ├── test_log_importer.py                P10
    ├── test_sigma_converter.py             P11
    └── fixtures/attacks/<rule_id>/{positive,benign}/*.json   P7/P8
```

---

## 2. Core Design

### 2.1 Rule language (`src/engines/rule_language.py`)

Every parsed event already stores its full Windows event data in `LogEvent.raw` (JSON), so rules can match on any field (`CommandLine`, `ServiceName`, `LogonType`, `TargetUserName`, `ParentImage`, …) as well as the normalized `LogEvent` fields (`host`, `username`, `source_ip`, `process`, `file_path`, `event_id`, `channel`, `os_source`).

```yaml
id: CERB-T1543.003-01
title: Service installed from a user-writable path
description: A new Windows service runs a binary from Temp, AppData, Downloads or a script host.
mitre:
  tactics: [persistence, privilege-escalation]
  techniques: [T1543.003]
severity: HIGH                 # base severity, adjusted by scoring (§2.3)
category: Persistence
requires: []                   # telemetry flags (§2.5); empty = always available
logsource: {os: windows, channel: System, event_ids: [7045]}
match:
  any:
    - {field: ImagePath, contains_any: ["\\Temp\\", "\\AppData\\", "\\Downloads\\", "\\Users\\Public\\"]}
    - {field: ImagePath, regex: "(?i)(cmd(\\.exe)?\\s+/c|powershell|mshta|rundll32)"}
exclude:                       # analyst allow-list; editable without touching match:
  - {field: ImagePath, contains_any: []}
threshold: {count: 1}          # optional: count / window_seconds / group_by / distinct
dedup: {key: [host, ServiceName], cooldown_seconds: 3600}
summary: "Service {ServiceName} installed on {host} running {ImagePath}"
guidance:                      # F11, shown in Investigation
  what: Services start automatically with SYSTEM rights, a common way to keep malware running.
  steps:
    - Check the service binary's path, signature and hash (send it to File Scanner).
    - Confirm whether an administrator installed it on purpose.
    - If not, stop and delete the service, then scan the host.
```

**Conditions:** `equals`, `equals_any`, `contains`, `contains_any`, `startswith`, `endswith`, `regex`, `gt`/`lt` (numbers), `exists`; combined with `all` / `any` / `not`, nested. Matching is case-insensitive unless `case: sensitive`.

**Thresholds:** `count: N` within `window_seconds: W`, grouped by `group_by: [fields]`. `distinct: field` counts distinct values (password spraying = distinct usernames per source IP). Windows are event-time based, like the existing rules, so replaying events gives the same alerts (needed for import, Pass 10).

**Validation (load time):** schema check, known MITRE IDs (against D2's catalogue), compiled regexes (with a timeout-safe pattern check), field names warned if never seen in parsed events, a unique `id`. An invalid file is reported with file and line, like YARA files today, and never replaces the active rule set.

**Hot reload:** `config/detections/**` is reloaded on Settings → Reload, with no ingestion gap (same pattern as YARA reload).

### 2.2 Engine changes (`src/engines/detection_engine.py`)

* **Dispatch index:** rules are indexed by `(os_source, channel, event_id)`, so each event is checked only by rules that can match it. Target: with ~35 rules, detection adds < 50 µs per event, and the 60k-event burst test is no slower than today (FTS indexing dominates).
* **`YamlRule(DetectionRule)`:** one instance per rule definition; shares the existing `PendingAlert` / `EvidenceLink` / dedup / cooldown machinery.
* **Python rules** (`BruteForceRule`, `EncodedPowerShellRule`, `SuspiciousTempDropRule`, plus new sequence rules) declare `mitre` metadata as class attributes.
* **Fault isolation:** unchanged. A failing rule is logged and skipped; it never stops ingestion. A rule that raises more than 100 times in 10 minutes is auto-disabled and shown as `Error` in the Rules inspector.

### 2.3 Risk scoring (`src/engines/scoring.py`)

Score 0–100 = base severity points + modifiers, then mapped to the alert severity band. The breakdown is stored in `evidence_json` and shown in Investigation, so a severity is always explainable.

| Component | Points |
|---|---|
| Base: CRITICAL / HIGH / MEDIUM / LOW | 80 / 60 / 40 / 20 |
| Target is a privileged account (Administrator, members of Administrators/Domain Admins seen in 4732/4728, `root`) | +10 |
| Source IP is outside private ranges | +10 |
| Same host already has alerts in **2+ other tactics** within 1 h (attack chain) | +15 |
| Critical keyword hit (existing encoded-command keywords) | +10 |
| Imported historical event (Pass 10) | no change, but flagged "Historical" |

Bands: ≥ 85 CRITICAL, ≥ 60 HIGH, ≥ 35 MEDIUM, else LOW. Weights live in `thresholds.yaml` → `scoring:` and are editable in Settings.

### 2.4 Database migration v2 (`src/core/database.py`)

```sql
ALTER TABLE alerts ADD COLUMN risk_score  INTEGER;
ALTER TABLE alerts ADD COLUMN merged_into INTEGER REFERENCES alerts(id) ON DELETE SET NULL;
CREATE INDEX ix_alerts_merged ON alerts(merged_into);

CREATE TABLE alert_mitre (
  alert_id     INTEGER NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
  tactic       TEXT    NOT NULL,           -- e.g. 'persistence'
  technique_id TEXT    NOT NULL,           -- e.g. 'T1543.003'
  PRIMARY KEY (alert_id, tactic, technique_id)
);
CREATE INDEX ix_alert_mitre_tech   ON alert_mitre(technique_id);
CREATE INDEX ix_alert_mitre_tactic ON alert_mitre(tactic);

CREATE TABLE detection_rules (            -- mirrors yara_rule_files
  rule_id      TEXT PRIMARY KEY,
  file_name    TEXT NOT NULL,
  format       TEXT NOT NULL CHECK (format IN ('cerberus','sigma','builtin')),
  title        TEXT NOT NULL,
  enabled      INTEGER NOT NULL DEFAULT 1,
  status       TEXT NOT NULL CHECK (status IN ('Valid','Invalid','Unsupported','Error')),
  error        TEXT,
  mitre_json   TEXT NOT NULL DEFAULT '{}',
  requires     TEXT NOT NULL DEFAULT '[]',
  loaded_at    REAL NOT NULL
);

CREATE TABLE import_jobs (                -- Pass 10, created now to keep one migration per phase
  id INTEGER PRIMARY KEY, file_name TEXT NOT NULL, file_type TEXT NOT NULL, sha256 TEXT NOT NULL,
  started_at REAL NOT NULL, finished_at REAL, events INTEGER DEFAULT 0, parse_errors INTEGER DEFAULT 0,
  alerts INTEGER DEFAULT 0, status TEXT NOT NULL CHECK (status IN ('Running','Done','Failed','Cancelled'))
);

CREATE TABLE app_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);   -- column picker etc.
```

* **Backfill:** existing and seeded alerts get MITRE tags from their `rule_id` (`BRUTE_FORCE_01` → T1110.001, `ENCODED_PS_01` → T1059.001 + T1027, `TEMP_EXEC_01` → T1105 + T1204.002, YARA/hash → T1204.002, manual → none).
* **New alert categories:** `Credential Access`, `Persistence`, `Privilege Escalation`, `Defense Evasion`, `Discovery`, `Lateral Movement`, `Execution`, `Impact`. The 7 existing categories stay. The Dashboard's 4 category bars are unchanged; new categories count under a fifth bar **"Other ATT&CK Detections"** (D5b alternative: leave the bars as they are).
* The migration is applied in one `BEGIN IMMEDIATE` transaction like v1, and tested on a copy of a real v1 database (with seeded data) as well as an empty one.

### 2.5 Telemetry flags (`requires:`)

| Flag | How it's detected (no admin needed) |
|---|---|
| `security_log` | Security collector state is `Active` (not `Degraded`) |
| `cmdline_auditing` | Registry `HKLM\...\Policies\System\Audit\ProcessCreationIncludeCmdLine_Enabled = 1` **and** a 4688 event with a `CommandLine` seen in the last 24 h |
| `sysmon` | Sysmon channel exists (collector not `Unavailable`) |
| `scriptblock_logging` | Policy key `...\PowerShell\ScriptBlockLogging\EnableScriptBlockLogging = 1` (otherwise **Partial**: suspicious blocks only) |
| `defender_log` | Defender channel subscribed successfully |
| `audit_other_object_access`, `audit_file_share` | A matching event (4698 / 5140) seen in the last 7 days; otherwise **Unknown**, not Blind |

Each rule's coverage state: **Active**, **Partial**, **Blind** (missing flag), **Unknown**, or **Disabled**.

---

## 3. Pass 6 — Rule Framework, MITRE Tagging & Scoring

**Goal:** the infrastructure, with the 3 existing rules carrying MITRE tags. No new detections yet.

### 3.1 Work
1. `config/mitre/techniques.yaml` + `src/core/mitre.py` (load, validate, `technique(id)`, `tactics_for(id)`).
2. `rule_language.py`: parser, validator, compiler (§2.1), with clear error messages.
3. `detection_engine.py`: dispatch index, `YamlRule`, MITRE attributes on the 3 Python rules, auto-disable on repeated errors.
4. `scoring.py` + `thresholds.yaml` `scoring:` section + validation.
5. Migration v2 + backfill; `Database` methods: `set_alert_mitre`, `alerts_by_tactic`, `rule_states`, `get/set_app_setting`.
6. `AlertIncidentController`: write MITRE tags and risk score on every alert (rules, YARA/hash scans, manual incidents with optional technique picker).
7. Settings: **Detection Rules** card (counts by state, Reload, Import Rule File) + `RuleInspectorDialog` (list, search, enable/disable with audit entry, validation errors with line numbers).
8. Investigation: **MITRE ATT&CK** panel (tactic chips, technique ID + name, description) and the score breakdown.
9. Remove requirement codes from remaining on-screen text (D1).

### 3.2 Verification checklist
- [ ] Migration v2 applies to an empty DB and to a copy of the current `dist\Cerberus\siem_logs.db`; `PRAGMA integrity_check` = ok; every pre-existing alert has the expected MITRE tags.
- [ ] A new brute-force alert stores T1110.001 / credential-access, a risk score, and the breakdown; Investigation shows them.
- [ ] A sample YAML rule placed in `config/detections/custom/` loads on Reload and fires on a fixture event with no restart.
- [ ] A broken rule file (bad regex, unknown technique ID, duplicate id) → red banner with file and line; previously active rules keep working.
- [ ] Disabling a rule in the inspector stops it firing and writes an audit entry; re-enabling restores it.
- [ ] A rule that throws on every event is auto-disabled with status `Error`; ingestion never stops.
- [ ] No requirement codes visible anywhere in the UI.
- [ ] Full test suite green; burst test no slower than before (± 10 %).

---

## 4. Pass 7 — ATT&CK Detections on Existing Telemetry

**Goal:** detections that work on what the app already collects (Security, System, PowerShell, file watcher, Linux syslog).

### 4.1 Parser additions
System 104 (log cleared); Security 4719 (audit policy changed), 4698 (scheduled task created, task XML kept in raw); 4624 `LogonType` exposed in raw (already stored, add display label).

### 4.2 Detections

| Rule | Tactic | Technique | Logic | Source / requires | Type |
|---|---|---|---|---|---|
| Brute force *(existing)* | Credential Access | T1110.001 | ≥ 5 failures / 60 s per host+IP+user | 4625 · `security_log` | Python |
| Password spraying | Credential Access | T1110.003 | ≥ 5 **distinct** usernames failing from one IP in 10 min | 4625 · `security_log` | YAML (`distinct`) |
| Brute-force success | Initial Access / Credential Access | T1078, T1110 | Successful logon from an IP+user within 10 min after a brute-force alert | 4625 → 4624 · `security_log` | Python (sequence) |
| Encoded PowerShell *(existing)* | Execution / Defense Evasion | T1059.001, T1027 | existing | 4104, 4688 | Python |
| PowerShell download cradle | Execution / Command and Control | T1059.001, T1105 | Script block contains `IEX`/`Invoke-Expression` **and** `DownloadString`/`Net.WebClient`/`Invoke-WebRequest` | 4104 | YAML |
| PowerShell obfuscation | Defense Evasion | T1027 | > 5 `[char]` with `-join`, or heavy backtick/concatenation patterns | 4104 | YAML |
| AMSI / logging tampering | Defense Evasion | T1562.001 | Script block contains `AmsiUtils`/`amsiInitFailed` or disables script block logging | 4104 | YAML |
| Security log cleared | Defense Evasion | T1070.001 | Event 1102 | Security · `security_log` | YAML |
| System log cleared | Defense Evasion | T1070.001 | Event 104 | System | YAML |
| Audit policy changed | Defense Evasion | T1562.002 | Event 4719 | Security · `security_log` | YAML |
| Suspicious service | Persistence / Privilege Escalation | T1543.003 | 7045 from user-writable path or script host (§2.1 example) | System | YAML |
| PsExec-style service | Lateral Movement / Execution | T1569.002, T1021.002 | 7045 `ServiceName` = `PSEXESVC` or random 8-char name with `ADMIN$` image | System | YAML |
| Scheduled task created | Persistence / Execution | T1053.005 | 4698; HIGH if the action runs from a user-writable path or a script host | Security · `security_log`, `audit_other_object_access` | YAML |
| Local account created | Persistence | T1136.001 | 4720 | Security · `security_log` | YAML |
| Added to privileged group | Privilege Escalation / Persistence | T1098 | 4732/4728 where group is Administrators, Remote Desktop Users, Domain Admins | Security · `security_log` | YAML |
| Account lockout | Credential Access | T1110 | 4740 (linked to a brute-force alert when one is open) | Security · `security_log` | YAML |
| Admin share access | Lateral Movement | T1021.002 | 5140 to `C$`/`ADMIN$`/`IPC$` from a remote IP | Security · `audit_file_share` | YAML |
| Executable dropped in Temp *(existing)* | Execution / C2 | T1204.002, T1105 | existing | file watcher | Python |
| Linux SSH brute force *(existing)* | Credential Access | T1110.001 | existing | auth.log | Python |
| Linux sudo failures | Privilege Escalation | T1548.003 | ≥ 3 sudo incorrect-password events per user in 5 min | auth.log | YAML |
| Linux user created | Persistence | T1136.001 | `useradd` / "new user:" line | auth.log | YAML |
| Linux SSH success after failures | Initial Access | T1078 | Accepted login from an IP right after its brute-force alert | auth.log | Python (sequence) |

Out of scope for Pass 7: `authorized_keys` changes on Linux (not logged by syslog; needs auditd).

### 4.3 Verification checklist
- [ ] Every rule has at least one **positive** and one **benign** fixture in `tests/fixtures/attacks/<rule_id>/`; `test_mitre_rules.py` asserts alert / no alert, MITRE tags and severity band for each.
- [ ] Benign baseline: replaying the current `dist\Cerberus\siem_logs.db` live events (≈ 22k) through the new rules produces **no more than a handful of alerts**, and each one is reviewed and either justified or fixed with an exclusion.
- [ ] Live, non-admin: PowerShell download-cradle and obfuscation rules fire from harmless commands (e.g. `IEX` on a local string, no network).
- [ ] Live, admin: `net user cerberus-tmp /add` → *Local account created*; `net localgroup Administrators cerberus-tmp /add` → *Added to privileged group* (HIGH/CRITICAL by scoring); `net user cerberus-tmp /delete` afterwards. Log clearing is verified with fixtures only; no real log is ever cleared.
- [ ] Password spraying fires on 5 distinct fake usernames via `net use` against localhost; brute force alone does not double-alert the same burst.
- [ ] Threshold and exclusion edits hot-reload.
- [ ] Full suite green; burst test within ± 10 %.

---

## 5. Pass 8 — Process Telemetry, Execution Scans & Coverage

**Goal:** detections that need command-line auditing, Sysmon or Defender; execution-triggered scanning; and the coverage screen.

### 5.1 Parser additions
Sysmon 3 (network connect), 10 (process access), 13 (registry value set); Sysmon 1 / 4688 `ParentImage`, `Image`, `CommandLine`, `User` exposed consistently; Defender Operational 1116/1117 (malware detected/action), 5001 (real-time protection disabled), 5007 (configuration changed). Add the Defender channel to `collectors.windows_channels`.

### 5.2 Detections

| Rule | Tactic | Technique | Logic | Requires |
|---|---|---|---|---|
| Office app spawns shell | Execution / Initial Access | T1204.002, T1566.001 | Parent `winword/excel/powerpnt/outlook.exe` → child `cmd/powershell/wscript/cscript/mshta/rundll32` | `cmdline_auditing` or `sysmon` |
| Living-off-the-land download | Defense Evasion / C2 | T1218, T1105 | `certutil -urlcache`/`-decode`, `bitsadmin /transfer`, `mshta http`, `regsvr32 /i:http`, `rundll32 javascript:` | `cmdline_auditing` or `sysmon` |
| Recovery inhibition | Impact | T1490 | `vssadmin delete shadows`, `wmic shadowcopy delete`, `wbadmin delete catalog`, `bcdedit … recoveryenabled no` (CRITICAL) | `cmdline_auditing` or `sysmon` |
| SAM/SECURITY hive dump | Credential Access | T1003.002 | `reg save HKLM\SAM` / `HKLM\SECURITY` / `HKLM\SYSTEM` | `cmdline_auditing` or `sysmon` |
| LSASS memory access | Credential Access | T1003.001 | Sysmon 10 target `lsass.exe` with read access from a non-system process; or `procdump … lsass` / `comsvcs.dll MiniDump` | `sysmon` (or `cmdline_auditing` for the command-line variant) |
| Run-key persistence | Persistence | T1547.001 | Sysmon 13 to `…\CurrentVersion\Run(Once)`; or `reg add …\Run` | `sysmon` or `cmdline_auditing` |
| Scheduled task via command line | Persistence | T1053.005 | `schtasks /create` with a user-writable or script-host action | `cmdline_auditing` or `sysmon` |
| Discovery burst | Discovery | T1087, T1069, T1082, T1016 | ≥ 4 distinct recon commands (`whoami`, `net user/group/localgroup`, `systeminfo`, `ipconfig /all`, `nltest`, `quser`) by one user in 5 min | `cmdline_auditing` or `sysmon` |
| Defender disabled | Defense Evasion | T1562.001 | Defender 5001, or `Set-MpPreference -Disable*` / `Add-MpPreference -ExclusionPath` in 4104 or command line | `defender_log` (4104 variant: none) |
| Defender detection | Execution (contextual) | from Defender's threat name where possible | Defender 1116/1117 → alert linking to any Cerberus alert on the same file | `defender_log` |
| Script host from user folder | Execution | T1059.005, T1059.007 | `wscript/cscript/mshta` running a file from Downloads/Temp/AppData | `cmdline_auditing` or `sysmon` |
| Unusual network from script host | Command and Control | T1071.001 | Sysmon 3 from `powershell/mshta/rundll32/regsvr32` to a public IP | `sysmon` |
| Ransomware-like file activity | Impact | T1486 | ≥ 200 renames/rewrites in watched user folders within 60 s by one process, or many new extensions | file watcher (extended to opt-in user folders) |

### 5.3 Execution-triggered scanning (F6, `src/engines/exec_scan.py`)
* On 4688 / Sysmon 1, if the process image is in a user-writable location (Temp, Downloads, AppData, Public, removable drives) → queue an isolated scan of the image (existing `ScannerWorker`, raw bytes, never executed).
* **Dedup** by path + size + mtime (and by SHA-256 once known), so a binary that runs 100 times is scanned once per change.
* **Rate limit:** max 30 auto-scans per minute (configurable); excess is counted and reported, never silently dropped.
* A YARA/hash hit creates a Malware alert linked to the process event and inherits MITRE T1204.002.

### 5.4 Threat Coverage page (F7, F8, `coverage_view.py`)
* **Telemetry panel:** each flag (§2.5) with state (Active / Partial / Blind / Unknown), what it unlocks ("Sysmon not installed: 6 detections inactive"), and the exact step to enable it (copy-ready `auditpol` command, Sysmon install note).
* **ATT&CK grid:** columns = tactics (Initial Access … Impact), tiles = techniques that have at least one rule. Each tile shows alert count for the selected time range and is dimmed when all its rules are Blind or Disabled. Click → Alerts filtered to that technique.
* **Rule list** below the grid with state and last-fired time.

### 5.5 Verification checklist
- [ ] Fixtures (positive + benign) for every new rule, including Sysmon XML samples.
- [ ] On this machine (no Sysmon, command-line auditing off) the coverage page reports `sysmon` Blind and `cmdline_auditing` Blind, with the correct rule counts; enabling command-line auditing (admin) flips it to Active after the first 4688 event, without restart.
- [ ] With command-line auditing on (admin): `vssadmin list shadows` does **not** fire; a harmless `cmd /c echo vssadmin delete shadows` inside a 4688 command line **does** (string match, nothing deleted). `whoami`, `net user`, `systeminfo`, `ipconfig /all` within 5 min → Discovery burst.
- [ ] Execution scan: copy `C:\Windows\System32\whoami.exe` to `%TEMP%\cerb-test.exe` and run it twice → exactly one scan, verdict Clean. Add that file's SHA-256 to the hash list temporarily, copy it to a new name (`%TEMP%\cerb-test2.exe`) and run it → Malware (Hash) alert linked to the process event; remove the hash afterwards. The rate limiter caps a 100-file loop at 30 scans/min and reports the remainder.
- [ ] The ATT&CK grid counts match `SELECT technique_id, COUNT(*) FROM alert_mitre …` for the selected range; clicking a tile opens the filtered Alerts list.
- [ ] Defender channel: verify whether it is readable without admin; if not, it is marked `Degraded` like Security, not an error.
- [ ] Full suite green; burst test within ± 10 %.

---

## 6. Pass 9 — Analyst Workflow

### 6.1 MITRE filters & columns (F9)
* Alerts: **Tactic** and **Technique** filters (multi-select, populated from `alert_mitre`), a technique badge column, MITRE fields in CSV/PDF exports.
* Log Explorer: **Columns** button → `ColumnPicker` (show/hide/reorder: timestamp, severity, OS source, category, host, user, source IP, process, event ID, summary, rule match). Saved in `app_settings`, restored on start. Hidden columns are still searchable.

### 6.2 Alert grouping (F10)
* Select 2+ alerts in Alerts → **Group into Case** → `MergeAlertsDialog` picks the case alert (default: highest score, then oldest).
* Merged alerts get `merged_into = case_id`, leave the active queue (shown with a "Grouped into INC-#### " label and a filter "Show grouped"), and keep their own evidence.
* Investigation of the case shows a **combined timeline** of all grouped alerts' events, all MITRE tactics (attack chain view), and per-alert sub-headers. Notes go on the case. Status changes on the case apply to the whole group.
* **Ungroup** restores an alert to the queue; both actions are audited.
* Suggested grouping: alerts on the same host within 1 h spanning 2+ tactics are offered as "Possible attack chain" (suggestion only, never automatic).
* Case export (PDF) includes every grouped alert.

### 6.3 Per-rule guidance (F11)
* Investigation shows each rule's `guidance` (what it means, numbered steps) and the technique's mitigation hint from the catalogue.
* Every shipped rule must have guidance; the rule validator warns when it is missing for custom rules.

### 6.4 Verification checklist
- [ ] Filters by tactic/technique match SQL counts; exports include MITRE columns.
- [ ] Column choices survive restart; hiding a column doesn't break search or the inspector.
- [ ] Grouping 3 alerts: queue count drops by 2, case shows a merged timeline in correct event order, resolving the case resolves the group, ungroup restores the alert, audit entries written.
- [ ] Merging an alert that is already a case's child is refused with a clear message; no cycles possible.
- [ ] Every built-in rule shows guidance in Investigation.
- [ ] Full suite green.

---

## 7. Pass 10 — Offline Log Import (F12)

### 7.1 Formats

| Format | Reader | Notes |
|---|---|---|
| `.evtx` | `win32evtlog.EvtQuery(path, EvtQueryFilePath)` → existing `WindowsLogParser` | Windows only; exported logs from any Windows machine |
| `.log` / `.txt` | line reader → existing `LinuxLogParser` | syslog formats already supported |
| `.json` / `.jsonl` | JSON array or one object per line | Field mapping: Cerberus field names, or Windows-style (`EventID`, `TimeCreated`, `Computer`, …) auto-detected |
| `.csv` | header row + mapping step in the dialog | Required: timestamp + one of (message, event ID); preview of the first 20 rows before import |

### 7.2 Behaviour
* `Log Explorer → Import Logs…` → `ImportLogsDialog`: choose files, see detected format, mapping (CSV/JSON), host override, and **Run detections on imported events** (default on).
* Runs on a worker thread with progress, cancel, and a per-file summary (events, parse errors, alerts). Size limit per file (configurable, default 2 GB) and streaming reads, so memory stays flat.
* Imported rows: `origin = 'import:<job_id>'`; Log Explorer gets a **Source: Live / Imported / All** filter; retention treats imported rows like INFO logs unless linked to alerts.
* Detection runs in a **separate engine instance** (event-time windows, so a brute force inside an old `.evtx` is found exactly as it would have been live, without mixing with live state). Alerts are flagged **Historical**, keep the original event times, and don't trigger live toasts or the Critical pulse.
* Re-importing the same file (same SHA-256) asks before importing again.

### 7.3 Verification checklist
- [ ] Export a channel with `wevtutil epl Application app.evtx` and import it: row count matches the export, fields match live-ingested rows for the same records.
- [ ] Import `tests/fixtures/syslog_samples.log` and a 1 GB synthetic `.jsonl`: memory stays under 300 MB, UI stays responsive, cancel works mid-file.
- [ ] A fixture `.evtx`/JSON containing a brute-force burst produces one Historical alert with the original timestamps and MITRE tags; no live toast.
- [ ] CSV with a bad mapping is rejected with a clear message before any rows are written.
- [ ] Duplicate-file warning works; `import_jobs` rows record every run.
- [ ] Full suite green.

---

## 8. Pass 11 — Sigma Rule Import (F13)

### 8.1 Supported subset (`src/engines/sigma_converter.py`)
* `logsource`: `product: windows` with `service: security | system | powershell | sysmon | windefend`, or `category: process_creation | network_connection | registry_set | ps_script`; `product: linux` with `service: auth | syslog`.
* `detection`: maps of field → value(s) with modifiers `contains`, `startswith`, `endswith`, `re`, `all`, `cidr`; conditions with `and`, `or`, `not`, parentheses, `1 of selection_*`, `all of them`.
* Field mapping Sigma → Cerberus raw fields (`Image`, `CommandLine`, `ParentImage`, `TargetObject`, `EventID`, …); 4688 field names are mapped from Sysmon-style names.
* `tags: attack.tXXXX` / `attack.<tactic>` → MITRE tags; `level` → base severity; `falsepositives` → shown as guidance.
* **Not supported** (rule saved as `Unsupported` with the reason, never silently partial): aggregations (`| count()`), `near`, correlation rules, unsupported logsources or fields, base64 modifiers.

### 8.2 UI
Settings → Detection Rules → **Import Sigma Rules…** (single `.yml` or a folder). Result summary: converted / unsupported (reason) / invalid. Converted rules are saved as Cerberus YAML in `config/detections/custom/sigma/` with the original Sigma `id` and file kept for reference.

### 8.3 Verification checklist
- [ ] A sample of public Sigma rules for the supported logsources converts; each converted rule fires on a matching fixture and not on a benign one.
- [ ] Unsupported constructs produce `Unsupported` with a precise reason; nothing is partially loaded.
- [ ] Converted rules appear in Threat Coverage under their techniques.
- [ ] Full suite green.

---

## 9. Features That Need Decisions First

### 9.1 Remote agents over TLS (FR-03)
This turns Cerberus from a single-machine tool into a small server, which changes its security posture: it would open a listening network port.

| Option | Pros | Cons |
|---|---|---|
| **A. HTTPS POST receiver** (stdlib `http.server` + `ssl` on a worker thread), JSON batches, per-agent API tokens, TLS cert generated at setup | No heavy dependency; easy to test with `curl` | Needs certificate handling (`cryptography` package or user-supplied cert); Windows Firewall prompt |
| B. gRPC with mutual TLS | Efficient, typed, streaming | Adds `grpcio` (~10 MB); more complex agent |
| C. File drop / shared folder pickup | No open port | Not real-time; weak integrity |

An **agent** is also needed for each remote machine: a headless build of the existing collectors that sends batches instead of writing to SQLite. **Recommendation:** Option A, off by default, bound to a chosen interface, with token auth, rate limits and an "Agents" page. Plan as its own pass after Pass 11, once you confirm it's in scope.

### 9.2 Local language model triage (FR-18)

| Option | Size / cost | Notes |
|---|---|---|
| **A. Deterministic guidance only** (Pass 9, F11) | none | Covers "what happened / what to do" for every rule; always correct, explainable, offline |
| B. Small local model via `llama-cpp-python` (1–3 B parameters, quantized) | +1–3 GB download, several GB RAM, seconds per summary on CPU | Natural-language summaries of an alert's evidence; must run on a worker thread; can be wrong, so output is labelled "AI-generated, verify" |
| C. ONNX Runtime with a tiny model | +0.5–1 GB | Smaller, but weaker summaries |

The App Report's goals include "lightweight" and "low resource usage", which Options B/C work against. **Recommendation:** Option A now; if the model is still wanted, ship it as an **optional download** that the exe works without, after Pass 9.

---

## 10. Risks & Mitigations

| Risk | Mitigation |
|---|---|
| Alert fatigue from ~30 new rules | Benign-replay check on real data in every pass; per-rule exclusions; risk scoring; dedup/cooldown on every rule; grouping into cases. |
| Rules silently blind on most machines | Threat Coverage shows Blind/Partial/Unknown per rule with how to fix it (D8). |
| Regex rules slowing ingestion (catastrophic backtracking) | Validator rejects nested quantifiers on unbounded groups; dispatch index; per-rule timing in debug mode; burst-test budget in every checklist. |
| MITRE catalogue drift | Catalogue pinned to one ATT&CK version, validated at load; updating it is a reviewed config change. |
| Schema migration on real user databases | One transaction; tested on a copy of a real v1 DB; automatic backup copy (`siem_logs.db.v1.bak`) before migrating. |
| Imported logs flooding the DB | Separate origin, Live/Imported filter, size limits, retention rules, cancel. |
| Sigma rules that only half-translate | All-or-nothing conversion with an explicit `Unsupported` reason. |
| Live tests touching the real system (accounts, groups) | Only reversible actions with temporary names, documented clean-up steps; destructive behaviour (log clearing, shadow deletion) is verified with fixtures or inert strings only. |
| Exe size growth | No new heavy dependencies in Passes 6–11 (only stdlib + existing packages); FR-03/FR-18 dependencies decided separately. |

---

**Next step:** confirm decisions D1–D8 (and whether §9's features are in scope). Then I'll start **Pass 6** and stop at the end of it for your review against the Pass 6 checklist.
