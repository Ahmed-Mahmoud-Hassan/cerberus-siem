# Cerberus SIEM — Upgrade Progress Plan

> **Status:** Phase 1 done and verified (see §2.11 Results). Phases 2–4 approved, committed and pushed (a8ed639). Phase 5 stages 5A and 5B done and tested (§6 Results), awaiting approval; all post-a8ed639 work is uncommitted.
>
> **Sources:** requirement wording from `docs/Cerberus SIEM App Report.pdf` (FR-01…FR-31, used for all FR numbers here). Design merged from `FEATURE_EXPANSION_PLAN.md` and the upgrade implementation prompt; §1 records which side won on each point and why. `FEATURE_EXPANSION_PLAN.md` is kept for reference but this file supersedes it.
>
> **Legend:** `[ ]` not started · `[-]` in progress · `[x]` done. Each phase ends with test results and verification notes written into its *Results* block before the next phase starts.

---

## 0. Baseline and Blockers

* Baseline: schema v1, 3 detection rules (brute force, encoded PowerShell, temp-folder executables), 146 passing tests, PyInstaller exe build.
* [x] **Blocker:** commit the outstanding working-copy changes (collector bookmark fix, its regression test, `IMPLEMENTATION_PLAN.md` update, `FEATURE_EXPANSION_PLAN.md`, this file) so the upgrade starts from a clean commit.
* [x] **Blocker (verification only):** confirm the Security-log collector fix as Administrator (restart once, brute-force burst with a new username → HIGH → CRITICAL). Phase 1's Security-log rules depend on it.

### Name corrections used throughout (the prompt's names → this codebase)

| Prompt | Actual |
|---|---|
| `DatabaseManager` | `Database` — `src/core/database.py` |
| `ThreatDetectionEngine` | `DetectionEngine` — `src/engines/detection_engine.py` |
| `src/core/config_manager.py` | `ConfigRulesLoader` — `src/core/config_loader.py` |
| `src/core/pipeline.py`, `LogPipeline` | `LogPipelineManager` — `src/engines/pipeline.py` |
| `incidents` table | none: an alert *is* the incident (ALT-#### while Open, INC-#### once In Progress) |
| "idempotent `ALTER TABLE`" | numbered migrations via `PRAGMA user_version` (SQLite has no `ADD COLUMN IF NOT EXISTS`) |

---

## 1. Design Decisions (plan vs prompt)

| # | Topic | Plan | Prompt | **Decision** | Why |
|---|---|---|---|---|---|
| 1 | Rule language | Own YAML format; Sigma converted into it | Sigma only | **Sigma, plus a `cerberus:` extension block** | One standard format analysts already know; community rules work. Sigma tooling tolerates extra keys, so dedup, summary, guidance and telemetry needs live in `cerberus:`. Threshold/sequence logic stays in Python rules. |
| 2 | Field matching | Raw event fields | "Strictly the normalized JSON" | **Raw event fields first, then normalized keys**, with a Sigma field-name map | Public Sigma rules use `CommandLine`, `Image`, `ParentImage`, `ServiceName`, `TargetObject`. The normalized dict alone would match none of them. |
| 3 | MITRE storage | `alert_mitre` table, several tags | 3 columns on `alerts` | **`alert_mitre` table with an `is_primary` flag** (name comes from the catalogue) | Techniques can belong to 2 tactics (T1078, T1053) and one alert can be 2 techniques (encoded PowerShell = T1059.001 + T1027). Columns would force a wrong single answer. The UI shows the primary tag. |
| 4 | MITRE names | Curated catalogue | `mitre_name` column | **Curated catalogue, bundled with the app** | Names come from one place; no duplicated text per alert. |
| 5 | Severity score | Base + modifiers | Fixed per rule; Sigma levels 10/30/55/80/95 | **Merge:** prompt's level mapping as base, plan's modifiers on top, column `severity_score` | Prompt's mapping is the standard one; modifiers make the score meaningful (privileged target, public source IP, attack chain). |
| 6 | `scan_result_json` on alerts | — | New column | **Rejected:** reuse the existing `alerts.scan_id` link | The scan result is already stored once in `scan_results`; a copy can drift. |
| 7 | Normalized JSON (FR-06) | Considered done | `normalized_json` column on every log | **New real columns `ingest_source`, `dst_ip`, `pid`, `command_line`; normalized dict built on demand** (`to_normalized_dict()`) | Same output, no second JSON copy (~200 MB at the 500k-row cap on a nearly full drive). Real columns are needed anyway for the Log Explorer column picker. |
| 8 | ATT&CK coverage | ~30 rules | 6 technique families | **Prompt's 6 families in Phase 1, built properly for the available telemetry**; plan's other rules as a later phase | Keeps Phase 1 reviewable. |
| 9 | Blind detections | Coverage page | Not covered | **Keep (plan)**: rules declare needed telemetry; Phase 1 shows counts in Settings, full page in Phase 4 | On a default machine 2 of the 6 families have no data; without this they silently never fire. |
| 10 | FR-17 trigger | Execution from user-writable paths | Any rule firing with a file path | **Both triggers**, with the prompt's 60 s dedup plus per-file-version caching and a scans/minute cap | Rule-gated scans alone miss unknown malware running from Temp; the cap prevents scan storms. Requires putting the image path into `file_path` for process events (today it is empty). |
| 11 | Import → pipeline | Separate engine instance | Into the live pipeline | **Separate engine instance** | Old events mixed into live sliding windows create false brute-force windows and trigger cooldowns that suppress real alerts. |
| 12 | `.evtx` reader | pywin32 `EvtQuery` on file | `python-evtx` or `wevtutil` | **pywin32** | Already a dependency and reads `.evtx` natively. |
| 13 | Remote listener | Deferred | stdlib HTTPS + token | **Prompt**, plus a minimal reference agent and user-supplied or helper-generated certificates | Listener alone can't be tested end to end; nothing would send events. |
| 14 | Grouping | `merged_into` column | `incident_alerts` junction to `incidents` | **Junction, fixed:** `incident_id` references the case alert, `alert_id` is `UNIQUE` | Keeps the prompt's linked-at history and "attach to existing case"; UNIQUE stops an alert being in two cases. |
| 15 | AI triage | Deterministic guidance; maybe bundled model | Optional local Ollama + fallback | **Prompt's Ollama + plan's per-rule guidance as the fallback**, endpoint limited to localhost by default | No model in the exe; still offline; a non-local endpoint would send alert data off the machine, so it needs an explicit opt-in. |
| 16 | Column persistence | DB table | `config/` | **DB (`app_settings`)** | CLAUDE.md: views read/write through `database.py`. |
| 17 | Built-in rules & catalogue location | `config/` | `config/sigma_rules/` | **Built-in rules and the catalogue are bundled resources; only custom rules live in `config/sigma_rules/`** | The exe copies `config/` only on first run, so built-in rule fixes would never reach existing installs. |
| 18 | Requirement codes in UI | Remove | — | **Remove from all screens** (stop generating; strip at display for old rows) | The two reports number requirements differently; codes stay in code comments only. |
| 19 | Safety extras | Backup before migrating, benign replay, rate limits | — | **Keep** | Cheap protection for a real database and against alert floods. |

---

## 2. Phase 1 — FR-06 Normalization, FR-08 ATT&CK Detection, FR-12 MITRE Tagging (proposed exact changes)

### 2.1 Database migration v2 (`src/core/database.py`)

Appended to `MIGRATIONS` and run in one `BEGIN IMMEDIATE` transaction like v1. Before running it on an existing v1 database, `migrate()` copies the file to `siem_logs.db.v1.bak` with the SQLite backup API (on the bootstrap worker thread).

```sql
-- FR-06: normalized fields as real columns
ALTER TABLE logs ADD COLUMN ingest_source TEXT NOT NULL DEFAULT 'local_os'
  CHECK (ingest_source IN ('local_os','offline_import','remote_agent'));
ALTER TABLE logs ADD COLUMN dst_ip       TEXT;
ALTER TABLE logs ADD COLUMN pid          INTEGER;
ALTER TABLE logs ADD COLUMN command_line TEXT;

-- FR-12 / scoring
ALTER TABLE alerts ADD COLUMN severity_score INTEGER;

CREATE TABLE alert_mitre (
  alert_id     INTEGER NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
  tactic       TEXT    NOT NULL,              -- 'credential-access', 'persistence', …
  technique_id TEXT    NOT NULL,              -- 'T1110.001'
  is_primary   INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (alert_id, tactic, technique_id)
);
CREATE INDEX ix_alert_mitre_tech   ON alert_mitre(technique_id);
CREATE INDEX ix_alert_mitre_tactic ON alert_mitre(tactic);

-- T1078 rule: first-seen sources for privileged logons
CREATE TABLE logon_baseline (
  host TEXT NOT NULL, username TEXT NOT NULL, source_ip TEXT NOT NULL, logon_type TEXT NOT NULL,
  first_seen REAL NOT NULL, last_seen REAL NOT NULL, count INTEGER NOT NULL DEFAULT 1,
  PRIMARY KEY (host, username, source_ip, logon_type)
);

CREATE TABLE app_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
```

**Foreign keys:** already enforced. `Database._open()` runs `PRAGMA foreign_keys = ON` on every per-thread connection (`src/core/database.py:262`), so `ON DELETE CASCADE` on `alert_mitre` (and later `incident_alerts`) fires. The backup connection used for `.v1.bak` only reads, so it doesn't need it. A test locks this in (§2.11).

**Backfill in the same transaction:** `alert_mitre` from `rule_id` (`BRUTE_FORCE_01` → T1110.001 credential-access primary; `ENCODED_PS_01` → T1059.001 execution primary + T1027 defense-evasion; `TEMP_EXEC_01` → T1105 command-and-control primary + T1204.002 execution; `YARA_*` / `HASH_MATCH_01` → T1204.002 execution primary; `MANUAL` → none). `severity_score` from severity (CRITICAL 95, HIGH 80, MEDIUM 55, LOW 30). `ALTER TABLE … ADD COLUMN` with a constant default does not rewrite the table, so this is fast on a large DB.

**Repository changes:** `_LOG_COLUMNS` gains the 4 columns; `insert_alert` writes `severity_score` and MITRE rows in the same transaction; new `set_alert_mitre`, `get_alert_mitre`, `alerts_by_technique(since)`, `baseline_seen / baseline_touch`, `get_setting / set_setting`.

### 2.2 Models (`src/core/models.py`)

* `LogEvent`: `ingest_source: str = "local_os"`, `dst_ip`, `pid: int | None`, `command_line`; `to_normalized_dict()` / `to_normalized_json()` producing exactly the prompt's schema:
  `timestamp` (ISO-8601 UTC), `ingest_source`, `source` (`windows_event` / `linux_syslog` / `file_monitor`), `event_id`, `severity`, `src_ip`, `dst_ip`, `pid`, `user`, `file_path`, `command_line`, `raw`. `"Local"` source IPs become `null`.
* `MitreTag(tactic, technique_id, primary)`; `SecurityAlert` gains `severity_score: int | None` and `mitre: list[MitreTag]`.
* New alert categories: `Credential Access`, `Persistence`, `Execution`, `Initial Access`, `Command and Control`; the Dashboard's existing 4 bars are unchanged and new categories count under a 5th bar **"Other ATT&CK Detections"**.

### 2.3 Parsers (`src/engines/parsers.py`), FR-06

| Event | `pid` | `command_line` | `file_path` (new for process events) | `dst_ip` |
|---|---|---|---|---|
| 4688 | `NewProcessId` (hex → int) | `CommandLine` | `NewProcessName` | — |
| Sysmon 1 | `ProcessId` | `CommandLine` | `Image` | — |
| Sysmon 3 | `ProcessId` | — | `Image` | `DestinationIp` |
| 4625 / 4624 / 4648 | `ProcessId` (hex) | — | `ProcessName` | — |
| 4104 | — (`ScriptBlockText` stays in raw) | — | `Path` if present | — |
| 7045 | — | `ImagePath` | path part of `ImagePath` | — |
| Linux syslog | `prog[pid]` | `COMMAND=` (sudo), cron `CMD (…)` | — | UFW `DST=` |
| File watcher | — | — | unchanged | — |

* All extraction through small helpers (`_int_or_none`, `_hex_or_int`, `_path_from_cmd`) that return `None` on bad input; a malformed field never raises.
* **Side effect to confirm:** process events gain a `file_path`, so Log Explorer's **Scan Referenced File** becomes available for them. That is the FR-17 groundwork and looks like intended behaviour.
* New handlers: 4672 (special privileges, used by T1078), 4698 (scheduled task created; task XML kept in raw).

### 2.4 MITRE catalogue (bundled: `src/core/data/mitre_techniques.yaml` + `src/core/mitre.py`)

Phase 1 entries only: T1110, T1110.001, T1110.003, T1059, T1059.001, T1059.003, T1027, T1053, T1053.003, T1053.005, T1547, T1547.001, T1078, T1078.003, T1105, T1204.002, with tactic(s), name, one-line description and mitigation hint. The ATT&CK version is recorded in the file header and checked at implementation time. Loader validates the file and offers `technique(id)`, `name(id)`, `tactics(id)`.

### 2.5 Sigma rule engine (`src/engines/sigma_rules.py`), internal in Phase 1

Phase 1 needs a Sigma evaluator for the built-in rules; Phase 2 adds analyst import, the Settings UI and correlation rules.

* **Supported:** `title`, `id`, `status`, `description`, `level`, `tags` (`attack.tXXXX`, `attack.<tactic>`), `logsource` (`product`/`service`/`category`), `detection` with selections (maps and lists of maps), modifiers `contains`, `startswith`, `endswith`, `all`, `re`, exact match, `null`; conditions `and`, `or`, `not`, parentheses, `1 of selection*`, `all of selection*`, `all of them`.
* **`cerberus:` extension:** `category`, `requires` (telemetry flags, §2.8), `dedup: {key, cooldown_seconds}`, `summary` template, `guidance: {what, steps}`.
* **The `cerberus:` block is optional.** Community and custom rules without it load with these defaults:

  | Setting | Default when omitted |
  |---|---|
  | `category` | From the first `attack.<tactic>` tag (`attack.persistence` → `Persistence`); no tactic tag → `Custom Detection` |
  | `requires` | From `logsource`: `service: security` → `security_log`; `service: sysmon` → `sysmon`; `category: process_creation` → `cmdline_auditing` or `sysmon`; `ps_script` → none |
  | `dedup` | key = rule `id` + host (+ user when present); `cooldown_seconds: 300` |
  | `summary` | `"<title> on {host}"` (+ `" by {user}"` when present) |
  | `guidance` | `what` = rule `description`; `steps` = the rule's `falsepositives` shown as "Check whether this is expected: …" |
  | MITRE tags | From `tags`; a rule with no `attack.t…` tag loads, untagged, and is listed as such |

  Each default is applied at load time and shown in the rule inspector, so the analyst can see what was inferred.
* **Field resolution:** raw event field → Sigma alias map (`Image`↔`NewProcessName`, `ParentImage`↔`ParentProcessName`, `User`↔`SubjectUserName`, `TargetFilename`↔file path, …) → normalized key.
* **Logsource → collector channel map**, e.g. `category: process_creation` → Security 4688 + Sysmon 1; `category: ps_script` → PowerShell/Operational 4104; `product: linux, service: cron` → syslog program `crontab`/`CRON`.
* Invalid rules are rejected with a message naming the file and problem; they never replace the active set and never stop ingestion. Built-in rules are tested so they always load.

### 2.6 Detection engine (`src/engines/detection_engine.py`), FR-08

* `DetectionRule` gains `mitre: list[MitreTag]` and `base_score`; the 3 existing rules get their tags (as in the backfill).
* **Dispatch index** by `(os_source, channel, event_id)` so each event is checked only by rules that can match it.
* `SigmaRule(DetectionRule)` wraps one compiled Sigma rule and reuses the existing alert, dedup and cooldown machinery.
* A rule that raises 100 times in 10 minutes is disabled and logged; ingestion continues (existing per-rule `try/except` stays).

### 2.7 Phase 1 detections (the prompt's 6 families)

| Family | Rule | Type | Data | Needs |
|---|---|---|---|---|
| **T1110** Brute Force | Brute force *(existing)* | Python | 4625 / sshd | `security_log` (Windows) |
| | Password spraying: ≥ 5 distinct usernames failing from one IP in 10 min | Python | 4625 / sshd | `security_log` (Windows) |
| **T1059** Command & Scripting | Encoded PowerShell *(existing, + T1027 tag)* | Python | 4104, 4688 | — (4104 auto-logged) |
| | PowerShell download cradle (`IEX` + `DownloadString` / `Net.WebClient` / `Invoke-WebRequest`) | Sigma | 4104 | — |
| | Office app spawning a shell or script host | Sigma | 4688 / Sysmon 1 | `cmdline_auditing` or `sysmon` |
| **T1053** Scheduled Task/Job | Scheduled task created (4698), HIGH when the action is a script host or user-writable path | Sigma | Security 4698 | `security_log` + "Other Object Access" auditing |
| | `schtasks /create` on the command line | Sigma | 4688 / Sysmon 1 | `cmdline_auditing` or `sysmon` |
| | Linux crontab replaced/edited (`crontab[pid]: (user) REPLACE (user)`) | Sigma | syslog | Linux |
| **T1547** Autostart | Run/RunOnce key written via `reg add` / `Set-ItemProperty` | Sigma | 4688, 4104 | — for the PowerShell variant |
| | File created in a Startup folder (`…\Start Menu\Programs\Startup\`) | Sigma (`file_event`) | file watcher, **new watch paths** | — |
| **T1078** Valid Accounts | Logon success from an IP right after its brute-force or spraying alert (10 min) | Python (sequence) | 4625 → 4624 / sshd | `security_log` (Windows) |
| | Privileged account (4672) logging on remotely (type 3/10) from a source not in the baseline; 24 h learning period per host | Python (baseline) | 4624 + 4672 | `security_log` |
| **T1105** Ingress Tool Transfer | Executable dropped in Temp/Downloads *(existing, + tags)* | Python | file watcher | — |
| | Download via `Invoke-WebRequest`/`iwr`/`curl.exe`/`wget`/`certutil -urlcache`/`bitsadmin /transfer` to a file | Sigma | 4104, 4688 | — for 4104 |

**Not in Phase 1 (explicitly):** Linux `base64 -d | sh` (shell commands are not in syslog; needs auditd), and Sysmon-only registry detection (Sysmon 13), which comes with the Sysmon parser work in a later phase.

The Startup-folder rule uses a separate `persistence.watch_paths` list in `thresholds.yaml`, so Startup files don't also trigger the temp-folder executable rule.

### 2.8 Telemetry flags (Phase 1: computed and counted; page in Phase 4)

`security_log` (Security collector Active), `sysmon` (channel present), `cmdline_auditing` (registry value `ProcessCreationIncludeCmdLine_Enabled = 1`, readable without admin), `scriptblock_logging` (policy key; otherwise *Partial*). Settings → Rules card shows "Detections: N active · M blind (needs Security log / command-line auditing / Sysmon)".

### 2.9 Scoring (`src/engines/scoring.py`)

`severity_score` = base (rule level: critical 95, high 80, medium 55, low 30, informational 10) + modifiers (privileged target +10, public source IP +10, host already has alerts in 2+ other tactics within 1 h +15, critical keyword +10), capped at 100. Severity band: ≥ 90 CRITICAL, ≥ 70 HIGH, ≥ 45 MEDIUM, else LOW, and never lower than the rule's own severity (brute-force escalation keeps working). The breakdown goes into `evidence_json`. Weights live in `thresholds.yaml → scoring:`.

**Score and severity never drift apart.** Invariant: `band(severity_score) == severity` for every alert.
* All severity changes go through one function, `scoring.apply_escalation(alert, new_severity, reason)`. It raises the score to at least the new band's floor (CRITICAL ≥ 90, HIGH ≥ 70, MEDIUM ≥ 45), appends a breakdown line (e.g. `"escalation: 7 failed logins reached the critical threshold → 90"`), and returns the new score, severity and breakdown together.
* `Database` writes `severity`, `severity_score` and `evidence_json` in **one UPDATE in one transaction**; there is no method that updates severity alone.
* Existing callers move to it: brute-force escalation (`DetectionCoordinator` → `escalate_alert`), and in Phase 2 the MALICIOUS-verdict escalation and rescoring when a grouped case changes.
* Escalation only goes up; the score never decreases. Manual severity changes by an analyst (if added later) use the same function with `reason = "analyst"`.

### 2.10 Alert creation and UI (minimal in Phase 1)

* `AlertIncidentController`: every alert gets MITRE tags and a score before it is persisted and before `alert_triggered` is emitted (rules, YARA/hash scans, escalations; manual incidents get none in Phase 1).
* Investigation: **MITRE ATT&CK** panel (technique ID + name, tactic chips, description from the catalogue) and the score breakdown.
* Alerts table: primary technique ID shown in the category cell's tooltip (filters come in Phase 4).
* Requirement codes stop being generated in alert summaries and are stripped at display for existing rows.
* `packaging/cerberus.spec`: bundle `src/core/data/` and the built-in Sigma rules.

### 2.11 Phase 1 checklist

**Database**
- [x] Migration v2 on an empty DB and on a copy of `dist\Cerberus\siem_logs.db`; `integrity_check` ok; backup file created; all pre-existing alerts have the backfilled tags and scores.
- [x] Re-running startup on a v2 DB does nothing (idempotent via `user_version`).
- [x] Foreign keys: a test opens connections on two threads, checks `PRAGMA foreign_keys` = 1 on each, deletes an alert and confirms its `alert_mitre` rows are gone.

**Backend**
- [x] `to_normalized_dict()` matches the schema for Windows, Linux and file events; missing fields are `null`; malformed field values don't raise.
- [x] Sigma evaluator: every modifier and condition form has a unit test; invalid rules (bad YAML, unknown modifier, bad regex, unknown technique) are rejected with a clear message.
- [x] Every Phase 1 rule has a positive and a benign fixture in `tests/fixtures/attacks/<rule_id>/`; `test_mitre_rules.py` asserts alert/no alert, tags and severity band.
- [x] Scoring unit tests for each modifier and the band mapping.
- [x] Score/severity sync: after a brute-force burst escalates HIGH → CRITICAL, `band(severity_score) == severity` and the breakdown has the escalation line; a test asserts the invariant across all alerts after the full detection suite runs.
- [x] A Sigma rule **without** a `cerberus:` block loads, gets the inferred category, telemetry needs, dedup and summary from the table in §2.5, and fires on its fixture.

**UI**
- [x] Investigation shows MITRE panel and score breakdown for new and backfilled alerts.
- [x] No requirement codes visible on any screen.
- [x] Settings shows the active/blind detection count, and it matches this machine (no Sysmon, command-line auditing off).

**Regression & performance**
- [-] Full suite green; 60k-event burst test within ± 10 % of today.
- [x] **Benign replay:** the ~22k live events in `dist\Cerberus\siem_logs.db` run through the new rules produce only a handful of alerts, each reviewed and either justified or fixed with an exclusion.
- [x] App and exe start cleanly; no SQL or file I/O on the GUI thread (`CERBERUS_DEBUG=1` run).

**Manual verification**
- [x] Non-admin: a harmless download-cradle string in PowerShell (`IEX` on a local string, no network) → T1059.001 alert; `Invoke-WebRequest` to a local file URL → T1105; a `.lnk` copied into the user Startup folder → T1547.001 (then deleted).
- [x] Admin: spraying 5 fake usernames via `net use` to localhost → T1110.003; `schtasks /create` of a harmless task → T1053.005 if auditing allows, otherwise the rule shows as blind; the task is deleted afterwards.

**Results (2026-12-29, committed as `dd6d7e3`):**

*Tests.* 191 tests in 47 classes, all passing (`python -m tests.run_parallel`, 51 s wall); baseline was 146. New: `test_phase1_core.py` (migration, foreign keys, normalized schema, catalogue, scoring), `test_sigma_rules.py` (modifiers, conditions, invalid rules, built-in rules, rules without a `cerberus:` block), `test_mitre_rules.py` (16 rules × positive/benign fixtures, escalation sync, severity/score invariant, attack chain). Fixtures in `tests/fixtures/attacks/<rule_id>/` are generated by `python -m tests.attack_fixtures`.

*Files.* 23 modified (+1,240 / −100), 10 new paths (~3,750 lines): `src/core/mitre.py`, `src/core/data/` (ATT&CK catalogue + 10 built-in Sigma rules), `src/engines/scoring.py`, `src/engines/sigma_rules.py`, `src/engines/telemetry.py`, tests and fixtures. `packaging/cerberus.spec` bundles `src/core/data`.

*Detections now active.* Brute force, password spraying, valid account after an attack, privileged logon from a new source, encoded PowerShell, temp-folder executables, YARA/hash hits, and 10 Sigma rules (download cradle, Office spawning a shell, scheduled task 4698 / `schtasks /create`, crontab change, Run key via `reg` / PowerShell, Startup-folder file, download via command line, PowerShell file download).

*Migration on a copy of the real DB* (300 MB, 156,780 logs, 83 alerts): 10.8 s, `.v1.bak` backup created, `integrity_check` ok, all 83 alerts tagged (140 `alert_mitre` rows) and scored, no alert whose band disagrees with its severity. Second start: no-op (0.01 s).

*Benign replay* (150,695 live events, ~9 days, re-parsed with the new parsers; far more than the ~22k estimated): 0 parse errors, 0 rules auto-disabled, engine 78k–180k events/s. First pass gave 41 alerts, 33 of them PowerShell's own `__PSScriptPolicyTest_*` probe files in Temp → excluded via `temp_drops.exclude_names`. After that: 8 alerts, all justified (4 real `-EncodedCommand` automation, 3 own brute-force test bursts, 1 temp executable). **The new rules produced no false positives.**

*Telemetry on this machine (non-admin):* Security log unreadable, no Sysmon, command-line auditing off, Script Block Logging on, file monitor on → Settings shows "Detections: 6 active · 10 blind (needs Linux syslog / Security log / command-line auditing or Sysmon)".

*UI* (offscreen screenshots, `CERBERUS_DEBUG=1`): Investigation shows the MITRE ATT&CK panel (technique, tactic chips, description, mitigation, score chip) and the score breakdown, including the attack-chain line, for new alerts and for a backfilled alert; dashboard has the 5th "Other ATT&CK Detections" bar; category tooltips list techniques; no requirement codes on any screen (old rows are stripped at display time). No GUI-thread DB access was raised during the run.

*Performance.* The 60k-event burst test couldn't be certified to ±10 %: interleaved runs on this machine varied 20.6–26.4 s (baseline) vs 24.5–29.6 s (new); per-part minimum-of-3 benchmarks show insert 18.1/24.8 s vs 21.1/25.7 s and parsing within noise. No clear regression, but this needs a quieter machine to confirm.

*Deviations from the plan.*
- **Privileged-target uplift:** a HIGH alert against Administrator / root now scores ≥ 90 → CRITICAL straight away. 4 existing tests used `Administrator` and were moved to a normal user; the demo seed now has 4 active CRITICAL alerts. Confirm this is wanted, or lower `scoring.weights.privileged_target`.
- "Unknown technique" check: malformed tags (`attack.t12`) are rejected; well-formed IDs not in the bundled catalogue load and show the ID without a name, so public rules aren't refused over catalogue gaps.
- Added `temp_drops.exclude_names` (default `__PSScriptPolicyTest_*`) after the replay.
- `alerts.rule_ref` is kept in the DB for compatibility but no longer shown anywhere.
- Logon events fill `file_path` with the logon process (e.g. `lsass.exe`), as the schema maps the process image; this enables "Scan Referenced File" on such rows.

*Exe.* Built into a scratch folder (`dist\Cerberus` untouched); started with `CERBERUS_DEBUG=1` on a fresh DB: migrations v1→v2, seed, 6 collectors, clean shutdown, 0 parse errors; catalogue and 10 Sigma rules present in the bundle.

*Manual verification (2026-12-29).* The user ran the non-admin and Administrator scenarios and the Security-log collector check; all worked as expected, which also covers the Security-log rules on live data. The privileged-target uplift is kept as designed.

*Not verified yet.* Burst timing (see Performance above).

---

## 3. Phase 2 — FR-31 Sigma Rule Management, FR-17 Scan on Suspicious Execution

**FR-31**
- [x] Settings → **Detection Rules** card: import `.yml` (file or folder) into `config/sigma_rules/custom/`, loaded/invalid/unsupported counts, per-rule enable/disable, hot reload with no ingestion gap; every action written to the audit log.
- [x] `RuleInspectorDialog`: search, state (Active / Blind / Disabled / Invalid / Unsupported), error with file and line, MITRE tags.
- [x] `detection_rules` table (migration v3) storing state, so the inspector never reparses files on the GUI thread.
- [x] Sigma correlation rules: `event_count` and `value_count` with `timespan` and `group-by` (lets spraying-style rules be written in Sigma). Other correlation types → *Unsupported* with the reason.
- [x] Converted public Sigma sample set: each loads or is rejected with a precise reason; nothing loads half-translated.

**FR-17**
- [x] Triggers: (a) any rule alert whose event has an existing `file_path`; (b) process creation of an image in a user-writable path (Temp, Downloads, AppData, Public, removable drives), configurable.
- [x] Dedup: same path within 60 s, and cache by path + size + mtime / SHA-256 so unchanged binaries aren't rescanned; cap 30 scans/minute, excess counted and reported.
- [x] Scans run on the existing isolated `ScannerWorker` (raw bytes, never executed); result linked through `alerts.scan_id`; MALICIOUS → originating alert escalated through `scoring.apply_escalation` (§2.9), so score and severity stay in sync; `alert_updated` refreshes Alerts and File Scanner.
- [x] Tests: duplicate triggers, missing file, locked file, rate limit, escalation.

**Results (2026-12-29, uncommitted):**

*Tests.* Full suite **242 tests, all passed** (36 s). New: `tests/test_rule_management.py` (correlations, new modifiers, error lines, derived-id collisions, deferred load, sample set, registry, migration v3) and `tests/test_auto_scan.py` (policy with a fake clock, scanner integration, coordinator triggers), including duplicate triggers, missing file, locked file (`msvcrt.locking`), rate limit and recovery, and MALICIOUS escalation (band = severity, breakdown line, `scan_id` set, no extra alert).

*Files.* New: `src/engines/rule_registry.py` (inventory, switches, import, delete, reload, audit), `src/engines/auto_scan.py` (trigger policy: dedup, version cache, rate limit), `src/ui/dialogs/rule_inspector_dialog.py`, `tests/fixtures/sigma_samples/` (20 rules). Changed: `sigma_rules.py` (correlations, `exists` / `cidr` / `base64` / `base64offset` / `wide` / numeric modifiers, error lines, file-as-a-unit loading), `detection_engine.py` (`CorrelationRule`, user switches, scan triggers, deferred Sigma load), `database.py` (migration v3 `detection_rules`), `malware_scanner.py`, `alert_controller.py` (`apply_auto_scan`), `settings_view.py` (Detection Rules card), `thresholds.yaml` (`auto_scan:` section).

*Sample set* (`tests/fixtures/sigma_samples/`, written in SigmaHQ style): 8 files load (9 rules incl. a `value_count` correlation), 9 are rejected as *Unsupported* (temporal correlation, `| count()` aggregation, registry / remote-thread logsources, `expand`, `fieldref`, `action: global`, a condition list, `wide` without base64) and 3 as *Invalid* (unresolved correlation reference, modifier typo, broken YAML at line 4). A rejected file never loads any of its rules.

*Real SigmaHQ rule set* (shallow clone of `rules`, `rules-emerging-threats`, `rules-threat-hunting` into a scratch folder, not committed): 3,779 files → **2,489 loaded, 1,290 unsupported, 0 invalid**, 32 s. Unsupported: 834 logsource categories not collected (registry, image_load, …), 448 services not collected, 8 `expand` / `fieldref`. The first run found 5 files wrongly rejected as duplicate `rule_id`s: public rules reuse UUID prefixes and derived ids used only the first 8 hex digits. Fixed: colliding derived ids get a 4-character hash of the full id (`SIGMA_7E9CF7B6_1F2A`); ids that don't collide keep the short form, so Phase 1 ids are unchanged.

*Auto-scan behaviour.* Triggers: alerts whose event names a local file (not logon events, whose `file_path` is the logon process; not remote ingest), and process starts (4688 / Sysmon 1) from user-writable paths. The same path within 60 s joins the queued scan; an unchanged file (path + size + mtime) reuses its verdict; error results (locked file) are never cached; at most 30 new scans/minute, with the excess counted, logged once a minute and noted on the alert. Counters are shown on the Detection Rules card.

*UI* (offscreen, `CERBERUS_DEBUG=1`, scratch copy of a v2 DB): migration v2 → v3 ran with a `.v2.bak` backup; Detection Rules card shows the Active / Blind / Disabled / Invalid-Unsupported tiles, the coverage and auto-scan lines and the import buttons; the Rule Inspector shows state badges, file + line for invalid files, the correlation definition and ATT&CK names. No GUI-thread DB access was raised.

*Deviations from the plan.*
- MALICIOUS from an auto-scan **escalates the alert that asked for it** (with a System note) instead of creating a second alert. A scan with no originating alert (process-start trigger) creates the usual scan alert.
- The version cache keys on path + size + mtime; SHA-256 is stored with the cached verdict but not used as a key (hashing means reading the file, which is the cost being avoided).
- Sigma rules now load on the pipeline thread before the first batch, not on the GUI thread at start-up (all of SigmaHQ takes ~30 s to parse).
- Phase 1 fix: `ENCODED_PS_01` had no telemetry requirement, so it could show Active with no source; it now needs Script Block logging, command-line auditing, Sysmon or Linux syslog.
- Bug fix during the work: `windash` / `base64offset` variants were ANDed under `|all`; each original value is now a group of alternatives.
- File Scanner's Cancel now cancels only its own batches, so it can't cancel queued auto-scans.
- Rule switches are stored in `app_settings`, so a rule disabled by the analyst stays disabled even if its file is broken and fixed later.
- The public sample set was written in-house in SigmaHQ style rather than copied (licence-neutral); the real SigmaHQ check above covers public rules.

*Screen updates (from `Screens Update.md`).* Settings is split into tabs: **Detection & Rules** (thresholds, YARA & hashes, Detection Rules), **Collection** (live collector states with Reconnect / Pause / Resume, and telemetry sources with how to enable each and how many blind rules need them) and **Storage & Audit**. The Remote Listener and AI Triage settings are added to these tabs in Phases 3 and 4 rather than shown empty now. Alerts shows the primary ATT&CK technique as a chip under the threat category. File Scanner results from auto-scans say why they exist ("Auto-triggered by alert #1095", or a program started from a user-writable folder); auto-scan batches use `AUTO-ALERT-` / `AUTO-EXEC-` batch ids. Requirement codes were already gone from the card headers. The remaining items in that file are added to Phases 3 and 4 below.

*Not verified yet.* Import through the real file dialogs and Enable/Disable clicks in the running app (covered by registry tests, not clicked by hand); an auto-scan triggered by a live process start (needs Sysmon or command-line auditing as Administrator); removable-drive detection; the packaged exe has not been rebuilt for Phase 2.

---

## 4. Phase 3 — FR-04 Offline Import, FR-03 Remote Listener

**FR-04**
- [x] `src/engines/offline_importer.py`: `.evtx` (pywin32 `EvtQuery(path, EvtQueryFilePath)` → `WindowsLogParser`), `.log` (→ `LinuxLogParser`), `.csv` (`csv.DictReader` + mapping step), `.json` (array or JSONL, normalized or Windows-style fields).
- [x] Background `QThread` worker: progress (`processed`, `failed`, `percent`), cancel, streaming reads, per-file size limit.
- [x] Rows stored with `ingest_source='offline_import'`; detections (checkbox, default on) run in a **separate engine instance**; resulting alerts marked *Historical*, original timestamps kept, no live toasts or Critical pulse.
- [x] Log Explorer: **Import Offline Logs** button, progress bar, summary dialog (imported, skipped/malformed, alerts); **Ingest Source** filter Live / Imported / Remote / All in the filter card. Re-importing the same file (SHA-256) asks first. `import_jobs` table (migration v4).

**FR-03**
- [x] `src/engines/remote_listener.py`: stdlib `http.server` + `ssl` on a daemon thread; `POST /api/v1/logs` (one event or an array); Bearer token; max payload size; HTTP 400 on malformed JSON or schema violations; valid events → `ingest_source='remote_agent'` → pipeline queue.
- [x] Default **off**, bound to `127.0.0.1:8443`; binding to another interface needs an explicit confirmation.
- [x] Certificates: user-supplied cert/key paths; optional self-signed helper if the `cryptography` package is installed (optional dependency, otherwise instructions).
- [x] `tools/cerberus_agent.py`: minimal reference agent that reads a local log source and POSTs normalized batches (needed to verify end to end).
  * **Standalone and outside the exe:** no imports from `src/`, standard library only (pywin32 optional for reading Windows logs), its own short README. `packaging/cerberus.spec` must not bundle `tools/`; the build checklist confirms `dist\Cerberus\_internal` contains no agent files.
  * Deployable to a remote machine as one file plus Python, or built separately later.
- [x] Settings → **Collection** tab, renamed **Collection & Remote Agent**: a **Remote Listener** card next to Log Collectors / Telemetry Sources with start/stop, bind address, port, token (masked, regenerate), cert/key paths, status indicator, received/rejected counters.
- [x] Remote events must map to `os_source` Windows or Linux (schema constraint); others rejected with 400.

**Results:** implemented and tested; awaiting approval. The full suite passes (**289 tests**, up from 244), including 24 import tests and 20 listener and agent tests.

*Offline import.* Log Explorer has an **Import Offline Logs** button.
- **Flow:** choose a file → the setup dialog shows the format, size, SHA-256 and a "run detections" checkbox (on by default) → a progress strip with Cancel → a summary dialog. The summary lists records read, imported, skipped or malformed (with samples), historical alerts and the event time span. From it, **Show Imported Logs** or **View Alerts**.
- **CSV:** a column-mapping grid, pre-filled from the header names (Event Viewer exports map automatically, including their unnamed message column), with a date-format choice, a Windows/Linux choice and a preview. Placeholder cells such as "None" are treated as empty.
- **Formats:** `.evtx` (pywin32 file query, publisher messages for unmapped IDs), syslog text (also `.gz`), CSV, and JSON as an array, JSONL or `{"events": [...]}`. JSON events can be normalized or Windows-style.
- **Two passes:** rows are stored first, tagged `ingest_source='offline_import'` and `import_job=<id>`. Detections then run in a **separate engine instance**, over the job's rows in event-time order, so newest-first exports still correlate.
- **Cancel** removes the job's rows. A read error after some rows keeps them, with a note.
- **Size limit:** files over `offline_import.max_file_mb` (1024 MB, new in `thresholds.yaml`) are refused before reading.
- **Re-import:** a file with the same SHA-256 (under any name) shows a warning naming the earlier import, and the button reads **Import Again**.
- **Database:** migration **v4** adds `import_jobs` and `logs.import_job`, plus two indexes. Every import is audited (`LOG_IMPORT`).

*Historical alerts.*
- Alerts from an import have `origin='import'` and take their time from the evidence, not from the import.
- They carry a note naming the file. They are never merged with live alerts (no dedup against them).
- Attack-chain scoring keeps live and historical alerts on separate timelines.
- They trigger no file scans, no Critical pulse and no live-feed highlight. The dashboard just refreshes.
- The Alerts table shows their status as a blue **Historical** pill.

*Ingest filter.* Log Explorer's filter card has **Ingest: All / Live (this machine) / Imported / Remote Agents**. It applies to queries and to live tail.

*Remote listener.* `src/engines/remote_listener.py` runs stdlib `http.server` + `ssl` on a daemon thread.
- **Endpoints:** `POST /api/v1/logs` takes one event, an array, or `{"events": [...]}`. `GET /api/v1/health` is also available.
- **Auth:** bearer token, stored only as a SHA-256 hash and compared in constant time. Settings shows it once on creation, then only its last 4 characters.
- **All-or-nothing:** a request is accepted or refused as a whole.
  - 202 `{accepted, ignored}`;
  - 400 `{error, index}` for malformed JSON, a schema violation or an `os_source` other than Windows or Linux;
  - 401 for a missing or wrong token;
  - 404 / 405 for an unknown path or method;
  - 411 for a missing Content-Length;
  - 413 over 1 MiB or 1000 events;
  - 503 + Retry-After when the pipeline is stopped or its queue is full.
- **Pipeline:** events are validated in the request thread and queued as pre-parsed records (`ingest_source='remote_agent'`) through a new all-or-nothing `offer_many` on the pipeline.
- **TLS:** always on (TLS 1.2 minimum, no plain-HTTP mode). The handshake runs in the request thread, so a slow client cannot block others. Sockets time out after 10 s. The `Server` header carries no version.
- **Defaults:** off, bound to `127.0.0.1:8443`. Starting it on any other address asks for confirmation, and Settings shows a warning while it runs that way.
- **Startup:** if the listener was left enabled, it starts with the app. A start failure (port in use, missing certificate) is shown, not raised.
- **Scans:** remote and imported events never trigger a local file scan, since their paths name files on another machine.
- **Settings** → tab **Collection & Remote Agent** → **Remote Listener** card:
  - status badge, bind address, port, and certificate/key paths with Browse;
  - **Create Self-Signed Certificate**, which uses `cryptography` if installed, else the `openssl` command; without either, the openssl command line is shown;
  - masked token with Generate/Regenerate (regenerating needs confirmation, and the old token stops working at once);
  - endpoint, Received, Rejected, Unauthorized and Last Agent counters, refreshed every 2 s while visible;
  - Save Settings and Start/Stop.
  - Every change is audited (`REMOTE_LISTENER`); the token never appears in the audit log.
- Certificates are written to `certs/` (gitignored, as are `*.key` and `*.pem`).

*Agent.* `tools/cerberus_agent.py` is a single standard-library file (pywin32 only for `--windows`) with no imports from `src/`, plus `tools/README_agent.md`.
- **Sources:** it follows text logs (handling rotation) and Windows channels by EventRecordID.
- **Delivery:**
  - batches under the request limits;
  - on a 400, drops the named event and resends the rest;
  - stops on 401;
  - backs off on 503 or when unreachable;
  - buffers up to 20,000 events in memory;
  - `--state` saves offsets only after delivery.
- **Options:** `--self-test`, `--once`, `--token-file` or the `CERBERUS_AGENT_TOKEN` variable, and `--cafile`.

*Packaging.* `packaging/cerberus.spec` now bundles `config/thresholds.yaml`, `config/rules` and `config/hashes` one by one instead of all of `config/`. Before, a build would also have shipped analyst-imported Sigma rules from `config/sigma_rules/custom`. `tools/` is not bundled. A test checks both, and the README's build section has the check commands for `dist\Cerberus`.

*Checked.*
- **Unit tests:** all formats, including a real `.evtx` exported from this machine's Application log at test time (skipped where wevtutil is unavailable); cancel; re-import by SHA-256; CSV auto and manual mapping; historical alert times, notes, no dedup with live alerts, and chain separation; migration v4 and the new config key; schema rejections; the ingest filter; the local-only scan guard.
- **Listener over real TLS:** 202/400/401/404/405/413/503, plain HTTP and TLS 1.1 refused, the banner, and token regeneration cutting off the old token. Events reach the database as `remote_agent` through the pipeline.
- **Agent end to end:** run as a subprocess (`--self-test`, `--once` with `--state` sending only new lines, and a wrong token exiting with an error).
- **In the app, offscreen:** imported a 120,000-line syslog and a CSV, and started the listener with a generated certificate and token.

*Not verified yet.*
- The real file picker, clicked by hand.
- An agent on a second machine over the LAN, including the firewall prompt.
- The `--windows` mode of the agent on a live channel. Its XML-to-event conversion is the same as for the exported `.evtx`, but it hasn't run against a subscription.
- A listener bound to a non-loopback address.
- Large `.evtx` files (only a few hundred records tested).
- The packaged exe hasn't been tested by hand. A test build was made only to check what it bundles.
- **Speed:** imports run at roughly 2,000–5,000 rows per second; a 120k-line file takes about a minute. Most of the time is the existing trigram full-text index on `logs`, which also slows live ingestion. Not changed in this phase.

---

## 5. Phase 4 — FR-21 Filters & Columns, FR-27 Grouping, FR-18 AI Triage, Coverage Page

**FR-21**
- [x] `Database.search_alerts` parameterized filters for tactic and technique (through `alert_mitre`).
- [x] Alerts: Tactic and Technique dropdowns next to the existing filters, a clear-filters button, MITRE fields in CSV/PDF exports.
- [x] Log Explorer: **Columns** button with checkboxes (Timestamp, Ingest Source, Source, Event ID, Severity, Src IP, Dst IP, PID, User, File Path, Message), `setColumnHidden`, saved in `app_settings`, restored on start.
- [x] Optional: Log Explorer details get a **Normalized JSON** tab showing `to_normalized_dict()` next to Parsed Fields / Raw Log Payload.

**FR-27**
- [x] Migration: `incident_alerts(incident_id REFERENCES alerts(id), alert_id UNIQUE REFERENCES alerts(id), linked_at, linked_by)`; no backfill needed (no existing multi-alert links).
- [x] Alerts: `ExtendedSelection`; **Group Selected into Incident** → new case (default: highest score) or attach to an existing open case.
- [x] Investigation: compact **Linked Alerts** table above the evidence viewer, shown when a case has 2+ alerts (MITRE, time, severity, scan verdict), add/unlink, combined timeline; status changes apply to the whole case; linked alerts included in the case PDF; all actions audited.

**FR-18**
- [x] `src/engines/slm_triage.py`: worker thread; **AI Triage Summary** button with loading state; sends the case's normalized events, MITRE tags and scan verdicts to a configurable Ollama endpoint (default `http://127.0.0.1:11434/api/generate`, model name configurable, timeout).
- [x] Output sections: Summary, Likely Impact, Recommended Remediation, Source label (`Local SLM` / `Rule-Based Fallback`).
- [x] Fallback: per-rule `guidance` + catalogue mitigation text when the endpoint is unreachable, times out or returns bad output. Works with no network at all.
- [x] Non-localhost endpoints need an explicit opt-in warning that alert data will leave the machine.
- [x] UI: collapsible **AI Triage Summary** card in Investigation (Generate Summary button, loading state, `Local SLM` / `Rule-Based Fallback` badge); new Settings tab **AI Triage** (endpoint, model, timeout, opt-in toggle, **Test Connection** button).

**Coverage (decision 9)**
- [x] New sidebar page **Threat Coverage**, placed between Investigation and Settings: telemetry flags with how to enable each; ATT&CK grid (tactics × techniques) with alert counts and blind tiles dimmed; click → filtered Alerts.

**Results:** implemented and tested; awaiting approval.

*Filters and columns.*
- **Alert filters:** tactic and technique filters are parameterized `EXISTS` clauses on `alert_mitre`, used by `query_alerts`, the status counts and the exports (the plan's `search_alerts`).
  - A parent technique also matches its sub-techniques. This uses `substr`, not `LIKE`, so a `%` typed into the filter is not a wildcard; a test caught this.
  - The Technique list follows the chosen tactic and shows alert counts.
  - **Clear Filters** resets the search and every filter.
  - The filter rows were rebalanced so all controls fit at 1440 px.
- **Exports:** the CSV export gains `mitre_tactics`, `mitre_primary` and `origin` columns. The alerts PDF gains an ATT&CK column.
- **Log Explorer:**
  - a **Columns** menu with checkable columns and Reset to Default;
  - at least one column always stays visible;
  - the choice is saved in `app_settings` (`log_explorer_columns`, by column name) and restored at start;
  - a new **Normalized JSON** tab with Copy.

*Grouping.*
- **Migration v5:** table `incident_alerts`. An alert can be in only one case and can't be its own case. Deleting the case alert cascades, so its members become standalone alerts.
- **Case rules:**
  - a case is its primary alert and cases never nest;
  - attaching a case moves its members across;
  - the default primary is the highest score (then severity, then the earliest);
  - the case takes the most active status (In Progress, then Open);
  - adding alerts to a resolved case is refused;
  - a status change on any member applies to the whole case.
- **Alerts page:**
  - multi-select;
  - **Group Selected into Incident** opens a dialog: new case, or attach to an open case;
  - the context menu has Add to Incident and Unlink;
  - the ID column marks the case alert (`+N`) and linked alerts (`↳`).
- **Investigation:**
  - a Linked Alerts table (ATT&CK, time, severity, scan verdict, status) with Open, Unlink (with confirmation) and **Link Alerts**;
  - the timeline combines all of the case's evidence;
  - the case PDF and JSON list the linked alerts.
- **Audit:** `INCIDENT_GROUP` and `INCIDENT_UNLINK`, plus notes on both sides.
- **Bug fixed during testing:** the group dialog used its OK button before creating it, so grouping from the Alerts page would have crashed.

*AI triage.*
- **Engine:** `src/engines/slm_triage.py` runs in a worker through `run_db`.
- **Request:** the whole case goes to Ollama `/api/generate` with `stream: false` and `format: json`:
  - every alert, its ATT&CK tags and scan verdicts;
  - up to 25 normalized events, with raw excerpts capped at 600 characters;
  - a prompt capped at 24,000 characters.
- **Reply:** treated as plain text. Fences and key aliases are tolerated, and a reply missing a section is rejected.
- **Fallback:** used, with the reason shown, when the model is turned off, the endpoint is invalid, it is non-local without opt-in, there is an HTTP error, it times out or is unreachable, or the reply is bad. Its content comes from built-in per-rule guidance, Sigma `guidance` steps and the catalogue mitigations.
- **Source labels:** `Local SLM`, `Remote SLM` or `Rule-Based Fallback`.
- **Non-local endpoints:** refused unless opted in, which needs a danger confirmation in Settings. Each case sent off the machine is audited (`AI_TRIAGE_REMOTE`).
- **UI:**
  - Investigation: a collapsible card with Generate / Regenerate, a loading state, the source badge, Save as Note, and results cached per case;
  - Settings tab **AI Triage**: enable, endpoint, model, timeout, remote opt-in, **Test Connection** (checks `/api/tags` and that the model is installed) and Save (audited `AI_TRIAGE_SETTINGS`).
- Network errors read plainly, for example "connection refused" rather than `[WinError 10061]`.

*Threat Coverage page* (**removed on 2027-01-01 at the user's request**: the tab, `coverage_view.py`, `src/engines/coverage.py`, `Database.coverage_counts` / `tagged_alert_count`, their styles and tests. Telemetry sources and their how-to text stay on Settings → Collection & Remote Agent; blind rule counts stay on the Detection Rules card and in the Rule Inspector. The notes below describe the page as it was.) (First a sidebar page; moved on 2026-12-31 into a **Settings tab**, after Detection & Rules, and redesigned per `Threat Coverage Page.txt`: coverage bar, compact telemetry strip with how-to callouts only for missing sources, tiles with an alert-count pill and a status dot, All / Detectable / Blind / Has Alerts filter, **Hide uncovered** on by default; 326 tests pass).
- **Header:** stat boxes for detectable, blind and not covered techniques, plus alerts with ATT&CK tags.
- **Telemetry sources:** each one says how to enable it and how many blind rules need it.
- **ATT&CK matrix:**
  - one tile per (tactic, technique), from the catalogue plus any technique a loaded rule or an alert uses;
  - a parent tile rolls up its sub-techniques;
  - tiles are Detectable, Blind (dimmed, amber), or Off / no rule (dimmed);
  - the tooltip lists the rules and the missing telemetry;
  - clicking a tile, or pressing Enter, opens Alerts filtered to that tactic and technique over all time.
- The pure logic is in `src/engines/coverage.py`. The page refreshes when rules change and when alerts are created, deleted or imported.

*Checked.*
- **Full suite:** 324 tests, all passing (47 s).
- **New `tests/test_phase4.py`:** 32 tests:
  - filters, including sub-technique matching and wildcard input;
  - coverage counts;
  - migration v4 → v5 with backup, and the table constraints;
  - grouping: primary choice, status propagation, merge, attach via a member, refusals, unlink, deleting the primary, open cases, audit;
  - CSV, PDF and JSON exports;
  - triage against a fake Ollama HTTP server: success, bad JSON, HTTP 404, unreachable, disabled, remote opt-in with audit, Test Connection with a missing model, a case covering linked alerts, prompt caps, parsing, config validation, the fallback for every built-in rule;
  - the coverage matrix and the telemetry rows.
- **New `tests/test_phase4_ui.py`:** 3 offscreen tests: column persistence and restore, the coverage page rendering and the tile click route, the group and link dialogs.
- **Screenshots:** offscreen screenshots on a copy of the database for Coverage, the Alerts filters and group dialog, the Columns menu, Normalized JSON, Investigation Linked Alerts and the triage fallback, and Settings AI Triage.

*Not verified yet.*
- A real Ollama model. Ollama isn't installed here; the success path was tested only against a fake server, and the quality of real model output is unknown.
- A remote Ollama endpoint over the LAN.
- Clicking through by hand: grouping, unlinking, linking by ID and Save as Note.
- The packaged exe with the new page.
- Coverage on a machine with Sysmon or Administrator rights, so that blind tiles turn Detectable.


---

## 6. Phase 5 — Remaining ATT&CK Detections (5A and 5B done, awaiting approval)

The rest of `FEATURE_EXPANSION_PLAN.md` §4–5.
- **Already covered by Phases 1–2:** password spraying, brute force then success (Windows and SSH), PowerShell download cradle and file download, scheduled task (4698 and `schtasks`), run keys (PowerShell and `reg add`), startup folder, Office app spawning a shell, `certutil`/`bitsadmin`/`curl` downloads, crontab edits.
- **This phase:** everything else, in two stages with an approval between them.

**Rule pattern (same as Phase 1).**
- Each rule is a built-in Sigma rule in `src/core/data/sigma_rules/`, or a correlation rule for counts. Python only where Sigma can't express it.
- Each rule gets ATT&CK tags, a `requires:` telemetry flag, a positive and a benign fixture in `tests/attack_fixtures.py`, and triage guidance steps.
- Each new technique is added to the catalogue, so it shows on Threat Coverage with its name and mitigation.

### 6.1 Stage 5A — rules on telemetry already collected (Security, System, PowerShell, auth.log)

Parsers already exist for 7045, 5140, 1102, 4720/4728/4732/4740 and sudo. Only System 104 and Security 4719 need adding.

| Rule | Technique | Logic | Requires | Level |
|---|---|---|---|---|
| Security log cleared | T1070.001 | Security 1102 | `security_log` | high |
| System / other log cleared | T1070.001 | System 104 *(new parser)* | — | high |
| Audit policy changed | T1562.002 | 4719 *(new parser)*; high when a category is turned off | `security_log` | medium/high |
| Suspicious service installed | T1543.003 | 7045 with the image in a user-writable path, or a script host / `cmd /c` | — | high |
| PsExec-style service | T1569.002, T1021.002 | 7045 `PSEXESVC`, or a random 8-character name with an `ADMIN$`/`%SystemRoot%` image | — | high |
| Local account created | T1136.001 | 4720 | `security_log` | medium |
| Added to privileged group | T1098 | 4728/4732 to Administrators, Remote Desktop Users, Domain/Enterprise Admins | `security_log` | high (critical by scoring) |
| Account locked out | T1110 | 4740 | `security_log` | medium |
| Admin share accessed remotely | T1021.002 | 5140 to `C$`/`ADMIN$` from a non-loopback IP (`IPC$` excluded: too noisy) | `security_log` | medium |
| PowerShell obfuscation | T1027 | 4104: > 5 `[char]` with `-join`, `-bxor` loops, or heavy backtick / `+'…'` splitting | — (4104 auto-logged) | medium |
| AMSI / script logging tampering | T1562.001 | 4104: `AmsiUtils`, `amsiInitFailed`, or turning off `EnableScriptBlockLogging` | — | high |
| Defender tampering (PowerShell) | T1562.001 | 4104: `Set-MpPreference -Disable*`, `Add-MpPreference -Exclusion*` | — | high |
| Linux sudo failures | T1548.003 | correlation: ≥ 3 sudo incorrect-password events per user in 5 min | `linux_syslog` | medium |
| Linux user created | T1136.001 | `useradd` / `new user:` line *(small parser addition)* | `linux_syslog` | medium |

**Catalogue additions:** T1070, T1070.001, T1562, T1562.001, T1562.002, T1543, T1543.003, T1569, T1569.002, T1021, T1021.002, T1136, T1136.001, T1098, T1548, T1548.003.

### 6.2 Stage 5B — rules that need Sysmon, command-line auditing or the Defender log

**Parsers:**
- Sysmon 3 (network connection), 10 (process access) and 13 (registry value set).
- Defender Operational 1116/1117 (malware detected / action taken), 5001 (real-time protection off) and 5007 (configuration changed).
- New telemetry flag `defender_log`, shown on Threat Coverage.

| Rule | Technique | Logic | Requires | Level |
|---|---|---|---|---|
| Recovery inhibition | T1490 | `vssadmin delete shadows`, `wmic shadowcopy delete`, `wbadmin delete catalog`, `bcdedit … recoveryenabled no` | `cmdline_auditing\|sysmon` | critical |
| SAM / SECURITY hive saved | T1003.002 | `reg save HKLM\SAM` / `SECURITY` / `SYSTEM` | `cmdline_auditing\|sysmon` | high |
| LSASS memory access | T1003.001 | Sysmon 10 to `lsass.exe` with read access from a non-system process; or `procdump … lsass`, `comsvcs.dll MiniDump` | `sysmon` (command-line variant: `cmdline_auditing\|sysmon`) | critical |
| Run key set (Sysmon) | T1547.001 | Sysmon 13 under `…\CurrentVersion\Run(Once)` | `sysmon` | medium |
| Discovery burst | T1087, T1069, T1082, T1016 | correlation: ≥ 4 distinct recon commands by one user in 5 min | `cmdline_auditing\|sysmon` | medium |
| Signed-binary proxy execution | T1218 | `mshta http…`, `regsvr32 /i:http`, `rundll32 javascript:`, `certutil -decode` | `cmdline_auditing\|sysmon` | high |
| Script host from a user folder | T1059.005, T1059.007 | `wscript`/`cscript`/`mshta` running a file from Downloads, Temp or AppData | `cmdline_auditing\|sysmon` | medium |
| Script host connects out | T1071.001 | Sysmon 3 from `powershell`/`mshta`/`rundll32`/`regsvr32` to a public IP | `sysmon` | medium |
| Defender protection disabled | T1562.001 | Defender 5001; 5007 changing an exclusion | `defender_log` | high |
| Defender malware detection | T1204 (contextual) | Defender 1116/1117 → alert; linked to an open Cerberus alert on the same file | `defender_log` | high |

**Catalogue additions:** T1490, T1003, T1003.001, T1003.002, T1087, T1069, T1082, T1016, T1218, T1059.005, T1059.007, T1071, T1071.001.

**Not proposed:**
- *Ransomware-like file activity* (T1486). It needs the file watcher extended to user folders, with rename-rate tracking per process. The watcher sees no process ids without Sysmon, so it would be noisy. I suggest leaving it out unless you want it.
- Linux `authorized_keys` changes (needs auditd).

### 6.3 Checks for each stage
- [x] A positive and a benign fixture per rule, checking the alert, its ATT&CK tags and its severity band. *(5A, 5B)*
- [x] **Benign replay:** the ~100k events in the live database run through all rules, and every resulting alert is reviewed (justified, or fixed with an exclusion). *(5A, 5B)*
- [ ] **By hand, non-admin:** a harmless obfuscated PowerShell string fires the obfuscation rule. AMSI tampering is tested with fixtures only, since Defender may block the real strings.
- [x] **By hand, admin (5A):** *(done by the user on 2026-12-31: both alerts were raised live)*
  - `net user cerberus-tmp /add` raises Local account created.
  - `net localgroup Administrators cerberus-tmp /add` raises Added to privileged group.
  - `net user cerberus-tmp /delete` to clean up.
- [x] Log clearing, PsExec, recovery inhibition and LSASS are tested with fixtures only. No real log is cleared and no shadow copy is deleted.
- [x] Threat Coverage shows the new techniques (blind where telemetry is missing). *(5A, 5B)*
- [-] The full suite passes, and the burst test stays within ±10%. *(suite passes; Security-log throughput unchanged by 5B; the burst itself can't be certified to ±10% on this machine)*

**Results, stage 5A (2026-12-31, uncommitted):** implemented and tested; awaiting approval before 5B.

*What was added.*
- 14 built-in Sigma rules (13 files plus the sudo correlation, which has a building-block rule that raises no alert of its own), each with a positive and a benign fixture and triage steps. Rule ids: `SIGMA_SEC_LOG_CLEARED_01`, `SIGMA_EVENTLOG_CLEARED_01`, `SIGMA_AUDIT_POLICY_01`, `SIGMA_SERVICE_SUSPICIOUS_01`, `SIGMA_PSEXEC_SERVICE_01`, `SIGMA_LOCAL_ACCOUNT_01`, `SIGMA_PRIV_GROUP_ADD_01`, `SIGMA_ACCOUNT_LOCKOUT_01`, `SIGMA_ADMIN_SHARE_01`, `SIGMA_PS_OBFUSCATION_01`, `SIGMA_AMSI_TAMPER_01`, `SIGMA_DEFENDER_TAMPER_PS_01`, `SIGMA_SUDO_FAILURES_01`, `SIGMA_LINUX_USER_CREATED_01`.
- 16 catalogue techniques (33 in total). New alert categories Defense Evasion, Privilege Escalation and Lateral Movement (alert filters, and the dashboard's "Other ATT&CK Detections" group).
- Parsers: System 104 is read as a log clear only when the provider is `Microsoft-Windows-Eventlog` (handlers can now be keyed by provider). Security 4719 decodes the audit category and change (for example "Success removed"). 4728/4732 now name the added member instead of the group.
- PowerShell script-block rules now require `scriptblock_logging` (the default "suspicious blocks only" logging counts as available), so Threat Coverage reports them correctly.

*Differences from the table above.*
- Audit policy: changes made by the computer account (Group Policy refresh) are ignored unless they turn auditing off.
- Local account: computer accounts (`name$`) are ignored. Privileged group also matches by well-known SID (`S-1-5-32-544`, `-555`, `-551`, domain `-512/-518/-519`), so non-English group names work, and adds Backup Operators, Schema Admins and 4756.
- Privileged group stays **high** (80): the privileged-target modifier applies to the account itself, not to group membership.
- Obfuscation: after the replay (below) it needs a run of 6 consecutive `[char]` code casts (not 6 anywhere plus `-join`), or at least 2 backticks inside one Verb-Noun name.

*Benign replay* (all 134,173 events in a copy of the live database):
- First pass: the obfuscation rule fired 14 times, all on VS Code's own PowerShell shell-integration script (scattered `[char]0x1b` casts, and `oh-my-posh`a`, where the backtick is a bell escape). Fixed by tightening the rule as above: now 0 of 2,166 real script blocks match, and the attack forms still do.
- The admin-share rule fired 169 times, all on the seed demo data (synthetic LAB-PC hosts opening ADMIN$/C$ from 192.168.1.x). That is the intended behaviour, and existing rows are not re-alerted.
- 52 System 104 events from a USB smart-card driver are correctly *not* treated as log clears.
- 279 real sudo lines, 2,166 script blocks and 1 real service install raised nothing.

*Performance.*
- The new script-block regexes first made the engine about 2× slower on 4104 events.
- Fixes:
  - each regex now sits behind a cheap substring check and starts on a rare character;
  - Sigma `contains` / `startswith` / `endswith` with plain values now use a substring test instead of an anchored `.*` regex, which speeds up every rule;
  - long texts are lowercased once per event, not once per test;
  - Linux rules are indexed by program name.
- After the fixes: 4104 events +29% (about 37 µs per block), and the full 134k replay is within noise of the old rule set.
- 60k burst test, interleaved against a worktree of `a8ed639`: base 29.3 / 36.0 / 30.4 s, new 32.2 / 23.0 / 25.6 s. No regression, but run-to-run spread on this machine is about ±20%, as in Phase 1.

*Tests.* 334 tests pass. New tests cover the 28 fixtures, the 104 / 4719 / 4732 parser changes, the literal fast path and the Linux program index. The built-in rule test allows an untagged building-block rule.

*UI fix found while checking.* On Threat Coverage the tallest column (Defense Evasion, 10 tiles) squashed one sub-technique tile, because tiles were measured at the column width instead of their own narrower width. Each tile is now measured at its own width and never squeezed.

*Verified by hand (2026-12-31).* The user ran the admin steps: Local account created (MEDIUM) and Added to privileged group (HIGH) were raised live at 21:01. The group alert named the member only by SID, since Windows logs local members without a name; fixed in 5B (see below).

*Not verified yet:* the harmless obfuscated PowerShell string by hand, for example `& ([char]87+[char]114+[char]105+[char]116+[char]101+[char]45+[char]72+[char]111+[char]115+[char]116) hi`. With script block logging only "partial" (the default), PowerShell logs a block only when it looks suspicious to PowerShell itself, so this needs full script block logging turned on to be sure it reaches the log.

**Results, stage 5B (2026-12-31, uncommitted):** implemented and tested; awaiting approval.

*What was added.*
- 11 built-in Sigma rules, each with a positive and a benign fixture and triage steps: `SIGMA_RECOVERY_INHIBIT_01`, `SIGMA_SAM_HIVE_SAVE_01`, `SIGMA_LSASS_ACCESS_01` (Sysmon 10), `SIGMA_LSASS_DUMP_CMD_01` (ProcDump / comsvcs MiniDump; split from the Sysmon rule because Sigma rules have one log source), `SIGMA_RUNKEY_SYSMON_01`, `SIGMA_RECON_BURST_01` (correlation with a building block), `SIGMA_LOLBIN_PROXY_01`, `SIGMA_SCRIPT_USER_FOLDER_01`, `SIGMA_SCRIPT_HOST_NET_01`, `SIGMA_DEFENDER_DISABLED_01`, `SIGMA_DEFENDER_DETECTION_01`.
- 14 catalogue techniques (47 in total): the 13 planned plus T1140 (Deobfuscate/Decode), which is what `certutil -decode` really is; it is a secondary tag on the proxy-execution rule.
- New alert categories Discovery, Impact and Malware (Defender). Defender detections count under the dashboard's "YARA / Hash Malware Hits".
- Parsers:
  - Sysmon 10 (process access) and 13 (registry value set).
  - Defender 1116/1117 (threat, file path from the `Path` field, user, action), 5001 and 5007, keyed by provider.
  - Sigma log sources `process_access`, `registry_set` / `registry_event` and `service: windefend`. Field aliases `NewValue`, `ThreatName` and others map to Defender's field names with spaces.
- Telemetry flag `defender_log`: on when the Defender Operational log is readable (no admin needed) **and** listed in `collectors.windows_channels`. The channel was added to the defaults and to `config/thresholds.yaml`. An existing install, such as the `dist` exe's own config, needs it added by hand; the Telemetry Sources card says how.
- New Sigma extension `cerberus: link_same_file: true`. When the alert is created, every open alert on the same file and host gets a System note naming it, and the new alert lists them. The Defender detection rule uses it.
- 4728/4732 member names: a SID-only member is resolved from an earlier 4720 for the same SID, or by a local SID lookup when the event comes from this machine.

*Differences from the table above.*
- LSASS (Sysmon): source programs under System32 / SysWOW64 and Defender's own folders are excluded.
- Discovery burst: counts distinct programs (`Image`) per host and user. `net1.exe` started by `net.exe` counts as the same command.
- Defender tampering (5007): only the exact settings that switch protection off, or an added exclusion. The real log here has frequent `...\IPS\DisableBmNetworkSensor` and config-hash changes that a looser `Disable*` match would flag.
- Run key (Sysmon): medium, raised to high when the value starts a script host or a program in Temp, Public or Downloads.

*Benign replay* (135,394 database events plus all 16,607 events of this machine's real Defender log, parsed as the collector would; no Sysmon here): 0 alerts from 5B rules and 0 Defender parse errors. The only new alerts in the database were the 5A admin test above.

*Performance.*
- The tampering rule now runs only on 5001/5007.
- New general speedup: plain values of one field are tested in one call (a set for exact values, a suffix tuple for `endswith`, one loop for `contains`). This made the existing rules faster too.
- Database events: +0.2% against the 5A rule set.
- Defender events: about 10 µs more each, almost all of it decoding each 5007 event to read its New Value.
- Process starts: about 30 µs more each with the 7 new process rules.
- The 60k burst test (Security events) passes, at 26.3 s in the parallel run.

*Tests.* 339 tests pass. New: 22 fixtures, parser tests for Sysmon 10/13, Defender and SID-name resolution, a linking test (a Defender detection notes the open temp-drop alert on the same file, not an unrelated one, and never a resolved one), and the `defender_log` flag. Three older tests used `registry_set` or T1003.001 as their example of something unsupported; they now use `image_load` and T1558.003.

*Not verified yet:*
- Sysmon rules on a machine with Sysmon (not installed here).
- A real Defender detection. The harmless EICAR test file saved as `Downloads\eicar_test.exe` should raise both the temp-drop alert and `SIGMA_DEFENDER_DETECTION_01`, with the two linked.

---

## 6b. Settings — Rule Tuning (2027-01-01, awaiting approval)

- **Rule Tuning dialog** (`src/ui/dialogs/rule_tuning_dialog.py`), opened from the Active Thresholds card: tabs Authentication · Execution & Sigma · Files & Persistence · Auto-Scan · Scoring · Raw YAML. Covers every key of `brute_force`, `password_spraying`, `valid_accounts`, `encoded_command`, `sigma`, `temp_drops`, `persistence`, `auto_scan`, `scoring`; the other sections appear only in the read-only YAML preview.
- Values are checked while editing with the save's own validator (`ConfigRulesLoader.preview_thresholds`); the "critical at" rule is now an error instead of a silent raise. Save & Apply is enabled only with valid changes; Reset to Defaults changes the fields only; closing with changes asks first.
- Saves go through `save_thresholds` on the pool: atomic write, one audit entry per change with readable names (`FIELD_LABELS`), `thresholds_changed` hot-reload.
- The Detection Thresholds card became a read-only **Active Thresholds** summary; the temp watch-path list moved into the dialog; the Settings leave prompt was removed (nothing left to edit on the page).
- Fix: the temp / Startup folder watcher is always created and restarts on a settings change after it stopped as unavailable, so new watch paths apply without a restart.
- Fix: the Detection Rules "needs" line lists each missing source once ("Sysmon" was repeated).
- Known: saving rewrites `thresholds.yaml` without its comments (as the old Save did).
- Tests: `tests/test_rule_tuning.py` (14).

## 7. Optional Dependencies

| Package | Phase | Why | Required? |
|---|---|---|---|
| `cryptography` | 3 | Self-signed certificate helper for the listener | No (user can supply cert/key) |
| Ollama (separate install) | 4 | Local language model runtime | No (rule-based fallback) |

No new required dependencies in Phases 1–4.
