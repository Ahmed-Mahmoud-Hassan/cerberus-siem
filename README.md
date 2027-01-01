# Cerberus SIEM

A lightweight desktop SIEM (Security Information and Event Management) workstation for Windows. Cerberus collects Windows event logs as they happen, detects common attack patterns, scans suspicious files with YARA rules and hash lists, and gives an analyst one place to triage and investigate alerts. Everything is stored locally in a single SQLite database, with no server or cloud service.

Built with Python, PySide6 (Qt) and [YARA-X](https://github.com/VirusTotal/yara-x).

## Features

- **Dashboard:** log volume and alert trends, alerts by category, and a live alert feed with one-click triage.
- **Log Explorer:** full-text search over ingested logs, live tail, parsed, raw and normalized-JSON views of each event, a choice of visible columns (remembered between runs), and escalation of any event to an incident.
- **File Scanner:** queue files or folders and scan them with YARA rules and a SHA-256 blocklist. Results can be exported as PDF reports.
- **Alerts:** a queue of open, in-progress and resolved incidents with filters (including ATT&CK tactic and technique), CSV/PDF export, and grouping of several alerts into one incident case.
- **Investigation:** a case view with the timeline of every linked alert, related logs, analyst notes and resolution, plus an **AI Triage Summary** (summary, likely impact, remediation steps) from a local [Ollama](https://ollama.com) model, with a rule-based fallback that works offline.
- **Settings:** an Active Thresholds summary and the **Rule Tuning** dialog (brute force, spraying, valid accounts, encoded PowerShell, Sigma on/off, watched folders and exclusions, auto-scan and score weights, with a raw YAML preview; saves are validated, audited and applied live), YARA and Sigma rule management, which telemetry this machine collects and how to enable the rest, log collection and the remote listener, database retention and cleanup, and the AI Triage endpoint (local by default; a non-local endpoint needs an explicit opt-in).

### Built-in detections

| Detection | What triggers it |
|---|---|
| Password brute-force | Repeated failed logons (Windows events 4625 / 4771 / 4776) from one source within a time window |
| Encoded commands | PowerShell `-enc` / Base64 payloads, escalated when they contain keywords such as `IEX` or `DownloadString` |
| Suspicious temp downloads | Executables and scripts dropped into Temp or Downloads folders, scanned automatically |
| Malware hits | YARA rule matches or SHA-256 matches against the blocklist |
| ATT&CK rules | Built-in rules (most of them Sigma rules, viewable in Settings), each tagged with its MITRE ATT&CK technique: password spraying, brute force then success, download cradles, scheduled tasks, run keys and the startup folder, Office apps spawning a shell, crontab edits, cleared event logs, audit policy changes, suspicious and PsExec-style services, new accounts and privileged group changes, account lockouts, remote admin-share access, PowerShell obfuscation, AMSI and Defender tampering, repeated Linux sudo failures and new Linux users; with Sysmon or command-line auditing also shadow-copy deletion, SAM hive and LSASS dumping, reconnaissance bursts, signed-binary proxy execution and script hosts reaching the internet; and Microsoft Defender detections, linked to open alerts on the same file |

Thresholds for all of these live in [`config/thresholds.yaml`](config/thresholds.yaml) and can be changed from Settings → Rule Tuning without restarting.

### Log sources

- Windows Event Log: Security, System, Application, PowerShell/Operational, Microsoft Defender/Operational and Sysmon/Operational (if Sysmon is installed)
- A file watcher on Temp and Downloads folders
- **Offline import** (Log Explorer → Import Offline Logs): `.evtx`, syslog text, CSV (with a column-mapping step) and JSON / JSONL files from other machines or earlier times. Detections can run over the imported events; the resulting alerts are marked *Historical* and keep the original event times.
- **Remote agents** (Settings → Collection & Remote Agent): an HTTPS listener, off by default and bound to `127.0.0.1:8443`, that accepts events from [`tools/cerberus_agent.py`](tools/README_agent.md) on other Windows or Linux machines.

## Download

A ready-to-run Windows build is available on the [Releases](../../releases) page; Python is not required.

1. Download `Cerberus-<version>-win64.zip` and unzip it anywhere.
2. Run `Cerberus.exe`. Keep it in the same folder as the `_internal` folder it came with.
3. To collect **Security** log events (failed logons, process creation), right-click `Cerberus.exe` and choose **Run as administrator**. Without it, the Security source shows as *Degraded* and the other sources keep working.

The build isn't code-signed, so Windows SmartScreen may warn on first launch. Click **More info → Run anyway**.

On first launch, Cerberus creates `config\`, `logs\`, `exports\` and `siem_logs.db` next to the exe and fills the database with demo data so every screen has something to show.

## Run from source

Requirements: **Windows 10/11** and **Python 3.14**.

```powershell
git clone <this repository's URL>
cd cerberus-siem
py -3.14 -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
.venv\Scripts\python.exe -m src.main
```

Run the app from the project folder; it stores the database, logs and exports there.

Optional environment variables:

| Variable | Effect |
|---|---|
| `CERBERUS_DEBUG=1` | Verbose logging, plus a hard failure if the database is used from the GUI thread |
| `CERBERUS_DB=<path>` | Use a different database file |

## Configuration

| Path | Contents |
|---|---|
| `config/thresholds.yaml` | Detection thresholds, watched folders, scanner limits, retention and collector settings |
| `config/rules/*.yar` | YARA rules, written in YARA-X syntax. Add your own `.yar` files here or through Settings. |
| `config/hashes/*.txt` | SHA-256 blocklists, one hash per line |

Set `app.seed_demo_data: false` in `thresholds.yaml` to start with an empty database.

## Tests

```powershell
.venv\Scripts\python.exe -m tests.run_parallel
```

This runs the suite in parallel, in about 25 seconds. `python -m unittest discover tests` runs it serially and takes about 40 seconds.

The malware scanner tests use the standard [EICAR test string](https://www.eicar.org/download-anti-malware-testfile/), which is harmless. Antivirus software may still flag the test files, and Windows Defender quarantines the on-disk EICAR file, so that one test is skipped. The in-memory test still covers it.

## Build the Windows executable

```powershell
.venv\Scripts\python.exe -m pip install pyinstaller
.venv\Scripts\python.exe -m PyInstaller packaging\cerberus.spec --noconfirm
```

The output is `dist\Cerberus\`. Distribute the whole folder, for example as a zip.

Before shipping, check that the build carries no local files:

```powershell
Get-ChildItem dist\Cerberus -Recurse -Include cerberus_agent*,README_agent*,*.key,*.pem | Select-Object FullName
Get-ChildItem dist\Cerberus\_internal\default_config -Recurse | Select-Object FullName
```

The first command must print nothing. The second should list only `thresholds.yaml`, `rules\` and `hashes\`. The remote agent in `tools/` ships separately: copy `cerberus_agent.py` to each monitored machine.

## Project structure

```
src/
  main.py          Entry point: python -m src.main
  core/            Database, config and rule loading, alert handling, PDF/CSV reports
  engines/         Log collectors, parsers, ingestion pipeline, detection engine, malware scanner, retention
  ui/              Main window, screens, dialogs, table models, theme and icons
config/            Thresholds, YARA rules, hash lists
packaging/         PyInstaller spec, launcher and icon
tools/             Standalone remote agent (not part of the exe)
tests/             Unit and integration tests
```

## Notes

- **Retention:** the database is capped at 500,000 log rows by default. When the drive is more than 80% full, old INFO logs are purged, but only if the database itself takes up a meaningful share of the drive (at least 1%). This stops the app from deleting its logs because of unrelated files filling the disk.
- **Platform:** Cerberus targets Windows. The source includes Linux log parsers and collectors (`/var/log/auth.log` and others), but the Windows build is the supported configuration.
