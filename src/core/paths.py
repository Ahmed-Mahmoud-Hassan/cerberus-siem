"""Filesystem locations used across Cerberus SIEM.

Two roots:
  * ``ROOT``     — writable data: siem_logs.db, config/, logs/, exports/.
  * ``RES_ROOT`` — read-only bundled resources: src/ui (theme.qss, icons, logo).

From source both are the project folder. In a PyInstaller build ``ROOT`` is the folder
holding Cerberus.exe and ``RES_ROOT`` is the bundle's internal directory; the default
config/ shipped inside the bundle is copied next to the exe on first run so analysts can
edit thresholds, YARA rules and hash lists.
"""
from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path

FROZEN: bool = bool(getattr(sys, "frozen", False))

if FROZEN:
    ROOT: Path = Path(sys.executable).resolve().parent
    RES_ROOT: Path = Path(getattr(sys, "_MEIPASS", ROOT))
else:
    ROOT = Path(__file__).resolve().parents[2]
    RES_ROOT = ROOT

CONFIG_DIR: Path = ROOT / "config"
THRESHOLDS_PATH: Path = CONFIG_DIR / "thresholds.yaml"
RULES_DIR: Path = CONFIG_DIR / "rules"
HASHES_DIR: Path = CONFIG_DIR / "hashes"
BUNDLED_CONFIG_DIR: Path = RES_ROOT / "default_config"

DB_PATH: Path = Path(os.environ.get("CERBERUS_DB", ROOT / "siem_logs.db"))
LOGS_DIR: Path = ROOT / "logs"
APP_LOG_PATH: Path = LOGS_DIR / "app.log"
PARSER_ERROR_LOG_PATH: Path = LOGS_DIR / "parser_errors.log"
EXPORTS_DIR: Path = ROOT / "exports"
CERTS_DIR: Path = ROOT / "certs"               # remote listener certificate / key (local only)

UI_DIR: Path = RES_ROOT / "src" / "ui"
ASSETS_DIR: Path = UI_DIR / "assets"
ICONS_DIR: Path = ASSETS_DIR / "icons"
LOGO_PATH: Path = ASSETS_DIR / "cerberus_logo.svg"
QSS_PATH: Path = UI_DIR / "theme.qss"

# Bundled, read-only detection content (shipped inside the exe, never copied to config/).
DATA_DIR: Path = RES_ROOT / "src" / "core" / "data"
MITRE_CATALOGUE_PATH: Path = DATA_DIR / "mitre_techniques.yaml"
BUILTIN_SIGMA_DIR: Path = DATA_DIR / "sigma_rules"
# Analyst-supplied Sigma rules (Phase 2 adds import/management UI).
CUSTOM_SIGMA_DIR: Path = CONFIG_DIR / "sigma_rules" / "custom"


def _install_default_config() -> None:
    """Packaged build only: copy bundled default config files that are missing next to the exe."""
    if not FROZEN or not BUNDLED_CONFIG_DIR.is_dir():
        return
    for src in BUNDLED_CONFIG_DIR.rglob("*"):
        if src.is_file():
            dest = CONFIG_DIR / src.relative_to(BUNDLED_CONFIG_DIR)
            if not dest.exists():
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dest)


def ensure_runtime_dirs() -> None:
    """Create directories the application writes to at runtime."""
    first_run = FROZEN and not CONFIG_DIR.exists()
    for d in (CONFIG_DIR, RULES_DIR, HASHES_DIR, LOGS_DIR, EXPORTS_DIR):
        d.mkdir(parents=True, exist_ok=True)
    if first_run:
        _install_default_config()
