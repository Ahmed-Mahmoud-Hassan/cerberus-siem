# PyInstaller spec for Cerberus SIEM.
# Build from the project root:  .venv\Scripts\python.exe -m PyInstaller packaging\cerberus.spec --noconfirm
# Output: dist\Cerberus\Cerberus.exe  (one-folder build; ship the whole dist\Cerberus folder)
from pathlib import Path

ROOT = Path(SPECPATH).parent

a = Analysis(
    [str(ROOT / "packaging" / "launcher.py")],
    pathex=[str(ROOT)],
    datas=[
        # Read-only UI resources, loaded via src.core.paths.RES_ROOT
        (str(ROOT / "src" / "ui" / "theme.qss"), "src/ui"),
        # ATT&CK catalogue + built-in Sigma rules: bundled (read-only), never copied to config/
        (str(ROOT / "src" / "core" / "data"), "src/core/data"),
        (str(ROOT / "src" / "ui" / "assets"), "src/ui/assets"),
        # Default thresholds / YARA rules / hash lists, copied next to the exe on first run. Listed one
        # by one so analyst-local files (config/sigma_rules/custom, certificates) are never bundled.
        (str(ROOT / "config" / "thresholds.yaml"), "default_config"),
        (str(ROOT / "config" / "rules"), "default_config/rules"),
        (str(ROOT / "config" / "hashes"), "default_config/hashes"),
        # tools/ (the standalone remote agent) is deliberately NOT bundled: it ships on its own.
    ],
    hiddenimports=["win32timezone"],
    excludes=["tkinter","PySide6.QtWebEngineCore", "PySide6.QtWebEngineWidgets",
              "PySide6.Qt3DCore", "PySide6.QtQuick", "PySide6.QtQml", "PySide6.QtMultimedia",
              "PySide6.QtPdf", "PySide6.QtCharts", "PySide6.QtDataVisualization", "PySide6.QtGraphs"],
    noarchive=False,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="Cerberus",
    icon=str(ROOT / "packaging" / "cerberus.ico"),
    console=False,
    upx=False,
)

coll = COLLECT(exe, a.binaries, a.datas, name="Cerberus", upx=False)
