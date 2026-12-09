"""Render src/ui/assets/cerberus_logo.svg into a multi-size packaging/cerberus.ico."""
from pathlib import Path

from PIL import Image
from PySide6.QtCore import QBuffer, QByteArray, QIODevice, Qt
from PySide6.QtGui import QGuiApplication, QImage, QPainter
from PySide6.QtSvg import QSvgRenderer

ROOT = Path(__file__).resolve().parents[1]
SVG = ROOT / "src" / "ui" / "assets" / "cerberus_logo.svg"
OUT = Path(__file__).resolve().parent / "cerberus.ico"

app = QGuiApplication([])
renderer = QSvgRenderer(str(SVG))
img = QImage(256, 256, QImage.Format.Format_ARGB32)
img.fill(Qt.GlobalColor.transparent)
p = QPainter(img)
p.setRenderHint(QPainter.RenderHint.Antialiasing)
renderer.render(p)
p.end()
buf = QByteArray()
qb = QBuffer(buf)
qb.open(QIODevice.OpenModeFlag.WriteOnly)
img.save(qb, "PNG")
qb.close()

import io
pil = Image.open(io.BytesIO(bytes(buf))).convert("RGBA")
pil.save(OUT, format="ICO", sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])
print("wrote", OUT)
