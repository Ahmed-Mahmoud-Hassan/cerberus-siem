"""Pass 3 — scan report export (plan §6.3): PDF via fpdf2 (Latin-1 safe) and JSON matching DB rows."""
from __future__ import annotations

import json
import re
import shutil
import zlib
import tempfile
import unittest
from pathlib import Path

from src.core.database import Database
from src.core.models import ScanResult, YaraMatch
from src.core.report_exporter import export_scan_report, format_size, pdf_safe


def pdf_text(data: bytes) -> str:
    """Concatenate the literal strings of every (Flate-compressed) content stream."""
    chunks: list[str] = []
    for m in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", data, re.DOTALL):
        try:
            body = zlib.decompress(m.group(1))
        except zlib.error:
            body = m.group(1)
        for s in re.findall(rb"\(((?:\.|[^\)])*)\)\s*Tj", body):
            chunks.append(re.sub(rb"\(.)", rb"\1", s).decode("latin-1"))
    return "\n".join(chunks)


def _results() -> list[ScanResult]:
    m1 = YaraMatch(rule="Win32_Trojan_Downloader", namespace="custom_dropper", severity="CRITICAL", offset=0x04A0,
                   length=18, strings=["URLDownloadToFileA", "CreateProcessA"], author="Cerberus Threat Lab",
                   description="PE executable importing URL download + process execution APIs → pe_imports",
                   preview_hex="55 52 4C 44 6F 77 6E 6C 6F 61 64 54 6F 46 69 6C", preview_ascii="URLDownloadToFil")
    m2 = YaraMatch(rule="Office_Macro_AutoExec", namespace="core_ransomware", severity="MEDIUM", offset=0, length=4,
                   strings=["50 4B 03 04", "vbaProject.bin"], author="Cerberus Threat Lab", description=None,
                   preview_hex="50 4B 03 04", preview_ascii="PK..")
    return [
        ScanResult(batch_id="B-20261209-101500-abc123", file_path="C:\\Temp\\payload_dropper.exe",
                   file_name="payload_dropper.exe", file_size=421_888, file_type="PE32 Executable (x86)",
                   sha256="9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", verdict="MALICIOUS",
                   duration_ms=700, scanned_at=1_800_000_000.0, hash_match_id=4091, yara_matches=[m1], alert_id=1042),
        ScanResult(batch_id="B-20261209-101500-abc123", file_path="C:\\Temp\\invoice_doc_macro.xlsm",
                   file_name="invoice_doc_macro.xlsm", file_size=131_072, file_type="Office Macro Document",
                   sha256="a" * 64, verdict="SUSPICIOUS", duration_ms=600, scanned_at=1_800_000_001.0,
                   yara_matches=[m2]),
        ScanResult(batch_id="B-20261209-101500-abc123", file_path="C:\\Temp\\réadme — notes ✓ 日本.txt",
                   file_name="réadme — notes ✓ 日本.txt", file_size=14_336, file_type="Plain Text",
                   sha256="6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7875b4b", verdict="CLEAN",
                   duration_ms=500, scanned_at=1_800_000_002.0),
        ScanResult(batch_id="B-20261209-101500-abc123", file_path="C:\\Temp\\locked.dll", file_name="locked.dll",
                   file_size=0, file_type="Unknown", sha256="", verdict="ERROR", duration_ms=3,
                   scanned_at=1_800_000_003.0, error="Permission denied (file locked or access restricted)"),
    ]


class ExporterTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="cerberus_export_"))

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_pdf_safe(self) -> None:
        self.assertEqual(pdf_safe("a → b · c … ✓ 日"), "a -> b - c ... v ?")
        self.assertEqual(pdf_safe("café"), "café")
        self.assertEqual(pdf_safe(None), "")

    def test_format_size(self) -> None:
        self.assertEqual(format_size(512), "512 B")
        self.assertEqual(format_size(421_888), "412 KB")
        self.assertEqual(format_size(5 * 1048576), "5.0 MB")

    def test_pdf_export_is_valid_and_contains_findings(self) -> None:
        out = Path(export_scan_report(_results(), self.tmp / "reports" / "scan.pdf", "pdf"))
        data = out.read_bytes()
        self.assertTrue(data.startswith(b"%PDF-"))
        self.assertIn(b"%%EOF", data[-64:])
        self.assertGreater(len(data), 3000)
        self.assertFalse((self.tmp / "reports" / "scan.pdf.tmp").exists())
        try:
            from pypdf import PdfReader  # optional: verify text content when available
        except ImportError:
            return
        text = "\n".join(p.extract_text() for p in PdfReader(str(out)).pages)
        for needle in ("Win32_Trojan_Downloader", "0x04A0", "Threat DB #4091", "payload_dropper.exe",
                       "0 YARA signatures matched", "Permission denied"):
            self.assertIn(needle, text)

    def test_pdf_handles_many_files_and_empty(self) -> None:
        many = [r for _ in range(20) for r in _results()]
        self.assertTrue(Path(export_scan_report(many, self.tmp / "many.pdf", "pdf")).stat().st_size > 10_000)
        self.assertTrue(Path(export_scan_report([], self.tmp / "empty.pdf", "pdf")).exists())

    def test_json_export_matches_db_rows(self) -> None:
        db = Database(self.tmp / "siem_logs.db")
        db.migrate()
        try:
            rows = _results()
            for r in rows:  # fresh DB: no alert / Threat DB rows to reference (FKs)
                r.alert_id = r.hash_match_id = None
            ids = [db.insert_scan_result(r) for r in rows]
            stored = db.get_scan_results(ids)
        finally:
            db.close_all()
        out = export_scan_report(stored, self.tmp / "scan.json", "json")
        payload = json.loads(Path(out).read_text(encoding="utf-8"))
        self.assertEqual(payload["summary"], {"files": 4, "malicious": 1, "suspicious": 1, "clean": 1, "error": 1,
                                              "batches": ["B-20261209-101500-abc123"]})
        self.assertEqual(len(payload["results"]), 4)
        for row, db_row in zip(payload["results"], stored):
            row.pop("scanned_at_iso")
            self.assertEqual(row, db_row.to_dict())
        self.assertIn("日本", Path(out).read_text(encoding="utf-8"))  # ensure_ascii=False

    def test_unknown_format_rejected(self) -> None:
        with self.assertRaises(ValueError):
            export_scan_report(_results(), self.tmp / "x.xml", "xml")


if __name__ == "__main__":
    unittest.main()
