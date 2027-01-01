"""Pass 1 — ConfigRulesLoader tests (thresholds, yara_x validation/compilation, hash lists)."""
from __future__ import annotations

import hashlib
import shutil
import tempfile
import unittest
from pathlib import Path

import yaml

from src.core import paths
from src.core.config_loader import (
    ConfigError, ConfigRulesLoader, count_rule_declarations, parse_hash_lines, validate_yara_source,
)
from src.core.database import Database

# Assembled at runtime so no file on disk contains the literal EICAR signature.
EICAR = ("X5O!P%@AP[4" + "\\" + "PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*").encode("ascii")
EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
STARTER_RULE_COUNT = 9

BROKEN_RULE = """rule Broken_Rule
{
    strings:
        $a = "abc"
    condition:
        $a and $missing
}
"""
VALID_RULE = """rule Extra_Test_Rule
{
    meta:
        severity = "LOW"
        author = "tests"
    strings:
        $x = "cerberus-unit-test-marker"
    condition:
        $x
}
"""


class ConfigTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="cerberus_cfg_"))
        self.cfg_dir = self.tmp / "config"
        shutil.copytree(paths.CONFIG_DIR, self.cfg_dir)
        self.db = Database(self.tmp / "siem_logs.db")
        self.db.migrate()
        self.loader = ConfigRulesLoader(self.db, thresholds_path=self.cfg_dir / "thresholds.yaml",
                                        rules_dir=self.cfg_dir / "rules", hashes_dir=self.cfg_dir / "hashes",
                                        emit=False)
        self.loader.load_thresholds()

    def tearDown(self) -> None:
        self.db.close_all()
        shutil.rmtree(self.tmp, ignore_errors=True)


class ThresholdTests(ConfigTestCase):
    def test_shipped_thresholds_load(self) -> None:
        t = self.loader.thresholds
        self.assertEqual(t["brute_force"]["failed_logins"], 5)
        self.assertEqual(t["brute_force"]["window_seconds"], 60)
        self.assertEqual(t["app"]["db_row_cap"], 500_000)
        self.assertEqual(t["scanner"]["max_batch_files"], 50)
        self.assertEqual(t["retention"]["disk_cleanup_percent"], 80)
        self.assertIn("/tmp", t["temp_drops"]["watch_paths"])

    def test_missing_file_writes_defaults(self) -> None:
        (self.cfg_dir / "thresholds.yaml").unlink()
        t = self.loader.load_thresholds()
        self.assertTrue((self.cfg_dir / "thresholds.yaml").exists())
        self.assertEqual(t["brute_force"]["failed_logins"], 5)

    def test_validation_rejects_bad_values(self) -> None:
        for patch, field in (({"brute_force": {"failed_logins": 0}}, "brute_force.failed_logins"),
                             ({"brute_force": {"window_seconds": 5000}}, "brute_force.window_seconds"),
                             ({"brute_force": {"failed_logins": "five"}}, "brute_force.failed_logins"),
                             ({"temp_drops": {"risky_extensions": ["exe"]}}, "temp_drops.risky_extensions"),
                             ({"brute_force": {"failed_logins": 9, "critical_count": 7}}, "brute_force.critical_count")):
            with self.subTest(field=field):
                with self.assertRaises(ConfigError) as ctx:
                    self.loader.save_thresholds(patch)
                self.assertEqual(ctx.exception.field_path, field)
        # nothing was written
        on_disk = yaml.safe_load((self.cfg_dir / "thresholds.yaml").read_text(encoding="utf-8"))
        self.assertEqual(on_disk["brute_force"]["failed_logins"], 5)

    def test_save_is_atomic_persisted_and_audited(self) -> None:
        saved = self.loader.save_thresholds({"brute_force": {"failed_logins": 6, "window_seconds": 45},
                                             "temp_drops": {"watch_paths": ["/tmp", "D:\\Drops"]}}, actor="admin")
        self.assertEqual(saved["brute_force"]["failed_logins"], 6)
        self.assertFalse((self.cfg_dir / "thresholds.yaml.tmp").exists())
        reloaded = ConfigRulesLoader(self.db, thresholds_path=self.cfg_dir / "thresholds.yaml", emit=False)
        self.assertEqual(reloaded.load_thresholds()["brute_force"]["window_seconds"], 45)
        details = [e.details for e in self.db.list_audit()]
        self.assertIn("Threshold updated (Brute-Force failed logins: 5 → 6)", details)
        self.assertIn("Threshold updated (Brute-Force window: 60s → 45s)", details)
        self.assertTrue(any(d.startswith("Threshold updated (Temp watch paths: +D:\\Drops") for d in details))
        self.assertTrue(self.db.verify_audit_chain())

    def test_noop_save_writes_no_audit(self) -> None:
        self.loader.save_thresholds({"brute_force": {"failed_logins": 5}})
        self.assertEqual(self.db.list_audit(), [])


class YaraTests(ConfigTestCase):
    def test_starter_rules_compile_and_detect(self) -> None:
        summary = self.loader.compile_active_rules()
        self.assertTrue(summary["ok"])
        self.assertEqual(summary["yara_rules"], STARTER_RULE_COUNT)
        self.assertEqual({f["file_name"] for f in summary["files"]},
                         {"core_ransomware.yar", "powershell_obfuscation.yar", "custom_dropper.yar"})
        rules = self.loader.rules
        res = rules.scan(EICAR)
        hit = {m.identifier: m for m in res.matching_rules}
        self.assertIn("EICAR_Test_Signature", hit)
        self.assertEqual(hit["EICAR_Test_Signature"].patterns[0].matches[0].offset, 0)

        dropper = b"MZ" + b"\x00" * 0x49E + b"URLDownloadToFileA\x00CreateProcessA\x00"
        res = rules.scan(dropper)
        rule = next(m for m in res.matching_rules if m.identifier == "Win32_Trojan_Downloader")
        self.assertEqual(dict(rule.metadata)["severity"], "CRITICAL")
        self.assertEqual(rule.patterns[0].matches[0].offset, 0x04A0)
        self.assertEqual(self.loader.rule_meta["Win32_Trojan_Downloader"]["severity"], "CRITICAL")

        self.assertEqual(rules.scan(b"just a harmless text file").matching_rules, ())

    def test_validate_reports_line_number(self) -> None:
        res = validate_yara_source(BROKEN_RULE, "corrupt_sig.yar")
        self.assertFalse(res.ok)
        self.assertEqual(res.line, 6)
        self.assertEqual(res.banner_text(), "Syntax error on line 6 of corrupt_sig.yar")
        ok = validate_yara_source(VALID_RULE, "extra.yar")
        self.assertTrue(ok.ok)
        self.assertEqual(ok.rule_names, ["Extra_Test_Rule"])

    def test_invalid_import_is_rejected_and_rules_unchanged(self) -> None:
        self.loader.compile_active_rules()
        bad = self.tmp / "corrupt_sig.yar"
        bad.write_text(BROKEN_RULE, encoding="utf-8")
        res = self.loader.import_yara_file(bad, actor="admin")
        self.assertFalse(res.ok)
        self.assertFalse((self.cfg_dir / "rules" / "corrupt_sig.yar").exists())
        self.assertEqual(self.loader.summary()["yara_rules"], STARTER_RULE_COUNT)
        self.assertIn("EICAR_Test_Signature", {m.identifier for m in self.loader.rules.scan(EICAR).matching_rules})
        self.assertIn("Rejected corrupt_sig.yar", self.db.list_audit()[0].details)

    def test_valid_import_is_copied_and_activated(self) -> None:
        self.loader.compile_active_rules()
        src = self.tmp / "extra_rules.yar"
        src.write_text(VALID_RULE, encoding="utf-8")
        res = self.loader.import_yara_file(src, actor="admin")
        self.assertTrue(res.ok)
        self.assertTrue((self.cfg_dir / "rules" / "extra_rules.yar").exists())
        self.assertEqual(self.loader.summary()["yara_rules"], STARTER_RULE_COUNT + 1)
        hits = {m.identifier for m in self.loader.rules.scan(b"..cerberus-unit-test-marker..").matching_rules}
        self.assertEqual(hits, {"Extra_Test_Rule"})
        imported = {f.file_name: f for f in self.db.list_rule_files()}["extra_rules.yar"]
        self.assertIsNotNone(imported.imported_at)
        self.assertEqual(self.db.list_audit()[0].details, f"Imported extra_rules.yar ({STARTER_RULE_COUNT + 1} active rules)")

    def test_invalid_file_in_folder_is_skipped(self) -> None:
        (self.cfg_dir / "rules" / "broken.yar").write_text(BROKEN_RULE, encoding="utf-8")
        summary = self.loader.compile_active_rules()
        self.assertFalse(summary["ok"])
        self.assertEqual(summary["invalid_files"], ["broken.yar"])
        self.assertEqual(summary["yara_rules"], STARTER_RULE_COUNT)
        broken = {f.file_name: f for f in self.db.list_rule_files()}["broken.yar"]
        self.assertEqual(broken.status, "Invalid")
        self.assertIn("line 6", broken.error)

    def test_rule_declaration_counter_ignores_comments(self) -> None:
        src = "// rule Fake\n/* rule Fake2 */\nprivate rule A { condition: true }\nglobal rule B { condition: true }\nrule C { condition: A }"
        self.assertEqual(count_rule_declarations(src), ["A", "B", "C"])


class HashListTests(ConfigTestCase):
    def test_shipped_list_contains_real_eicar_hash(self) -> None:
        self.assertEqual(hashlib.sha256(EICAR).hexdigest(), EICAR_SHA256)
        self.assertEqual(self.loader.sync_hash_lists(), 1)
        self.assertEqual(self.loader.sync_hash_lists(), 0, "re-sync must not duplicate")
        self.assertIsNotNone(self.db.lookup_hash(hashlib.sha256(EICAR).hexdigest()))

    def test_parse_and_import_hash_list(self) -> None:
        rows, skipped = parse_hash_lines(f"# comment\n{'A' * 64} label one\n\nnot-a-hash\n{'b' * 64},csv-label\n{'c' * 63}\n")
        self.assertEqual(rows, [("a" * 64, "label one"), ("b" * 64, "csv-label")])
        self.assertEqual(skipped, 2)
        src = self.tmp / "intel.txt"
        src.write_text("\n".join(["1" * 64, "2" * 64, "3" * 64, "junk", "4" * 10]), encoding="utf-8")
        self.assertEqual(self.loader.import_hash_list(src, actor="admin"), (3, 2))
        self.assertTrue((self.cfg_dir / "hashes" / "intel.txt").exists())
        self.assertIn("Imported intel.txt (3 new SHA-256 hashes, 2 invalid lines skipped)",
                      self.db.list_audit()[0].details)

    def test_reload_all_audits(self) -> None:
        summary = self.loader.reload_all(actor="admin")
        self.assertEqual(summary["yara_rules"], STARTER_RULE_COUNT)
        self.assertEqual(summary["hash_count"], 1)
        self.assertEqual(self.db.list_audit()[0].details,
                         f"Active rules reloaded ({STARTER_RULE_COUNT} YARA, 1 hashes)")


if __name__ == "__main__":
    unittest.main()
