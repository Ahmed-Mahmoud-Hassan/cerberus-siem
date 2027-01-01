"""Phase 1 — Sigma evaluator: every modifier and condition form, rejection of invalid rules,
inferred defaults for a rule without a ``cerberus:`` block. Pure Python."""
from __future__ import annotations

import copy
import json
import shutil
import tempfile
import textwrap
import unittest
from pathlib import Path

from src.core import paths
from src.core.config_loader import DEFAULT_THRESHOLDS
from src.core.models import LogEvent
from src.engines import sigma_rules as sg
from src.engines.detection_engine import DetectionEngine


def ev(raw: dict | str, **kw) -> LogEvent:
    base = dict(ts=1_800_000_000.0, severity="INFO", os_source="Windows", category="Process Execution",
                summary="s", raw=raw if isinstance(raw, str) else json.dumps(raw), channel="Security",
                event_id="4688", host="LAB-PC-04")
    base.update(kw)
    return LogEvent(**base)


def rule(detection: str, extra: str = "", logsource: str = "product: windows\n  category: process_creation"
         ) -> sg.SigmaRuleDef:
    text = (f"title: T\nid: 11111111-2222-3333-4444-555555555555\nlevel: medium\n"
            f"logsource:\n  {logsource}\ndetection:\n{textwrap.indent(textwrap.dedent(detection), '  ')}\n{extra}")
    (r,) = sg.load_rule_text(text, "t.yml")
    return r


def hit(r: sg.SigmaRuleDef, e: LogEvent) -> bool:
    return r.matches(sg.EventView(e))


CMD = {"CommandLine": "C:\\Windows\\System32\\cmd.exe /c whoami /all", "NewProcessName": "C:\\Windows\\System32\\cmd.exe",
       "ParentProcessName": "C:\\Program Files\\Microsoft Office\\WINWORD.EXE"}


class ModifierTests(unittest.TestCase):
    def test_exact_is_case_insensitive_and_globs(self) -> None:
        self.assertTrue(hit(rule("s:\n  Image: 'c:\\windows\\system32\\CMD.EXE'\ncondition: s"), ev(CMD)))
        self.assertTrue(hit(rule("s:\n  Image: '*\\cmd.e?e'\ncondition: s"), ev(CMD)))
        self.assertFalse(hit(rule("s:\n  Image: 'cmd.exe'\ncondition: s"), ev(CMD)))

    def test_contains_startswith_endswith(self) -> None:
        self.assertTrue(hit(rule("s:\n  CommandLine|contains: 'WHOAMI'\ncondition: s"), ev(CMD)))
        self.assertTrue(hit(rule("s:\n  CommandLine|startswith: 'c:\\windows\\'\ncondition: s"), ev(CMD)))
        self.assertTrue(hit(rule("s:\n  CommandLine|endswith: '/ALL'\ncondition: s"), ev(CMD)))
        self.assertFalse(hit(rule("s:\n  CommandLine|startswith: 'whoami'\ncondition: s"), ev(CMD)))

    def test_literal_fast_path_matches_like_the_regex_path(self) -> None:
        # plain literals use a substring test; a wildcard inside the value keeps the regex path
        e = ev({"CommandLine": "line one\nWhoAmI /ALL\nline three"})
        for detection, want in (("CommandLine|contains: 'whoami /all'", True),
                                ("CommandLine|contains|cased: 'whoami'", False),
                                ("CommandLine|contains|cased: 'WhoAmI'", True),
                                ("CommandLine|startswith: 'LINE ONE'", True),
                                ("CommandLine|endswith: 'THREE'", True),
                                ("CommandLine|contains: 'whoami*three'", True),
                                ("CommandLine|contains: 'whoami?/all'", True),
                                ("CommandLine|contains: 'whoami*nope'", False)):
            with self.subTest(detection):
                self.assertEqual(hit(rule(f"s:\n  {detection}\ncondition: s"), e), want)
        a, b = "x" * 50 + "NEEDLE", "x" * 50 + "other"       # lowercase cache must not leak across texts
        r = rule("s:\n  CommandLine|contains: 'needle'\ncondition: s")
        self.assertEqual([hit(r, ev({"CommandLine": t})) for t in (a, b, a)], [True, False, True])

    def test_linux_rule_indexed_by_program(self) -> None:
        text = textwrap.dedent("""\
            title: Useradd
            logsource:
              product: linux
              service: auth
            detection:
              program:
                event_id: useradd
              keywords:
                - 'new user'
              condition: program and keywords
            level: low
            """)
        (r,) = sg.load_rule_text(text, "u.yml")
        self.assertEqual(r.dispatch, [("Linux", None, "useradd")])
        (any_prog,) = sg.load_rule_text(text.replace("program and keywords", "program or keywords"), "u.yml")
        self.assertEqual(any_prog.dispatch, [("Linux", None, None)])     # top-level OR: not narrowed

    def test_trailing_backslash_before_added_wildcard(self) -> None:
        # '\System32\' + contains → '*\System32\*': the backslash stays literal, the '*' stays a wildcard.
        self.assertTrue(hit(rule("s:\n  Image|contains: '\\System32\\'\ncondition: s"), ev(CMD)))
        self.assertTrue(hit(rule("s:\n  Image|startswith: 'C:\\Windows\\'\ncondition: s"), ev(CMD)))

    def test_escaped_wildcard_is_literal(self) -> None:
        e = ev({"CommandLine": "dir *.txt"})
        self.assertTrue(hit(rule("s:\n  CommandLine|endswith: '\\*.txt'\ncondition: s"), e))
        self.assertFalse(hit(rule("s:\n  CommandLine|endswith: '\\*.txt'\ncondition: s"),
                             ev({"CommandLine": "dir a.txt"})))

    def test_value_lists_any_and_all(self) -> None:
        self.assertTrue(hit(rule("s:\n  CommandLine|contains:\n    - nope\n    - whoami\ncondition: s"), ev(CMD)))
        self.assertTrue(hit(rule("s:\n  CommandLine|contains|all:\n    - cmd\n    - whoami\ncondition: s"),
                            ev(CMD)))
        self.assertFalse(hit(rule("s:\n  CommandLine|contains|all:\n    - cmd\n    - nope\ncondition: s"),
                             ev(CMD)))

    def test_re_and_case_flags(self) -> None:
        self.assertTrue(hit(rule("s:\n  CommandLine|re: 'whoami\\s+/all$'\ncondition: s"), ev(CMD)))
        self.assertFalse(hit(rule("s:\n  CommandLine|re: 'WHOAMI'\ncondition: s"), ev(CMD)))
        self.assertTrue(hit(rule("s:\n  CommandLine|re|i: 'WHOAMI'\ncondition: s"), ev(CMD)))

    def test_cased(self) -> None:
        self.assertFalse(hit(rule("s:\n  CommandLine|contains|cased: 'WHOAMI'\ncondition: s"), ev(CMD)))
        self.assertTrue(hit(rule("s:\n  CommandLine|contains|cased: 'whoami'\ncondition: s"), ev(CMD)))

    def test_windash(self) -> None:
        r = rule("s:\n  CommandLine|windash|contains: ' -urlcache'\ncondition: s")
        for cmd in ("certutil -urlcache -f x", "certutil /urlcache -f x", "certutil \u2013urlcache -f x"):
            self.assertTrue(hit(r, ev({"CommandLine": cmd})), cmd)

    def test_null(self) -> None:
        r = rule("s:\n  ParentProcessName: null\ncondition: s")
        self.assertTrue(hit(r, ev({"CommandLine": "x"})))
        self.assertFalse(hit(r, ev(CMD)))

    def test_numbers_match_as_text(self) -> None:
        self.assertTrue(hit(rule("s:\n  EventID: 4688\ncondition: s"), ev(CMD)))
        self.assertTrue(hit(rule("s:\n  EventID:\n    - 1\n    - 4688\ncondition: s"), ev(CMD)))

    def test_keywords_and_list_of_maps(self) -> None:
        self.assertTrue(hit(rule("keywords:\n  - 'whoami /all'\ncondition: keywords"), ev(CMD)))
        self.assertTrue(hit(rule("s:\n  - Image|endswith: '\\nope.exe'\n  - Image|endswith: '\\cmd.exe'\n"
                                 "condition: s"), ev(CMD)))

    def test_field_resolution_alias_and_normalized(self) -> None:
        # Sigma 'Image' / 'ParentImage' → Security-log NewProcessName / ParentProcessName
        self.assertTrue(hit(rule("s:\n  ParentImage|endswith: '\\winword.exe'\ncondition: s"), ev(CMD)))
        # normalized LogEvent attribute when the raw event lacks the field (Linux line, sudo command)
        linux = ev("Jan 15 08:00:00 h sudo: bob : COMMAND=/usr/bin/id", os_source="Linux", channel="auth.log",
                   event_id="sudo", command_line="/usr/bin/id", username="bob")
        self.assertTrue(hit(rule("s:\n  CommandLine: '/usr/bin/id'\n  User: bob\ncondition: s",
                                 logsource="product: linux\n  service: sudo"), linux))


class ConditionTests(unittest.TestCase):
    DET = ("a:\n  CommandLine|contains: whoami\nb:\n  CommandLine|contains: nope\n"
           "sel_x:\n  Image|endswith: '\\cmd.exe'\nsel_y:\n  ParentImage|endswith: '\\winword.exe'\n")

    def check(self, cond: str, expected: bool) -> None:
        with self.subTest(cond=cond):
            self.assertEqual(hit(rule(self.DET + f"condition: {cond}"), ev(CMD)), expected)

    def test_boolean_operators_and_precedence(self) -> None:
        self.check("a and not b", True)
        self.check("a and b", False)
        self.check("b or a", True)
        self.check("not a", False)
        self.check("b or a and not b", True)          # and binds tighter than or
        self.check("(b or a) and not (b and a)", True)
        self.check("not (a or b)", False)

    def test_quantifiers(self) -> None:
        self.check("1 of sel_*", True)
        self.check("all of sel_*", True)
        self.check("all of them", False)               # b does not match
        self.check("1 of them", True)
        self.check("all of sel_* and not b", True)


class InvalidRuleTests(unittest.TestCase):
    def rejects(self, text: str, fragment: str) -> None:
        with self.subTest(fragment=fragment):
            with self.assertRaises(sg.SigmaError) as cm:
                sg.load_rule_text(text, "bad_rule.yml")
            msg = str(cm.exception)
            self.assertIn("bad_rule.yml", msg)
            self.assertIn(fragment, msg)

    def test_rejections_name_the_file_and_problem(self) -> None:
        good = "title: T\nlogsource:\n  category: process_creation\ndetection:\n  s:\n    Image: x\n  condition: s\n"
        self.rejects("title: [unclosed\n", "invalid YAML")
        self.rejects(good.replace("Image: x", "Image|expand: x"), "modifier 'expand' is not supported")
        self.rejects(good.replace("Image: x", "Image|bogus: x"), "unknown modifier")
        self.rejects(good.replace("Image: x", "Image|re: '([a-'"), "bad regular expression")
        self.rejects(good + "tags:\n  - attack.t10\n", "malformed ATT&CK technique tag")
        self.rejects(good.replace("condition: s", "condition: s and missing"), "unknown selection")
        self.rejects(good.replace("condition: s", "condition: s | count() > 5"), "aggregation")
        self.rejects(good.replace("condition: s", "condition: s and"), "ends unexpectedly")
        self.rejects(good + "level: severe\n", "unknown level")
        self.rejects(good.replace("category: process_creation", "category: image_load"),
                     "logsource.category: 'image_load' events are not collected")
        self.rejects("title: T\nlogsource: {}\n", "missing required key 'detection'")
        self.rejects(good + "cerberus:\n  requires: [teleport]\n", "unknown telemetry flag")

    def test_invalid_file_never_stops_the_engine(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="cerberus_sigma_"))
        try:
            (tmp / "broken.yml").write_text("title: [unclosed\n", encoding="utf-8")
            eng = DetectionEngine(copy.deepcopy(DEFAULT_THRESHOLDS),
                                  sigma_dirs=[(paths.BUILTIN_SIGMA_DIR, True), (tmp, False)])
            self.assertTrue(any("broken.yml" in e for e in eng.sigma_errors))
            self.assertTrue(any(r["rule_id"] == "SIGMA_PS_CRADLE_01" for r in eng.active_rules()))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_well_formed_technique_outside_catalogue_loads(self) -> None:
        good = ("title: T\nlogsource:\n  category: process_creation\ndetection:\n  s:\n    Image: x\n"
                "  condition: s\ntags:\n  - attack.credential_access\n  - attack.t1558.003\n")
        (r,) = sg.load_rule_text(good, "lsass.yml")
        self.assertEqual(r.unknown_techniques, ["T1558.003"])
        self.assertEqual([(t.technique_id, t.tactic) for t in r.mitre], [("T1558.003", "credential-access")])


class BuiltinRuleTests(unittest.TestCase):
    def test_all_builtin_rules_load(self) -> None:
        report = sg.load_rule_dirs([(paths.BUILTIN_SIGMA_DIR, True)])
        self.assertEqual(report.errors, [])
        files = {p.name for p in paths.BUILTIN_SIGMA_DIR.glob("*.yml")}
        self.assertEqual({Path(r.path).name for r in report.rules}, files)
        for r in report.rules:
            self.assertTrue(r.builtin)
            if getattr(r, "generate", True) is False and not hasattr(r, "rule_refs"):
                # building block of a correlation: raises no alert, so it carries no ATT&CK tag
                self.assertFalse(r.mitre, r.rule_id)
                continue
            self.assertTrue(r.mitre and not r.unknown_techniques, r.rule_id)


PLAIN = """\
title: Whoami Discovery
id: 0f0e0d0c-0b0a-4909-8807-060504030201
description: whoami run with /all.
status: experimental
level: low
tags:
  - attack.discovery
  - attack.t1033
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\\whoami.exe'
    CommandLine|contains: '/all'
  condition: selection
falsepositives:
  - Administrators checking their own token
"""


class NoExtensionBlockTests(unittest.TestCase):
    """A rule without ``cerberus:`` loads with every default from PROGRESS_PLAN §2.5 and fires."""

    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="cerberus_sigma_plain_"))
        (self.tmp / "whoami.yml").write_text(PLAIN, encoding="utf-8")

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_inferred_defaults(self) -> None:
        (r,) = sg.load_rule_text(PLAIN, "whoami.yml")
        self.assertEqual(r.category, "Discovery")                   # from the tactic tag
        self.assertEqual(r.requires, ["cmdline_auditing|sysmon"])   # from logsource category
        self.assertEqual(r.dedup_key, "{rule_id}|{host}|{user}")
        self.assertEqual(r.cooldown_seconds, 300)
        self.assertEqual(r.summary_template, "Whoami Discovery on {host}{by_user}")
        self.assertEqual(r.guidance_what, "whoami run with /all.")
        self.assertEqual(r.guidance_steps, ["Check whether this is expected: Administrators checking their own token"])
        self.assertEqual(r.rule_id, "SIGMA_0F0E0D0C")
        self.assertEqual(set(r.inferred), {"rule_id", "category", "requires", "dedup", "summary", "guidance"})
        self.assertEqual([(t.technique_id, t.tactic, t.primary) for t in r.mitre], [("T1033", "discovery", True)])

    def test_tactic_tag_sets_category(self) -> None:
        (r,) = sg.load_rule_text(PLAIN.replace("attack.discovery", "attack.persistence"), "p.yml")
        self.assertEqual(r.category, "Persistence")

    def test_untagged_rule_loads(self) -> None:
        text = PLAIN.replace("tags:\n  - attack.discovery\n  - attack.t1033\n", "")
        (r,) = sg.load_rule_text(text, "untagged.yml")
        self.assertEqual((r.mitre, r.category), ([], "Custom Detection"))

    def test_fires_on_fixture_with_inferred_summary_and_dedup(self) -> None:
        eng = DetectionEngine(copy.deepcopy(DEFAULT_THRESHOLDS), sigma_dirs=[(self.tmp, False)])
        row = next(r for r in eng.active_rules() if r["rule_id"] == "SIGMA_0F0E0D0C")
        self.assertIn("category", row["inferred"])
        e1 = ev({"NewProcessName": "C:\\Windows\\System32\\whoami.exe", "CommandLine": "whoami /all"},
                username="j.doe", command_line="whoami /all")
        e2 = ev({"NewProcessName": "C:\\Windows\\System32\\whoami.exe", "CommandLine": "whoami /all"},
                username="j.doe", command_line="whoami /all", ts=1_800_000_060.0)
        out = eng.evaluate([e1, e2])
        mine = [p for p in out.alerts if p.alert.rule_id == "SIGMA_0F0E0D0C"]
        self.assertEqual(len(mine), 1)                               # 2nd hit inside the 300 s cooldown
        a = mine[0].alert
        self.assertEqual((a.severity, a.category, a.severity_score), ("LOW", "Discovery", 30))
        self.assertEqual(a.summary, "Whoami Discovery on LAB-PC-04 by j.doe")
        self.assertEqual(a.dedup_key, "SIGMA|SIGMA_0F0E0D0C|LAB-PC-04|j.doe")
        self.assertEqual(json.loads(a.evidence_json)["guidance"]["what"], "whoami run with /all.")
        self.assertEqual(e1.rule_match, "Whoami Discovery")


if __name__ == "__main__":
    unittest.main()
