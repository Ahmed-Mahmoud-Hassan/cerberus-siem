"""Parser strategy tests (plan §5.1 / §5.8): Windows XML, Linux syslog, watchdog file events."""
from __future__ import annotations

import json
import re
import sys
import time
import unittest
from datetime import datetime
from pathlib import Path

from src.engines.parsers import (
    PARSERS, FileEventParser, LinuxLogParser, ParseError, RawRecord, WindowsLogParser, parse_record,
    parse_windows_time,
)

FIXTURES = Path(__file__).parent / "fixtures"


def windows_samples() -> dict[str, str]:
    text = (FIXTURES / "windows_events.xml").read_text(encoding="utf-8")
    out: dict[str, str] = {}
    for xml in re.findall(r"<Event xmlns=.*?</Event>", text, flags=re.S):
        eid = re.search(r"<EventID[^>]*>(\d+)</EventID>", xml).group(1)
        out[eid] = xml
    return out


def syslog_lines() -> list[str]:
    return (FIXTURES / "syslog_samples.log").read_text(encoding="utf-8").splitlines()


# Fixed "now" so RFC3164 lines (no year) resolve to 2026 deterministically.
NOW = datetime(2026, 12, 9, 12, 0, 0).timestamp()


class WindowsParserTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.samples = windows_samples()

    def parse(self, eid: str):
        return parse_record(RawRecord(kind="windows", payload=self.samples[eid], host_os="Windows 11"))

    def test_failed_logon_4625(self) -> None:
        ev = self.parse("4625")
        self.assertEqual(ev.event_id, "4625")
        self.assertEqual(ev.event_label, "Failed Logon")
        self.assertEqual(ev.severity, "HIGH")
        self.assertEqual(ev.category, "Auth Failure")
        self.assertEqual(ev.username, "Administrator")
        self.assertEqual(ev.source_ip, "192.168.1.45")
        self.assertEqual(ev.host, "LAB-PC-04")
        self.assertEqual(ev.host_os, "Windows 11")
        self.assertEqual(ev.channel, "Security")
        self.assertIn("Failed login for Administrator from 192.168.1.45", ev.summary)
        raw = json.loads(ev.raw)  # 2D shape: System + EventData fields
        for key in ("Timestamp", "Host", "Channel", "EventID", "TargetUserName", "IpAddress", "Status",
                    "SubStatus", "LogonType"):
            self.assertIn(key, raw)
        self.assertEqual(raw["EventID"], 4625)
        self.assertEqual(raw["Timestamp"], "2026-12-03T00:58:12.410Z")

    def test_successful_logon_4624(self) -> None:
        ev = self.parse("4624")
        self.assertEqual((ev.severity, ev.category, ev.username, ev.source_ip), ("INFO", "Authentication", "m.chen",
                                                                                  "10.0.4.8"))
        self.assertIn("LogonType 10", ev.summary)

    def test_process_creation_4688(self) -> None:
        ev = self.parse("4688")
        self.assertEqual(ev.category, "Process Execution")
        self.assertIn("-enc JABzAD0", ev.process)
        self.assertEqual(ev.username, "y.rabie")

    def test_scriptblock_4104(self) -> None:
        ev = self.parse("4104")
        self.assertEqual(ev.event_label, "Script Block Logging")
        self.assertTrue(ev.summary.startswith("ScriptBlock executed: IEX"))

    def test_sysmon_file_create(self) -> None:
        ev = self.parse("11")
        self.assertEqual(ev.event_id, "SYSMON-11")
        self.assertEqual(ev.event_label, "FileCreate")
        self.assertEqual(ev.category, "File System")
        self.assertEqual(ev.file_path, "C:\\Temp\\setup_patch_x64.exe")
        self.assertEqual(ev.username, "m.chen")
        self.assertEqual(ev.process, "chrome.exe")

    def test_service_installed_7045(self) -> None:
        ev = self.parse("7045")
        self.assertEqual((ev.severity, ev.event_label), ("WARNING", "Service Installed"))
        self.assertIn("PSEXESVC", ev.summary)

    def test_generic_fallback_uses_level_and_message(self) -> None:
        rec = RawRecord(kind="windows", payload=self.samples["7031"],
                        meta={"message": "The Contoso Agent service terminated unexpectedly.\r\n  It has done "
                                         "this 1 time(s)."})
        ev = parse_record(rec)
        self.assertEqual(ev.severity, "HIGH")          # Level 2 = Error
        self.assertEqual(ev.category, "System")
        self.assertEqual(ev.summary, "The Contoso Agent service terminated unexpectedly. It has done this 1 time(s).")
        self.assertIn("Message", json.loads(ev.raw))
        ev2 = parse_record(RawRecord(kind="windows", payload=self.samples["8224"]))
        self.assertEqual((ev2.severity, ev2.category), ("INFO", "Application"))
        self.assertTrue(ev2.summary.startswith("VSS event 8224"))

    @staticmethod
    def win(eid: str, data: dict, channel: str = "Security", provider: str = "Microsoft-Windows-Security-Auditing"):
        return WindowsLogParser().parse(RawRecord(kind="windows", payload={
            "EventID": eid, "SystemTime": "2026-12-03T00:00:00Z", "Channel": channel, "Computer": "X",
            "Provider": provider, "EventData": data}))

    def test_log_cleared_104_checks_provider(self) -> None:
        xml = ("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
               "<Provider Name='Microsoft-Windows-Eventlog'/><EventID>104</EventID><Level>4</Level>"
               "<TimeCreated SystemTime='2026-12-03T00:00:00.000Z'/><EventRecordID>9</EventRecordID>"
               "<Channel>System</Channel><Computer>X</Computer><Security/></System><UserData>"
               "<LogFileCleared xmlns='http://manifests.microsoft.com/win/2004/08/windows/eventlog'>"
               "<SubjectUserName>bob</SubjectUserName><Channel>Application</Channel></LogFileCleared>"
               "</UserData></Event>")
        ev = parse_record(RawRecord(kind="windows", payload=xml))
        self.assertEqual((ev.severity, ev.event_label, ev.username), ("CRITICAL", "Event Log Cleared", "bob"))
        self.assertEqual(ev.summary, "The Application log was cleared by bob")
        other = self.win("104", {"Channel": "Application"}, channel="System", provider="Some-Driver")
        self.assertNotEqual(other.event_label, "Event Log Cleared")   # same id, other provider
        sec = self.win("1102", {"SubjectUserName": "bob"}, provider="Microsoft-Windows-Eventlog")
        self.assertEqual(sec.event_label, "Audit Log Cleared")        # eventlog provider still falls back to "*"

    def test_audit_policy_4719(self) -> None:
        ev = self.win("4719", {"SubjectUserName": "bob", "CategoryId": "%%8273",
                               "AuditPolicyChanges": "%%8448, %%8450"})
        self.assertEqual((ev.severity, ev.event_label), ("HIGH", "Audit Policy Changed"))
        self.assertEqual(ev.summary, "Audit policy changed for Logon/Logoff: Success removed, Failure removed (by bob)")
        added = self.win("4719", {"SubjectUserName": "X$", "CategoryId": "%%8273", "AuditPolicyChanges": "%%8449"})
        self.assertEqual(added.severity, "WARNING")

    def test_group_member_added_names_the_member(self) -> None:
        ev = self.win("4732", {"TargetUserName": "Administrators", "SubjectUserName": "bob",
                               "MemberName": "CN=Jane\\, Doe,CN=Users,DC=lab,DC=local", "MemberSid": "S-1-5-21-1"})
        self.assertEqual(ev.username, "Jane, Doe")
        self.assertEqual(ev.summary, "Member Added to Local Group: Jane, Doe added to Administrators (by bob)")
        local = self.win("4732", {"TargetUserName": "Administrators", "MemberName": "-", "MemberSid": "S-1-5-21-9"})
        self.assertEqual(local.username, "S-1-5-21-9")              # unknown SID, not this machine: kept
        self.win("4720", {"TargetUserName": "new.admin", "TargetSid": "S-1-5-21-77-1009", "SubjectUserName": "bob"})
        later = self.win("4732", {"TargetUserName": "Administrators", "MemberName": "-", "MemberSid": "S-1-5-21-77-1009"})
        self.assertEqual(later.username, "new.admin")               # name learned from the 4720 event

    @unittest.skipUnless(sys.platform == "win32", "local SID lookup is Windows-only")
    def test_group_member_sid_resolved_on_this_machine(self) -> None:
        from src.engines.parsers import local_hostname
        ev = WindowsLogParser().parse(RawRecord(kind="windows", payload={
            "EventID": "4732", "SystemTime": "2026-12-03T00:00:00Z", "Channel": "Security",
            "Computer": local_hostname(), "EventData": {"TargetUserName": "Remote Desktop Users", "MemberName": "-",
                                                        "MemberSid": "S-1-5-32-544"}}))
        self.assertEqual(ev.username, "Administrators")             # well-known SID, resolvable everywhere

    def test_sysmon_process_access_and_registry_set(self) -> None:
        sm = "Microsoft-Windows-Sysmon"
        ev = parse_record(RawRecord(kind="windows", payload={
            "EventID": "10", "SystemTime": "2026-12-03T00:00:00Z", "Channel": "Microsoft-Windows-Sysmon/Operational",
            "Computer": "X", "Provider": sm, "EventData": {
                "SourceImage": "C:\\Tools\\t.exe", "TargetImage": "C:\\Windows\\system32\\lsass.exe",
                "GrantedAccess": "0x1010", "SourceUser": "LAB\\bob", "SourceProcessId": "42"}}))
        self.assertEqual((ev.event_id, ev.category, ev.username, ev.pid), ("SYSMON-10", "Process Access", "bob", 42))
        self.assertEqual(ev.summary, "t.exe opened lsass.exe (access 0x1010)")
        reg = parse_record(RawRecord(kind="windows", payload={
            "EventID": "13", "SystemTime": "2026-12-03T00:00:00Z", "Channel": "Microsoft-Windows-Sysmon/Operational",
            "Computer": "X", "Provider": sm, "EventData": {
                "TargetObject": "HKU\\S-1\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\x", "Details": "C:\\a.exe",
                "Image": "C:\\Windows\\regedit.exe", "User": "LAB\\bob"}}))
        self.assertEqual((reg.event_id, reg.category, reg.process), ("SYSMON-13", "Registry", "regedit.exe"))
        self.assertIn("CurrentVersion\\Run\\x = C:\\a.exe", reg.summary)

    def test_defender_events(self) -> None:
        df, ch = "Microsoft-Windows-Windows Defender", "Microsoft-Windows-Windows Defender/Operational"
        det = self.win("1117", {"Threat Name": "Trojan:Win32/X", "Action Name": "Quarantine",
                                "Path": "file:_C:\\Users\\bob\\Downloads\\a.exe; process:_pid:12,ProcessStart:1",
                                "Detection User": "LAB\\bob", "Process Name": "Unknown"}, channel=ch, provider=df)
        self.assertEqual((det.file_path, det.username, det.process, det.category),
                         ("C:\\Users\\bob\\Downloads\\a.exe", "bob", None, "Malware"))
        self.assertEqual(det.summary, "Microsoft Defender detected Trojan:Win32/X in C:\\Users\\bob\\Downloads\\a.exe "
                                      "(action: Quarantine)")
        arc = self.win("1116", {"Threat Name": "T", "Path": "containerfile:_C:\\d\\x.zip; file:_C:\\d\\x.zip->a.exe"},
                       channel=ch, provider=df)
        self.assertEqual(arc.file_path, "C:\\d\\x.zip")
        off = self.win("5001", {}, channel=ch, provider=df)
        self.assertEqual((off.severity, off.event_label), ("HIGH", "Defender Real-time Protection Disabled"))
        cfg = self.win("5007", {"Old Value": "HKLM\\...\\X = 0x1", "New Value": ""}, channel=ch, provider=df)
        self.assertEqual(cfg.summary, "Defender setting changed: removed HKLM\\...\\X = 0x1")
        # the same ids from another provider are not Defender events
        self.assertNotEqual(self.win("1116", {"Threat Name": "T"}, channel="Application", provider="Other").category,
                            "Malware")

    def test_dict_payload(self) -> None:
        ev = WindowsLogParser().parse(RawRecord(kind="windows", payload={
            "EventID": "4625", "SystemTime": "2026-12-03T00:00:00Z", "Channel": "Security", "Computer": "X",
            "EventData": {"TargetUserName": "bob", "IpAddress": "1.2.3.4"}}))
        self.assertEqual((ev.username, ev.source_ip, ev.severity), ("bob", "1.2.3.4", "HIGH"))

    def test_malformed_windows_input_raises(self) -> None:
        p = WindowsLogParser()
        for bad in ("<Event><broken>", "<Event xmlns='x'><Foo/></Event>", 12345):
            with self.assertRaises(ParseError):
                p.parse(RawRecord(kind="windows", payload=bad))
        with self.assertRaises(ParseError):
            p.parse(RawRecord(kind="windows", payload={"EventID": "abc", "SystemTime": "2026-01-01T00:00:00Z"}))
        self.assertIsNone(p.parse(RawRecord(kind="windows", payload="   ")))

    def test_fast_path_matches_full_xml_parser(self) -> None:
        from src.engines import parsers
        for eid, xml in self.samples.items():
            with self.subTest(event=eid):
                fast = parsers._fast_windows_xml(xml)
                orig = parsers._fast_windows_xml
                parsers._fast_windows_xml = lambda _x: None   # force the ElementTree path
                try:
                    full = parsers.windows_xml_to_dict(xml)
                finally:
                    parsers._fast_windows_xml = orig
                if fast is not None:
                    self.assertEqual(fast, full)
        # entities and unnamed <Data> fall back to the full parser (or decode identically)
        tricky = self.samples["4625"].replace("Administrator", "Admin&amp;&lt;x&gt;")
        self.assertEqual(parsers.windows_xml_to_dict(tricky)["EventData"]["TargetUserName"], "Admin&<x>")
        self.assertIsNone(parsers._fast_windows_xml(self.samples["8224"]))  # unnamed <Data>

    def test_windows_time_precision(self) -> None:
        ts = parse_windows_time("2026-12-09T10:10:29.6149306Z")
        self.assertAlmostEqual(ts % 1, 0.6149306, places=5)


class LinuxParserTests(unittest.TestCase):
    def setUp(self) -> None:
        self.parser = LinuxLogParser(now=lambda: NOW)
        self.lines = syslog_lines()

    def parse(self, line: str, channel: str | None = None):
        return self.parser.parse(RawRecord(kind="linux", payload=line, channel=channel))

    def find(self, needle: str) -> str:
        return next(ln for ln in self.lines if needle in ln)

    def test_ssh_failed_invalid_user(self) -> None:
        ev = self.parse(self.find("invalid user deploy"), "auth.log")
        self.assertEqual((ev.severity, ev.category, ev.username, ev.source_ip),
                         ("HIGH", "Authentication", "deploy", "10.0.4.22"))
        self.assertEqual(ev.summary, "Failed SSH password for invalid user deploy from 10.0.4.22")
        self.assertEqual((ev.event_id, ev.event_label, ev.host, ev.channel),
                         ("sshd", "Failed Password", "ubuntu-node-01", "auth.log"))
        self.assertEqual(datetime.fromtimestamp(ev.ts).strftime("%Y-%m-%d %H:%M:%S"), "2026-12-03 00:55:19")
        self.assertEqual(ev.raw, self.find("invalid user deploy"))

    def test_ssh_failed_root(self) -> None:
        ev = self.parse(self.find("for root from"))
        self.assertEqual((ev.username, ev.source_ip, ev.severity), ("root", "203.0.113.9", "HIGH"))

    def test_invalid_user(self) -> None:
        ev = self.parse(self.find("Invalid user admin"))
        self.assertEqual((ev.severity, ev.event_label, ev.username, ev.source_ip),
                         ("WARNING", "Invalid User", "admin", "198.51.100.7"))

    def test_ssh_accepted(self) -> None:
        ev = self.parse(self.find("Accepted publickey"))
        self.assertEqual((ev.severity, ev.username, ev.source_ip), ("INFO", "ci-runner", "10.0.4.15"))

    def test_sudo_auth_failure_and_attempts_and_command(self) -> None:
        ev = self.parse(self.find("pam_unix(sudo:auth)"))
        self.assertEqual((ev.severity, ev.username, ev.event_label), ("WARNING", "deploy", "Authentication Failure"))
        ev = self.parse(self.find("incorrect password attempts"))
        self.assertEqual((ev.severity, ev.event_label, ev.username), ("WARNING", "Sudo Failure", "deploy"))
        ev = self.parse(self.find("systemctl restart nginx"))
        self.assertEqual((ev.severity, ev.event_label, ev.username), ("INFO", "Sudo Command", "ubuntu"))
        self.assertIn("COMMAND=/usr/bin/systemctl restart nginx", ev.summary)

    def test_cron(self) -> None:
        ev = self.parse(self.find("CRON["))
        self.assertEqual((ev.category, ev.username, ev.process), ("System", "root", "/usr/local/bin/healthcheck.sh"))
        self.assertEqual(ev.summary, "CRON[4120]: (root) CMD (/usr/local/bin/healthcheck.sh)")

    def test_ufw_allow_and_block(self) -> None:
        ev = self.parse(self.find("[UFW ALLOW]"))
        self.assertEqual((ev.category, ev.severity, ev.source_ip), ("Firewall", "INFO", "192.168.1.45"))
        self.assertEqual(ev.summary, "UFW ALLOW IN=eth0 SRC=192.168.1.45 DPT=445 PROTO=TCP")
        ev = self.parse(self.find("[UFW BLOCK]"))
        self.assertEqual((ev.severity, ev.source_ip), ("WARNING", "203.0.113.50"))

    def test_iso_and_rfc5424_formats(self) -> None:
        ev = self.parse(self.find("Daily apt download"))
        self.assertEqual((ev.host, ev.event_id, ev.severity, ev.category), ("ubuntu-node-02", "systemd", "INFO", "System"))
        self.assertEqual(datetime.fromtimestamp(ev.ts).astimezone().utcoffset() is not None, True)
        ev = self.parse(self.find("<34>1"))
        self.assertEqual((ev.username, ev.source_ip, ev.severity), ("alice", "192.0.2.10", "HIGH"))

    def test_new_user_and_generic_high(self) -> None:
        ev = self.parse(self.find("new user: name=backdoor"))
        self.assertEqual((ev.category, ev.username, ev.severity), ("Account Management", "backdoor", "WARNING"))
        ev = self.parse(self.find("Out of memory"))
        self.assertEqual(ev.severity, "HIGH")

    def test_every_fixture_line_parses(self) -> None:
        for line in self.lines:
            with self.subTest(line=line[:60]):
                self.assertIsNotNone(self.parse(line))

    def test_malformed_lines_raise(self) -> None:
        for bad in ("garbage without a syslog header", "Foo 99 99:99:99 host prog: msg", "2026-13-45T99:00:00Z h p: x"):
            with self.subTest(bad=bad), self.assertRaises(ParseError):
                self.parse(bad)
        self.assertIsNone(self.parse(""))

    def test_year_rollover(self) -> None:
        jan = LinuxLogParser(now=lambda: datetime(2027, 1, 2, 0, 0, 0).timestamp())
        ev = jan.parse(RawRecord(kind="linux", payload="Dec 31 23:59:59 h sshd[1]: Accepted password for a from 1.1.1.1 port 1"))
        self.assertEqual(datetime.fromtimestamp(ev.ts).year, 2026)


class FileEventParserTests(unittest.TestCase):
    def test_created_event(self) -> None:
        p = FileEventParser(os_source="Windows")
        ev = p.parse(RawRecord(kind="file", payload={"event": "created", "path": "C:\\Temp\\cerb_test.exe",
                                                      "size": 2_516_582, "user": "m.chen", "ts": time.time()},
                               host="LAB-PC-04"))
        self.assertEqual((ev.category, ev.event_id, ev.event_label), ("File System", "FILE-11", "FileCreate"))
        self.assertEqual(ev.file_path, "C:\\Temp\\cerb_test.exe")
        self.assertEqual(ev.summary, "Created C:\\Temp\\cerb_test.exe (2.4 MB)")
        self.assertEqual(json.loads(ev.raw)["TargetFilename"], "C:\\Temp\\cerb_test.exe")

    def test_moved_event_and_bad_payload(self) -> None:
        p = FileEventParser(os_source="Linux")
        ev = p.parse(RawRecord(kind="file", payload={"event": "moved", "path": "/tmp/x.sh", "src_path": "/tmp/x.part"}))
        self.assertEqual((ev.event_label, ev.os_source), ("FileRename", "Linux"))
        with self.assertRaises(ParseError):
            p.parse(RawRecord(kind="file", payload={"no": "path"}))

    def test_registry(self) -> None:
        self.assertEqual(set(PARSERS), {"windows", "linux", "file", "event"})
        with self.assertRaises(ParseError):
            parse_record(RawRecord(kind="nope", payload=""))


if __name__ == "__main__":
    unittest.main()
