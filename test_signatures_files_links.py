"""Signatures (item 68), dangerous files (69) and link checks (70). PowerShell, Defender and processes are
faked; files are made in a temp folder; no link is opened."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

import app_signatures as sig
import audit_common
import file_risks as files
import link_check as links
import privacy_audit
from privacy_audit import HKCU, SZ
from test_privacy_audit import FakeRegistry


class Signatures(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.paths = {}
        for name in ("good.exe", "bare.exe", "changed.exe", "odd.exe"):
            self.paths[name] = self.root / name
            self.paths[name].write_bytes(b"MZ")
        self.downloads = self.root / "Downloads"
        self.downloads.mkdir()
        self.paths["dl.exe"] = self.downloads / "dl.exe"
        self.paths["dl.exe"].write_bytes(b"MZ")
        self.calls = []
        statuses = {"good.exe": "Valid", "bare.exe": "NotSigned", "changed.exe": "HashMismatch",
                    "odd.exe": "UnknownError", "dl.exe": "NotSigned"}

        def fake_ps(script, timeout=60):
            import base64, json, re
            self.calls.append(script)
            encoded = re.search(r"FromBase64String\('([^']+)'\)", script).group(1)
            paths = json.loads(base64.b64decode(encoded))
            return [{"path": path, "status": statuses[Path(path).name], "signer": "Maker" if
                     statuses[Path(path).name] == "Valid" else "", "os": False} for path in paths]

        for patch in (mock.patch.object(audit_common, "powershell_json", side_effect=fake_ps),
                      mock.patch.object(privacy_audit, "suspicious",
                                        side_effect=lambda path: str(self.downloads) in str(path))):
            patch.start()
            self.addCleanup(patch.stop)

    def test_statuses_and_findings(self):
        rows = [(name, str(path)) for name, path in self.paths.items()]
        found = sig.findings_for("autostart", rows, sig.signatures(path for _n, path in rows), "Автозагрузка")
        by_id = {item.id: item for item in found}
        self.assertEqual(by_id["autostart.changed"].level, "high")
        self.assertEqual([e.name for e in by_id["autostart.unsigned_temp"].entries], ["dl.exe"])
        self.assertEqual(by_id["autostart.untrusted"].level, "medium")
        self.assertEqual([e.name for e in by_id["autostart.unsigned"].entries], ["bare.exe"])
        self.assertEqual(by_id["autostart.unsigned"].level, "low")      # unsigned is not proof of harm
        self.assertIn("хорошие бесплатные программы не подписаны", by_id["autostart.unsigned"].advice)

    def test_paths_with_quotes_are_passed_safely_and_in_chunks(self):
        with mock.patch.object(sig, "CHUNK", 2):
            result = sig.signatures([str(path) for path in self.paths.values()] + [str(self.root / "missing.exe")])
        self.assertEqual(len(result), 5)
        self.assertEqual(len(self.calls), 3)
        self.assertNotIn(str(self.root), "".join(self.calls))          # paths travel only base64-encoded

    def test_autostart_skips_store_apps_and_reports_missing_files(self):
        entries = [(privacy_audit.HKCU, "Good", self.paths["good.exe"], True, None),
                   (privacy_audit.HKCU, "Off", self.paths["bare.exe"], False, None),
                   (privacy_audit.HKCU, "Gone", self.root / "gone.exe", True, None)]
        services = [("svc", "Store", r"C:\Program Files\WindowsApps\x\app.exe", "running", "automatic")]
        with mock.patch.object(privacy_audit, "startup_entries", return_value=entries), \
                mock.patch.object(privacy_audit, "services", return_value=services):
            found = sig.check_autostart()
        ids = {item.id for item in found}
        self.assertEqual(ids, {"autostart.missing"})
        self.assertTrue(sig.packaged(r"C:\Program Files\WindowsApps\x\app.exe"))

    def test_running_programs_skip_windows_folder(self):
        class Proc:
            def __init__(self, exe):
                self.info = {"exe": exe, "name": Path(exe).name}
        procs = [Proc(os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "explorer.exe")),
                 Proc(str(self.paths["bare.exe"])), Proc(str(self.paths["bare.exe"]))]
        with mock.patch("psutil.process_iter", return_value=procs):
            self.assertEqual(sig.running_programs(), [("bare.exe", str(self.paths["bare.exe"]))])

    def test_powershell_failure_becomes_unavailable(self):
        with mock.patch.object(sig, "check_autostart", side_effect=OSError("no PowerShell")), \
                mock.patch.object(sig, "check_running", return_value=[]):
            found, states = sig.run()
        self.assertEqual(states["autostart"], privacy_audit.UNAVAILABLE)
        self.assertEqual(states["running"], privacy_audit.CHECKED)


class Files(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def make(self, name, zone=None, url=""):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"data")
        if zone is not None:
            try:
                with open(str(path) + ":Zone.Identifier", "w", encoding="utf-8") as stream:
                    stream.write(f"[ZoneTransfer]\nZoneId={zone}\nHostUrl={url}\n")
            except OSError:
                self.skipTest("this file system has no alternate data streams")
        return path

    def test_disguised_names(self):
        self.assertIn(files.DISGUISED, files.inspect(self.root / "invoice.pdf.exe").kinds)
        self.assertIn(files.DISGUISED, files.inspect(self.root / "photo\u202egpj.exe").kinds)
        self.assertIn(files.DISGUISED, files.inspect(self.root / "report.pdf          .exe").kinds)
        self.assertEqual(files.inspect(self.root / "setup-1.2.3.exe").kinds, [files.EXECUTABLE_KIND])
        self.assertEqual(files.inspect(self.root / "notes.txt").kinds, [])
        self.assertEqual(files.inspect(self.root / "budget.xlsm").kinds, [files.MACRO_KIND])
        self.assertEqual(files.inspect(self.root / "disk.iso").kinds, [files.CONTAINER_KIND])

    def test_mark_of_the_web_shows_host_only(self):
        path = self.make("tool.exe", 3, "https://cdn.example.com/get?token=SECRET123")
        risk = files.inspect(path)
        self.assertTrue(risk.from_internet)
        self.assertEqual(risk.host, "cdn.example.com")
        self.assertNotIn("SECRET123", repr(risk))
        self.assertIsNone(files.inspect(self.make("local.exe")).zone)

    def test_folder_findings(self):
        self.make("a.pdf.exe")
        self.make("installer.msi", 3, "https://example.com/i.msi")
        self.make("doc.docm")
        self.make("cd.iso")
        self.make("photo.jpg")
        self.make("deep/one/two/hidden.exe")          # deeper than DEPTH
        found = files.check_folder(self.root)
        by_id = {item.id: item for item in found}
        self.assertEqual(by_id["files.disguised"].level, "high")
        self.assertEqual(by_id["files.executables"].level, "medium")
        self.assertEqual(by_id["files.macro"].level, "medium")
        self.assertEqual(by_id["files.images"].level, "low")
        self.assertNotIn("hidden.exe", repr(by_id["files.executables"].entries))
        self.assertIn("файлы не открываются", by_id["files.scanned"].details)

    def test_limit_marks_incomplete(self):
        for index in range(5):
            self.make(f"f{index}.txt")
        risks, seen, complete = files.scan(self.root, limit=3)
        self.assertFalse(complete)

    def test_missing_folder_is_unavailable(self):
        found, states = files.run(folder=self.root / "nope")
        self.assertEqual(states["files"], privacy_audit.UNAVAILABLE)

    def test_downloads_folder_from_registry(self):
        reg = FakeRegistry()
        reg.key(HKCU, r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders")[
            "{374DE290-123F-4565-9164-39C4925E467B}"] = (SZ, str(self.root))
        with mock.patch.object(privacy_audit, "REG", reg):
            self.assertEqual(files.downloads_folder(), self.root)

    def test_defender_scan_turns_remediation_off(self):
        done = subprocess.CompletedProcess([], 2, b"Threat found", b"")
        with mock.patch.object(files, "mpcmdrun", return_value=r"C:\x\MpCmdRun.exe"), \
                mock.patch("subprocess.run", return_value=done) as run:
            state, _output = files.defender_scan(self.root / "x.exe")
        self.assertEqual(state, files.THREAT)
        self.assertIn("-DisableRemediation", run.call_args[0][0])
        with mock.patch.object(files, "mpcmdrun", return_value=None):
            self.assertEqual(files.defender_scan("x")[0], files.NO_SCANNER)


class Links(unittest.TestCase):
    def codes(self, url):
        return {signal.code: signal.level for signal in links.check_url(url).signals}

    def test_ordinary_sites_are_quiet(self):
        for url in ("https://www.google.com/search?q=x", "https://mail.google.com", "https://googleapis.com",
                    "https://email.com", "github.com"):
            self.assertEqual(self.codes(url), {}, url)
        self.assertEqual(links.check_url("https://example.org").state, privacy_audit.CHECKED)

    def test_lookalikes_and_homoglyphs(self):
        self.assertEqual(self.codes("paypa1.com/login")["lookalike"], "high")
        codes = self.codes("https://gооgle.com")          # Cyrillic о
        self.assertEqual(codes["mixed"], "high")
        self.assertIn("punycode", codes)
        self.assertEqual(self.codes("https://xn--80ak6aa92e.com")["lookalike"], "high")
        self.assertEqual(self.codes("http://paypal.com.secure-login.ru/a")["brand"], "high")
        self.assertEqual(self.codes("https://amazom.com")["similar"], "medium")
        self.assertEqual(links.check_url("https://gооgle.com/x").shown, "https://xn--ggle-55da.com/x")

    def test_addresses(self):
        self.assertEqual(self.codes("https://user@evil.example/x")["userinfo"], "high")
        self.assertEqual(self.codes("http://8.8.8.8/")["ip"], "medium")
        self.assertEqual(self.codes("http://134744072/")["ip"], "high")        # 8.8.8.8 in disguise
        self.assertEqual(links.ip_host("0x7f.1"), links.ipaddress.ip_address("127.0.0.1"))
        self.assertIn("ip_local", self.codes("http://192.168.1.1"))
        self.assertIsNone(links.ip_host("1.com"))
        self.assertIn("port", self.codes("https://example.com:4444"))

    def test_schemes_shorteners_tlds(self):
        self.assertEqual(self.codes("javascript:alert(1)")["scheme"], "high")
        self.assertEqual(self.codes("file:///C:/x.exe")["scheme"], "high")
        self.assertIn("shortener", self.codes("https://bit.ly/abc"))
        self.assertEqual(self.codes("https://report.zip")["file_tld"], "medium")
        self.assertIn("tld", self.codes("https://free.xyz"))
        self.assertIn("http", self.codes("http://example.com"))

    def test_redirects_and_secrets_are_masked(self):
        report = links.check_url("https://example.com/reset/a1b2c3d4e5f6g7h8i9j0k1l2?url=https://evil.ru/x&token=abc")
        codes = {signal.code for signal in report.signals}
        self.assertTrue({"redirect", "secret"} <= codes)
        self.assertNotIn("abc", report.shown.replace("example", ""))
        self.assertNotIn("a1b2c3d4", report.shown)
        self.assertNotIn("evil.ru/x", report.shown)
        self.assertNotIn("redirect", self.codes("https://example.com/?next=https://www.example.com/a"))

    def test_garbage_does_not_crash(self):
        for text in ("", "   ", "http://", "http://[::1", "::::", "a" * 3000):
            links.check_url(text)
        self.assertIn("может не узнать", links.NOTE)


if __name__ == "__main__":
    unittest.main()
