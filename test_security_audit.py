"""Windows security audit (items 67, 72–76) on a fake registry and a fake PowerShell answer. Nothing real is read
or changed."""
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest import mock

import audit_common
import privacy_audit
from privacy_audit import DWORD, HKCU, HKLM, SZ
import security_audit as sec
from test_privacy_audit import FakeRegistry

NOW = time.time()


def iso(seconds_ago):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(NOW - seconds_ago))


def healthy():
    return {"defender": {"service": True, "realtime": True, "antivirus": True, "tamper": True,
                         "signatures": iso(3600)},
            "cfa": 1, "av": [{"name": "Windows Defender", "state": 397568}], "bitlocker": 1, "update": iso(5 * 86400),
            "tpm": ["Trusted Platform Module 2.0"], "account": "MicrosoftAccount", "password_set": iso(86400),
            "admin_member": False, "shares": [], "profile_acl": [], "recall_app": False}


class Base(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / "home").mkdir()
        (self.root / "local").mkdir()
        (self.root / "data").mkdir()
        self.reg = FakeRegistry()
        reg = self.reg
        for profile in ("DomainProfile", "StandardProfile", "PublicProfile"):
            reg.key(HKLM, sec.FIREWALL + "\\" + profile)["EnableFirewall"] = (DWORD, 1)
        reg.key(HKLM, sec.UAC).update(EnableLUA=(DWORD, 1), ConsentPromptBehaviorAdmin=(DWORD, 5),
                                      PromptOnSecureDesktop=(DWORD, 1))
        reg.key(HKLM, sec.SECURE_BOOT)["UEFISecureBootEnabled"] = (DWORD, 1)
        reg.key(HKCU, r"Control Panel\Desktop").update(ScreenSaveActive=(SZ, "1"), ScreenSaverIsSecure=(SZ, "1"),
                                                       ScreenSaveTimeOut=(SZ, "300"))
        reg.key(HKLM, sec.ACTIVITY)["PublishUserActivities"] = (DWORD, 0)
        reg.key(HKLM, sec.LOGON_UI)["LastLoggedOnProvider"] = (SZ, "{D6886603-9D2F-4EB2-B667-1971041FA96B}")
        env = {"USERPROFILE": str(self.root / "home"), "LOCALAPPDATA": str(self.root / "local"),
               "TEMP": str(self.root / "local" / "Temp")}
        for patch in (mock.patch.object(privacy_audit, "REG", reg), mock.patch.dict(os.environ, env),
                      mock.patch.object(audit_common, "command", return_value=""),
                      mock.patch.object(audit_common, "powershell_json",
                                        side_effect=AssertionError("PowerShell must not run in tests"))):
            patch.start()
            self.addCleanup(patch.stop)

    def run_audit(self, data=None):
        return sec.run(data=healthy() if data is None else data, folder=self.root / "data")

    def ids(self, findings):
        return {item.id for item in findings}


class Security(Base):
    def test_healthy_computer_has_no_problems(self):
        findings, states = self.run_audit()
        bad = [item.id for item in findings if item.level != "ok"]
        self.assertEqual(bad, [])
        self.assertEqual(states["security"], privacy_audit.CHECKED)
        self.assertEqual(set(states), set(sec.AREAS))

    def test_antivirus_firewall_uac(self):
        data = healthy()
        data["defender"].update(realtime=False, tamper=False, signatures=iso(30 * 86400))
        self.reg.key(HKLM, sec.FIREWALL + r"\PublicProfile")["EnableFirewall"] = (DWORD, 0)
        self.reg.key(HKLM, sec.UAC)["ConsentPromptBehaviorAdmin"] = (DWORD, 0)
        findings, states = self.run_audit(data)
        ids = self.ids(findings)
        self.assertTrue({"security.defender.off", "security.defender.signatures", "security.defender.tamper",
                         "security.firewall", "security.uac.off"} <= ids)
        self.assertEqual(states["security"], privacy_audit.PROBLEM)

    def test_other_antivirus_is_respected(self):
        data = healthy()
        data["defender"]["realtime"] = False
        data["av"].append({"name": "Kaspersky", "state": 266240})
        findings, _ = self.run_audit(data)
        self.assertIn("security.av.other", self.ids(findings))
        self.assertNotIn("security.defender.off", self.ids(findings))
        self.assertIn("folders.cfa.na", self.ids(findings))

    def test_updates_bitlocker_secureboot_tpm_admin(self):
        data = healthy()
        data.update(update=iso(100 * 86400), hotfix=None, bitlocker=2, tpm=[], admin_member=True)
        self.reg.key(HKLM, sec.SECURE_BOOT)["UEFISecureBootEnabled"] = (DWORD, 0)
        ids = self.ids(self.run_audit(data)[0])
        self.assertTrue({"security.updates", "security.bitlocker", "security.secureboot", "security.tpm",
                         "security.admin"} <= ids)

    def test_missing_powershell_data_is_unavailable_not_fine(self):
        findings, states = self.run_audit({})
        self.assertEqual(states["accounts"], privacy_audit.UNAVAILABLE)
        self.assertEqual(states["security"], privacy_audit.PARTIAL)

    def test_screen_lock(self):
        self.reg.key(HKCU, r"Control Panel\Desktop")["ScreenSaverIsSecure"] = (SZ, "0")
        self.assertIn("security.lock.none", self.ids(sec.check_screen_lock()))
        out = ("  Current AC Power Setting Index: 0x00000708\n  Current DC Power Setting Index: 0x00000384\n")
        with mock.patch.object(audit_common, "command", return_value=out):
            self.assertEqual(sec.lock_delay(), 1800)
            self.assertIn("security.lock.slow", self.ids(sec.check_screen_lock()))
        self.reg.key(HKCU, r"Control Panel\Desktop")["ScreenSaverIsSecure"] = (SZ, "1")
        self.assertEqual(sec.check_screen_lock(), [])

    def test_powercfg_parsing_is_language_independent(self):
        out = ("Минимальное значение: 0x00000000\nМаксимальное значение: 0xffffffff\n"
               "Текущий индекс от сети: 0x0000003c\nТекущий индекс от батареи: 0x00000000\n")
        with mock.patch.object(audit_common, "command", return_value=out):
            self.assertEqual(sec.powercfg_index("SUB_SLEEP", "STANDBYIDLE"), (60, 0))
        self.assertIsNone(sec.powercfg_index("SUB_SLEEP", "STANDBYIDLE"))


class Folders(Base):
    def test_controlled_folder_access_states(self):
        data = healthy()
        data["cfa"] = 0
        findings, _ = self.run_audit(data)
        self.assertIn("folders.cfa.off", self.ids(findings))
        self.assertIn("Читать их она не запрещает", next(f for f in findings if f.id == "folders.cfa.off").details)
        data["cfa"] = None
        self.assertIn("unavailable.folders.cfa", self.ids(self.run_audit(data)[0]))

    def test_shares_and_wide_profile_access(self):
        data = healthy()
        data["shares"] = [{"name": "Photos", "path": r"C:\Photos"}]
        data["profile_acl"] = [{"sid": "S-1-1-0", "rights": "ReadAndExecute", "type": "Allow"},
                               {"sid": "S-1-5-18", "rights": "FullControl", "type": "Allow"}]
        findings, states = self.run_audit(data)
        self.assertTrue({"folders.shares", "folders.profile_acl"} <= self.ids(findings))
        self.assertEqual(states["folders"], privacy_audit.ATTENTION)


class Cloud(Base):
    def test_onedrive_holding_personal_folders(self):
        onedrive = self.root / "home" / "OneDrive"
        self.reg.key(HKCU, sec.ONEDRIVE + r"\Personal")["UserFolder"] = (SZ, str(onedrive))
        self.reg.key(HKCU, sec.SHELL_FOLDERS)["Desktop"] = (SZ, str(onedrive / "Desktop"))
        self.reg.key(HKCU, sec.SHELL_FOLDERS)["Personal"] = (SZ, str(self.root / "home" / "Documents"))
        findings = sec.check_cloud()
        personal = next(item for item in findings if item.id == "cloud.personal")
        self.assertEqual([entry.name for entry in personal.entries], ["Рабочий стол"])
        self.assertIn("cloud.clients", self.ids(findings))

    def test_other_clients_temp_and_clipboard(self):
        (self.root / "home" / "YandexDisk").mkdir()
        dropbox = self.root / "local" / "Dropbox"
        dropbox.mkdir()
        (dropbox / "info.json").write_text('{"personal": {"path": "%s"}}' % str(self.root / "local").replace(
            "\\", "\\\\"), encoding="utf-8")
        self.reg.key(HKCU, sec.CLIPBOARD)["EnableCloudClipboard"] = (DWORD, 1)
        findings = sec.check_cloud()
        clients = next(item for item in findings if item.id == "cloud.clients")
        names = {entry.name for entry in clients.entries}
        self.assertIn("Яндекс Диск", names)
        self.assertIn("Dropbox (personal)", names)
        self.assertTrue({"cloud.temp", "cloud.clipboard"} <= self.ids(findings))

    def test_nothing_synced_is_checked(self):
        self.assertEqual(sec.check_cloud(), [])


class Screen(Base):
    def test_no_recall_means_no_warning(self):
        findings = sec.check_recall(healthy())
        self.assertEqual([(item.id, item.level) for item in findings], [("screen.recall.none", "ok")])

    def test_recall_with_snapshots(self):
        sec.recall_storage().mkdir(parents=True)
        self.assertEqual(sec.check_recall(healthy())[0].id, "screen.recall.on")
        self.reg.key(HKCU, sec.WINDOWS_AI)["DisableAIDataAnalysis"] = (DWORD, 1)
        finding = sec.check_recall(healthy())[0]
        self.assertEqual((finding.id, finding.level), ("screen.recall.on", "low"))

    def test_recall_removed_by_policy(self):
        data = dict(healthy(), recall_app=True)
        self.reg.key(HKLM, sec.WINDOWS_AI)["AllowRecallEnablement"] = (DWORD, 0)
        self.assertEqual(sec.check_recall(data)[0].id, "screen.recall.none")

    def test_clipboard_history(self):
        self.assertEqual(sec.check_clipboard_history(), [])
        self.reg.key(HKCU, sec.CLIPBOARD)["EnableClipboardHistory"] = (DWORD, 1)
        self.assertEqual(sec.check_clipboard_history()[0].id, "screen.clipboard")


class Accounts(Base):
    def test_local_account_without_password_and_password_sign_in(self):
        data = dict(healthy(), account="Local", password_set=None)
        self.reg.key(HKLM, sec.LOGON_UI)["LastLoggedOnProvider"] = (SZ, "{60B78E88-EAD8-445C-9CFD-0B87F74EA6CD}")
        ids = self.ids(sec.check_account(data))
        self.assertTrue({"accounts.type.local", "accounts.no_password", "accounts.signin.password"} <= ids)

    def test_microsoft_account_with_hello(self):
        ids = self.ids(sec.check_account(healthy()))
        self.assertEqual(ids, {"accounts.type.microsoft", "accounts.signin.hello"})

    def test_tips_cover_the_spec(self):
        text = " ".join(title + text for title, text in sec.account_tips())
        for word in ("двухэтапная", "passkeys", "ключ", "сеанс", "Восстановление", "Фишинг", "менеджер"):
            self.assertIn(word.casefold(), text.casefold())


class Retention(Base):
    def test_own_data_inventory_and_plan_delete_nothing(self):
        data = self.root / "data"
        (data / "logs").mkdir()
        (data / "app-backups").mkdir()
        old_log = data / "logs" / "yaytsegate.old.log"
        old_log.write_text("x" * 2048)
        backup = data / "app-backups" / "b.zip"
        backup.write_text("x")
        (data / "privacy-changes.json").write_text("[]")
        (data / "privacy-changes.json.bak").write_text("[]")
        (data / "client.json").write_text("{}")
        long_ago = NOW - 90 * 86400
        for path in (old_log, backup):
            os.utime(path, (long_ago, long_ago))
        rows = {row[0]: row for row in sec.own_data(data)}
        self.assertEqual(rows["privacy-changes.json"][2], 2)
        self.assertIn("settings", rows)
        self.assertIn("logs", rows)
        self.assertEqual(sec.retention_plan(30, data, now=NOW), [old_log])     # backups are kept for undo
        self.assertTrue(old_log.exists())

    def test_windows_history_settings(self):
        self.reg.key(HKLM, sec.ACTIVITY)["PublishUserActivities"] = (DWORD, 1)
        self.reg.key(HKCU, sec.PRIVACY)["TailoredExperiencesWithDiagnosticDataEnabled"] = (DWORD, 1)
        self.reg.key(HKCU, sec.WINDOWS_AI)["MaximumStorageDurationForRecallSnapshots"] = (DWORD, 30)
        ids = self.ids(sec.check_retention(self.root / "data"))
        self.assertTrue({"retention.own", "retention.activity", "retention.tailored", "retention.recall"} <= ids)


if __name__ == "__main__":
    unittest.main()
