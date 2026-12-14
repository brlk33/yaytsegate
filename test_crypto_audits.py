"""Plaintext audit of Yaytsegate's data folder (temp copy only) and the read-only drive encryption audit."""
import json
from pathlib import Path
import tempfile
import unittest

import data_audit
import disk_encryption as de
import file_crypto as fc


class DataAuditTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.root = Path(self.folder.name) / "Yaytsegate"
        self.root.mkdir()

    def tearDown(self):
        self.folder.cleanup()

    def put(self, relative, data):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data if isinstance(data, bytes) else data.encode("utf-8"))
        return path

    def test_kinds_and_protection(self):
        self.put("client.json", json.dumps({"secrets": {"hiddify": "dpapi:AAAA"}, "path": "C:/x"}))
        self.put("neighbors.json", json.dumps({"servers": [{"name": "a", "password": "hunter2"}]}))
        self.put("tunnels/main.json", json.dumps({"outbounds": [{"settings": {"id": "x", "uuid": "1234"}}]}))
        self.put("logs/core.log", "connected to example.org")
        self.put("app-backups/Chatter-20260101-000000.zip", b"PK\x03\x04" + b"\0" * 20)
        self.put("app-backups/Other-20260101-000000.zip.age", fc.encrypt(b"x", passphrase="p", work=8))
        self.put("updates/setup.exe", b"MZ\0\0\0")
        self.put("language.txt", "ru")
        self.put("settings.lock.tmp", "x")
        items = {item.relative: item for item in data_audit.audit(self.root)}
        self.assertEqual(items["client.json"].protection, "dpapi")
        self.assertEqual(items["client.json"].sealed_fields, ["secrets.hiddify"])
        self.assertFalse(items["client.json"].problem)
        leaked = items["neighbors.json"]
        self.assertEqual(leaked.plain_fields, ["servers[0].password"])
        self.assertTrue(leaked.problem)
        self.assertNotIn("hunter2", leaked.note)                 # never show the secret itself
        self.assertEqual(items["tunnels/main.json"].kind, "vpn")
        self.assertTrue(items["tunnels/main.json"].problem)
        self.assertEqual(items["logs/core.log"].kind, "log")
        self.assertEqual(items["app-backups/Chatter-20260101-000000.zip"].protection, "plain")
        self.assertTrue(items["app-backups/Chatter-20260101-000000.zip"].problem)
        encrypted = items["app-backups/Other-20260101-000000.zip.age"]
        self.assertEqual((encrypted.protection, encrypted.problem), ("age", False))
        self.assertEqual(items["updates/setup.exe"].protection, "binary")
        self.assertFalse(items["language.txt"].problem)
        self.assertEqual(items["settings.lock.tmp"].kind, "temp")
        ordered = data_audit.audit(self.root)
        self.assertTrue(all(item.problem for item in ordered[:4]))
        counts = data_audit.summary(ordered)
        self.assertEqual((counts["encrypted"], counts["sealed"], counts["plain_secrets"]), (1, 1, 2))

    def test_missing_folder(self):
        self.assertEqual(data_audit.audit(self.root / "nope"), [])


class DiskTests(unittest.TestCase):
    def test_wmi_states(self):
        text = json.dumps([
            {"DriveLetter": "C:", "ProtectionStatus": 1, "ConversionStatus": 1, "VolumeType": 0, "Protectors": [1, 3]},
            {"DriveLetter": "D:", "ProtectionStatus": 0, "ConversionStatus": 0, "VolumeType": 1, "Protectors": []},
            {"DriveLetter": "E:", "ProtectionStatus": 0, "ConversionStatus": 1, "VolumeType": 1, "Protectors": [1]},
            {"DriveLetter": None, "ProtectionStatus": 0, "ConversionStatus": 0, "VolumeType": 1},
        ])
        drives = {drive.letter: drive for drive in de.parse_wmi(text)}
        self.assertEqual(sorted(drives), ["C:", "D:", "E:"])
        self.assertEqual((drives["C:"].state, drives["C:"].recovery_password, drives["C:"].kind), ("on", True, "system"))
        self.assertTrue(drives["C:"].protected)
        self.assertEqual(drives["D:"].state, "off")
        self.assertEqual((drives["E:"].state, drives["E:"].recovery_password), ("suspended", False))
        for drive in drives.values():
            self.assertTrue(drive.title and drive.advice)

    def test_shell_fallback_without_admin(self):
        calls = []

        def run(script):
            calls.append(script)
            if "Win32_EncryptableVolume" in script:
                raise OSError("Access denied")
            self.assertIn("'C','D'", script)
            return json.dumps([{"DriveLetter": "C:", "Value": 1}, {"DriveLetter": "D:", "Value": 8}])

        drives = de.report(run=run, drives=[("C:", "fixed"), ("D:", "removable")])
        self.assertEqual(len(calls), 2)
        self.assertEqual([(d.letter, d.state, d.source) for d in drives], [("C:", "on", "shell"), ("D:", "waiting", "shell")])
        self.assertEqual(drives[1].kind, "removable")
        self.assertIsNone(drives[0].recovery_password)

    def test_nothing_known(self):
        def run(script):
            raise OSError("no powershell")
        drives = de.report(run=run, drives=[("C:", "fixed")])
        self.assertEqual(drives[0].state, "unknown")
        self.assertTrue(de.summary_text(drives, "Professional"))
        self.assertGreater(len(de.summary_text(drives, "Core")), len(de.summary_text(drives, "Professional")))

    def test_scripts_only_read(self):
        for script in (de.WMI_SCRIPT, de.SHELL_SCRIPT):
            for verb in ("Enable", "Disable", "Suspend", "Resume", "Encrypt(", "Decrypt(", "manage-bde -on",
                         "ProtectKey", "Set-", "Remove-", "Add-"):
                self.assertNotIn(verb, script)

    def test_home_edition(self):
        self.assertFalse(de.bitlocker_available("Core"))
        self.assertTrue(de.bitlocker_available("Professional"))


if __name__ == "__main__":
    unittest.main()
