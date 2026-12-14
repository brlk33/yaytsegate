"""The tool windows build their results from each module's report (fake data; nothing read from the PC)."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PySide6.QtWidgets import QApplication  # noqa: E402

import disk_encryption  # noqa: E402
import dns_audit  # noqa: E402
import file_crypto  # noqa: E402
import hardware_audit  # noqa: E402
import lan_audit  # noqa: E402
from net_checks import Check  # noqa: E402
from ui import tools  # noqa: E402

APP = QApplication.instance() or QApplication([])


class Tools(unittest.TestCase):
    def setUp(self):
        self.shown = []
        for patch in (mock.patch.object(tools, "run_task", lambda _w, work, done: done(*self.call(work))),
                      mock.patch.object(tools, "show_dialog", self.dialog),
                      mock.patch.object(tools, "alert", lambda *args: self.shown.append((args, {"alert": True})))):
            patch.start()
            self.addCleanup(patch.stop)

    def dialog(self, *args, **kw):
        self.shown.append((args, kw))
        return kw.get("default")

    @staticmethod
    def call(work):
        try:
            return work(), None
        except Exception as error:  # the window shows it
            return None, error

    def test_network_lists_dns_and_lan(self):
        with mock.patch.object(dns_audit, "audit", return_value=[Check("dns.encryption", "dns", "found", "DNS открыт")]), \
                mock.patch.object(lan_audit, "audit", return_value=[Check("lan.rdp", "lan", "clear", "RDP выключен")]):
            tools.network(None)
        args, kw = self.shown[-1]
        self.assertIn("1", args[2])
        self.assertIsNotNone(kw["extra"])

    def test_disks_never_change_anything(self):
        drive = disk_encryption.Drive("C:", "system", "off")
        with mock.patch.object(disk_encryption, "report", return_value=[drive]):
            tools.disks(None)
        args, _kw = self.shown[-1]
        self.assertIn("не", args[2] + args[3])

    def test_hardware_report(self):
        report = hardware_audit.Report([hardware_audit.Trait("hardware", "gpu", ("Видеокарта", "GPU"), ["X"])],
                                       [hardware_audit.Identifier("disk", ("Диск", "Disk"), hardware_audit.DEVICE,
                                                                  ["AB…12"], True, {hardware_audit.APP_LEVEL:
                                                                                    hardware_audit.YES})], False, True)
        with mock.patch.object(hardware_audit, "run", return_value=report):
            tools.hardware(None)
        self.assertNotIn("alert", self.shown[-1][1])

    def test_link_is_judged_without_opening(self):
        with mock.patch.object(tools, "ask_text", return_value="http://paypa1.com@evil.example/login"):
            tools.link(None)
        args, _kw = self.shown[-1]
        self.assertNotEqual(args[2], "")

    def test_encrypt_then_decrypt_a_temp_file(self):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "note.txt"
            source.write_text("secret", encoding="utf-8")
            with mock.patch.object(tools.QFileDialog, "getOpenFileName", return_value=(str(source), "")), \
                    mock.patch.object(tools, "ask_text", return_value="correct horse battery"), \
                    mock.patch.object(file_crypto, "DEFAULT_WORK", 10):
                tools.encrypt(None)
                locked = Path(folder) / "note.txt.age"
                self.assertTrue(file_crypto.is_age(locked))
                source.unlink()
                with mock.patch.object(tools.QFileDialog, "getOpenFileName", return_value=(str(locked), "")):
                    tools.encrypt(None)
            self.assertEqual(source.read_text(encoding="utf-8"), "secret")

    def test_short_passphrase_refused(self):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "a.txt"
            source.write_text("x", encoding="utf-8")
            with mock.patch.object(tools.QFileDialog, "getOpenFileName", return_value=(str(source), "")), \
                    mock.patch.object(tools, "ask_text", return_value="short"):
                tools.encrypt(None)
            self.assertFalse((Path(folder) / "a.txt.age").exists())


if __name__ == "__main__":
    unittest.main()
