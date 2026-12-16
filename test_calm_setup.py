"""1.21.0: DNS closed without touching a running VPN, the clock moved only with consent, logos, browsers, texts."""
import json
import os
import re
import tempfile
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PySide6.QtWidgets import QApplication

import settings_app
import browser_roles
import dns_audit
import privacy_guard
import site_icons
import v2rayn_dns
from ui import setup_sheet, timecard
from ui.text import Paragraph

qt = settings_app.create_application() if QApplication.instance() is None else QApplication.instance()


class Dns(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="yg-dns-"))
        self.exe, self.pending = self.root / "v2rayN.exe", self.root / "pending.json"
        self.file = v2rayn_dns.settings_file(self.root)
        self.file.parent.mkdir(parents=True, exist_ok=True)

    def put(self, **data):
        self.file.write_text(json.dumps(data), encoding="utf-8")

    def test_a_good_setting_is_left_alone(self):
        self.put(SimpleDNSItem={"DirectDNS": "1.1.1.1"}, TunModeItem={"StrictRoute": True})
        before = self.file.read_bytes()
        self.assertEqual(v2rayn_dns.settle(self.exe, self.pending), "ok")
        self.assertEqual(self.file.read_bytes(), before)

    def test_a_running_vpn_is_not_touched(self):
        self.put(SimpleDNSItem={"DirectDNS": "1.1.1.1"}, TunModeItem={"StrictRoute": False})
        before = self.file.read_bytes()
        with mock.patch.object(v2rayn_dns, "running", return_value=True):
            self.assertEqual(v2rayn_dns.settle(self.exe, self.pending), "waiting")
        self.assertEqual(self.file.read_bytes(), before)
        self.assertTrue(json.loads(self.pending.read_text(encoding="utf-8"))["strict"])

    def test_a_stopped_one_is_set_at_once(self):
        self.put(SimpleDNSItem={"DirectDNS": "1.1.1.1"}, TunModeItem={"StrictRoute": False, "Mtu": 9000})
        with mock.patch.object(v2rayn_dns, "running", return_value=False):
            self.assertEqual(v2rayn_dns.settle(self.exe, self.pending), "done")
        tun = json.loads(self.file.read_text(encoding="utf-8-sig"))["TunModeItem"]
        self.assertEqual((tun["StrictRoute"], tun["Mtu"]), (True, 9000))

    def test_a_question_caught_by_the_tunnel_is_no_leak(self):
        with mock.patch.object(dns_audit, "resolver_address", return_value="203.0.113.9"):
            self.assertEqual(dns_audit.resolver_test("198.51.100.1", caught=True).state, dns_audit.CLEAR)
            self.assertNotEqual(dns_audit.resolver_test("198.51.100.1", caught=False).state, dns_audit.CLEAR)


class Clock(unittest.TestCase):
    def facts(self, **data):
        values = dict(privacy_guard.DEFAULTS, **data)
        with mock.patch.object(privacy_guard, "settings", return_value=values):
            return timecard.facts()[0]

    def test_asked_once_and_shown_while_moved(self):
        far = {"iana": "Pacific/Kiritimati", "country": "Kiribati"}
        self.assertEqual(self.facts(), "")
        self.assertEqual(self.facts(zone_seen=far), "ask")
        self.assertEqual(self.facts(zone_seen=far, zone_follow="off"), "")
        self.assertEqual(self.facts(zone_seen=far, zone_follow="on"), "")
        self.assertEqual(self.facts(zone_backup="Russian Standard Time", zone_follow="on"), "moved")

    def test_one_message_and_never_again(self):
        data = dict(privacy_guard.DEFAULTS, zone_backup="Russian Standard Time", zone_follow="on")
        window = mock.Mock()
        window.isActiveWindow.return_value, window.isMinimized.return_value, window.setup_busy = True, False, False
        with mock.patch.object(privacy_guard, "settings", side_effect=lambda: dict(data)), \
                mock.patch.object(privacy_guard, "update", side_effect=data.update), \
                mock.patch.object(timecard, "tell", return_value=False) as tell:
            settings_app.Window.clock_news(window)
            settings_app.Window.clock_news(window)
        tell.assert_called_once()
        self.assertTrue(data["clock_told"])
        window.time_choice.assert_not_called()

    def test_windows_names_are_understood(self):
        self.assertEqual(timecard.city(timecard.zone_id("Russian Standard Time")), "Moscow")
        self.assertEqual(timecard.city(timecard.zone_id("Europe/Helsinki")), "Helsinki")

    def test_the_core_asks_too(self):
        text = Path(__file__).with_name("core").joinpath("src", "policy.rs").read_text(encoding="utf-8")
        self.assertIn('"on" => self.zone.site(port, own)', text)


class Icons(unittest.TestCase):
    def test_a_vpn_only_site_is_never_asked_directly(self):
        with mock.patch("updates.vpn_port", return_value=None), mock.patch("firewall.tun_up", return_value=False):
            self.assertEqual(site_icons.Way(only_vpn=True)._find(), [])
            self.assertEqual(len(site_icons.Way()._find()), 1)


class Browsers(unittest.TestCase):
    def test_each_job_has_a_choice_with_a_reason(self):
        for key in ("daily", "private"):
            rows = browser_roles.choices(key, {})
            self.assertGreater(len(rows), 1, key)
            self.assertTrue(rows[0][1], "the suggested one comes first")
            self.assertTrue(all(reason for _name, _suggested, reason in rows), rows)


class Words(unittest.TestCase):
    def test_the_program_says_vy(self):
        root, bad = Path(__file__).parent, []
        informal = re.compile(r"\b(ты|тебя|тебе|тобой|тво[йяёиюе]\w*|проверь|нажми|выбери|открой|включи|подожди|"
                              r"\w+(?:[еёи]шь)(?:ся)?)\b", re.IGNORECASE)
        for path in [*root.glob("*.py"), *root.glob("ui/*.py"), *root.glob("core/src/*.rs"),
                     root / "recovery_body.ps1"]:
            if path.name.startswith("test_"):
                continue
            for number, line in enumerate(path.read_text(encoding="utf-8-sig").splitlines(), 1):
                bad += [f"{path.name}:{number} {word[0]}" for word in informal.finditer(line)
                        if word[0].casefold() not in ("лишь",)]
        self.assertEqual(bad, [])

    def test_setup_lists_everything_it_does(self):
        keys = [key for key, *_words in setup_sheet.items(True)]
        self.assertEqual(keys, ["autostart", "firewall", "vpnstart", "tun", "browsers", "leaks", "clock", "check"])
        self.assertNotIn("tun", [key for key, *_words in setup_sheet.items(False)])

    def test_lines_have_air(self):
        text = Paragraph("слово " * 60)
        font = text.font()
        font.setPixelSize(13)
        text.setFont(font)
        text.resize(200, 10)
        self.assertGreaterEqual(text.step() / 13, 1.45)
        self.assertEqual(text.heightForWidth(200) % text.step(), 0)


if __name__ == "__main__":
    unittest.main()
