"""One silent site is not a silent VPN: a second try, a spare site, and words a person understands."""
import os
import unittest
from unittest import mock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
import leak_check
import risk_check

FULL = {"ip": "198.51.100.1", "country": "Finland", "code": "FI", "zone": "Europe/Helsinki", "offset": 7200}
PART = {"ip": "198.51.100.1", "country": "Finland", "code": "FI", "zone": "", "offset": None}
SILENT = TimeoutError("_ssl.c:993: The handshake operation timed out")


class ExitInfo(unittest.TestCase):
    def ask(self, full, spare):
        with mock.patch.object(leak_check, "_full", side_effect=full) as first, \
                mock.patch.object(leak_check, "_spare", side_effect=spare) as second:
            try:
                return leak_check.exit_info(1), first.call_count, second.call_count
            except leak_check.NoAnswer as error:
                return error, first.call_count, second.call_count

    def test_a_second_try_is_enough(self):
        self.assertEqual(self.ask([SILENT, FULL], []), (FULL, 2, 0))

    def test_the_spare_site_answers(self):
        self.assertEqual(self.ask([SILENT, SILENT], [PART]), (PART, 2, 1))

    def test_nobody_answered_is_said_in_plain_words(self):
        error, *_counts = self.ask([SILENT, SILENT], [SILENT])
        self.assertIsInstance(error, leak_check.NoAnswer)
        self.assertNotIn("ssl", str(error))

    def test_a_closed_port_is_not_asked_three_times(self):
        _error, first, second = self.ask([ConnectionRefusedError()], [])
        self.assertEqual((first, second), (1, 0))

    def rows(self, fetch):
        with mock.patch("privacy_guard.guard_status", return_value={"Brave": True}):
            return leak_check.run(1, fetch=fetch)

    def test_silence_is_about_the_vpn_and_not_a_leak(self):
        row = self.rows(mock.Mock(side_effect=SILENT))[0]
        self.assertTrue(leak_check.about_vpn(row))
        self.assertNotIn("ssl", row[2])
        self.assertFalse(leak_check.about_vpn(("bad", "WebRTC", "", "guard")))

    def test_an_unknown_zone_is_not_called_a_match(self):
        titles = [row[1] for row in self.rows(lambda _port: PART)]
        self.assertNotIn("Часовой пояс совпадает со страной VPN", titles)
        self.assertIn("Часовой пояс пока не проверен", titles)
        before = dict(risk_check.STATE)
        with mock.patch.object(leak_check, "exit_info", return_value=PART):
            risk_check.refresh(1)
        self.assertEqual(risk_check.STATE, before)


if __name__ == "__main__":
    unittest.main()
