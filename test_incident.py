"""The crash report: safe fields only, readable for a person or Claude, works offline."""
import json
import os
import socket
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import incident

SECRETS = [
    "C:\\Users\\IvanPetrov\\AppData\\Roaming\\v2rayN\\config.json", "IvanPetrov", "DESKTOP-SECRET42",
    "203.0.113.77", "2001:db8::1234", "aa:bb:cc:dd:ee:ff", "secret.example.org", "https://bank.example/login?x=1",
    "vless://11111111-2222-3333-4444-555555555555@vpn.example:443", "Germany-Fast-07", "sk-ant-api03-FAKE",
    "password=hunter2", "11111111-2222-3333-4444-555555555555", "clipboard text: my card 4111 1111 1111 1111",
]


class Sandbox(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        root = Path(self.folder.name)
        patches = [mock.patch.object(incident, "FILE", root / "events.jsonl"),
                   mock.patch.object(incident, "RUN", root / "run.json"),
                   mock.patch.object(incident, "snapshot", lambda: {"proxy": "on_gate", "firewall": "block"}),
                   mock.patch.object(incident, "_mode", lambda: "strict")]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)

    def tearDown(self):
        self.folder.cleanup()


class SafeFieldsTest(Sandbox):
    def test_secrets_in_events_and_errors_never_reach_any_export(self):
        for secret in SECRETS:
            incident.record("proxy", "set", False, secret, op=secret, proxy=secret, **{secret[:20]: "on"})
            incident.record(secret, secret, secret, "exc_" + secret)
        errors = [OSError(SECRETS[0]), ValueError(SECRETS[6]), socket.gaierror(SECRETS[6]),
                  subprocess.CalledProcessError(3, SECRETS[0], SECRETS[4]), RuntimeError(" ".join(SECRETS))]
        for error in errors:
            incident.record("vpn", "connect", False, incident.code_for(error))
        # a broken or hostile writer (an old version, the core) put raw text in the file
        with open(incident.FILE, "a", encoding="utf-8") as handle:
            handle.write(json.dumps({"t": time.time(), "comp": "gate", "act": "block", "ok": False,
                                     "code": SECRETS[7], "host": SECRETS[6], "message": " ".join(SECRETS),
                                     "state": {"proxy": SECRETS[3], "url": SECRETS[7]}}) + "\n")
            handle.write("raw line " + " ".join(SECRETS) + "\n")
        text = incident.report()
        saved = incident.save(text, self.folder.name).read_text(encoding="utf-8")
        written = incident.FILE.read_text(encoding="utf-8").split('{"t": ', 1)[0]   # what record() wrote
        for secret in SECRETS:
            self.assertNotIn(secret, written)
            self.assertNotIn(secret, text)
            self.assertNotIn(secret, saved)
        self.assertIn("повреждена", text, "the raw line is reported as damaged, not shown")
        self.assertTrue(incident.looks_safe(text))
        # no way out takes other text: a raw log or an error line is refused by save and send
        import report_upload
        for raw in (" ".join(SECRETS), "Отчёт о сбое Яйцегейта\n" + SECRETS[0], "Отчёт о сбое Яйцегейта " + SECRETS[3]):
            self.assertFalse(incident.looks_safe(raw))
            with self.assertRaises(ValueError):
                incident.save(raw, self.folder.name)
            with self.assertRaises(ValueError):
                report_upload.send(raw)

    def test_codes_are_stable_and_safe(self):
        self.assertEqual(incident.code_for(TimeoutError("x")), "timeout")
        self.assertEqual(incident.code_for(ConnectionRefusedError("x")), "refused")
        self.assertEqual(incident.code_for(subprocess.CalledProcessError(5, "cmd")), "exit_5")
        error = OSError("Access is denied: C:\\Users\\IvanPetrov")
        error.winerror = 1223
        self.assertEqual(incident.code_for(error), "uac_cancelled")

        class Custom(Exception):
            pass
        self.assertEqual(incident.code_for(Custom(SECRETS[3])), "exc_other")
        self.assertEqual(incident._clean_code("exit_12abc"), "other")


class ReportTest(Sandbox):
    def controlled_failure(self):
        """The VPN dies, the gate refuses, the proxy is lost, then things recover."""
        base = time.time() - 120
        lines = []
        steps = [(0, "core", "start", True, "ok", None, {}),
                 (5, "gate", "listen", True, "ok", None, {}),
                 (30, "vpn", "down", False, "vpn_down", 7, {"vpn": "down"}),
                 (30.4, "firewall", "check", True, "ok", 7, {"firewall": "block_no_vpn"}),
                 (31, "gate", "connect", False, "port_dead", 7, {}),
                 (33, "proxy", "lost", False, "proxy_lost", 8, {"proxy": "dead_port"}),
                 (40, "proxy", "restore", True, "ok", 8, {"proxy": "on_gate"}),
                 (52, "vpn", "up", True, "ok", 7, {"vpn": "up"})]
        for offset, comp, act, ok, code, op, state in steps:
            lines.append(json.dumps({"t": base + offset, "comp": comp, "act": act, "ok": ok, "code": code,
                                     "op": op, "pid": 4242, "state": state}))
        incident.FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")

    def test_the_report_shows_sequence_failure_cause_and_recovery(self):
        self.controlled_failure()
        text = incident.report()
        self.assertIn("формат 1", text)
        self.assertIn("Первый отказ: VPN · down · код vpn_down", text)
        self.assertIn("Дальше отказов: 2", text)
        self.assertIn("Восстановление: прокси · restore через 10.0 с", text)
        self.assertIn("прокси указывает на закрытый порт", text)
        self.assertIn("блок действует, VPN не разрешён", text)
        rows = [line for line in text.splitlines() if " с | " in line]
        self.assertEqual(len(rows), 8)
        self.assertIn("-30.0 с | ядро | start", rows[0])
        self.assertIn("+0.0 с | VPN | down | ОТКАЗ | vpn_down | оп1", rows[2])
        self.assertIn("оп1", rows[4])
        self.assertIn("оп2", rows[5])
        self.assertNotIn("4242", text, "the process id stays out; runs are named locally")

    def test_a_sudden_exit_is_reported_after_the_next_start(self):
        incident.RUN.write_text(json.dumps({"app": 999_999_999 % (2 ** 31 - 1)}), encoding="utf-8")
        with mock.patch.object(incident, "_alive", lambda pid: False):
            incident.started("app")
        text = incident.report()
        self.assertIn("unclean_exit", text)
        self.assertIn("Первый отказ: окно · unclean_exit · код crash", text)

    def test_unknown_cause_and_empty_log_are_said_plainly(self):
        self.assertIn("журнал пуст", incident.report())
        incident.record("tun", "switch", False, "something odd")
        self.assertIn("причина не выяснена", incident.report())

    def test_the_file_stays_small(self):
        for number in range(incident.KEEP * 3):
            incident.record("gate", "connect", number % 7 != 0, "timeout")
        self.assertLessEqual(len(incident.events()[0]), incident.KEEP)

    def test_works_without_the_internet(self):
        self.controlled_failure()

        def no_network(*_args, **_kwargs):
            raise OSError("network is off")
        with mock.patch.object(socket, "create_connection", no_network), \
                mock.patch.object(socket.socket, "connect", no_network):
            text = incident.report()
            path = incident.save(text, self.folder.name)
        self.assertIn("Первый отказ", text)
        self.assertEqual(path.read_text(encoding="utf-8"), text)


if __name__ == "__main__":
    unittest.main()
