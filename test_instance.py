"""Only synthetic paths, processes and profiles. Native checks live in tests/windows-sandbox."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, Mock

import catalog
import clients
import gate
import global_mode
import leak_check
import v2rayn_setup


class InstanceTests(unittest.TestCase):
    def setUp(self):
        base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.a, self.b, self.local = base / "A", base / "B", base / "Local" / "v2rayN"
        self.enterContext(patch.dict(os.environ, LOCALAPPDATA=str(self.local.parent)))
        self.enterContext(patch.object(gate, "V2RAY_PATH", base / "choice"))
        self.enterContext(patch.object(leak_check, "EXIT", base / "exit.json"))
        for root, name in [(self.a, "a"), (self.b, "b"), (self.local, "local")]:
            folder = root / "guiConfigs"
            folder.mkdir(parents=True)
            (folder / "guiNDB.db").touch()
            (folder / "guiNConfig.json").write_text(json.dumps(
                {"IndexId": name, "Inbound": [{"LocalPort": 13456}]}))
            if root != self.local:
                (root / gate.V2RAY_NAME).touch()
        self.exe = self.a / gate.V2RAY_NAME
        self.client = clients.V2rayN(clients.Detected("v2rayn", "v2rayN", "v2rayn", exe=self.exe))

    def test_environment_store_beats_stale_adjacent_db(self):
        with patch.dict(os.environ, V2RAYN_LOCAL_APPLICATION_DATA_V2="1"), patch("psutil.process_iter", return_value=[]):
            self.assertEqual(catalog.selected(self.a), "local")

    def test_wrong_instance_never_receives_switch(self):
        proc = Mock(pid=42, info={"name": "v2rayN.exe"})
        proc.exe.return_value = str(self.b / gate.V2RAY_NAME)
        with patch("psutil.process_iter", return_value=[proc]):
            self.assertIsNone(global_mode.v2rayn_pid(self.a))

    def test_unowned_port_is_not_an_upstream(self):
        with patch("psutil.process_iter", return_value=[]), patch.object(gate, "tcp_table", return_value=[]):
            self.assertIsNone(self.client.proxy_port())

    def test_legacy_exit_is_unverified(self):
        leak_check.EXIT.write_text('{"a":{"country":"Sweden","offset":3600}}')
        self.assertIsNone(leak_check.known_exit("a"))

    def test_do_not_start_when_identity_unreadable(self):
        with patch.object(gate, "running_folders", return_value=[None]), patch("subprocess.Popen") as popen:
            with self.assertRaises(OSError):
                v2rayn_setup.open_window(self.exe)
            popen.assert_not_called()

    def test_explicit_store_and_two_executables(self):
        with patch("psutil.process_iter", return_value=[]):
            with self.assertRaises(OSError):
                gate.configs(self.a)
            gate.choose_store(self.a, "local")
            self.assertEqual(gate.launch_env(self.exe)[gate.LOCAL_FLAG], "1")
            self.assertEqual(catalog.selected(self.a), "local")
            gate.choose_store(self.b, "portable")
            self.assertEqual(catalog.selected(self.b), "b")
            self.assertNotIn(gate.LOCAL_FLAG, gate.launch_env(self.b / gate.V2RAY_NAME))

    def test_elevated_child_is_evidence_but_denied_without_child_is_not(self):
        import psutil
        p = Mock()
        p.environ.side_effect = psutil.AccessDenied(123)
        child = Mock(pid=124)
        child.name.return_value = "xray.exe"
        p.children.return_value = [child]
        with patch.object(gate, "process_details", return_value=(self.local / "bin/xray/xray.exe", 2)):
            self.assertEqual(gate.live_store(self.a, p, 1), self.local)
            p.children.return_value = []
            with self.assertRaises(OSError):
                gate.live_store(self.a, p, 1)

    def test_delayed_country_and_replaced_owner(self):
        a = ("exe", 1, 100, "data", "a", 9, 101, 13456)
        b = (*a[:4], "b", *a[5:])
        fetch = lambda port: {"country": "Test", "offset": 0}
        with patch.object(gate, "verified_route", side_effect=[a, b]), self.assertRaises(OSError):
            leak_check.checked_exit(self.a, 13456, fetch)
        self.assertFalse(leak_check.EXIT.exists())
        with patch.object(gate, "verified_route", return_value=a):
            leak_check.checked_exit(self.a, 13456, fetch)
        self.assertEqual(leak_check.known_exit("a", a)["country"], "Test")
        self.assertIsNone(leak_check.known_exit("a", (*a[:5], 10, 102, 13456)))
        with patch("time.time", return_value=10**11):
            self.assertIsNone(leak_check.known_exit("a", a))

    def test_tun_requires_same_core_after_traffic(self):
        route = ("exe", 1, 100, "data", "a", 9, 101, 13456)
        with patch.object(gate, "verified_route", return_value=route), \
                patch.object(v2rayn_setup, "tun_identity", side_effect=[(route, 2, 101), None]), \
                patch.object(v2rayn_setup, "route_check", return_value=("ok", "", {})):
            self.assertEqual(v2rayn_setup.check_tun(self.a, route)[0], "unchecked")

    def test_launcher_reuses_running_instance(self):
        live = (Mock(), 1)
        with patch.object(gate, "ensure_single", return_value=live), patch("subprocess.Popen") as popen:
            self.client.launch()
            popen.assert_not_called()

    def test_firewall_uses_only_selected_store_cores(self):
        import firewall
        for d in (self.a, self.local):
            for file in ("xray/xray.exe", "sing_box/sing-box.exe", "misc/browser.exe"):
                binary = d / "bin" / file
                binary.parent.mkdir(parents=True, exist_ok=True)
                binary.touch()
        old = self.a / "bin/xray/xray.exe"
        with patch("psutil.process_iter", return_value=[]), patch.object(clients, "scan", return_value=[self.client.info]), \
                patch.object(firewall, "KILL", self.a / "kill.json"):
            firewall.automatic.write_json(firewall.KILL, {"allow": [str(old)]})
            gate.choose_store(self.a, "local")
            self.assertEqual(set(map(Path, firewall.vpn_programs())),
                             {self.exe, self.local / "bin/xray/xray.exe", self.local / "bin/sing_box/sing-box.exe"})
            import v2rayn_tun
            lock = v2rayn_tun.lock_code(self.exe)
            self.assertIn(str(self.local / "bin/xray/xray.exe"), lock)
            self.assertNotIn(str(old), lock)
            self.assertNotIn("browser.exe", lock)
            self.assertNotIn("-Recurse", lock)
            gate.choose_store(self.a, "portable")
            self.assertEqual(set(map(Path, firewall.vpn_programs())),
                             {self.exe, old, self.a / "bin/sing_box/sing-box.exe"})
