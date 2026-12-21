"""The system-wide kill switch: what is asked of the firewall helper, how its answer is read, and that every way of
turning protection off gives the internet back. Nothing here touches the real firewall."""
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import firewall
import strict_gate


class KillSwitchTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        for name, value in (("KILL", root / "kill.json"), ("KILL_PREVIOUS", root / "previous.json"),
                            ("KILL_MUTED", root / "rules.json"), ("STATE", root / "state.json"), ("WANTED", root / "wanted.json"),
                            ("RESULT", root / "result.txt")):
            patch = mock.patch.object(firewall, name, value)
            patch.start()
            self.addCleanup(patch.stop)
        patch = mock.patch.object(strict_gate, "STATE", root / "strict.json")
        patch.start()
        self.addCleanup(patch.stop)
        self.vpn = root / "v2rayN" / "bin" / "xray" / "xray.exe"
        self.vpn.parent.mkdir(parents=True)
        self.vpn.write_bytes(b"")

    def test_it_is_its_own_switch(self):
        strict_gate.update(enabled=False, kill_firewall=True, kill_mode="all")
        self.assertTrue(firewall.kill_requested())
        strict_gate.update(kill_mode="apps")
        self.assertFalse(firewall.kill_requested(), "only the chosen programs are held")
        strict_gate.update(kill_firewall=False)
        self.assertEqual(strict_gate.kill_mode(), "off")

    def test_settings_of_an_older_version_keep_their_meaning(self):
        strict_gate.update(enabled=True, kill_all=True, kill_firewall=True)
        self.assertEqual(strict_gate.kill_mode(), "all")
        strict_gate.update(enabled=False)
        self.assertEqual(strict_gate.kill_mode(), "off", "an update never closes the internet by itself")

    def change(self, mode, apps=None, online=True, sync=None):
        with mock.patch.object(firewall, "vpn_programs", return_value=[str(self.vpn)]), \
                mock.patch.object(firewall, "online", side_effect=online if callable(online) else lambda: online), \
                mock.patch.object(firewall, "helper_state", return_value="ok"), \
                mock.patch.object(firewall.time, "sleep"), \
                mock.patch.object(firewall, "sync", side_effect=sync) as run:
            try:
                return firewall.set_kill(mode, apps)
            finally:
                self.runs = run.call_count

    def test_chosen_programs_get_their_rules_and_lose_them(self):
        game = {"name": "Game", "exe": str(self.vpn)}
        with mock.patch("neighbors.bypass_apps", return_value=set()), mock.patch.object(firewall, "blocked", return_value=[]):
            self.change("apps", [game])
            self.assertEqual(firewall.wanted(), [str(self.vpn)])
            self.change("off")
            self.assertEqual(firewall.wanted(), [])
        self.assertEqual(strict_gate.kill_apps(), [game], "the list waits for the next time")

    def test_a_refusal_changes_nothing(self):
        with self.assertRaises(OSError):
            self.change("all", sync=OSError("no"))
        self.assertEqual(strict_gate.kill_mode(), "off")

    def test_a_working_vpn_that_stops_is_put_back(self):
        answers = iter([True] + [False] * 99)
        clock = iter(range(0, 1000, 4))
        with self.assertRaises(OSError), mock.patch.object(firewall.time, "sleep"), \
                mock.patch.object(firewall.time, "monotonic", side_effect=lambda: next(clock)):
            self.change("all", online=lambda: next(answers))
        self.assertEqual(strict_gate.kill_mode(), "off")
        self.assertFalse(firewall.automatic.read_json(firewall.KILL)["on"])
        self.assertEqual(self.runs, 2)

    def test_the_gate_holds_a_chosen_program_only_while_the_vpn_is_down(self):
        strict_gate.update(kill_firewall=True, kill_mode="apps", kill_apps=[{"name": "Game", "exe": "C:\\G\\game.exe"}])
        self.assertTrue(strict_gate.held("c:\\g\\GAME.exe"))
        self.assertFalse(strict_gate.held("C:\\G\\other.exe"))

    def test_never_on_without_a_vpn_program_to_let_out(self):
        strict_gate.update(enabled=True, kill_all=True, kill_firewall=True)
        with mock.patch.object(firewall, "vpn_programs", return_value=[]), \
                mock.patch.object(firewall, "own_programs", return_value=["C:\\Yaytsegate\\yaytsegate-core.exe"]):
            self.assertFalse(firewall.kill_wanted()["on"])   # it would close the internet completely
        with mock.patch.object(firewall, "vpn_programs", return_value=[str(self.vpn)]):
            wanted = firewall.kill_wanted()
        self.assertTrue(wanted["on"])
        self.assertEqual(wanted["allow"][-1:], [str(self.vpn)])

    def test_status_is_what_windows_has_in_force_not_the_switch(self):
        strict_gate.update(enabled=True, kill_all=True, kill_firewall=True)
        on = firewall.parse_result("ok 2 kill 5 tun 1 Domain:True:Block,Private:True:Block,Public:True:Block")
        self.assertEqual((on["blocked"], on["allowed"], on["adapters"]), (2, 5, 1))
        self.assertEqual(firewall.kill_status(on), "on")
        policy = firewall.parse_result("ok 0 kill 5 tun 0 Domain:True:Block,Private:True:Allow,Public:True:Block")
        self.assertEqual(firewall.kill_status(policy), "overridden")
        disabled = firewall.parse_result("ok 0 kill 5 tun 0 Domain:True:Block,Private:False:Block,Public:True:Block")
        self.assertEqual(firewall.kill_status(disabled), "firewall-off")
        self.assertEqual(firewall.kill_status({}), "unknown")
        self.assertEqual(firewall.parse_result("ok 3")["blocked"], 3)   # an old helper's answer still reads

    def test_lift_writes_off_and_runs_the_helper_only_when_needed(self):
        with mock.patch.object(firewall, "sync") as sync:
            self.assertFalse(firewall.lift_kill())
            sync.assert_not_called()
            strict_gate.update(kill_firewall=True, kill_mode="all")
            firewall.KILL_PREVIOUS.write_text("[]", encoding="utf-8")
            self.assertTrue(firewall.lift_kill(allow_prompt=False))
            sync.assert_called_once_with(allow_prompt=False)
        self.assertFalse(firewall.automatic.read_json(firewall.KILL)["on"])
        self.assertEqual(strict_gate.kill_mode(), "off", "the next sync must not put it back")

    def test_the_found_vpn_app_and_its_cores_are_let_out(self):
        """clients.scan() returns a list; until 1.19.0 it was read as a dict, so no VPN app was ever found."""
        import clients
        core = self.vpn.parent / "bin" / "xray" / "xray.exe"
        core.parent.mkdir(parents=True)
        core.write_bytes(b"x")
        found = clients.Detected("v2rayn", "v2rayN", "v2rayn", self.vpn)
        with mock.patch.object(clients.gate, "running_folders", return_value=[]), \
                mock.patch.object(clients, "KNOWN", []), mock.patch.object(clients, "BY_PROCESS", {}), \
                mock.patch.object(clients, "listening", return_value={}), \
                mock.patch.object(clients, "system_proxy_port", return_value=None), \
                mock.patch.object(clients, "uninstall_entries", return_value=[]), \
                mock.patch.object(clients.gate, "root", return_value=self.vpn.parent), \
                mock.patch.object(clients.gate, "valid_v2ray", return_value=True), \
                mock.patch.object(clients.gate, "V2RAY_NAME", self.vpn.name):
            self.assertEqual(type(clients.scan()), list)
            self.assertEqual(clients.scan()[0].exe, found.exe)
            self.assertEqual(set(firewall.vpn_programs()), {str(self.vpn), str(core)})

    def test_online_needs_a_real_answer_not_an_open_connection(self):
        """TUN accepts any connection by itself: with the VPN dead it still looked «online» until 1.19.0."""
        class Dead:
            def open(self, *_args, **_kw):
                raise OSError("no answer")
        with mock.patch("updates.vpn_port", return_value=10808), mock.patch.object(firewall, "tun_up", return_value=True), \
                mock.patch.object(firewall, "probe_direct", return_value="vpn"), \
                mock.patch("urllib.request.build_opener", return_value=Dead()):
            self.assertFalse(firewall.online())

    def test_a_dead_vpn_is_seen_at_once(self):
        """Every way is asked at the same time: the internet is closed while we wait (20 s per look before)."""
        class Slow:
            def open(self, *_args, **_kw):
                firewall.time.sleep(.3)
                raise OSError("no answer")
        with mock.patch("updates.vpn_port", return_value=10808), mock.patch.object(firewall, "tun_up", return_value=True), \
                mock.patch("urllib.request.build_opener", return_value=Slow()):
            started = firewall.time.perf_counter()
            self.assertFalse(firewall.online())
            self.assertLess(firewall.time.perf_counter() - started, .9)

    def test_packet_tools_do_not_cut_the_vpn(self):
        """zapret sends the VPN's packets again as System: 1.19.1 closed them and the VPN died with Discord Fix on."""
        script = firewall.sync_script()
        self.assertIn("Program='System'; Protocol='TCP'", script)
        self.assertIn("Program='System'; Protocol='UDP'", script)

    def test_a_half_written_answer_is_waited_for(self):
        for text in ("", "\ufeff", '{"ok":tr', "{"):
            firewall.RESULT.write_text(text, encoding="utf-8")
            self.assertIsNone(firewall.read_result(), repr(text))
        firewall.RESULT.write_text('{"ok":true,"id":5}', encoding="utf-8")
        self.assertEqual(firewall.read_result()["id"], 5)
        firewall.RESULT.write_text("ok 2", encoding="utf-8")
        self.assertTrue(firewall.read_result()["ok"])

    def test_known_vpn_paths_are_kept_when_the_app_is_not_running(self):
        firewall.automatic.write_json(firewall.KILL, {"on": True, "allow": [str(self.vpn), "C:\\gone\\x.exe"]})
        with mock.patch("clients.scan", return_value=[]):
            self.assertEqual(firewall.vpn_programs(), [str(self.vpn)])

    def test_the_helper_script_only_takes_full_exe_paths(self):
        script = firewall.sync_script()
        self.assertIn(firewall.KILL_GROUP, script)
        self.assertIn("DefaultOutboundAction Block", script)
        self.assertIn("-PolicyStore ActiveStore", script)
        self.assertEqual(script.count(firewall.EXE_PATTERN), 1, "defined once as $YgExe")
        self.assertEqual(script.count("-match $YgExe"), 2, "blocked apps and VPN allows both checked")


if __name__ == "__main__":
    unittest.main()
