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
                            ("STATE", root / "state.json"), ("WANTED", root / "wanted.json"),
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

    def test_requested_only_with_all_three_switches(self):
        strict_gate.update(enabled=True, kill_all=True)
        self.assertFalse(firewall.kill_requested())
        strict_gate.update(kill_firewall=True)
        self.assertTrue(firewall.kill_requested())
        strict_gate.update(enabled=False)
        self.assertFalse(firewall.kill_requested())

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
            firewall.KILL_PREVIOUS.write_text("[]", encoding="utf-8")
            self.assertTrue(firewall.lift_kill(allow_prompt=False))
            sync.assert_called_once_with(allow_prompt=False)
        self.assertFalse(firewall.automatic.read_json(firewall.KILL)["on"])

    def test_known_vpn_paths_are_kept_when_the_app_is_not_running(self):
        firewall.automatic.write_json(firewall.KILL, {"on": True, "allow": [str(self.vpn), "C:\\gone\\x.exe"]})
        with mock.patch("clients.scan", return_value={}):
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
