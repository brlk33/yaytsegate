"""Local fixtures only. No real VPN launch, firewall write, UI automation or public network."""
from pathlib import Path
import os
import tempfile
import unittest
from unittest.mock import patch, Mock

import client_autostart
import clients
import firewall
import gate
import routing_rules
import strict_gate
import v2rayn_setup


class Safety(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.a, self.b = [self.root / name / "v2rayN.exe" for name in ("a", "b")]
        for exe in (self.a, self.b):
            folder = exe.parent / "guiConfigs"
            folder.mkdir(parents=True)
            (folder / "guiNDB.db").touch()
            exe.touch()
        for module, key in [(gate, "V2RAY_PATH"), (strict_gate, "STATE"), (routing_rules, "FILE"),
                            (firewall, "KILL"), (firewall, "WANTED"), (firewall, "STATE"),
                            (firewall, "KILL_PREVIOUS"), (firewall, "BLOCKED")]:
            self.enterContext(patch.object(module, key, self.root / (module.__name__ + key)))
        for key in ("_root", "ROOT"):
            self.enterContext(patch.object(gate, key, self.a.parent))

    def test_exact_client_pid(self):
        procs = []
        for i, exe in enumerate([self.a, self.b]):
            proc = Mock(pid=100+i, info={"name": exe.name})
            proc.exe.return_value = str(exe)
            procs.append(proc)
        with patch("psutil.process_iter", return_value=procs):
            self.assertEqual(client_autostart.pids_of(self.b), {101})

    def test_launch_refuses_another_copy(self):
        with patch.object(gate, "running_folders", return_value=[self.a.parent]), patch("subprocess.Popen") as run:
            with self.assertRaises(OSError):
                v2rayn_setup.open_window(self.b)
            run.assert_not_called()

    def test_running_installation_beats_auto_detected_path_without_mixing_pids(self):
        gate.remember(self.a.parent)
        proc = Mock(pid=41001, info={"name": "v2rayN.exe"})
        proc.exe.return_value = str(self.b)
        proc.children.return_value = []
        proc.username.return_value = "lab"
        with patch("psutil.process_iter", return_value=[proc]), patch("psutil.Process") as owner, \
                patch.object(clients,"preferences",return_value={}), patch.object(clients,"KNOWN",[]), \
                patch.object(clients,"listening",return_value={}), patch.object(clients,"system_proxy_port",return_value=None), \
                patch.object(clients,"uninstall_entries",return_value=[]):
            owner.return_value.username.return_value = "lab"
            items = clients.scan()
            self.assertEqual(items[0].exe,self.b)
            self.assertEqual(items[0].pids,{41001})
            self.assertEqual(gate.root(),self.b.parent)

    def test_changed_folder_is_visible_to_this_and_other_processes(self):
        gate.remember(self.b.parent)
        self.assertEqual(gate.root(), self.b.parent)
        gate.V2RAY_PATH.write_text(str(self.a.parent), encoding="utf-8")
        self.assertEqual(gate.root(), self.a.parent)

    def test_held_or_unknown_owner_never_gets_a_direct_site_exception(self):
        strict_gate.update(kill_firewall=True, kill_mode="apps", kill_apps=[{"name":"a","exe":str(self.a)}])
        site = routing_rules.make_rule("site", "shop", "shop.example", route="direct")
        p = strict_gate.Policy(rules=lambda: [site], bypass=lambda: set())
        with patch.object(p, "upstream", return_value=10808):
            self.assertEqual(p.decide("shop.example", str(self.b)).action, "direct")
            for exe in (str(self.a), None):
                self.assertEqual(p.decide("shop.example", exe).action, "block")
            strict_gate.update(kill_mode="all")
            self.assertEqual(p.decide("shop.example", str(self.b)).action, "block")

    def test_saved_rule_lifecycle_and_exact_path(self):
        a = routing_rules.make_rule("app", "a", str(self.a))
        b = routing_rules.make_rule("app", "b", str(self.b), route="direct")
        strict_gate.update(enabled=True)
        with patch("neighbors.bypass_apps", return_value=set()), patch("subprocess.Popen") as launch:
            routing_rules.save([a,b])
            self.assertEqual(routing_rules.load(), [a,b])
            self.assertEqual(list(map(Path, firewall.wanted())), [self.a])
            routing_rules.save([b], expected=[a,b])
            self.assertEqual(firewall.wanted(), [])
            routing_rules.save([], expected=[b])
            self.assertEqual(routing_rules.load(), [])
            launch.assert_not_called()

    def test_disappearing_client_does_not_lift_existing_global_block(self):
        strict_gate.update(kill_firewall=True, kill_mode="all")
        firewall.automatic.write_json(firewall.KILL, {"on":True,"allow":[str(self.a)],"lan":False})
        with patch.object(firewall, "vpn_programs", return_value=[]), patch.object(firewall, "run_request") as run, \
                patch.object(firewall, "helper_state", return_value="ok"):
            run.return_value = {"ok":True,"blocked":0}
            with self.assertRaises(OSError):
                firewall.sync([])
            run.assert_not_called()
            self.assertTrue(firewall.automatic.read_json(firewall.KILL)["on"])

    def test_stale_success_does_not_override_active_store(self):
        with patch.object(firewall, "run_request", return_value={"ok":True,"blocked":1}), \
                patch.object(firewall, "current", return_value=[str(self.b)]), \
                patch.object(firewall, "helper_state", return_value="ok"):
            with self.assertRaises(OSError):
                firewall.sync([str(self.a)])

    def test_partial_or_failed_status_is_never_on(self):
        strict_gate.update(kill_firewall=True, kill_mode="all")
        stale = {"profiles":{"Domain":{"enabled":True,"outbound":"Block"}}, "ok":False}
        self.assertNotEqual(firewall.kill_status(stale), "on")

    def test_selected_application_needs_firewall_confirmation_even_without_strict(self):
        import site_access
        rule = routing_rules.make_rule("app","lab",str(self.a))
        state = dict(enabled=False, kill_mode="apps",kill_firewall=True,
                     kill_apps=[{"name":"lab","exe":rule.target}])
        data = dict(strict=state,tun=True,vpn_port=10808,selected="test",approved=set())
        with patch.object(site_access,"current",return_value=data), patch.object(firewall,"current",return_value=[]):
            with self.assertRaises(OSError):
                site_access.require_route(rule)

    def test_direct_launch_is_not_allowed_under_global_block(self):
        import site_access
        strict_gate.update(kill_firewall=True,kill_mode="all")
        with self.assertRaises(OSError):
            site_access.require_route(routing_rules.make_rule("app","b",str(self.b),route="direct"))

    def test_empty_app_state_not_confirmed(self):
        from ui.kill_card import words
        self.assertFalse(words("unknown", "apps", {"blocked":0,"profiles":{}})[1])

    def test_explicit_exception_does_not_cover_namesake(self):
        import neighbors
        with patch.object(neighbors, "custom_bypass", return_value=[str(self.a)]):
            exceptions = neighbors.bypass_apps([])
        p = strict_gate.Policy(rules=lambda: [], bypass=lambda: exceptions)
        with patch.object(p, "upstream", return_value=10808), patch("strict_gate.trackers_blocked", return_value=False):
            self.assertEqual(p.decide("example.test", str(self.a)).action, "direct")
            self.assertEqual(p.decide("example.test", str(self.b)).action, "vpn")

    def test_vpn_folder_is_not_a_blanket_allow(self):
        unrelated = self.a.with_name("browser.exe")
        unrelated.touch()
        item = clients.Detected("v2rayn", "v2rayN", "v2rayn", self.a)
        with patch.object(clients, "scan", return_value=[item]):
            self.assertNotIn(str(unrelated), firewall.vpn_programs())

    def test_unidentified_owner_does_not_open_direct_when_app_rules_exist(self):
        p = strict_gate.Policy(rules=lambda: [routing_rules.make_rule("app","client",str(self.a))],
                               bypass=lambda: set())
        with patch.object(p, "upstream", return_value=None):
            self.assertEqual(p.decide("example.test", None).action, "block")

    def test_confirmed_folder_picker_uses_matched_running_installation(self):
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        import settings_app
        qt = settings_app.QApplication.instance() or settings_app.create_application()
        def inline(owner, work, done):
            done(work(), None)
        fake = Mock()
        with patch.object(settings_app, "run_task", inline), patch.object(settings_app, "confirm", return_value=True), \
                patch.object(gate, "installations", return_value=[(self.b.parent, (True,"test"))]), \
                patch.object(gate, "running_folders", return_value=[self.b.parent]), patch.object(gate,"instance",return_value=(Mock(),1)), \
                patch.object(v2rayn_setup, "load", return_value={}), patch.object(clients, "save_preferences") as save:
            settings_app.Window.find_vpn_folder(fake)
            save.assert_called_once_with(client="v2rayn",confirmed_v2ray=str(self.b))
