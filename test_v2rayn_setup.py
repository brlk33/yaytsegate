import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import v2rayn_setup as vs


class Base(unittest.TestCase):
    def setUp(self):
        self.folder = Path(tempfile.mkdtemp(prefix="yg-v2n-"))
        (self.folder / "guiConfigs").mkdir()
        (self.folder / "guiConfigs" / "guiNDB.db").write_bytes(b"")
        self.exe = self.folder / "v2rayN.exe"
        self.exe.write_bytes(b"MZ v2rayN")
        self.settings = self.folder / "guiConfigs" / "guiNConfig.json"
        self.write({"TunModeItem": {"EnableTun": False, "Stack": "gvisor"}, "UiItem": {"AutoHideStartup": False},
                    "GuiItem": {"AutoRun": True}, "IndexId": "abc", "Other": 1})
        self.state = self.folder / "state.json"
        self.result = self.folder / "result.txt"
        self.mark = self.folder / "mark.json"
        patches = [mock.patch.object(vs.gate, "instance", return_value=None),
                   mock.patch.object(vs.gate, "remembered", return_value=self.folder),
                   mock.patch.object(vs, "STATE", self.state), mock.patch.object(vs, "RESULT", self.result), mock.patch.object(vs, "MARK", self.mark),
                   mock.patch.object(vs, "task_state", return_value="missing"),
                   mock.patch.object(vs, "file_version", return_value="7.25.6"),
                   mock.patch.object(vs, "other_autostarts", return_value=[("run", "v2rayN"),
                                                                           ("task", "\\v2rayN_person")]),
                   mock.patch("client_autostart.set_enabled"),
                   mock.patch.object(vs, "PENDING", self.folder / "rollback" / "pending.json"),
                   mock.patch.object(vs, "verify_back", return_value={"ok": True, "differs": [], "facts": {}}),
                   mock.patch.object(vs, "remember_server")]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)

    def tearDown(self):
        import shutil
        shutil.rmtree(self.folder, ignore_errors=True)

    def write(self, data):
        self.settings.write_text(json.dumps(data), encoding="utf-8")

    def configure(self, running=False, tun=False, error=None, outcome="ok"):
        seen = {}
        self.last = seen

        def run(code, stage):
            seen["code"] = code
            ready = self.settings.with_name("guiNConfig.json.yg-tun")
            seen["ready"] = json.loads(ready.read_text(encoding="utf-8")) if ready.exists() else None
            if error:
                raise error
            self.result.write_text(outcome, encoding="ascii")   # what the elevated step writes
        with mock.patch.object(vs, "tun_up", return_value=tun), \
                mock.patch("client_autostart.pids_of", return_value={1} if running else set()):
            vs.configure(self.exe, run=run)
        return seen


class SetupTests(Base):
    def test_one_elevated_step_changes_three_settings_and_keeps_the_rest(self):
        seen = self.configure()
        ready = seen["ready"]
        self.assertTrue(ready["TunModeItem"]["EnableTun"])
        self.assertEqual(ready["TunModeItem"]["Stack"], "gvisor")
        self.assertTrue(ready["UiItem"]["AutoHideStartup"])
        self.assertFalse(ready["GuiItem"]["AutoRun"])
        self.assertEqual((ready["Other"], ready["IndexId"]), (1, "abc"))
        # the real file is replaced only by the elevated step; the prepared one is gone afterwards
        self.assertFalse(json.loads(self.settings.read_text())["TunModeItem"]["EnableTun"])
        self.assertFalse(self.settings.with_name("guiNConfig.json.yg-tun").exists())
        saved = json.loads(self.state.read_text(encoding="utf-8"))
        self.assertEqual(saved["previous"], {"TunModeItem.EnableTun": False, "UiItem.AutoHideStartup": False,
                                             "GuiItem.AutoRun": True})
        self.assertEqual(saved["removed"], [["run", "v2rayN"], ["task", "\\v2rayN_person"]])

    def test_the_original_state_is_saved_before_the_first_change(self):
        code = self.configure()["code"]
        first_change = code.index("Register-ScheduledTask -TaskPath '\\' -TaskName $task -Action")
        for saved in ("Export-ScheduledTask", "Join-Path $rb 'guiNConfig.json'", "$wasRunning=[bool](YgOwn)",
                      "YgStage 'saved'"):
            self.assertLess(code.index(saved), first_change, saved)
        self.assertLess(code.index("icacls $rb /inheritance:r"), first_change)   # admins-only rollback folder

    def test_every_failure_goes_to_one_catch_and_the_way_back_runs_after_it(self):
        code = self.configure()["code"]
        stages = [code.index(f"YgStage '{stage}'") for stage in vs.STAGES]
        self.assertEqual(stages, sorted(stages))
        body, rest = code.split("} catch { $failed=", 1)
        self.assertIn("$ErrorActionPreference='Stop'", body)   # Windows' own errors also end in the catch
        self.assertIn("throw 'the TUN adapter did not come up'", body)
        self.assertIn("} finally {", rest.split("YgVpnRollback $rb $task")[0])   # unlock first, then the way back
        self.assertIn("if($failed){ YgResult ('rollback|'+$stage); $back=YgVpnRollback $rb $task", rest)
        self.assertIn("Remove-NetFirewallRule -Group 'YaytsegateTunSwitch'", rest.split("$ErrorActionPreference='Continue'")[0])
        # other autostarts are removed only after TUN came up
        self.assertGreater(code.index("Remove-ItemProperty"), code.index("exit 3"))
        self.assertGreater(code.index("-TaskName 'v2rayN_person'"), code.index("exit 3"))
        self.assertIn("-RunLevel Highest", code)
        self.assertIn("-MultipleInstances IgnoreNew", code)

    def test_the_internet_is_locked_only_when_tun_carried_it(self):
        code = self.configure()["code"]
        self.assertIn("if($wasTun){ $locked=$true; ", code)
        self.assertLess(code.index("$wasTun=$wasRunning -and (YgTunUp)"), code.index("if($wasTun){ $locked=$true"))

    def test_the_elevated_step_is_awaited_past_the_tun_wait_and_the_way_back(self):
        import firewall
        self.assertGreaterEqual(firewall.ELEVATED_TIMEOUT, vs.TUN_WAIT + 25 + 60)
        with mock.patch("integration.ps") as run:
            firewall.elevated("'x'", "stage")
        self.assertEqual(run.call_args.kwargs["timeout"], firewall.ELEVATED_TIMEOUT)

    def test_a_fault_only_on_a_test_windows(self):
        with mock.patch.dict("os.environ", {"YG_FAULT": "write"}, clear=False):
            with mock.patch.dict("os.environ", {"YG_UI_CHECK": ""}):
                self.assertEqual(vs.fault_stage(), "")
            with mock.patch.dict("os.environ", {"YG_UI_CHECK": "1"}):
                self.assertEqual(vs.fault_stage(), "write")
        self.assertIn("if($fault -eq $s){ throw", self.configure()["code"])

    def test_unreadable_settings_say_so_and_nothing_runs_elevated(self):
        self.settings.write_text("{ broken", encoding="utf-8")
        with self.assertRaises(vs.SetupError) as caught:
            self.configure()
        self.assertEqual(caught.exception.code, "settings")
        self.assertNotIn("code", self.last)            # the elevated step was never started
        self.assertFalse(self.state.exists())

    def test_everything_in_place_needs_no_prompt_and_no_restart(self):
        self.write({"TunModeItem": {"EnableTun": True}, "UiItem": {"AutoHideStartup": True},
                    "GuiItem": {"AutoRun": False}})
        with mock.patch.object(vs, "task_state", return_value="ok"), \
                mock.patch.object(vs, "other_autostarts", return_value=[]):
            self.configure(running=True, tun=True)
        self.assertNotIn("code", self.last)

    def test_tun_working_but_task_missing_registers_without_a_restart(self):
        self.write({"TunModeItem": {"EnableTun": True}, "UiItem": {"AutoHideStartup": True},
                    "GuiItem": {"AutoRun": False}})
        seen = self.configure(running=True, tun=True)
        self.assertIsNone(seen["ready"])
        self.assertNotIn("DefaultOutboundAction Block", seen["code"])
        self.assertNotIn("Move-Item", seen["code"])

    def test_refused_permission_changes_nothing(self):
        with self.assertRaises(vs.SetupError) as caught:
            self.configure(error=OSError("The operation was canceled by the user."))
        self.assertEqual(caught.exception.code, "denied")
        self.assertFalse(self.state.exists())
        self.assertFalse(self.settings.with_name("guiNConfig.json.yg-tun").exists())

    def test_outcomes_by_stage(self):
        with self.assertRaises(vs.SetupError) as caught:
            self.configure(outcome="rolled-back|adapter|restored:adapter:settings")
        self.assertEqual((caught.exception.code, caught.exception.stage), ("no-tun", "adapter"))
        for stage in ("task", "stop", "write", "start"):
            with self.assertRaises(vs.SetupError) as caught:
                self.configure(outcome=f"rolled-back|{stage}|restored")
            self.assertEqual((caught.exception.code, caught.exception.stage), ("failed", stage))
            self.assertIn(vs.stage_text(stage), str(caught.exception))
        # conhost --headless does not pass the exit code on: a step cut off leaves "started"
        with self.assertRaises(vs.SetupError) as caught:
            self.configure(outcome="started")
        self.assertEqual(caught.exception.code, "failed")
        self.assertFalse(self.state.exists())

    def test_failed_or_unfinished_script_cannot_be_overruled_by_partial_facts(self):
        for result in ("rollback|task", "rolled-back|write|failed:settings", "pending"):
            with self.assertRaises(vs.SetupError) as caught:
                self.configure(outcome=result)
            self.assertEqual(caught.exception.code, "rollback")

    def test_first_time_failure_is_visible_even_without_a_configured_client(self):
        vs.PENDING.parent.mkdir()
        vs.PENDING.write_text("{}")
        self.assertTrue(vs.status(None)["pending"])
        with self.assertRaises(vs.SetupError):
            self.configure()
        self.assertNotIn("code", self.last)

    def test_a_way_back_that_is_not_confirmed_is_its_own_failure(self):
        back = {"ok": False, "differs": ["задача автозапуска"], "facts": {}}
        with mock.patch.object(vs, "verify_back", return_value=back):
            with self.assertRaises(vs.SetupError) as caught:
                self.configure(outcome="rolled-back|write|restored")
        self.assertEqual(caught.exception.code, "rollback")
        self.assertIn("задача автозапуска", str(caught.exception))

    def test_a_second_setup_keeps_the_first_previous_values(self):
        self.configure()
        self.write({"TunModeItem": {"EnableTun": True}, "UiItem": {"AutoHideStartup": True},
                    "GuiItem": {"AutoRun": True}})
        self.configure()
        saved = json.loads(self.state.read_text(encoding="utf-8"))
        self.assertEqual(saved["previous"]["TunModeItem.EnableTun"], False)


class VerifyBackTests(Base):
    def facts(self, **values):
        base = {"settings": False, "tun": False, "running": True, "task": "missing", "others": 0}
        base.update(values)
        return base

    def test_compares_with_the_state_before(self):
        mock.patch.stopall()
        info = {"tun_on": False, "task": "missing", "running": True}
        with mock.patch.object(vs, "PENDING", self.folder / "none.json"), \
                mock.patch.object(vs, "listening", return_value=True), \
                mock.patch.object(vs, "proxy_port", return_value=10808):
            with mock.patch.object(vs, "facts", return_value=self.facts()):
                self.assertTrue(vs.verify_back(self.exe, info, wait=0)["ok"])
            with mock.patch.object(vs, "facts", return_value=self.facts(settings=True, task="ok", running=False)):
                result = vs.verify_back(self.exe, info, wait=0)
            self.assertFalse(result["ok"])
            self.assertEqual(len(result["differs"]), 3)
            with mock.patch.object(vs, "facts", return_value=self.facts()), \
                    mock.patch.object(vs, "listening", return_value=False):
                self.assertFalse(vs.verify_back(self.exe, info, wait=0)["ok"])   # v2rayN runs, its proxy doesn't


    def test_missing_original_task_lost_tun_extra_process_and_unfinished_firewall(self):
        import firewall
        mock.patch.stopall()
        before = {"tun_on": True, "tun_up": True, "task": "ok", "running": True}
        now = self.facts(settings=True, tun=True, task="ok")
        with mock.patch.object(vs, "PENDING", self.folder / "none.json"), \
                mock.patch.object(firewall, "TUN_PREVIOUS", self.folder / "fw.json"), \
                mock.patch.object(vs, "listening", return_value=True), \
                mock.patch.object(vs, "facts", return_value=now) as facts:
            self.assertTrue(vs.verify_back(self.exe, before, wait=0)["ok"])
            for change in ({"task": "missing"}, {"task": "other"}, {"task": "unknown"}, {"tun": False}):
                facts.return_value = dict(now, **change)
                self.assertFalse(vs.verify_back(self.exe, before, wait=0)["ok"])
            facts.return_value = now
            self.assertFalse(vs.verify_back(self.exe, dict(before, running=False), wait=0)["ok"])
            firewall.TUN_PREVIOUS.touch()
            self.assertFalse(vs.verify_back(self.exe, before, wait=0)["ok"])


class RollbackScriptTests(unittest.TestCase):
    """YgVpnRollback in a real PowerShell, on paths in a temporary folder and a task name that does not exist
    (nothing in this Windows is changed)."""

    def run_rollback(self, stage, had=False, prelude="", retry=False, running=False, profiles=None):
        import subprocess
        folder = Path(tempfile.mkdtemp(prefix="yg-rb-"))
        self.addCleanup(__import__("shutil").rmtree, folder, True)
        rb = folder / "rb"
        rb.mkdir()
        root = folder / "v2rayN"
        (root / "guiConfigs").mkdir(parents=True)
        target = root / "guiConfigs" / "guiNConfig.json"
        target.write_text('{"TunModeItem":{"EnableTun":true}}', encoding="utf-8")
        (rb / "guiNConfig.json").write_text('{"TunModeItem":{"EnableTun":false}}', encoding="utf-8")
        (rb / "pending.json").write_text(json.dumps({"exe": str(root / "v2rayN.exe"), "target": str(target),
                                                     "had": had, "running": running, "tun": running,
                                                     "profiles": profiles,
                                                     "stage": stage}), encoding="utf-8")
        if had:
            (rb / "task.xml").write_text("<Task><Actions/></Task>", encoding="utf-8")
        # No real scheduler, firewall, process or adapter calls even on an elevated development machine.
        code = ("function Get-Process {}; function Get-ScheduledTask {}; "
                "function Get-NetFirewallProfile {}; function Start-Process { throw 'mock start failure' }; "
                "function Register-ScheduledTask {throw 'mock task failure'}; "
                "function Unregister-ScheduledTask {throw 'unexpected unregister'}; " + vs.ROLLBACK_FUNCTIONS)
        invoke = f"YgVpnRollback '{rb}' 'Yaytsegate test task that does not exist 7f3a'"
        code += "& { " + prelude + "; " + invoke + " }; "
        if retry:
            code += f"Test-Path -LiteralPath '{rb / 'pending.json'}'; " + invoke
        child = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", code],
                               capture_output=True, text=True, timeout=60)
        self.assertEqual(child.returncode, 0, child.stderr)
        output = child.stdout.strip()
        return output, json.loads(target.read_text(encoding="utf-8")), (rb / "pending.json").exists()

    def test_failed_write_keeps_the_ticket_until_a_verified_retry(self):
        output, settings, pending = self.run_rollback("write", prelude="function Copy-Item { Write-Error 'busy' }",
                                                       retry=True)
        self.assertEqual(output.splitlines(), ["failed:settings", "True", "restored:write:settings+task-removed"])
        self.assertFalse(settings["TunModeItem"]["EnableTun"])
        self.assertFalse(pending)

    def test_restart_failure_keeps_the_ticket(self):
        output, _, pending = self.run_rollback("write", running=True)
        self.assertEqual(output, "failed:start")
        self.assertTrue(pending)

    def test_readback_of_firewall_settings_is_required(self):
        profile = {"name": "Private", "action": "Allow", "enabled": "True"}
        cmd = "function Get-NetFirewallProfile { @{Name='Private'; Enabled='True'; DefaultOutboundAction='Block'} }"
        output, _, pending = self.run_rollback("task", profiles=[profile], prelude=cmd)
        self.assertEqual(output, "failed:firewall")
        self.assertTrue(pending)
        output, _, pending = self.run_rollback("task", profiles=[profile], prelude=cmd.replace("Block", "Allow"))
        self.assertTrue(output.startswith("restored:"))
        self.assertFalse(pending)

    def test_silent_copy_failure_is_found_by_reading_back(self):
        output, settings, pending = self.run_rollback("write", prelude="function Copy-Item {}")
        self.assertEqual(output, "failed:settings")
        self.assertTrue(settings["TunModeItem"]["EnableTun"])
        self.assertTrue(pending)

    def test_failed_task_restore_is_retryable(self):
        output, _, pending = self.run_rollback("task", had=True)
        self.assertEqual(output, "failed:task")
        self.assertTrue(pending)

    def test_late_stage_puts_the_settings_back(self):
        output, settings, pending = self.run_rollback("write")
        self.assertTrue(output.startswith("restored:write:settings+task-removed"), output)
        self.assertFalse(settings["TunModeItem"]["EnableTun"])
        self.assertFalse(pending)

    def test_early_stage_leaves_the_settings_alone(self):
        output, settings, pending = self.run_rollback("task")
        self.assertEqual(output, "restored:task:task-removed")
        self.assertTrue(settings["TunModeItem"]["EnableTun"])     # never touched before the stop stage
        self.assertFalse(pending)

    def test_running_it_again_finds_nothing_to_do(self):
        import subprocess
        code = vs.ROLLBACK_FUNCTIONS + "YgVpnRollback 'C:\\nonexistent-yg-folder' 'x'"
        output = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", code],
                                capture_output=True, text=True, timeout=60).stdout.strip()
        self.assertEqual(output, "none")


class LauncherTests(Base):
    def test_one_copy_checked_file_no_focus(self):
        code = vs.launcher_script(self.exe, "ABC")
        self.assertLess(code.index("Get-FileHash"), code.index("Start-Process -FilePath $exe"))
        self.assertIn("YgMark 'changed'; exit 4", code)
        self.assertIn("if(YgOwn){ YgMark 'running'; exit 0 }", code)
        self.assertLess(code.index("[YgQuiet]::Start()"), code.index("Start-Process -FilePath $exe"))
        self.assertIn("0x08000000", vs.QUIET_TYPE)     # WS_EX_NOACTIVATE while it starts
        self.assertIn("0x80", vs.QUIET_TYPE)           # WS_EX_TOOLWINDOW: no taskbar button
        self.assertIn("0x8003", vs.QUIET_TYPE)         # put back when v2rayN hides its window

    def test_the_task_action_is_the_packed_script(self):
        program, arguments = vs.task_action(self.exe, "ABC")
        self.assertIn("-File ", arguments)
        self.assertNotIn("-EncodedCommand", arguments)
        self.assertLess(len(arguments), 8000)
        self.assertIn("WriteAllText", vs.register_code(self.exe, "ABC", "pc\\me"))


class OldTask(unittest.TestCase):
    def test_the_old_packed_task_is_not_called_working(self):
        with mock.patch("integration.ps", return_value="C:\\Windows\\System32\\conhost.exe|-EncodedCommand x"):
            self.assertEqual(vs.task_state(expected="-EncodedCommand x"), "other")


class ServerTests(Base):
    def test_profile_problems(self):
        with mock.patch.object(vs, "current_profile", return_value=("abc", "d1")):
            self.assertIsNone(vs.server_problem(self.folder, ["abc", "d1"]))
            self.assertEqual(vs.server_problem(self.folder, ["abc", "d0"])[0], "changed")
            self.assertEqual(vs.server_problem(self.folder, ["xyz", "d1"])[0], "other")
        with mock.patch.object(vs, "current_profile", return_value=("abc", None)):
            self.assertEqual(vs.server_problem(self.folder, ["abc", "d1"])[0], "gone")

    def test_right_after_a_start_with_windows_the_server_is_compared_not_remembered(self):
        mock.patch.stopall()   # Base replaces remember_server; the real one is checked here
        with mock.patch.object(vs, "STATE", self.state), \
                mock.patch.object(vs, "current_profile", return_value=("abc", "d1")):
            self.assertIsNone(vs.remember_server(self.folder, now=1000, boot_time=900))
            self.assertEqual(vs.remember_server(self.folder, now=2000, boot_time=900), ("abc", "d1"))
            self.assertEqual(json.loads(self.state.read_text())["server"], ["abc", "d1"])


    def test_only_a_start_at_logon_is_compared(self):
        with mock.patch.object(vs, "start_mark", return_value={"state": "tun", "at": 1000}):
            self.assertEqual(vs._started_at(logon=950), 1000)         # the task at logon
            self.assertIsNone(vs._started_at(logon=100))              # «Настроить» or a start by hand much later
        with mock.patch.object(vs, "start_mark", return_value={"state": "running", "at": 1000}):
            self.assertIsNone(vs._started_at(logon=950))              # it was already running: no start

    def test_a_server_picked_by_hand_later_is_not_a_problem(self):
        mock.patch.stopall()
        mock.patch.object(vs, "STATE", self.state).start()
        mock.patch.object(vs, "configured", return_value=True).start()
        mock.patch.object(vs, "tun_up", return_value=True).start()
        mock.patch.object(vs, "leftover", return_value=False).start()
        mock.patch("client_autostart.pids_of", return_value=[1]).start()
        self.addCleanup(mock.patch.stopall)
        vs.save(exe=str(self.exe), server=["a", "d1"])
        with mock.patch.object(vs, "current_profile", return_value=("b", "d2")):
            with mock.patch.object(vs, "start_mark", return_value={"state": "tun", "at": 1000}), \
                    mock.patch.object(vs, "logon_time", return_value=990):
                self.assertEqual(vs.status(self.exe, now=1100)["server"][0], "other")    # right after the start
                self.assertIsNone(vs.status(self.exe, now=2000)["server"])               # chosen later by hand
            self.assertEqual(vs.load()["server"], ["b", "d2"])


class RouteTests(unittest.TestCase):
    """A matching address alone is no proof: the route, the TUN counters and the exit address must agree."""
    ADDR = {"v4": ["203.0.113.5"], "v6": []}

    def probe(self, routes=None, tun=True, counted=5000, best="tun0", dns=("172.19.0.2",)):
        calls = []

        def run(ips):
            calls.append(ips)
            if not tun:
                return {"tun": None, "routes": {}, "best": "Ethernet"}
            rx = 1000 + counted * (len(calls) - 1)
            return {"tun": {"alias": "tun0", "rx": rx, "tx": rx}, "routes": routes or {"203.0.113.5": "tun0"},
                    "best": best, "dns": list(dns)}
        return run

    def check(self, probe, own="1.1.1.1", vpn="1.1.1.1", addresses=None):
        def ask(value):
            def call():
                if isinstance(value, Exception):
                    raise value
                return value
            return call
        return vs.route_check(10808, direct=ask(own), through=ask(vpn), probe=probe,
                              addresses=addresses or self.ADDR)

    def test_through_the_tunnel(self):
        state, text, details = self.check(self.probe())
        self.assertEqual(state, "ok")
        self.assertEqual(details, {"v4": "tun", "v6": "none", "dns": "unchecked"})
        self.assertIn("IPv4", text)

    def test_same_address_without_tun_is_not_proof(self):
        self.assertEqual(self.check(self.probe(tun=False))[0], "off")

    def test_adapter_up_but_the_route_goes_around_it(self):
        state, _text, details = self.check(self.probe(routes={"203.0.113.5": "Ethernet"}))
        self.assertEqual(state, "bad")
        self.assertEqual(details["v4"], "bypass")

    def test_adapter_up_without_a_working_route(self):
        self.assertEqual(self.check(self.probe(), own=OSError("timed out"))[0], "unchecked")
        self.assertEqual(self.check(self.probe(routes={"203.0.113.5": ""}))[0], "unchecked")   # no route at all

    def test_the_request_did_not_pass_the_adapter(self):
        self.assertEqual(self.check(self.probe(counted=0))[0], "unchecked")

    def test_another_exit_address(self):
        self.assertEqual(self.check(self.probe(), own="2.2.2.2")[0], "bad")

    def test_control_service_unavailable_is_not_checked(self):
        state, text, _details = self.check(self.probe(), vpn=OSError("no answer"))
        self.assertEqual(state, "unchecked")
        self.assertIn("Не удалось проверить", text)
        self.assertEqual(vs.route_check(None)[0], "unchecked")
        self.assertEqual(self.check(self.probe(), addresses={"v4": [], "v6": []})[0], "unchecked")

    def test_ipv6_must_go_through_the_tunnel_too(self):
        addresses = {"v4": ["203.0.113.5"], "v6": ["2001:db8::5"]}
        state, text, _details = self.check(self.probe(routes={"203.0.113.5": "tun0", "2001:db8::5": "Ethernet"}),
                                           addresses=addresses)
        self.assertEqual(state, "bad")
        self.assertIn("IPv6", text)
        state, _text, details = self.check(self.probe(routes={"203.0.113.5": "tun0", "2001:db8::5": "tun0"}),
                                           addresses=addresses)
        self.assertEqual((state, details["v6"]), ("ok", "tun"))

    def test_dns_settings_are_not_traffic_evidence(self):
        for best in ("tun0", "Ethernet"):
            state, text, details = self.check(self.probe(best=best))
            self.assertEqual((state, details["dns"]), ("ok", "unchecked"))
            self.assertIn("DNS не проверялся", text)

    def test_exit_probe_keeps_tls_hostname_without_resolving_again(self):
        import leak_check
        from urllib.parse import urlsplit
        host = urlsplit(leak_check.SERVICE).hostname
        with mock.patch("socket.create_connection") as connect, mock.patch("ssl.create_default_context") as tls, \
                mock.patch("http.client.HTTPSConnection") as https:
            response = https.return_value.getresponse.return_value.__enter__.return_value
            response.status = 200
            response.read.return_value = b'{"ip":"198.51.100.2"}'
            self.assertEqual(vs._plain_exit("2001:db8::5"), "198.51.100.2")
            connect.assert_called_once_with(("2001:db8::5", 443), timeout=12)
            self.assertEqual(tls.return_value.wrap_socket.call_args.kwargs["server_hostname"], host)
            self.assertEqual(https.call_args.args[0], host)
            response.status = 302
            self.assertEqual(vs._plain_exit("2001:db8::5"), "")

    def test_pinned_proxy_connect_keeps_service_hostname_and_brackets_ipv6(self):
        import leak_check
        from urllib.parse import urlsplit
        host = urlsplit(leak_check.SERVICE).hostname
        with mock.patch("http.client.HTTPConnection") as tunnel, mock.patch("ssl.create_default_context") as tls, \
                mock.patch("http.client.HTTPSConnection") as https:
            response = https.return_value.getresponse.return_value.__enter__.return_value
            response.status = 200
            response.read.return_value = b'{"ip":"2001:db8::51"}'
            self.assertEqual(vs._plain_exit("2001:db8::5", 10808), "2001:db8::51")
            tunnel.assert_called_once_with("127.0.0.1", 10808, timeout=12)
            tunnel.return_value.set_tunnel.assert_called_once_with("[2001:db8::5]", 443)
            tls.return_value.wrap_socket.assert_called_once_with(tunnel.return_value.sock, server_hostname=host)
            self.assertEqual(https.call_args.args[0], host)

    def test_lost_or_changed_adapter_and_counters(self):
        initial = self.probe()([])
        for after in ({}, {"tun": None}, {"tun": {"alias": "other", "rx": 8000}},
                      {"tun": {"alias": "tun0"}}, {"tun": {"alias": "tun0", "rx": 20}},
                      {"tun": {"alias": "tun0", "id": "new", "rx": 8000}},
                      {"routes": {"203.0.113.5": "other"}}, OSError("timeout")):
            end = after if isinstance(after, OSError) else dict(initial, **after)
            state, _, details = self.check(mock.Mock(side_effect=[initial, end]))
            self.assertEqual((state, details["v4"]), ("unchecked", "unchecked"))

    def test_dual_stack_compares_each_family_to_its_own_proxy_exit(self):
        targets = {"v4": ["203.0.113.5"], "v6": ["2001:db8::5"]}
        probe = self.probe(routes={ips[0]: "tun0" for ips in targets.values()})

        def exits(ip, port=None):
            return "2001:db8::51" if ":" in ip else "192.0.2.51"

        with mock.patch.object(vs, "_plain_exit", side_effect=exits) as request, \
                mock.patch("leak_check.exit_info", return_value={"ip": "192.0.2.51"}):
            state, _, details = vs.route_check(10808, probe=probe, addresses=targets)
        self.assertEqual((state, details["v4"], details["v6"]), ("ok", "tun", "tun"))
        self.assertEqual(request.call_args_list, [mock.call("203.0.113.5", 10808), mock.call("203.0.113.5"),
                                                  mock.call("2001:db8::5", 10808), mock.call("2001:db8::5")])

    def test_ipv6_proxy_mismatch_and_no_fallback_on_proxy_error(self):
        targets = {"v4": [], "v6": ["2001:db8::5"]}
        for replies, expected in [(["2001:db8::a", "2001:db8::b"], "bad"), ([OSError()], "unchecked")]:
            with mock.patch.object(vs, "_plain_exit", side_effect=replies) as request, \
                    mock.patch("leak_check.exit_info", return_value={"ip": "192.0.2.51"}):
                result = vs.route_check(10808, probe=self.probe(routes={"2001:db8::5": "tun0"}), addresses=targets)
                self.assertEqual(result[0], expected)
                self.assertEqual(request.call_count, len(replies))

    def test_pins_both_families_and_checks_counters_for_each(self):
        addresses = dict(self.ADDR, v6=["2001:db8::5"])
        probe = self.probe(routes={"203.0.113.5": "tun0", "2001:db8::5": "tun0"})
        with mock.patch.object(vs, "_plain_exit", return_value="1.1.1.1") as request:
            state, _, details = vs.route_check(10808, through=lambda: "1.1.1.1", probe=probe, addresses=addresses)
        self.assertEqual(request.call_args_list, [mock.call("203.0.113.5"), mock.call("2001:db8::5")])
        self.assertEqual((state, details["v4"], details["v6"]), ("ok", "tun", "tun"))

    def test_no_direct_probe_over_unknown_route(self):
        with mock.patch.object(vs, "_plain_exit") as request:
            state, _, _ = vs.route_check(10808, through=lambda: "1.1.1.1", probe=self.probe(),
                                         addresses={"v4": ["203.0.113.5", "203.0.113.6"], "v6": []})
        self.assertEqual(state, "unchecked")
        request.assert_not_called()


class StatusTests(Base):
    def test_status(self):
        self.write({"TunModeItem": {"EnableTun": True}})
        self.state.write_text(json.dumps({"exe": str(self.exe), "server": ["abc", "d1"]}), encoding="utf-8")
        self.mark.write_text(json.dumps({"state": "no-tun", "at": 100}), encoding="utf-8")
        with mock.patch.object(vs, "tun_up", return_value=False), \
                mock.patch("client_autostart.pids_of", return_value={5}), \
                mock.patch.object(vs, "server_problem", return_value=None):
            self.assertEqual(vs.status(self.exe, now=1000)["problem"][0], "no-tun")
        self.mark.write_text(json.dumps({"state": "changed", "at": 100}), encoding="utf-8")
        with mock.patch.object(vs, "tun_up", return_value=False), \
                mock.patch("client_autostart.pids_of", return_value=set()):
            self.assertEqual(vs.status(self.exe, now=1000)["problem"][0], "changed")
        self.assertIsNone(vs.status(self.folder / "other.exe"))
        # TUN switched off in v2rayN by the person: no alarm
        self.write({"TunModeItem": {"EnableTun": False}})
        self.mark.write_text(json.dumps({"state": "running", "at": 100}), encoding="utf-8")
        with mock.patch.object(vs, "tun_up", return_value=False), \
                mock.patch("client_autostart.pids_of", return_value={5}), \
                mock.patch.object(vs, "server_problem", return_value=None):
            self.assertNotIn("problem", vs.status(self.exe, now=1000))


    def test_configured_but_closed_loopback_port_is_not_alive(self):
        import socket
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
            self.assertFalse(vs.listening(port, timeout=0.25))
            sock.listen()
            self.assertTrue(vs.listening(port, timeout=0.25))

    def test_a_down_server_is_checked_again_and_clears(self):
        self.write({"TunModeItem": {"EnableTun": True}})
        self.state.write_text(json.dumps({"exe": str(self.exe), "server": ["abc", "d1"]}), encoding="utf-8")
        self.mark.write_text(json.dumps({"state": "tun", "at": 100}), encoding="utf-8")
        answers = []

        def fetch(port):
            if not answers.pop(0):
                raise OSError("timed out")
        with mock.patch.object(vs, "tun_up", return_value=True), \
                mock.patch("client_autostart.pids_of", return_value={5}), \
                mock.patch.object(vs, "server_problem", return_value=None), \
                mock.patch.dict(vs.WATCH, {"told": set(), "down_checked": 0.0}):
            answers[:] = [False]
            self.assertEqual(vs.watch(now=200, fetch=fetch, port=10808)[0], "down")   # told once
            self.assertIsNone(vs.watch(now=230, fetch=fetch, port=10808))              # not again, not rechecked yet
            self.assertEqual(answers, [])
            answers[:] = [True]
            self.assertIsNone(vs.watch(now=300, fetch=fetch, port=10808))              # rechecked: answers now
            self.assertFalse(json.loads(self.state.read_text())["server_down"])
            self.assertIsNone(vs.status(self.exe, now=300)["server"])


if __name__ == "__main__":
    unittest.main()
