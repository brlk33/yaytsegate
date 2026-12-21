"""«Настроить» and «Проверить снова» for v2rayN, with every Windows step replaced: what the rows and the result say
for a damaged settings file, a refusal, a cut-off step, and how many Windows prompts each path needs.
Also the Home status once TUN, the client or its port changed after the check."""
import os
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import settings_app  # noqa: E402
import v2rayn_setup as vs  # noqa: E402


def sync_task(owner, work, done):
    try:
        result, error = work(), None
    except Exception as caught:   # as run_task passes it on
        result, error = None, caught
    done(result, error)


class Fake:
    """Just enough of the window for run_setup."""

    def __init__(self, client):
        self.data = {"client": client}
        self.hero = mock.Mock()
        self.sidebar = mock.Mock()
        self.snapshot = mock.Mock()
        self.checks = []

    def check_leaks(self, quiet=False, then=None):
        then([], None)

    def remember_check(self, outcome, title="", text="", action=None, action_text="", items=(), **context):
        self.checks.append({"outcome": outcome, "title": title, "text": text, "action": action,
                            "items": list(items), **context})

    def run_setup(self, check_only=False, chosen=None):
        settings_app.Window.run_setup(self, check_only, chosen)


GOOD = {"settings": True, "tun": True, "running": True, "task": "ok", "others": 0}


class SetupFlowTests(unittest.TestCase):
    def setUp(self):
        folder = Path(tempfile.mkdtemp(prefix="yg-flow-"))
        self.exe = folder / "v2rayN.exe"
        self.client = SimpleNamespace(name="v2rayN", family="v2rayn", info=SimpleNamespace(exe=self.exe),
                                      running=True, proxy_port=lambda: 10808)
        self.window = Fake(self.client)
        self.elevated = []
        self.patches = {
            "run_task": mock.patch.object(settings_app, "run_task", sync_task),
            "timer": mock.patch.object(settings_app.QTimer, "singleShot"),
            "global": mock.patch("integration.prepare_global"),
            "helper": mock.patch("firewall.helper_state", return_value="ok"),
            "elevated": mock.patch("firewall.elevated", side_effect=lambda code, stage: self.elevated.append(code)),
            "install": mock.patch("firewall.helper_install_code", return_value="HELPER"),
            "prepare": mock.patch.object(vs, "prepare", return_value=("V2RAYN", {"version": "7.25.6"})),
            "finish": mock.patch.object(vs, "finish"),
            "facts": mock.patch.object(vs, "facts", return_value=dict(GOOD)),
            "load": mock.patch.object(vs, "load", return_value={"action": "A"}),
            "configured": mock.patch.object(vs, "configured", return_value=True),
            "route": mock.patch.object(vs, "route_check", return_value=("ok", "через TUN", {"v4": "tun"})),
            "exit": mock.patch("leak_check.exit_info", return_value={"ip": "1.1.1.1", "country": "X"}),
            "port": mock.patch("clients.listening", return_value={456: {10808}}),
            "leaks": mock.patch("privacy_audit.close_leaks"),        # never the real Windows settings
            "accept": mock.patch("privacy_audit.accept_now"),
            "guard_status": mock.patch("privacy_guard.guard_status", return_value={"Brave": True}),
            "guard": mock.patch("privacy_guard.set_guard"),
            "dns": mock.patch("v2rayn_dns.settle", return_value="ok"),
            "log": mock.patch("diagnostics.log"),
            "log_error": mock.patch("diagnostics.log_error"),
        }
        self.mocks = {name: patch.start() for name, patch in self.patches.items()}
        self.addCleanup(mock.patch.stopall)

    def rows(self):
        return {title: state for state, title in self.window.checks[-1]["items"]}

    def result(self):
        return self.window.checks[-1]

    # 0. «Настроить» does only what is ticked
    def test_browser_policies_are_an_independent_choice(self):
        self.mocks["guard_status"].return_value = {"Brave": False}
        self.window.run_setup(chosen={"leaks"})
        self.mocks["guard"].assert_not_called()
        self.mocks["leaks"].assert_called_once()
        self.window.run_setup(chosen={"browser_guard"})
        self.mocks["guard"].assert_called_once_with(True)
        self.mocks["leaks"].assert_called_once()
        self.mocks["dns"].assert_called_once()

    def test_unticked_items_are_not_done_and_not_reported(self):
        self.mocks["helper"].return_value = "missing"
        self.mocks["facts"].return_value = {"settings": False, "tun": False, "running": True, "task": "ok", "others": 0}
        self.mocks["route"].return_value = ("off", "TUN выключен", {})
        self.window.run_setup(chosen={"vpnstart", "check"})
        self.mocks["global"].assert_not_called()
        self.mocks["prepare"].assert_called_once_with(self.exe, tun=False)
        self.assertEqual(self.elevated, ["V2RAYN"])          # the firewall helper wasn't asked for
        self.assertNotIn("TUN выключен: вы сняли галочку", self.rows())
        self.assertNotIn("Брандмауэр готов", self.rows())
        self.assertNotEqual(self.result()["action"], "setup")

    def test_nothing_about_vpn_ticked_asks_windows_for_nothing(self):
        self.window.run_setup(chosen={"autostart"})
        self.assertEqual(self.elevated, [])
        self.mocks["prepare"].assert_not_called()
        self.mocks["exit"].assert_not_called()
        self.assertEqual(self.result()["title"], "Настроено, но не проверено")

    # 1. a false check mark
    def test_damaged_settings_never_show_tun_as_done(self):
        self.mocks["prepare"].side_effect = vs.SetupError("settings", "Настройки повреждены.")
        self.mocks["facts"].return_value = {"settings": None, "tun": False, "running": True, "task": "missing",
                                            "others": 0}
        self.window.run_setup()
        rows = self.rows()
        self.assertNotIn("Адаптер TUN включён", rows)
        self.assertEqual(rows["Не удалось прочитать настройки TUN"], "unknown")
        self.assertEqual(rows["v2rayN не запускается с Windows"], "bad")
        self.assertEqual((self.result()["title"], self.result()["action"]),
                         ("Настройки v2rayN не читаются", "open_vpn"))
        self.assertEqual(self.elevated, [])          # nothing else needed a prompt

    def test_a_crash_in_the_step_confirms_nothing(self):
        self.mocks["prepare"].side_effect = KeyError("boom")
        self.window.run_setup()
        rows = self.rows()
        self.assertNotIn("done", [state for title, state in rows.items() if "TUN" in title])
        self.assertEqual(self.result()["title"], "Настройка не завершилась")
        self.assertNotEqual(self.result()["action"], "allow")

    def test_refusal_offers_one_permission(self):
        self.mocks["elevated"].side_effect = OSError("The operation was canceled by the user.")
        self.mocks["finish"].side_effect = vs.SetupError("denied", "нет разрешения")
        self.mocks["facts"].return_value = {"settings": False, "tun": False, "running": True, "task": "missing",
                                            "others": 0}
        self.window.run_setup()
        self.assertEqual((self.result()["title"], self.result()["action"]), ("Нужно разрешение Windows", "allow"))
        self.assertEqual(self.rows()["TUN выключен"], "warn")
        self.assertNotIn("Автозапуск v2rayN настроен в Яйцегейте", self.rows())

    def test_cut_off_step_and_a_way_back_not_confirmed(self):
        self.mocks["finish"].side_effect = vs.SetupError("failed", "Настройка прервалась при записи", "write")
        self.mocks["facts"].return_value = {"settings": False, "tun": False, "running": True, "task": "missing",
                                            "others": 0}
        self.window.run_setup()
        self.assertEqual(self.result()["title"], "Настройка не завершилась")
        self.mocks["finish"].side_effect = vs.SetupError("rollback", "не вернулось", "write")
        self.window.run_setup()
        self.assertEqual((self.result()["outcome"], self.result()["action"]), ("fail", "recover_vpn"))

    def test_rows_follow_the_facts_after_a_clean_step(self):
        self.mocks["facts"].return_value = {"settings": True, "tun": False, "running": True, "task": "ok",
                                            "others": 0}
        self.window.run_setup()
        self.assertEqual(self.rows()["TUN включён в v2rayN, но не запустился"], "bad")
        self.assertEqual(self.result()["action"], "restart_vpn")

    def test_first_launch_waits_for_discovery(self):
        self.window.data = {}
        self.window.run_setup()
        self.assertTrue(self.window.waiting_for_snapshot)
        self.window.snapshot.refresh.assert_called_once()
        self.mocks["global"].assert_not_called()
        self.assertEqual(self.window.checks, [])

    def test_listener_belongs_to_the_client(self):
        self.client.info.pids = {123, 456}
        with mock.patch("clients.listening") as listeners:
            for table, expected in (({456: {10808}}, 10808), ({321: {10808}}, None), ({}, None)):
                listeners.return_value = table
                self.assertEqual(settings_app.live_proxy_port(self.client), expected)

    def test_route_or_port_lost_during_the_check(self):
        self.mocks["route"].return_value = ("unchecked", "Нет данных", {})
        self.window.run_setup()
        self.assertEqual(self.result()["outcome"], "attention")
        self.mocks["route"].return_value = ("ok", "TUN", {})
        self.client.proxy_port = lambda: None
        self.window.run_setup()
        self.assertEqual(self.result()["outcome"], "attention")

    def test_running_adapter_does_not_become_off_when_probes_disagree(self):
        self.mocks["route"].return_value = ("off", "TUN выключен", {})
        self.mocks["facts"].return_value = dict(GOOD, settings=False, task="missing", external="script")
        self.window.run_setup(check_only=True)
        self.assertNotIn("TUN выключен", self.rows())
        self.assertNotIn("v2rayN не запускается с Windows", self.rows())
        self.assertNotIn("Автозапуск v2rayN настроен в Яйцегейте", self.rows())
        self.assertIsNone(self.result()["mode"])
        self.assertNotEqual(self.result()["outcome"], "ok")
        self.assertFalse(self.elevated)

    def test_independent_enabled_start_is_not_missing(self):
        self.mocks["facts"].return_value = dict(GOOD, task="missing", external="direct", others=1)
        self.window.run_setup(check_only=True)
        self.assertEqual(self.rows()["Автозапуск v2rayN включён в Windows"], "ok")
        self.assertEqual(self.result()["mode"], "tun")
        self.assertFalse(self.elevated)

    def test_browser_check_preserves_route_and_original_time(self):
        old = dict(at=1234, action="leaks", outcome="attention", mode="tun", port=10808, vpn_items=1,
                   items=[["ok", "TUN"], ["warn", "old"]])
        self.window.home_memory = lambda: (old, None)
        self.window.show_home = mock.Mock()
        with mock.patch.object(settings_app, "save_appearance") as save:
            settings_app.Window.follow_leaks(self.window, [("warn", "browser", "details", "guard")])
        new = save.call_args.kwargs["home_check"]
        self.assertEqual((new["at"], new["mode"], new["port"]), (1234, "tun", 10808))
        self.assertEqual(new["items"], [["ok", "TUN"], ["warn", "browser"]])

    def test_busy_browser_check_completes_callback(self):
        self.window.leak_running = True
        done = mock.Mock()
        settings_app.Window.check_leaks(self.window, quiet=True, then=done)
        done.assert_called_once()
        self.assertIsNotNone(done.call_args.args[1])

    def test_helper_update_never_requests_vpn_setup(self):
        self.mocks["helper"].return_value = "old"
        self.window.run_setup(check_only=True)
        self.assertEqual(self.result()["action"], "update_helper")
        self.assertEqual(self.result()["mode"], "tun")
        self.window.allow_firewall = mock.Mock()
        settings_app.Window.home_action(self.window, "update_helper")
        self.window.allow_firewall.assert_called_once()
        self.mocks["prepare"].assert_not_called()
        self.assertFalse(self.elevated)

    def test_all_in_place(self):
        self.window.run_setup()
        rows = self.rows()
        self.assertEqual(rows["Адаптер TUN поднят"], "ok")
        self.assertEqual(rows["v2rayN запускается вместе с Windows"], "ok")
        self.assertEqual((self.result()["outcome"], self.result()["mode"]), ("ok", "tun"))
        self.assertEqual(len(self.elevated), 1)

    # 5. Windows prompts
    def test_check_again_needs_no_prompt_no_restart_no_new_task(self):
        self.window.run_setup(check_only=True)
        self.assertEqual(self.elevated, [])
        self.mocks["prepare"].assert_not_called()
        self.mocks["finish"].assert_not_called()
        self.mocks["global"].assert_not_called()
        self.assertEqual(self.result()["outcome"], "ok")

    def test_setup_with_nothing_to_change_needs_no_prompt(self):
        self.mocks["prepare"].return_value = (None, {"version": "7.25.6"})
        self.window.run_setup()
        self.assertEqual(self.elevated, [])
        self.mocks["finish"].assert_not_called()

    def test_one_prompt_for_the_firewall_and_v2rayn_together(self):
        self.mocks["helper"].return_value = "missing"
        self.window.run_setup()
        self.assertEqual(len(self.elevated), 1)
        self.assertIn("HELPER", self.elevated[0])
        self.assertIn("V2RAYN", self.elevated[0])

    def test_allow_after_a_refusal_is_one_prompt(self):
        self.mocks["helper"].return_value = "missing"
        with mock.patch("firewall.install_helper") as install:
            settings_app.Window.home_action(self.window, "allow")
        install.assert_not_called()
        self.assertEqual(len(self.elevated), 1)

    # 2. a proxy-only result is said plainly, and only when it was checked
    def test_proxy_only_is_said_plainly(self):
        self.mocks["route"].return_value = ("off", "TUN выключен", {})
        self.mocks["facts"].return_value = {"settings": False, "tun": False, "running": True, "task": "ok",
                                            "others": 0}
        self.window.run_setup(check_only=True)
        self.assertEqual(self.result()["title"], "VPN работает в браузерах")
        self.assertEqual(self.result()["mode"], "proxy")
        self.mocks["exit"].side_effect = OSError("no answer")     # the proxy isn't checked: not said
        self.window.run_setup(check_only=True)
        self.assertNotEqual(self.result()["title"], "VPN работает в браузерах")


class StaleStatusTests(unittest.TestCase):
    def setUp(self):
        self.client = SimpleNamespace(name="v2rayN", running=True)
        self.check = {"at": time.time(), "outcome": "ok", "mode": "tun", "client": "v2rayN", "port": 10808, "route_version": 2}

    def reason(self, check=None, **data):
        base = {"client": self.client, "vpn_start": None, "tun": True, "vpn_port": 10808}
        base.update(data)
        return settings_app.Window.stale_reason(None, check or self.check, base)

    def test_a_setup_cut_off_comes_first(self):
        window = mock.Mock(setup_busy=False, steel_busy=False)
        window.data = {"client": self.client, "installed": True, "vpn_start": {"leftover": True, "running": True}}
        window.home_memory.return_value = (self.check, None)
        state = settings_app.Window.home_state(window)
        self.assertEqual((state[0], state[1], state[3][0][0]), ("fail", "Настройка v2rayN прервалась", "recover_vpn"))
        window.data["vpn_start"] = {"leftover": False, "pending": True, "running": False}
        window.data["client"] = SimpleNamespace(name="v2rayN", running=False)   # cut off before v2rayN came back
        self.assertEqual(settings_app.Window.home_state(window)[1], "Настройка v2rayN прервалась")

    def test_conflict_overrides_previous_success(self):
        for status in ("conflict", "overridden", "firewall-off"):
            window = mock.Mock(setup_busy=False, steel_busy=False)
            window.data = {"kill": {"requested": True, "status": status}}
            window.home_memory.return_value = (self.check, {"ok": True})
            state = settings_app.Window.home_state(window)
            self.assertEqual((state[0], state[3][0][0]), ("fail", "review_firewall"))

    def test_steel_only_while_the_block_is_in_force(self):
        window = mock.Mock(setup_busy=False, steel_busy=False)
        steel = {"at": time.time(), "ok": True, "configuration": "current"}
        window.home_memory.return_value = (dict(self.check, items=[]), steel)
        window.stale_reason = lambda check, data: None
        for firewall, expected in (((3, True), "steel"), (None, "attention"), ((3, False), "attention")):
            window.data = {"client": self.client, "installed": True, "strict": {"enabled": True},
                           "firewall": firewall, "configuration": "current", "vpn_start": {}, "tun": True, "vpn_port": 10808}
            self.assertEqual(settings_app.Window.home_state(window)[0], expected, firewall)

    def test_holds_while_nothing_changed(self):
        self.assertIsNone(self.reason())

    def test_tun_turned_off_after_the_check(self):
        state = self.reason(tun=False)
        self.assertEqual((state[0], state[1]), ("attention", "TUN выключен"))
        self.assertEqual(self.reason(vpn_start={"tun": False}, tun=True)[1], "TUN выключен")

    def test_a_check_saved_by_1_17_0(self):
        old = {"at": time.time(), "outcome": "ok",
               "items": [["ok", "VPN-программа: v2rayN"], ["ok", "TUN включён, v2rayN запускается с Windows"]]}
        self.assertEqual(self.reason(check=old, tun=False)[1], "TUN выключен")
        self.assertEqual(self.reason(check=old, tun=True)[0], "plain")
        self.assertEqual(self.reason(check=dict(old, items=[["ok", "VPN-программа: v2rayN"]]), tun=False)[0], "plain")

    def test_missing_port_unknown_adapter_or_pre_fix_verdict_requires_a_new_check(self):
        self.assertEqual(self.reason(vpn_port=None, vpn_start={"tun": True})[0], "attention")
        self.assertEqual(self.reason(tun=None)[0], "attention")
        self.assertEqual(self.reason(check=dict(self.check, route_version=None))[0], "plain")
        self.assertIsNone(self.reason(check=dict(self.check, outcome="fail"), vpn_port=None))

    def test_first_setup_interrupted_before_the_client_is_known(self):
        window = mock.Mock(setup_busy=False, steel_busy=False)
        window.data = {"client": None, "vpn_start": {"pending": True}}
        window.home_memory.return_value = (None, None)
        self.assertEqual(settings_app.Window.home_state(window)[3][0][0], "recover_vpn")

    def test_other_client_port_or_mode(self):
        self.assertEqual(self.reason(client=SimpleNamespace(name="Hiddify", running=True))[1], "Настройки VPN поменялись")
        self.assertEqual(self.reason(vpn_port=7890)[1], "Настройки VPN поменялись")
        proxy = dict(self.check, mode="proxy")
        self.assertEqual(self.reason(check=proxy, tun=True)[1], "Настройки VPN поменялись")
        self.assertIsNone(self.reason(check=proxy, tun=False))


if __name__ == "__main__":
    unittest.main()
