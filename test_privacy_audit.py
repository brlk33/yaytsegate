"""Privacy audit on a fake registry: findings, reversible changes, honest permissions, baseline, states.
Nothing here touches the real registry, firewall, services or tasks."""
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest import mock

import privacy_audit as audit
from privacy_audit import BINARY, DWORD, HKCU, HKLM, SZ


class FakeRegistry:
    def __init__(self):
        self.data = {}          # (hive, path) -> {name: (kind, value)}

    def key(self, hive, path):
        return self.data.setdefault((hive, path.casefold()), {})

    def read(self, hive, path, name):
        return self.data.get((hive, path.casefold()), {}).get(name)

    def values(self, hive, path):
        return dict(self.data.get((hive, path.casefold()), {}))

    def subkeys(self, hive, path):
        prefix = path.casefold() + "\\"
        return sorted({key[len(prefix):].split("\\")[0] for (h, key) in self.data
                       if h == hive and key.startswith(prefix)})

    def write(self, hive, path, name, kind, value):
        if hive != HKCU:
            raise PermissionError("admin")
        self.key(hive, path)[name] = (kind, value)

    def delete(self, hive, path, name):
        self.key(hive, path).pop(name, None)


class Base(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self.reg = FakeRegistry()
        patches = [mock.patch.object(audit, "REG", self.reg),
                   mock.patch.object(audit, "CHANGES", root / "changes.json"),
                   mock.patch.object(audit, "BASELINE", root / "baseline.json"),
                   mock.patch.object(audit, "SETTINGS", root / "settings.json"),
                   mock.patch.object(audit, "LAST", root / "last.json"),
                   mock.patch.object(audit, "LEAKS", root / "leaks.json"),
                   mock.patch.object(audit, "LOCK", root / "audit.lock"),
                   mock.patch.object(audit, "WATCH", root / "watch.json")]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)
        self.addCleanup(self.temp.cleanup)
        self.root = root


class TelemetryTests(Base):
    def test_fix_and_undo_restores_old_values(self):
        path = r"Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo"
        self.reg.write(HKCU, path, "Enabled", DWORD, 1)
        found = {item.id: item for item in audit.check_telemetry()}
        self.assertIn("telemetry.advertising", found)
        finding = found["telemetry.advertising"]
        self.assertTrue(finding.impact and finding.advice)
        ids = finding.fix()
        self.assertEqual(self.reg.read(HKCU, path, "Enabled")[1], 0)
        self.assertNotIn("telemetry.advertising", {item.id for item in audit.check_telemetry()})
        for change in ids:
            audit.undo(change)
        self.assertEqual(self.reg.read(HKCU, path, "Enabled")[1], 1)
        with self.assertRaises(ValueError):
            audit.undo(ids[0])          # undone twice

    def test_undo_removes_a_value_that_did_not_exist(self):
        change = audit.set_value(r"Software\Test", "New", DWORD, 1, "test")
        audit.undo(change)
        self.assertIsNone(self.reg.read(HKCU, r"Software\Test", "New"))

    def test_machine_wide_setting_is_only_pointed_to(self):
        found = {item.id: item for item in audit.check_telemetry()}
        diagnostics = found["telemetry.diagnostics"]
        self.assertIsNone(diagnostics.fix)
        self.assertTrue(diagnostics.open_uri.startswith("ms-settings:"))
        self.reg.key(HKLM, r"SOFTWARE\Policies\Microsoft\Windows\DataCollection")["AllowTelemetry"] = (DWORD, 0)
        self.assertNotIn("telemetry.diagnostics", {item.id for item in audit.check_telemetry()})


class PermissionTests(Base):
    def test_store_apps_switch_one_by_one_desktop_apps_only_together(self):
        base = audit.CONSENT + r"\microphone"
        now = time.time()
        stamp = int((now - 3600 + 11_644_473_600) * 10_000_000)
        self.reg.key(HKCU, base + r"\Microsoft.WindowsSoundRecorder_8wekyb3d8bbwe")["Value"] = (SZ, "Allow")
        self.reg.key(HKCU, base + r"\NonPackaged\C:#Apps#chat.exe").update(
            {"Value": (SZ, "Allow"), "LastUsedTimeStart": (11, stamp), "LastUsedTimeStop": (11, stamp + 10)})
        finding = next(item for item in audit.check_permissions(now) if item.id == "permissions.microphone")
        self.assertEqual(finding.level, "medium")           # used this week
        store, everyone, desktop = finding.entries
        self.assertIsNotNone(store.toggle)
        self.assertIsNotNone(everyone.toggle)
        self.assertIsNone(desktop.toggle)                   # Windows cannot deny one desktop app
        self.assertIsNone(desktop.on)
        self.assertIn("chat.exe", desktop.name)
        change = store.toggle(False)
        self.assertEqual(self.reg.read(HKCU, base + r"\Microsoft.WindowsSoundRecorder_8wekyb3d8bbwe", "Value")[1],
                         "Deny")
        audit.undo(change)
        self.assertEqual(self.reg.read(HKCU, base + r"\Microsoft.WindowsSoundRecorder_8wekyb3d8bbwe", "Value")[1],
                         "Allow")

    def test_denied_for_the_whole_computer_is_not_reported(self):
        base = audit.CONSENT + r"\webcam"
        self.reg.key(HKCU, base + r"\Some.App_123")["Value"] = (SZ, "Allow")
        self.reg.key(HKCU, base)["Value"] = (SZ, "Deny")
        self.assertNotIn("permissions.webcam", {item.id for item in audit.check_permissions()})


class BackgroundTests(Base):
    def test_startup_toggle_uses_windows_own_flag_and_protects_vpn(self):
        self.reg.key(HKCU, audit.RUN).update({"Updater": (SZ, r'"C:\Apps\updater.exe" /bg'),
                                              "v2rayN": (SZ, r"C:\v2rayN\v2rayN.exe")})
        with mock.patch.object(audit, "startup_folder", return_value=self.root / "none"):
            finding = next(item for item in audit.check_background(None, tasks=[], service_list=[])
                           if item.id == "background.startup")
        rows = {entry.name: entry for entry in finding.entries}
        self.assertIsNone(rows["v2rayN"].toggle)
        change = rows["Updater"].toggle(False)
        flag = self.reg.read(HKCU, audit.APPROVED + r"\Run", "Updater")
        self.assertEqual(flag[0], BINARY)
        self.assertEqual(flag[1][0], 3)
        self.assertEqual(self.reg.read(HKCU, audit.RUN, "Updater")[1], r'"C:\Apps\updater.exe" /bg')  # kept
        audit.undo(change)
        self.assertIsNone(self.reg.read(HKCU, audit.APPROVED + r"\Run", "Updater"))

    def test_startup_from_temp_is_important(self):
        temp = os.environ.get("TEMP", r"C:\Temp")
        self.reg.key(HKCU, audit.RUN)["Odd"] = (SZ, f'"{temp}\\x\\run.exe"')
        with mock.patch.object(audit, "startup_folder", return_value=self.root / "none"):
            finding = next(item for item in audit.check_background(None, tasks=[], service_list=[])
                           if item.id == "background.startup")
        self.assertEqual(finding.level, "high")

    def test_critical_services_and_tasks_cannot_be_switched_off(self):
        found = audit.check_background(None, tasks=[("\\", "WireGuard check", r"C:\wg.exe"),
                                                     ("\\", "Foo update", r"C:\foo\update.exe")],
                                       service_list=[("xray", "Xray core", r"C:\xray.exe", "running", "automatic"),
                                                     ("FooSvc", "Foo", r"C:\foo\svc.exe", "running", "automatic")])
        tasks = {entry.name: entry for entry in next(item for item in found if item.id == "background.tasks").entries}
        services = {entry.name: entry for entry in
                    next(item for item in found if item.id == "background.services").entries}
        self.assertIsNone(tasks["WireGuard check"].toggle)
        self.assertIsNotNone(tasks["Foo update"].toggle)
        self.assertIsNone(services["Xray core"].toggle)
        self.assertIsNotNone(services["Foo"].toggle)

    def test_task_change_is_recorded_before_the_admin_step_and_undone_the_same_way(self):
        calls = []
        with mock.patch.object(audit.admin_ops, "run", side_effect=lambda ops, stage: calls.append(ops[0])):
            change = audit.disable_task("\\Foo\\", "Update", False)
            self.assertEqual(calls[-1], {"op": "task", "p": "\\Foo\\", "n": "Update", "e": False})
            audit.undo(change)
            self.assertTrue(calls[-1]["e"])
            audit.service_manual("AppUpd", "App updater", True)
            self.assertEqual(calls[-1], {"op": "service", "n": "AppUpd", "s": "Manual"})


class ConfigurationTests(Base):
    def test_baseline_then_change_then_accept(self):
        hosts = self.root / "hosts"
        hosts.write_text("# comment\n127.0.0.1 localhost\n", encoding="utf-8")
        self.assertEqual(audit.check_configuration(hosts, system=False), [])     # first run saves the reference
        hosts.write_text("127.0.0.1 localhost\n10.0.0.5 bank.example\n", encoding="utf-8")
        found = audit.check_configuration(hosts, system=False)
        change = next(item for item in found if item.id == "network.change.hosts")
        self.assertIn("bank.example", change.details)
        self.assertIn(time.strftime("%d.%m.%Y"), change.details)               # when it was first noticed
        change.fix()
        self.assertEqual([item for item in audit.check_configuration(hosts, system=False)
                          if item.id.startswith("network.change")], [])

    def test_firewall_off_and_outside_proxy(self):
        hosts = self.root / "hosts"
        hosts.write_text("", encoding="utf-8")
        self.reg.key(HKLM, audit.FIREWALL + r"\PublicProfile")["EnableFirewall"] = (DWORD, 0)
        self.reg.key(HKCU, audit.INTERNET).update({"ProxyEnable": (DWORD, 1), "ProxyServer": (SZ, "10.1.1.1:8080")})
        ids = {item.id: item for item in audit.check_configuration(hosts, system=False)}
        self.assertEqual(ids["network.firewall"].level, "high")
        self.assertIn("network.proxy", ids)
        self.reg.key(HKCU, audit.INTERNET)["ProxyServer"] = (SZ, "127.0.0.1:10808")   # Yaytsegate / v2rayN
        self.assertNotIn("network.proxy", {item.id for item in audit.check_configuration(hosts, system=False)})


class StateTests(Base):
    def test_states_and_no_percentages(self):
        self.assertFalse(hasattr(audit, "score"))
        found = [audit.Finding("a", "network", "high", "t", "d"), audit.Finding("b", "telemetry", "low", "t", "d"),
                 audit.Finding("error.self", "self", "low", "t", "d")]
        self.assertEqual(audit.area_state(found, "network"), audit.PROBLEM)
        self.assertEqual(audit.area_state(found, "telemetry"), audit.ATTENTION)
        self.assertEqual(audit.area_state(found, "self"), audit.ERROR)
        self.assertEqual(audit.area_state(found, "self", outcomes=["ok", "unavailable"]), audit.PARTIAL)
        self.assertEqual(audit.area_state([], "self", outcomes=["unavailable"]), audit.UNAVAILABLE)
        self.assertEqual(audit.area_state(found, "secrets"), audit.CHECKED)
        self.assertEqual(audit.area_state(found, "apps", ran=False), audit.NOT_RUN)

    def test_a_broken_check_becomes_unavailable_and_the_rest_still_run(self):
        def broken():
            raise RuntimeError("boom")
        with mock.patch.object(audit, "check_telemetry", broken), mock.patch.object(audit, "check_region", broken), \
                mock.patch.object(audit, "check_configuration", return_value=[]), \
                mock.patch.object(audit, "check_background", return_value=[]), \
                mock.patch.object(audit, "check_secrets", return_value=[]), \
                mock.patch.object(audit, "check_self", return_value=[]), \
                mock.patch.object(audit, "check_backups", return_value=[]), \
                mock.patch.object(audit, "check_blocked", return_value=[]), \
                mock.patch.object(audit, "check_leaks", return_value=[]):
            found, summary = audit.run(system=False)
        self.assertEqual(summary["states"]["telemetry"], audit.ERROR)
        self.assertEqual(summary["states"]["apps"], audit.NOT_RUN)
        self.assertEqual(summary["states"]["network"], audit.CHECKED)
        self.assertEqual(audit.last_summary()["states"], summary["states"])
        self.assertEqual(summary["counts"]["medium"], 0)  # a failed check is not counted as a found problem

    def test_refused_access_is_unavailable_and_a_missing_leak_check_is_partial(self):
        def refused():
            raise PermissionError("denied")
        with mock.patch.object(audit, "check_telemetry", refused), mock.patch.object(audit, "check_region", refused),                 mock.patch.object(audit, "check_configuration", return_value=[]),                 mock.patch.object(audit, "check_background", return_value=[]),                 mock.patch.object(audit, "check_secrets", return_value=[]),                 mock.patch.object(audit, "check_self", return_value=[]),                 mock.patch.object(audit, "check_backups", return_value=[]),                 mock.patch.object(audit, "check_blocked", return_value=[]):
            _found, summary = audit.run(system=False)
        self.assertEqual(summary["states"]["telemetry"], audit.UNAVAILABLE)
        self.assertEqual(summary["states"]["network"], audit.PARTIAL)  # leaks never checked: not "no problem"

    def test_a_cancelled_audit_keeps_the_last_complete_one(self):
        audit.automatic.write_json(audit.LAST, {"at": 1, "states": {}, "counts": {}})
        cancel = audit.threading.Event()
        cancel.set()
        _found, summary = audit.run(system=False, cancel=cancel)
        self.assertTrue(summary["cancelled"])
        self.assertEqual(audit.last_summary()["at"], 1)
        self.assertTrue(audit.stale(audit.last_summary()))

    def test_two_audits_never_run_at_once(self):
        audit.acquire()
        try:
            with self.assertRaises(audit.Busy):
                audit.run(system=False)
        finally:
            audit.release()
        audit.LOCK.write_text('{"pid": 999999999, "at": 1}', encoding="utf-8")  # left by a dead process
        self.assertTrue(audit.acquire())
        audit.release()
        self.assertFalse(audit.LOCK.exists())

    def test_leak_result_keeps_no_details(self):
        audit.remember_leaks([("bad", "WebRTC", "real address 203.0.113.9", "guard"), ("ok", "Time zone", "", None)])
        text = (self.root / "leaks.json").read_text(encoding="utf-8")
        self.assertNotIn("203.0.113.9", text)
        self.assertEqual(audit.check_leaks()[0].level, "high")

    def test_background_tick_restores_only_chosen_settings_and_never_deletes(self):
        advertising = r"Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo"
        language = r"Control Panel\International\User Profile"
        self.reg.write(HKCU, advertising, "Enabled", DWORD, 1)
        self.reg.write(HKCU, language, "HttpAcceptLanguageOptOut", DWORD, 0)
        audit.save_settings(auto_restore=["advertising"], notify=["medium", "high"])
        notes = []
        with mock.patch.object(audit, "run", return_value=([audit.Finding("x", "network", "high", "Bad", "")], {})):
            audit.watch_tick(lambda title, text: notes.append(title))
        self.assertEqual(self.reg.read(HKCU, advertising, "Enabled")[1], 0)
        self.assertEqual(self.reg.read(HKCU, language, "HttpAcceptLanguageOptOut")[1], 0)   # not chosen
        self.assertEqual(len(notes), 2)

    def test_export_masks_the_user_name(self):
        home = str(Path.home())
        path = self.root / "report.txt"
        audit.export(path, [audit.Finding("x", "secrets", "medium", "Files", home + r"\.npmrc")],
                     {"at": time.time(), "states": {"secrets": audit.ATTENTION}})
        self.assertNotIn(home, path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()


class BackgroundJobTests(Base):
    def test_every_call_is_recorded_and_runs_only_when_due(self):
        import core_tasks
        answers = []
        with mock.patch.object(core_tasks, "answer", answers.append), \
                mock.patch.object(core_tasks, "tray_notice", lambda *_: None), \
                mock.patch.object(audit, "watch_tick", return_value=([], {})) as tick:
            core_tasks.privacy_watch()                       # manual only: nothing runs
            self.assertEqual(answers[-1], "skipped")
            self.assertTrue(audit.background_active())        # but the call itself is seen
            audit.save_settings(interval_hours=6)
            core_tasks.privacy_watch()
            self.assertEqual(answers[-1], "done 0")
            self.assertEqual(audit.watch_status()["result"], "ok")
            tick.side_effect = audit.Busy("busy")
            core_tasks.privacy_watch("now")
            self.assertEqual(answers[-1], "busy")
        self.assertEqual(tick.call_count, 2)
