"""No windows and no tabs without a click: process launches, the firewall task, repeated links, Brave's old tabs."""
import ast
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import brave_start
import firewall
import integration
import link_router

HERE = Path(__file__).parent


class NoConsole(unittest.TestCase):
    def test_every_console_program_is_started_without_a_window(self):
        bad = []
        for path in [*HERE.glob("*.py"), *(HERE / "ui").glob("*.py")]:
            if path.name.startswith(("test_", "build_", "release_", "setup_launcher")):
                continue
            tree = ast.parse(path.read_text(encoding="utf-8-sig"))
            for node in ast.walk(tree):
                if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                        and getattr(node.func.value, "id", "") == "subprocess"
                        and node.func.attr in ("run", "Popen", "call", "check_output", "check_call")):
                    continue
                if any(word.arg == "creationflags" for word in node.keywords):
                    continue
                text = ast.unparse(node.args[0]).casefold()
                if any(name in text for name in ("powershell", "cmd", "schtasks", "netsh", "sc.exe", "reg", "icacls",
                                                 "whoami", "winget", "wsl", "git", "curl", "tzutil", "route")) \
                        and "command(browser" not in text and "[*command" not in text and text != "command":
                    bad.append(f"{path.name}:{node.lineno}: {text[:70]}")
        self.assertEqual(bad, [])

    def test_the_firewall_task_has_no_window_and_a_checked_fallback(self):
        program, arguments = firewall.launch(firewall.sync_script())
        self.assertTrue(program.casefold().endswith("conhost.exe"))
        self.assertTrue(arguments.startswith("--headless "))
        self.assertLess(len(program) + len(arguments), 32000)
        code = firewall.helper_install_code("pc\\me")
        self.assertIn("Test-Path -LiteralPath $probe", code)
        self.assertIn(firewall.NO_HOST, code)

    def test_a_task_that_flashes_is_old_unless_windows_needs_it(self):
        quiet, plain = firewall.launch(firewall.sync_script()), firewall.launch(firewall.sync_script(), direct=True)
        for (program, arguments), about, state in ((quiet, "", "ok"), (plain, "", "old"), (plain, firewall.NO_HOST, "ok")):
            with mock.patch.object(integration, "ps", return_value=f"{program}||Queue|{about}|{arguments}"):
                self.assertEqual(firewall.helper_state(), state)


class OneClickOneTab(unittest.TestCase):
    def test_the_same_link_is_opened_once(self):
        with tempfile.TemporaryDirectory() as folder, \
                mock.patch.object(link_router, "OPENED", Path(folder) / "opened.json"):
            first = [link_router.repeated("https://a.example/", now=100 + i * .1) for i in range(10)]
            self.assertEqual(first, [False] + [True] * 9)
            self.assertFalse(link_router.repeated("https://b.example/", now=101))
            self.assertFalse(link_router.repeated("https://a.example/", now=110))
            self.assertNotIn("example", link_router.OPENED.read_text())


class BraveStartTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        for name, value in (("Default", 1), ("Profile 2", 4), ("Profile 3", 5), ("Guest Profile", 1)):
            (self.root / name).mkdir()
            (self.root / name / "Secure Preferences").write_text(json.dumps(
                {"session": {"restore_on_startup": value, "startup_urls": ["https://x.example"]}, "keep": "й"}),
                encoding="utf-8")

    def value(self, name):
        return json.loads((self.root / name / "Secure Preferences").read_text(encoding="utf-8"))

    def test_a_running_brave_is_not_touched(self):
        self.assertFalse(brave_start.apply(self.root, lambda: True))
        self.assertEqual(self.value("Default")["session"]["restore_on_startup"], 1)

    def test_old_tabs_are_not_brought_back(self):
        self.assertTrue(brave_start.apply(self.root, lambda: False))
        for name in ("Default", "Profile 2"):
            self.assertNotIn("restore_on_startup", self.value(name)["session"])
            self.assertEqual(self.value(name)["keep"], "й")
        self.assertEqual(self.value("Guest Profile")["session"]["restore_on_startup"], 1)
        self.assertEqual(brave_start.pending(self.root), [])

    def test_nothing_changes_while_the_switch_is_off(self):
        with mock.patch.object(brave_start, "wanted", return_value=False), \
                mock.patch.object(brave_start, "apply") as apply:
            brave_start.follow()
        apply.assert_not_called()


if __name__ == "__main__":
    unittest.main()
