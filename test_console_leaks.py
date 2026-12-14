"""Console leak check: compared against the VPN's exit, addresses masked. No network: the tools are faked."""
import subprocess
import unittest
from types import SimpleNamespace

import console_leaks


def runner(answers):
    def run(argv, **_kwargs):
        value = answers[argv[0]]
        if isinstance(value, Exception):
            raise value
        return SimpleNamespace(stdout=value.encode(), returncode=0)
    return run


class ConsoleLeakTests(unittest.TestCase):
    def test_mask_hides_the_end(self):
        self.assertEqual(console_leaks.mask("185.12.33.4"), "185.12.*.*")
        self.assertEqual(console_leaks.mask("2a01:4f8::1"), "2a01:04f8:…")
        self.assertEqual(console_leaks.mask("not an ip"), "")

    def test_compared_with_the_vpn_exit(self):
        tools = [("curl", ["curl"]), ("Node.js", ["node"]), ("Python", ["py"]), ("WSL", ["wsl"])]
        answers = {"curl": "5.5.5.5\n", "node": "9.9.9.9", "py": "", "wsl": subprocess.TimeoutExpired("wsl", 1)}
        results = console_leaks.check("5.5.5.5", tools=tools, runner=runner(answers), git=lambda: "")
        states = {item.tool: item.state for item in results}
        self.assertEqual(states, {"curl": "vpn", "Node.js": "leak", "Python": "offline", "WSL": "offline",
                                  "Git": "proxy-only"})
        leak = next(item for item in results if item.state == "leak")
        self.assertEqual(leak.address, "9.9.*.*")   # never the full real address

    def test_garbage_answer_is_not_an_address(self):
        results = console_leaks.check("5.5.5.5", tools=[("curl", ["curl"])],
                                      runner=runner({"curl": "<html>blocked</html>"}), git=lambda: None)
        self.assertEqual([item.state for item in results], ["offline", "missing"])

    def test_no_vpn_means_every_answer_is_a_leak(self):
        results = console_leaks.check("", tools=[("curl", ["curl"])], runner=runner({"curl": "1.2.3.4"}),
                                      git=lambda: None)
        self.assertEqual(results[0].state, "leak")

    def test_rows_depend_on_the_kill_switch(self):
        offline = [console_leaks.Result("curl", "offline"), console_leaks.Result("Git", "proxy-only")]
        self.assertEqual([row[0] for row in console_leaks.items(offline, kill_on=True, tun_on=False)], ["ok", "ok"])
        no_kill = console_leaks.items(offline, kill_on=False, tun_on=False)
        self.assertEqual([row[0] for row in no_kill], ["warn", "warn"])
        self.assertEqual(no_kill[1][3], "git")     # Git without a proxy has a button now
        tun = console_leaks.items(offline, kill_on=False, tun_on=True)
        self.assertEqual(tun[1][0], "ok")          # with TUN Git goes through the VPN anyway
        leak = console_leaks.items([console_leaks.Result("curl", "leak", "9.9.*.*")])
        self.assertEqual(leak[0][0], "bad")
        self.assertIn("9.9.*.*", leak[0][2])


if __name__ == "__main__":
    unittest.main()
