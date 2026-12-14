"""Start menu recovery (recovery.ps1) on this computer: only the paths that change nothing in Windows run here
(a cancelled confirmation, a refused administrator prompt, status with damaged files). Everything that
changes the firewall is checked in Windows Sandbox (tests/windows-sandbox/stage3.ps1)."""
import ctypes
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import firewall


def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


@unittest.skipUnless(sys.platform == "win32", "PowerShell")
class RecoveryTest(unittest.TestCase):
    def test_published_recovery_uses_the_recipient_profile(self):
        script = firewall.recovery_script()
        self.assertIn("vpnnow=(Join-Path $Data 'vpn-rollback-now.txt')", script)
        self.assertIn(r"vpnrb=(Join-Path $env:ProgramData 'Yaytsegate\vpn-rollback')", script)
        self.assertNotIn(str(firewall._v2rayn_setup.BACK_NOW), script)
        self.assertIn(str(firewall._v2rayn_setup.BACK_NOW), firewall.helper_paths())

    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.root = Path(self.folder.name)
        self.data = self.root / "Yaytsegate"
        self.data.mkdir()
        self.script = self.root / "recovery.ps1"
        self.script.write_text(firewall.recovery_script(), encoding="utf-8-sig")
        self.kill = {"on": True, "allow": ["C:\\vpn\\v2rayN.exe"], "lan": True}
        (self.data / "kill-switch.json").write_text(json.dumps(self.kill), encoding="utf-8")
        (self.data / "strict.json").write_text("{damaged", encoding="utf-8")

    def tearDown(self):
        self.folder.cleanup()

    def run_script(self, *arguments, prelude=""):
        command = (prelude + f"& '{self.script}' -Data '{self.data}' -NoPause " + " ".join(arguments) +
                   "; exit $LASTEXITCODE")
        done = subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", command],
                              capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120)
        return done.returncode, done.stdout + done.stderr

    def unchanged(self):
        self.assertEqual(json.loads((self.data / "kill-switch.json").read_text(encoding="utf-8")), self.kill)
        self.assertEqual((self.data / "strict.json").read_text(encoding="utf-8"), "{damaged")

    def test_a_cancelled_confirmation_changes_nothing(self):
        code, output = self.run_script("-Action normal", "-Answer no")
        self.assertEqual(code, 2, output)
        self.assertIn("напрямую, мимо VPN", output, "the consequence is said before asking")
        self.assertIn("Ничего не изменено", output)
        self.unchanged()

    @unittest.skipIf(is_admin(), "an elevated test run would really change the firewall")
    def test_a_refused_administrator_prompt_changes_nothing_and_says_what_to_do(self):
        refuse = ("function global:Start-Process { throw 'The operation was canceled by the user.' }; ")
        for action in ("-Action normal -Confirmed", "-Action protected"):
            code, output = self.run_script(action, prelude=refuse)
            self.assertEqual(code, 5, output)
            self.assertIn("Без разрешения администратора ничего не изменено", output)
            self.unchanged()

    def test_status_reads_and_never_writes(self):
        code, output = self.run_script("-Action status")
        self.assertEqual(code, 0, output)
        self.assertIn("восстановление сети", output)
        self.unchanged()

    def test_the_script_parses_and_uses_the_helper_functions(self):
        text = self.script.read_text(encoding="utf-8-sig")
        self.assertTrue(text.lstrip("\ufeff").startswith("param("), "param() must come first")
        self.assertIn("function YgApply", text)
        self.assertIn("$P=@{", text)
        check = ("$e=$null; [void][System.Management.Automation.Language.Parser]::ParseFile("
                 f"'{self.script}', [ref]$null, [ref]$e); $e.Count")
        done = subprocess.run(["powershell", "-NoProfile", "-Command", check], capture_output=True, text=True)
        self.assertEqual(done.stdout.strip(), "0", done.stderr)


    def test_no_variable_in_the_script_body_shadows_the_paths(self):
        # PowerShell names ignore case: a `$p` anywhere in the body replaces `$P` (the paths) — that broke
        # "Вернуть обычный интернет" in the Sandbox run
        import re
        body = firewall.RECOVERY_BODY.read_text(encoding="utf-8")
        self.assertEqual([m for m in re.findall(r"\$(p)\b", body, re.I) if m != "P"], [])


if __name__ == "__main__":
    unittest.main()
