"""The helper's own checks for administrator changes. The real cmdlets are replaced by PowerShell functions that
only write down what they were asked to do, so nothing on this computer is changed."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

import admin_ops

FAKES = r"""
function Get-ScheduledTask($TaskPath, $TaskName) { if($TaskName -eq 'Missing'){ throw 'no such task' }
  [pscustomobject]@{ TaskPath=$TaskPath; TaskName=$TaskName; Actions=@([pscustomobject]@{ Execute=$(if($TaskName -eq 'Sneaky'){ 'C:\Program Files\Defender Helper\x.exe' } else { 'C:\Apps\upd.exe' }) }) } }
function Enable-ScheduledTask($InputObject) { Add-Content -LiteralPath $log -Value ('enable '+$InputObject.TaskPath+$InputObject.TaskName) }
function Disable-ScheduledTask($InputObject) { Add-Content -LiteralPath $log -Value ('disable '+$InputObject.TaskPath+$InputObject.TaskName) }
function Get-CimInstance($ClassName, $Filter) {
  $n = ($Filter -replace "^Name='", '') -replace "'$", ''
  $paths = @{ 'AppUpd'='"C:\Program Files\App\upd.exe" -service'; 'Spooler'='C:\WINDOWS\System32\spoolsv.exe' }
  if(-not $paths.ContainsKey($n)){ return $null }
  [pscustomobject]@{ Name=$n; DisplayName=$n; PathName=$paths[$n] } }
function Set-Service($Name, $StartupType) { Add-Content -LiteralPath $log -Value ('service '+$Name+' '+$StartupType) }
"""


@unittest.skipUnless(os.name == "nt", "Windows PowerShell")
class HelperChecksTests(unittest.TestCase):
    def run_helper(self, ops):
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            log = folder / "log.txt"
            with mock.patch.object(admin_ops, "OPS", folder / "ops.json"), \
                    mock.patch.object(admin_ops, "RESULT", folder / "result.txt"):
                admin_ops.OPS.write_text(json.dumps(ops), encoding="utf-8")
                script = folder / "run.ps1"
                script.write_text(f"$log='{log}'\n" + FAKES + admin_ops.script(), encoding="utf-8-sig")
                subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script)],
                               capture_output=True, timeout=60)
                result = admin_ops.RESULT.read_text(encoding="utf-8-sig").strip()
                self.assertFalse(admin_ops.OPS.exists())
            done = log.read_text(encoding="utf-8-sig").split("\n") if log.exists() else []
            return result, [line.strip() for line in done if line.strip()]

    def test_only_allowed_changes_are_made(self):
        ops = [admin_ops.task("\\Vendor\\", "Updater", False),
               admin_ops.task("\\Microsoft\\Windows\\", "Telemetry", False),   # Windows' own: refused
               admin_ops.task("\\", "Sneaky", False),                           # runs a security program: refused
               admin_ops.task("\\", "Missing", True),                           # does not exist: refused
               admin_ops.service("AppUpd", "Manual"),
               admin_ops.service("Spooler", "Manual"),                          # file in Windows: refused
               {"op": "service", "n": "AppUpd", "s": "Disabled"},              # never Disabled
               {"op": "service", "n": "x'; Remove-Item C:\\ -Recurse; '", "s": "Manual"},  # bad name
               {"op": "shell", "c": "whoami"}]                                  # unknown kind
        result, done = self.run_helper(ops)
        self.assertEqual(result, "ok 2 refused 7")
        self.assertEqual(done, ["disable \\Vendor\\Updater", "service AppUpd Manual"])

    def test_at_most_max_requests(self):
        result, done = self.run_helper([admin_ops.task("\\Vendor\\", f"T{i}", True) for i in range(admin_ops.MAX + 3)])
        self.assertEqual(result, f"ok {admin_ops.MAX} refused 3")
        self.assertEqual(len(done), admin_ops.MAX)


class ParseTests(unittest.TestCase):
    def test_answers(self):
        self.assertEqual(admin_ops.parse("ok 2 refused 1"), (2, 1))
        with self.assertRaises(OSError):
            admin_ops.parse("error Access denied")
        with self.assertRaises(ValueError):
            admin_ops.service("WinDefend", "Disabled")


if __name__ == "__main__":
    unittest.main()
