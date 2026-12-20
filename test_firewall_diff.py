"""The firewall helper's rule sync, run in real PowerShell against fake firewall cmdlets (no real rule is
touched): rules are applied by difference, protection never has a gap, a failed change keeps the last
working set, an unchanged sync changes nothing."""
import json
import subprocess
import sys
import unittest

import firewall

FAKES = r"""
$global:store=[System.Collections.ArrayList]::new(); $global:log=[System.Collections.ArrayList]::new();
$global:seq=0; $global:failOn=''; $global:gaps=[System.Collections.ArrayList]::new(); $global:guard=@();
function Covered(){ foreach($p in $global:guard){ if(-not ($global:store | Where-Object { $_.Program -eq $p })){ [void]$global:gaps.Add($p) } } }
function Get-NetFirewallRule { param($Group, $ErrorAction) @($global:store | Where-Object { $_.Group -eq $Group }) }
function New-NetFirewallRule {
 param($DisplayName, $Group, $Description, $Direction, $Profile, $Action, $Program, $RemoteAddress, $Service,
       $Protocol, $RemotePort, $InterfaceAlias)
 if($global:failOn -and $Program -eq $global:failOn){ throw 'fake failure' }
 if($InterfaceAlias -eq 'hidden'){ throw 'The specified interface was not found on the system.' }
 $global:seq++; [void]$global:store.Add([pscustomobject]@{Name='r'+$global:seq; Group=$Group; Description=$Description; Program=$Program});
 [void]$global:log.Add('new '+$Program); Covered
}
function Remove-NetFirewallRule { param($Name)
 $r=$global:store | Where-Object { $_.Name -eq $Name }; $global:store.Remove($r); [void]$global:log.Add('remove '+$r.Program); Covered
}
function Spec($p){ @{DisplayName='Yaytsegate: x'; Action='Block'; Program=$p; RemoteAddress=@('0.0.0.0-126.255.255.255')} }
function State(){ @{programs=@($global:store | ForEach-Object { $_.Program } | Sort-Object); log=@($global:log); gaps=@($global:gaps); changed=$script:ygchanged} }
"""


def run(body):
    code = "$ErrorActionPreference='Stop'; " + firewall.SYNC_FUNCTIONS + FAKES + body
    done = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", "-"], input=code,
                          capture_output=True, text=True, encoding="utf-8", timeout=60)
    if done.returncode:
        raise AssertionError(done.stderr)
    return json.loads(done.stdout.strip().splitlines()[-1])


@unittest.skipUnless(sys.platform == "win32", "PowerShell")
class DiffSyncTest(unittest.TestCase):
    def test_explicit_recovery_survives_bad_strict_while_automatic_update_does_not_lift(self):
        state = run(r"""
function Get-NetAdapter { @() }
function YgTunLeftover { 'none' }
function YgUnmute {}
function YgBlocked { $false }
function YgRestorePrevious { $global:restored++; 'restored' }
function YgProfiles { @() }
$global:restored=0
$d=[IO.Path]::GetTempPath() + [Guid]::NewGuid().ToString()
$p=@{wanted=$d+'-wanted'; request=$d+'-request'; kill=$d+'-kill'; strict=$d+'-strict'; previous=$d+'-prev'; result=$d+'-result'; kgroup='g'}
'{bad' | Set-Content -LiteralPath $p.strict
'[]' | Set-Content -LiteralPath $p.previous
'{"on":true}' | Set-Content -LiteralPath $p.kill
$held=YgApplyNow $p 0
'{"on":false}' | Set-Content -LiteralPath $p.kill
$lifted=YgApplyNow $p 0
foreach($file in @($p.strict,$p.previous,$p.kill,$p.result)){Remove-Item -LiteralPath $file}
@{held=$held.ok;lifted=$lifted.ok;restored=$global:restored} | ConvertTo-Json -Compress
""")
        self.assertEqual(state, {"held":False, "lifted":True, "restored":1})

    def test_disabled_rule_is_replaced_before_removal_and_unowned_rule_is_untouched(self):
        data = run(r"""
YgSync 'g' @((Spec 'C:\a.exe'))
$global:store[0] | Add-Member -NotePropertyName Enabled -NotePropertyValue 'False'
[void]$global:store.Add([pscustomobject]@{Name='foreign'; Group='g'; Description='manual'; Program='C:\other.exe'})
$global:log.Clear()
YgSync 'g' @((Spec 'C:\a.exe'))
State | ConvertTo-Json -Depth 5 -Compress
""")
        self.assertEqual(data["log"], ["new C:\\a.exe", "remove C:\\a.exe"])
        self.assertEqual(data["programs"], ["C:\\a.exe","C:\\other.exe"])

    def test_unchanged_sync_touches_nothing_and_changes_never_open_a_gap(self):
        state = run(r"""
YgSync 'g' @((Spec 'C:\a.exe'), (Spec 'C:\b.exe')); $first=State;
$global:log.Clear(); $script:ygchanged=0;
YgSync 'g' @((Spec 'C:\a.exe'), (Spec 'C:\b.exe')); $again=State;
$global:log.Clear(); $script:ygchanged=0; $global:guard=@('C:\a.exe','C:\b.exe');
# b gets new parameters (its rule must be replaced), c is new, a stays as it is
$b2=Spec 'C:\b.exe'; $b2.RemoteAddress=@('0.0.0.0-126.255.255.255','128.0.0.0-255.255.255.255');
YgSync 'g' @((Spec 'C:\a.exe'), $b2, (Spec 'C:\c.exe')); $changed=State;
@{first=$first; again=$again; changed=$changed} | ConvertTo-Json -Depth 5 -Compress
""")
        self.assertEqual(state["first"]["programs"], ["C:\\a.exe", "C:\\b.exe"])
        self.assertEqual(state["again"]["changed"], 0, "an unchanged sync recreates nothing")
        self.assertEqual(state["again"]["log"], [])
        changed = state["changed"]
        self.assertEqual(changed["programs"], ["C:\\a.exe", "C:\\b.exe", "C:\\c.exe"])
        self.assertEqual(changed["log"], ["new C:\\b.exe", "new C:\\c.exe", "remove C:\\b.exe"]
                         if changed["log"][0] == "new C:\\b.exe" else
                         ["new C:\\c.exe", "new C:\\b.exe", "remove C:\\b.exe"])
        self.assertEqual(changed["gaps"], [], "a protected app was never without its rule, at any step")

    def test_a_failed_change_keeps_the_last_working_rules(self):
        state = run(r"""
YgSync 'g' @((Spec 'C:\a.exe'), (Spec 'C:\b.exe')); $global:log.Clear();
$global:failOn='C:\c.exe';
try { YgSync 'g' @((Spec 'C:\a.exe'), (Spec 'C:\c.exe')); $failed=$false } catch { $failed=$true }
@{failed=$failed; state=(State)} | ConvertTo-Json -Depth 5 -Compress
""")
        self.assertTrue(state["failed"])
        self.assertEqual(state["state"]["programs"], ["C:\\a.exe", "C:\\b.exe"], "nothing was removed")

    def test_an_adapter_windows_refuses_is_skipped_but_nothing_else_is(self):
        state = run(r"""
$specs=@((Spec 'C:\a.exe'), @{DisplayName='Yaytsegate VPN adapter: x'; Action='Allow'; InterfaceAlias='hidden'});
YgSync 'g' $specs; @{state=(State); skipped=$script:ygskipped} | ConvertTo-Json -Depth 5 -Compress
""")
        self.assertEqual(state["skipped"], 1)
        self.assertEqual(state["state"]["programs"], ["C:\\a.exe"])

    def test_an_interrupted_helper_never_leaves_a_protected_app_unblocked(self):
        # the helper may be killed after any single step: replay every prefix of the steps
        state = run(r"""
YgSync 'g' @((Spec 'C:\a.exe'), (Spec 'C:\b.exe')); $global:log.Clear(); $global:guard=@('C:\a.exe');
$b2=Spec 'C:\b.exe'; $b2.Action='Block'; $b2.RemoteAddress=@('::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff');
$a2=Spec 'C:\a.exe'; $a2.RemoteAddress=@('128.0.0.0-255.255.255.255');
YgSync 'g' @($a2, $b2); State | ConvertTo-Json -Depth 5 -Compress
""")
        log = state["log"]
        removes = [i for i, step in enumerate(log) if step.startswith("remove")]
        news = [i for i, step in enumerate(log) if step.startswith("new")]
        self.assertTrue(news and removes and max(news) < min(removes), log)
        self.assertEqual(state["gaps"], [])

    def test_the_whole_helper_script_parses(self):
        code = firewall.sync_script()
        check = ("$e=$null; [void][System.Management.Automation.Language.Parser]::ParseInput([Console]::In.ReadToEnd(),"
                 " [ref]$null, [ref]$e); $e.Count")
        done = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", check], input=code,
                              capture_output=True, text=True, encoding="utf-8", timeout=60)
        self.assertEqual(done.stdout.strip(), "0", done.stderr)

    def test_turning_the_kill_switch_off_restores_the_default_before_removing_allows(self):
        code = firewall.SYNC_FUNCTIONS[firewall.SYNC_FUNCTIONS.index("function YgApply"):]
        on_sync, block = code.index("YgSync $p.kgroup $ks.specs"), code.index("-DefaultOutboundAction Block")
        restore, off_sync = code.index("YgRestorePrevious $p.previous"), code.index("YgSync $p.kgroup @()")
        self.assertLess(on_sync, block, "the allows are in force before Block")
        self.assertLess(restore, off_sync, "the default is back before the allows go")
        self.assertIn("if((YgBlocked) -and", code[restore:off_sync], "allows stay while Windows still blocks")
        self.assertNotIn("| Remove-NetFirewallRule", firewall.sync_script().replace("$rules | Remove-NetFirewallRule", ""),
                         "no more delete-the-group-then-rebuild")

if __name__ == "__main__":
    unittest.main()
