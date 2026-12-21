import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import firewall
import link_router
import routing_rules as routes
import site_access
import strict_gate as gate
from test_firewall_diff import run


class Contract(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for mod, key, file in [(gate, "STATE", "strict.json"), (routes, "FILE", "routing-rules.json"),
                               (firewall, "BLOCKED", "network-blocked.json")]:
            self.enterContext(patch.object(mod, key, self.root / file))
        self.exe = self.root / "discord.exe"
        self.exe.touch()
        self.app = routes.make_rule("app", "", str(self.exe))
        self.store = routes.make_rule("site", "", "www.ozon.ru", route="direct")
        self.rules = []
        self.policy = gate.Policy(rules=lambda: self.rules, bypass=lambda: {"discord.exe"})
        self.policy.upstream = lambda: None

    def test_explicit_and_idn(self):
        for parent, child, host in [("ozon.ru","shop.ozon.ru","SHOP.OZON.RU."),
                                    ("chatgpt.com","openai.com","api.openai.com"),
                                    ("example.org","пример.рф:443/a?q=1","xn--e1afmkfd.xn--p1ai")]:
            a = routes.make_rule("site","",parent,route="direct")
            b = routes.make_rule("site","",child)
            for rules in ([a,b],[b,a]):
                self.rules[:] = rules
                self.assertEqual(self.policy.rule_for(host,None),b)
                self.assertEqual(link_router.rule_for("https://"+host,rules), b)
        self.assertIsNone(self.policy.rule_for("badexample.org",None))

    def test_no_direct_family(self):
        self.rules.append(routes.make_rule("site","","youtube.com",route="direct"))
        self.assertIsNone(self.policy.rule_for("shared.ytimg.com", None))

    def test_edit_no_cache(self):
        self.rules.append(self.store)
        self.assertEqual(self.policy.decide("ozon.ru").action, "direct")
        self.rules[:] = [routes.make_rule("site","","ozon.ru")]
        self.assertEqual(self.policy.decide("ozon.ru").action, "block")

    def test_app_conflict_and_bypass(self):
        self.rules[:] = [self.app, self.store]
        self.assertEqual(self.policy.decide("ozon.ru", str(self.exe)).action, "block")
        self.assertEqual(self.policy.decide("other.test", str(self.exe)).action, "block")
        gate.update(enabled=True)
        routes.save(self.rules)
        with patch("neighbors.bypass_apps",return_value={"discord.exe"}):
            self.assertEqual(list(map(Path, firewall.wanted())), [self.exe])

    def test_exact_block_and_unknown(self):
        firewall.set_blocked(self.exe, True)
        self.rules.append(self.store)
        self.assertEqual(self.policy.decide("ozon.ru", str(self.exe)).action, "block")
        self.assertEqual(self.policy.decide("ozon.ru", str(self.root/"other"/"discord.exe")).action, "direct")
        self.assertEqual(self.policy.decide("ozon.ru", None).action, "block")
        self.exe.unlink()
        self.assertEqual(firewall.blocked(), [str(self.exe)])

    def test_duplicate_host(self):
        with self.assertRaises(ValueError):
            routes.save([self.store, routes.make_rule("site","","ozon.ru.:443/cart")])

    def test_direct_is_not_guaranteed_in_tun(self):
        self.assertTrue(site_access.reason(self.store, {"tun":True}))

    def test_damaged_block_list(self):
        firewall.BLOCKED.write_text("{")
        with self.assertRaises(ValueError):
            firewall.blocked()

    def test_ozon_assets_only_and_explicit(self):
        self.rules.append(self.store)
        for host in ("ir.ozone.ru","CDN.OZONE.RU.","cdn1.ozone.ru"):
            self.assertEqual(self.policy.rule_for(host, None), self.store)
        for host in ("a.ir.ozone.ru","ir.ozone.ru.example","ozone.ru","other.ozone.ru"):
            self.assertIsNone(self.policy.rule_for(host, None))
        explicit = routes.make_rule("site","","ir.ozone.ru")
        self.rules.append(explicit)
        self.assertEqual(self.policy.rule_for("ir.ozone.ru",None), explicit)
        self.rules.reverse()
        self.assertEqual(self.policy.rule_for("ir.ozone.ru",None), explicit)
        self.rules.remove(self.store)
        self.assertIsNone(self.policy.rule_for("cdn.ozone.ru",None))

    def test_tun_must_not_relax_program_blocks(self):
        result = run(r"""
function Get-NetAdapter {
 [pscustomobject]@{Name='WireGuard';Status='Up'}
 [pscustomobject]@{Name='Ethernet';Status='Up'}
}

function YgSync($g,$specs){$global:b=$specs[0]; throw 'captured'}
$d=[IO.Path]::GetTempFileName()
[IO.File]::WriteAllText($d,'["C:\\a.exe"]')
$p=@{wanted=$d;request=$d;group='g';result=$d}
$r=YgApplyNow $p 0
Remove-Item -LiteralPath $d
$global:b | ConvertTo-Json -Compress
""")
        self.assertEqual(result["Action"],"Block")
        self.assertNotIn("InterfaceAlias",result)

    def test_partial_list_must_not_clear_rules(self):
        result = run(r"""
function Get-NetAdapter { @() }
function YgSync($g,$specs){$global:touched=$true; throw 'captured'}
$d=[IO.Path]::GetTempFileName()
[IO.File]::WriteAllText($d,'[null]')
$p=@{wanted=$d;request=$d;group='g';result=$d}
$global:touched=$false
$r=YgApplyNow $p 0
Remove-Item -LiteralPath $d
@{touched=$global:touched} | ConvertTo-Json -Compress
""")
        self.assertFalse(result["touched"])

    def test_bad_strict_cannot_remove_vpn_blocks(self):
        gate.STATE.write_text("{")
        with self.assertRaises(ValueError):
            firewall.wanted()

    def test_saving_does_not_open_a_card_or_launch(self):
        from unittest.mock import Mock
        import settings_app
        window = Mock(rules=[])
        with patch("subprocess.Popen") as launch:
            settings_app.Window.add_record(window, "ozon.ru")
            window.persist_rules.assert_called_once()
            self.assertNotIn("select", window.persist_rules.call_args.kwargs)
            launch.assert_not_called()


class OfflineSafety(unittest.TestCase):
    def test_lab_cannot_fetch_stable_update(self):
        import sys
        import types
        import updates
        with patch.object(sys, "frozen", True, create=True), \
                patch.dict(sys.modules, build_info=types.SimpleNamespace(LAB=True)), \
                patch.object(updates, "read_asset", return_value=b"{}") as fetch:
            self.assertIsNone(updates.get_update(Path("unused")))
            fetch.assert_not_called()

    def test_validator_failure_preserves_working_config_and_redacts_error(self):
        import subprocess
        import xray_config as xray
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        exe = root / "bin" / "xray.exe"
        exe.parent.mkdir()
        exe.touch()
        dest = root / "xray.json"
        dest.write_bytes(b"old")
        self.enterContext(patch.object(xray, "rows_for", return_value={}))
        self.enterContext(patch.object(xray, "build", return_value=({"id": "candidate"}, ["p"], {})))
        trial = self.enterContext(patch.object(xray.subprocess, "run"))
        trial.return_value = subprocess.CompletedProcess([], 1, "", "sensitive-test-marker")
        result = xray.write(root, {"p": 1234}, root)
        self.assertEqual(dest.read_bytes(), b"old")
        self.assertNotIn("sensitive-test-marker", str(result))
        self.assertIn("error", result)
        trial.side_effect = subprocess.TimeoutExpired("xray", 30)
        with self.assertRaises(subprocess.TimeoutExpired):
            xray.write(root, {"p": 1234}, root)
        self.assertEqual(dest.read_bytes(), b"old")
        self.assertEqual(list(root.glob("*.json")), [dest])
        trial.side_effect = None
        trial.return_value = subprocess.CompletedProcess([], 0)
        self.assertEqual(xray.write(root, {"p": 1234}, root)["config"], str(dest))
        self.assertIn(b"candidate", dest.read_bytes())
        self.assertEqual(list(root.glob("*.json")), [dest])
