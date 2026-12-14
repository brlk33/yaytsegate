"""Regression checks for the site catalogue. Never touch the real rules, browser or VPN."""
from dataclasses import asdict, replace
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch, Mock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import automatic
import global_mode
import link_router
import privacy_guard
import routing_rules as routes
import settings_app
import site_access
import strict_gate


class SiteRules(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.enterContext(patch.object(routes, "FILE", self.root / "routing-rules.json"))
        self.enterContext(patch.object(global_mode, "STICKY", self.root / "sticky.json"))
        self.exe = self.root / "Discord.exe"
        self.exe.touch()
        self.browser = self.root / "brave.exe"
        self.browser.touch()
        self.site = routes.make_rule("site", "", "discord.com", "b", "ds", browser=str(self.browser))
        self.app = routes.make_rule("app", "Discord", str(self.exe), "b", "da")

    def legacy(self, *items):
        raw = [asdict(r) for r in items]
        for r in raw:
            r.pop("parent")
            r["future"] = 42
        automatic.write_json(routes.FILE, raw)
        return raw

    def test_repeated_migration_preserves_order_unknown_fields_routes_and_unlink(self):
        old = self.legacy(self.app, self.site)
        first = routes.migrate_sites()
        before = routes.FILE.read_bytes()
        self.assertEqual(routes.migrate_sites(), first)
        self.assertEqual(routes.FILE.read_bytes(), before)
        self.assertEqual(first[0].parent, self.site.id)
        old[0]["parent"] = self.site.id
        self.assertEqual(automatic.read_json(routes.FILE), old)
        routes.save([self.app, self.site])
        self.assertEqual(routes.migrate_sites(), [self.app, self.site])

    def test_ambiguity_existing_profile_direct_and_pins_keep_their_routes(self):
        other = replace(self.site, id="two", target="https://discord.gg")
        for records in ([self.app, self.site, other], [self.app, replace(self.site, profile="a")],
                        [replace(self.app, profile=None, route="direct"), self.site],
                        [replace(self.app, keep_server=True, profile=None),
                         replace(self.site, keep_server=True, profile=None)]):
            self.legacy(*records)
            self.assertEqual(routes.migrate_sites(), records)
            self.assertEqual(routes.load(), records)
        automatic.write_json(global_mode.STICKY, {"ds": "a", "da": "b"})
        self.assertFalse(routes.same_route(*records))

    def test_suggest_no_app_exact_match_two_copies_or_multiple_sites(self):
        chosen = ("Discord", str(self.exe))
        suggest = lambda items, rules=(): routes.suggested_app(self.site.target, items, rules, "ds")
        self.assertIsNone(suggest([]))
        self.assertEqual(suggest([chosen]), chosen)
        self.assertIsNone(suggest([chosen, ("Discord", str(self.root / "second.exe"))]))
        self.assertIsNone(suggest([chosen], [replace(self.site, id="other")]))
        self.assertIsNone(suggest([("Discord Helper", str(self.root / "DiscordHelper.exe"))]))
        self.assertIsNone(suggest([("Discord", str(self.browser))]))

    def test_conflict_requires_explicit_consent_and_cancellation_does_not_save(self):
        other = replace(self.app, profile="a", parent="old")
        rules = [self.site, other]
        self.assertIsNone(routes.bind_program(rules, self.site, "Discord", str(self.exe)))
        window = SimpleNamespace(rules=rules, data={}, persist_rules=Mock())
        with patch.object(settings_app, "confirm", return_value=False):
            settings_app.Window.bind_app(window, "ds", str(self.exe))
        window.persist_rules.assert_not_called()
        with patch.object(settings_app, "confirm", return_value=True):
            settings_app.Window.bind_app(window, "ds", str(self.exe))
        self.assertEqual(window.persist_rules.call_args.args[0], [self.site, replace(self.app, parent="ds")])
        self.assertEqual(other.profile, "a")

    def test_manual_link_browser_edit_and_site_route_change(self):
        window = SimpleNamespace(rules=[self.site], pick_program=Mock(return_value=("Custom", str(self.exe))),
                                 persist_rules=Mock())
        settings_app.Window.bind_app(window, "ds")
        rules = window.persist_rules.call_args.args[0]
        self.assertEqual((rules[1].parent, rules[1].profile), ("ds", "b"))
        conflict = replace(rules[1], id="other", profile="a")
        browser = replace(self.site, browser=None)
        edited = routes.update_record([*rules, conflict], self.site, browser)
        self.assertEqual(edited[1:], [rules[1], conflict])
        direct = replace(browser, route="direct", profile=None)
        routes.save(routes.update_record(edited[:2], browser, direct))
        self.assertEqual([r.route for r in routes.migrate_sites()], ["direct", "direct"])
        self.assertEqual(routes.update_record(edited, browser, direct)[2], conflict)

    def test_links_need_both_handlers(self):
        for schemes, ready in ((("https",), False), (("http",), False), (("http", "https"), True)):
            with patch.object(link_router, "user_choice", side_effect=lambda s: link_router.PROG_ID if s in schemes else ""):
                self.assertEqual(link_router.handles_links(), ready)

    def test_no_tunnel_no_launch_no_fallback_no_profile_switch(self):
        routes.save([self.site])
        with patch.object(site_access, "current", return_value={"selected": "b", "vpn_port": 10808, "tun": False}), \
                patch.object(link_router, "fallback") as fallback, patch.object(global_mode, "prepare") as switch, \
                patch.object(link_router.subprocess, "Popen") as run:
            with self.assertRaises(OSError):
                link_router.open_url(self.site.target)
            self.browser.unlink()
            with self.assertRaises(OSError):
                link_router.open_url(self.site.target)
            fallback.assert_not_called()
            run.assert_not_called()
            switch.assert_not_called()
        self.assertEqual(routes.load(), [self.site])

    def test_gateway_lost_yielded_or_bypassed(self):
        data = {"strict": {"enabled": True, "claimed": True, "port": 11000}, "vpn_port": 10808, "selected": "a",
                "status": {"strict": {"enabled": True, "port": 11000, "upstream": 10808}}}
        with patch.object(strict_gate, "read_proxy", return_value=(1, "127.0.0.1:11000", "*.discord.com")):
            data["gateway"] = site_access.gateway(data)
            self.assertTrue(site_access.reason(self.site, data, self.browser, "https://api.discord.com"))
            self.assertFalse(site_access.reason(self.site, data, self.browser))
            data["status"]["strict"]["yielded"] = "other"
            data["gateway"] = site_access.gateway(data)
            self.assertTrue(site_access.reason(self.site, data, self.browser))
        self.assertTrue(site_access.reason(self.site, dict(data, strict={}, tun=True), self.browser))
        self.assertTrue(site_access.reason(self.site, dict(data, strict={}, tun=True, selected="b",
                                                          bypass={"brave.exe"}), self.browser))

    def test_verified_configuration_expires_after_rule_profile_or_browser_changes(self):
        routes.save([self.site])
        data = {"client": SimpleNamespace(name="test"), "selected": "b", "approved": set(), "servers": [],
                "status": {"pid": 42}, "vpn_port": 10808, "tun": True, "firewall": (1, True),
                "strict": {"enabled": True}}
        with patch.object(site_access, "gateway", return_value=(1, "127.0.0.1:11000", "")), \
                patch.object(privacy_guard, "guard_status", return_value={"Brave": True}) as guard, \
                patch.object(privacy_guard, "brave_startup", return_value=5), \
                patch.object(link_router, "user_choice", return_value="test"):
            sign = site_access.configuration(data)
            self.assertTrue(sign)
            check = {"ok": True, "configuration": sign}
            self.assertTrue(site_access.verified(dict(data, configuration=sign), check))
            self.assertFalse(site_access.verified(dict(data, configuration=sign), {"ok": True}))
            for changes in ({"selected": "a"}, {"tun": False}, {"vpn_port": None}, {"bypass": {"brave.exe"}}):
                self.assertNotEqual(sign, site_access.configuration(dict(data, **changes)))
            guard.return_value = {"Brave": False}
            self.assertNotEqual(sign, site_access.configuration(data))
            guard.return_value = {"Brave": True}
            routes.save([replace(self.site, isolated=True)])
            self.assertNotEqual(sign, site_access.configuration(data))

    def test_conflicting_domain_or_damaged_list_never_opens_browser(self):
        direct = replace(self.site, profile=None, route="direct")
        sub = replace(self.site, id="sub", target="https://sub.discord.com")
        routes.save([direct, sub])
        with patch.object(link_router.subprocess, "Popen") as run:
            with self.assertRaises(OSError):
                link_router.open_url(sub.target)
            routes.FILE.write_text("{", encoding="utf-8")
            automatic.backup_of(routes.FILE).unlink()
            with self.assertRaises(OSError):
                link_router.open_url(sub.target)
            run.assert_not_called()
