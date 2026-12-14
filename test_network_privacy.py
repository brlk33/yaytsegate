"""Network privacy backend (spec 13, 16–19): leak suite, DNS audit, IP analysis, destinations, LAN.
No network and nothing changed on the PC: commands, registry, sockets and services are faked."""
import io
import json
import os
from pathlib import Path
import socket
import struct
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

import destinations
import dns_audit
import ip_info
import lan_audit
import leak_suite
import net_checks
from net_checks import CLEAR, FOUND, POSSIBLE, UNCHECKED, Check


def runner_for(outputs):
    """A subprocess.run fake: the first argv word that matches a key gives the output."""
    def run(argv, **_kwargs):
        joined = " ".join(argv)
        for key, value in outputs.items():
            if key in joined:
                if isinstance(value, Exception):
                    raise value
                return SimpleNamespace(stdout=value, returncode=0)
        return SimpleNamespace(stdout="", returncode=1)
    return run


class FakeRegistry:
    def __init__(self, values=None, keys=None):
        self.data = values or {}
        self.keys = keys or {}

    def read(self, _hive, path, name):
        return self.data.get((path, name))

    def values(self, _hive, path):
        return self.keys.get(path, {})


class ModelTests(unittest.TestCase):
    def test_states_and_masking(self):
        self.assertEqual(net_checks.mask("185.12.33.4"), "185.12.*.*")
        self.assertEqual(net_checks.mask("2a01:4f8::1"), "2a01:04f8:…")
        self.assertEqual(net_checks.worst([Check("a", "g", CLEAR, "t"), Check("b", "g", UNCHECKED, "t")]), UNCHECKED)
        self.assertEqual(net_checks.worst([]), UNCHECKED)   # nothing checked is never "all clear"
        self.assertEqual(Check("a", "g", FOUND, "t", "d", fix="strict").legacy(), ("bad", "t", "d", "strict"))
        self.assertEqual(Check("a", "g", UNCHECKED, "t").legacy()[0], "warn")


FACTS = {
    "ok": True, "auto": 2, "policy": None, "nrpt": 0,
    "adapters": [{"index": 5, "name": "Wi-Fi", "description": "Intel", "guid": "{AAAA}"},
                 {"index": 7, "name": "Ethernet", "description": "Realtek", "guid": "{BBBB}"}],
    "servers": [{"index": 5, "family": 2, "servers": ["1.1.1.1"]},
                {"index": 5, "family": 23, "servers": ["fec0:0:0:ffff::1", "fec0:0:0:ffff::2"]},  # placeholders
                {"index": 7, "family": 2, "servers": ["192.168.1.1"]},
                {"index": 9, "family": 2, "servers": ["8.8.8.8"]}],          # adapter 9 is down: ignored
    "doh": [{"server": "1.1.1.1", "template": "https://cloudflare-dns.com/dns-query", "fallback": False,
             "auto": True}],
    "flags": [{"guid": "{AAAA}", "server": "1.1.1.1", "flags": 1}],
}


class DnsAuditTests(unittest.TestCase):
    def test_servers_are_named_and_judged_by_settings(self):
        rows = dns_audit.adapters_dns(FACTS)
        self.assertEqual([row["adapter"] for row in rows], ["Wi-Fi", "Ethernet"])
        wifi, ethernet = rows[0]["servers"][0], rows[1]["servers"][0]
        self.assertEqual((wifi["operator"], wifi["encrypted"], wifi["fallback"]), ("Cloudflare", True, False))
        self.assertFalse(ethernet["encrypted"])
        self.assertIn("роутер", dns_audit.operator("192.168.1.1"))

    def test_plain_dns_is_possible_not_found(self):
        checks = dns_audit.audit(FACTS, browser_list=[])
        self.assertEqual([(c.id, c.state) for c in checks], [("dns.encryption", POSSIBLE)])
        self.assertIn("192.168.1.1", checks[0].detail)

    def test_encrypted_everywhere_is_clear_and_fallback_is_possible(self):
        facts = dict(FACTS, servers=[FACTS["servers"][0]])
        self.assertEqual(dns_audit.audit(facts, browser_list=[])[0].state, CLEAR)
        auto_only = dict(facts, flags=[])          # upgraded automatically, not set on the adapter: may fall back
        self.assertEqual(dns_audit.audit(auto_only, browser_list=[])[0].state, POSSIBLE)
        self.assertEqual(dns_audit.audit(dict(auto_only, auto=0), browser_list=[])[0].title,
                         dns_audit.audit(FACTS, browser_list=[])[0].title)   # not encrypted at all

    def test_policy_and_unreadable_settings(self):
        checks = dns_audit.audit(dict(FACTS, policy=1), browser_list=[])
        self.assertEqual(checks[0].id, "dns.policy")
        self.assertEqual(checks[0].state, FOUND)
        self.assertEqual(dns_audit.audit({}, browser_list=[])[0].state, UNCHECKED)

    def test_collect_parses_powershell_json(self):
        run = runner_for({"powershell": ("noise\r\n" + json.dumps(FACTS)).encode()})
        self.assertEqual(dns_audit.collect(run)["auto"], 2)
        self.assertIsNone(dns_audit.collect(runner_for({"powershell": OSError("no")})))

    def test_browser_settings(self):
        with tempfile.TemporaryDirectory() as folder:
            local, roaming = Path(folder, "L"), Path(folder, "R")
            chrome = local / "Google" / "Chrome" / "User Data"
            chrome.mkdir(parents=True)
            (chrome / "Local State").write_text(json.dumps({"dns_over_https": {"mode": "secure"}}), encoding="utf-8")
            edge = local / "Microsoft" / "Edge" / "User Data"
            edge.mkdir(parents=True)
            (edge / "Local State").write_text("{}", encoding="utf-8")
            profile = roaming / "Mozilla" / "Firefox" / "Profiles" / "x.default"
            profile.mkdir(parents=True)
            (profile / "prefs.js").write_text('user_pref("network.trr.mode", 5);\n', encoding="utf-8")
            found = {item["browser"]: item["mode"] for item in
                     dns_audit.browsers(local, roaming, policy=lambda path: "off" if "Edge" in path else None)}
        self.assertEqual(found, {"Google Chrome": "secure", "Microsoft Edge": "off", "Firefox": "off"})
        checks = dns_audit.audit({}, browser_list=[{"browser": "Firefox", "mode": "secure", "source": "x"},
                                                   {"browser": "Google Chrome", "mode": "automatic", "source": "x"}])
        self.assertEqual([(c.id, c.state) for c in checks[1:]],
                         [("dns.browser.firefox", CLEAR), ("dns.browser.google-chrome", POSSIBLE)])

    def test_real_resolver(self):
        def resolve(address):
            return lambda *_args: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, 0))]
        through = dns_audit.resolver_test("5.6.7.8", resolve=resolve("5.6.7.8"))
        self.assertEqual(through.state, CLEAR)
        around = dns_audit.resolver_test("5.6.7.8", resolve=resolve("172.253.1.2"))
        self.assertEqual(around.state, POSSIBLE)
        self.assertIn("172.253.*.*", around.detail)
        self.assertTrue(around.sent)
        self.assertEqual(dns_audit.resolver_test("5.6.7.8", resolve=resolve("8.8.8.8")).data["operator"], "Google")

        def broken(*_args):
            raise socket.gaierror("no")
        self.assertEqual(dns_audit.resolver_test("5.6.7.8", resolve=broken).state, UNCHECKED)


SAMPLE = {
    "ip": "185.12.33.4", "is_mobile": False, "is_datacenter": True, "is_vpn": True, "is_abuser": True,
    "company": {"name": "Hetzner Online GmbH", "type": "hosting", "abuser_score": "0.1 (High)"},
    "asn": {"asn": 24940, "org": "Hetzner Online GmbH", "type": "hosting"},
    "location": {"country": "Germany", "country_code": "de", "state": "Bavaria", "city": "Nuremberg"},
}


class IpInfoTests(unittest.TestCase):
    def test_parse_keeps_facts_and_drops_reputation(self):
        report = ip_info.parse(SAMPLE, through_vpn=True, now=1000)
        self.assertEqual((report.country, report.country_code, report.asn, report.operator),
                         ("Germany", "DE", "AS24940", "Hetzner Online GmbH"))
        self.assertEqual((report.kind, report.kind_source), ("datacenter", "is_datacenter"))
        self.assertTrue(report.explanation and report.freshness and report.kind_text)
        self.assertNotIn("abuser", json.dumps(report.__dict__, default=str))

    def test_kind_order(self):
        self.assertEqual(ip_info.parse(dict(SAMPLE, is_mobile=True)).kind, "mobile")
        home = dict(SAMPLE, is_datacenter=False, company={"name": "Rostelecom", "type": "isp"})
        self.assertEqual((ip_info.parse(home).kind, ip_info.parse(home).kind_source), ("isp", "company.type"))
        self.assertEqual(ip_info.parse({"ip": "1.2.3.4"}).kind, "unknown")
        with self.assertRaises(ValueError):
            ip_info.parse({"error": "bad"})

    def test_lookup_uses_the_given_opener_once(self):
        calls = []

        class Opener:
            def open(self, request, timeout):
                calls.append(request.full_url)
                return io.BytesIO(json.dumps(SAMPLE).encode())
        report = ip_info.lookup(port=10808, opener=Opener())
        self.assertEqual(calls, ["https://api.ipapi.is/"])
        self.assertTrue(report.through_vpn)
        ip_info.lookup(address="8.8.8.8", opener=Opener())
        self.assertEqual(calls[-1], "https://api.ipapi.is/?q=8.8.8.8")

    def test_what_is_sent_and_local_facts(self):
        self.assertIn("VPN", ip_info.what_is_sent(port=10808))
        self.assertIn("настоящий", ip_info.what_is_sent())
        self.assertEqual(ip_info.local_facts("100.70.1.1")["scope"], "cgnat")
        self.assertEqual(ip_info.local_facts("192.168.0.5")["scope"], "private")
        self.assertEqual(ip_info.local_facts("8.8.8.8")["scope"], "public")
        self.assertEqual(ip_info.local_facts("nope")["scope"], "invalid")
        self.assertEqual(len(ip_info.explain_types()), 6)


class DestinationTests(unittest.TestCase):
    def classify(self, host, address="93.184.216.34", publishers=(), tracker=lambda host: False):
        return destinations.classify(host, address, publishers=publishers, tracker=tracker)

    def test_categories(self):
        self.assertEqual(self.classify("router", "192.168.1.1").category, "local")
        self.assertEqual(self.classify("router", "192.168.1.1").confidence, "fact")
        self.assertEqual(self.classify("", "8.8.8.8").category, "unknown")
        found = self.classify("ctldl.windowsupdate.com")          # the longest listed suffix wins
        self.assertEqual((found.category, found.confidence, found.vendor), ("security_updates", "listed", "Microsoft"))
        self.assertIn("learn.microsoft.com", found.source)
        self.assertEqual(self.classify("ads.example.net", tracker=lambda host: True).category, "ads_tracking")
        self.assertEqual(self.classify("d1.cloudfront.net").category, "cdn")
        self.assertEqual(self.classify("api.jetbrains.com", publishers=["JetBrains s.r.o."]).category, "vendor")
        own = self.classify("telemetry.jetbrains.com", publishers=["JetBrains s.r.o."])
        self.assertIn("телеметр", own.reason.casefold() + own.category_text)
        named = self.classify("crash.someapp.io")
        self.assertEqual((named.category, named.confidence), ("diagnostics", "name"))
        self.assertEqual(self.classify("cdn-1.someapp.io").category, "unknown")

    def test_every_category_explains_consequences(self):
        for category in destinations.CATEGORIES:
            self.assertTrue(destinations.CONSEQUENCES[category][0])
        endpoints = [SimpleNamespace(host="d1.cloudfront.net", address="1.2.3.4"),
                     SimpleNamespace(host="", address="10.0.0.2")]
        pairs = destinations.classify_endpoints(endpoints, tracker=lambda host: False)
        self.assertEqual(destinations.summary(pairs), {"cdn": 1, "local": 1})
        monitor = SimpleNamespace(group=SimpleNamespace(apps=[SimpleNamespace(publisher="Microsoft Corporation")]),
                                  endpoints={1: SimpleNamespace(host="graph.microsoft.com", address="1.2.3.4")})
        self.assertEqual(destinations.classify_monitor(monitor, tracker=lambda h: False)[0][1].category, "vendor")


WLAN_EN = """
There is 1 interface on the system:

    Name                   : Wi-Fi
    State                  : connected
    SSID                   : CafeFree
    BSSID                  : aa:bb:cc:dd:ee:ff
    Authentication         : Open
    Cipher                 : None
"""
WLAN_RU = """
    Имя                    : Беспроводная сеть
    Состояние              : подключено
    SSID                   : Home
    BSSID                  : aa:bb:cc:dd:ee:ff
    Проверка подлинности   : WPA3-Personal
    Шифр                   : CCMP
"""


class LanTests(unittest.TestCase):
    def test_wifi_security_in_both_languages(self):
        self.assertEqual(lan_audit.parse_wlan(WLAN_EN), [{"ssid": "CafeFree", "auth": "Open", "cipher": "None"}])
        self.assertEqual(lan_audit.parse_wlan(WLAN_RU)[0]["auth"], "WPA3-Personal")
        for auth, cipher, kind in (("WPA2-Personal", "CCMP", "wpa2"), ("WPA2-Enterprise", "CCMP", "wpa2"),
                                   ("WEP", "WEP", "wep"), ("WPA-Personal", "TKIP", "wpa"), ("Открытая", "Нет", "open"),
                                   ("OWE", "GCMP", "owe"), ("Something", "X", "unknown")):
            self.assertEqual(lan_audit.security(auth, cipher), kind)

    def test_wifi_check(self):
        open_net = lan_audit.check_wifi(runner_for({"wlan show interfaces": WLAN_EN}))
        self.assertEqual((open_net.state, open_net.data["security"]), (FOUND, "open"))
        self.assertEqual(lan_audit.check_wifi(runner_for({"wlan show interfaces": WLAN_RU})).state, CLEAR)
        denied = "Network shell commands need location permission to access WLAN information."
        self.assertEqual(lan_audit.check_wifi(runner_for({"wlan show interfaces": denied})).state, UNCHECKED)
        none = lan_audit.check_wifi(runner_for({"wlan show interfaces": "There is 0 interface on the system:"}))
        self.assertEqual((none.state, none.data["connected"]), (CLEAR, False))
        self.assertEqual(lan_audit.check_wifi(runner_for({"netsh": OSError("x")})).state, UNCHECKED)

    def test_saved_networks(self):
        text = "User profiles\n-------------\n" + "".join(f"    All User Profile     : Net{i}\n" for i in range(7))
        check = lan_audit.check_saved(runner_for({"wlan show profiles": text}))
        self.assertEqual((check.state, check.data["count"]), (POSSIBLE, 7))

    def test_profiles(self):
        wifi = [lan_audit.check_wifi(runner_for({"wlan show interfaces": WLAN_EN}))]
        checks = lan_audit.check_profiles([{"name": "CafeFree", "alias": "Wi-Fi", "category": 1},
                                           {"name": "Office", "alias": "Ethernet", "category": 0}], wifi)
        self.assertEqual([c.state for c in checks], [FOUND, CLEAR])
        self.assertEqual(lan_audit.check_profiles([{"name": "Home", "alias": "Wi-Fi", "category": 1}])[0].state,
                         POSSIBLE)

    def test_rdp(self):
        on = FakeRegistry({(lan_audit.RDP_KEY, "fDenyTSConnections"): (4, 0),
                           (lan_audit.RDP_TCP, "UserAuthentication"): (4, 0)})
        check = lan_audit.check_rdp((on, "HKLM"), {3389})
        self.assertEqual((check.state, check.data["nla"], check.data["listening"]), (FOUND, False, True))
        off = FakeRegistry({(lan_audit.RDP_KEY, "fDenyTSConnections"): (4, 1)})
        self.assertEqual(lan_audit.check_rdp((off, "HKLM")).state, CLEAR)
        self.assertEqual(lan_audit.check_rdp((FakeRegistry(), "HKLM")).state, UNCHECKED)

    def test_ports_and_shares(self):
        found = ([(445, "0.0.0.0", "System"), (7680, "0.0.0.0", "svchost.exe")], [(445, "192.168.*.*", "System")])
        check = lan_audit.check_ports(found)
        self.assertEqual((check.state, check.data["risky"]), (POSSIBLE, [445]))
        self.assertEqual(lan_audit.check_ports(([(7680, "0.0.0.0", "svchost.exe")], [])).state, CLEAR)
        self.assertEqual(lan_audit.check_ports(None).state, UNCHECKED)
        shares = FakeRegistry(keys={lan_audit.SHARES: {"Docs": (7, ["Path=C:\\Docs", "Type=0"]),
                                                       "ADMIN$": (7, ["Path=C:\\Windows"])}})
        check = lan_audit.check_shares((shares, "HKLM"))
        self.assertEqual((check.state, check.data["shares"]), (POSSIBLE, [{"name": "Docs", "path": "C:\\Docs"}]))
        self.assertEqual(lan_audit.check_shares((FakeRegistry(), "HKLM")).state, CLEAR)

    def test_whole_audit_is_read_only(self):
        run = runner_for({"wlan show interfaces": WLAN_RU, "wlan show profiles": "", "powershell": b""})
        checks = lan_audit.audit(run, (FakeRegistry(), "HKLM"), ([], []))
        self.assertEqual([c.id for c in checks],
                         ["lan.wifi", "lan.saved_wifi", "lan.profile", "lan.rdp", "lan.ports", "lan.shares"])


def stun_response(transaction, address, xor=True):
    raw = socket.inet_aton(address)
    if xor:
        raw = bytes(a ^ b for a, b in zip(raw, struct.pack("!I", leak_suite.STUN_COOKIE)))
    value = struct.pack("!BBH", 0, 1, 1234) + raw
    attribute = struct.pack("!HH", 0x0020 if xor else 0x0001, len(value)) + value
    return struct.pack("!HHI", 0x0101, len(attribute), leak_suite.STUN_COOKIE) + transaction + attribute


class LeakSuiteTests(unittest.TestCase):
    def test_stun_parsing(self):
        transaction = b"123456789012"
        self.assertEqual(leak_suite.stun_parse(stun_response(transaction, "5.6.7.8"), transaction), "5.6.7.8")
        self.assertEqual(leak_suite.stun_parse(stun_response(transaction, "5.6.7.8", xor=False), transaction), "5.6.7.8")
        self.assertEqual(leak_suite.stun_parse(stun_response(transaction, "5.6.7.8"), b"x" * 12), "")
        self.assertEqual(leak_suite.stun_parse(b"short", transaction), "")

    def test_stun_probe_with_a_fake_socket(self):
        class Sock:
            def __init__(self, *_args):
                self.sent = None

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            def settimeout(self, _value):
                pass

            def sendto(self, data, _target):
                self.sent = data

            def recvfrom(self, _size):
                return stun_response(self.sent[8:20], "9.9.9.1"), None
        resolve = lambda *_args: [(socket.AF_INET, socket.SOCK_DGRAM, 17, "", ("192.0.2.1", 3478))]
        self.assertEqual(leak_suite.stun_probe(make_socket=Sock, resolve=resolve), "9.9.9.1")

    def test_udp_states(self):
        ctx = leak_suite.Context(vpn_exit="5.6.7.8")
        self.assertEqual(leak_suite.part_udp(ctx, probe=lambda: "5.6.7.8")[0].state, CLEAR)
        leak = leak_suite.part_udp(ctx, probe=lambda: "9.9.9.1")[0]
        self.assertEqual((leak.state, leak.data["address"]), (FOUND, "9.9.*.*"))
        self.assertEqual(leak_suite.part_udp(ctx, probe=lambda: "")[0].state, UNCHECKED)
        self.assertEqual(leak_suite.part_udp(leak_suite.Context(kill_all=True), probe=lambda: "")[0].state, CLEAR)
        self.assertEqual(leak_suite.part_udp(leak_suite.Context(), probe=lambda: "9.9.9.1")[0].state, POSSIBLE)

    def test_local_parts(self):
        ctx = leak_suite.Context()
        self.assertEqual(leak_suite.part_proxy(ctx, read=lambda: (1, "127.0.0.1:10850", ""))[0].state, CLEAR)
        self.assertEqual(leak_suite.part_proxy(ctx, read=lambda: (1, "10.1.1.1:3128", ""))[0].state, POSSIBLE)
        self.assertEqual(leak_suite.part_proxy(ctx, read=lambda: (0, "", ""))[0].state, POSSIBLE)
        self.assertEqual(leak_suite.part_routes(ctx, ["Ethernet", "singbox_tun"], ["192.168.1.1 via 192.168.1.5"])[0]
                         .state, CLEAR)
        self.assertEqual(leak_suite.part_routes(ctx, ["Ethernet"], [])[0].state, POSSIBLE)
        self.assertEqual(leak_suite.part_rules(leak_suite.Context(kill_all=True))[0].state, CLEAR)

    def test_sites_share_one_exit_request(self):
        def fake_run(port, selected, *, strict, firewall, fetch):
            info = fetch(port)
            return [("ok", "Sites see: " + info["country"], "", None), ("warn", "zone", "", "zone:Europe/Berlin")]
        ctx = leak_suite.Context(port=10808)
        leak_suite._exit(ctx, lambda port: {"ip": "5.6.7.8", "country": "Germany"})
        with mock.patch("leak_check.run", fake_run):
            checks = leak_suite.part_sites(ctx)
        self.assertEqual([(c.id, c.state) for c in checks], [("sites.0", CLEAR), ("sites.1.zone", POSSIBLE)])
        self.assertTrue(checks[0].sent)

    def test_run_collects_parts_and_never_hides_a_failure(self):
        calls = []

        def broken(_ctx):
            raise RuntimeError("boom")
        parts = (("udp", lambda ctx: [Check("udp.stun", "udp", CLEAR, ctx.vpn_exit)]), ("dns", broken))
        with mock.patch.object(leak_suite, "PARTS", parts):
            report = leak_suite.run(10808, strict=False, kill_all=False, fetch=lambda port: {"ip": "5.6.7.8",
                                                                                            "country": "DE"},
                                    progress=lambda name, index, total: calls.append(name))
        self.assertEqual(calls, ["udp", "dns"])
        self.assertEqual([(c.id, c.state) for c in report.checks], [("udp.stun", CLEAR), ("dns", UNCHECKED)])
        self.assertEqual(report.checks[0].title, "5.6.7.8")
        self.assertEqual(report.state, UNCHECKED)
        self.assertEqual(report.exit_country, "DE")
        self.assertEqual([name for name, _text in report.services], ["ipwho.is"])
        self.assertEqual(report.legacy_items()[1][0], "warn")

    def test_cancel_and_no_vpn(self):
        with mock.patch.object(leak_suite, "PARTS", (("udp", lambda ctx: []),)):
            report = leak_suite.run(None, strict=False, kill_all=False, cancel=lambda: True,
                                    fetch=lambda port: self.fail("no VPN: nothing to ask"))
        self.assertEqual([c.state for c in report.checks], [UNCHECKED])
        self.assertEqual(leak_suite.part_apps(leak_suite.Context())[0].state, UNCHECKED)
        self.assertIn("stun.cloudflare.com", leak_suite.explain())


if __name__ == "__main__":
    unittest.main()
