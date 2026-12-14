import json
import unittest

import routing_rules
import xray_config


def row(**values):
    base = {"IndexId": "1", "ConfigType": 5, "CoreType": None, "Address": "vpn.example", "Port": 443,
            "Password": "uuid-1", "Network": "raw", "StreamSecurity": "reality", "Sni": "www.example.com",
            "Fingerprint": "chrome", "PublicKey": "pk", "ShortId": "ab", "SpiderX": "", "Alpn": "",
            "AllowInsecure": "", "ProtoExtra": json.dumps({"Flow": "xtls-rprx-vision"}),
            "TransportExtra": "{}", "HeaderType": None, "RequestHost": "", "Path": ""}
    base.update(values)
    return base


class XrayConfigTest(unittest.TestCase):
    def test_vless_reality_and_xhttp(self):
        out = xray_config.outbound(row(), "out-0")
        user = out["settings"]["vnext"][0]["users"][0]
        self.assertEqual((out["protocol"], user["flow"], user["encryption"]), ("vless", "xtls-rprx-vision", "none"))
        self.assertEqual(out["streamSettings"]["realitySettings"]["publicKey"], "pk")
        extra = json.dumps({"XhttpMode": "packet-up", "Path": "/x", "Host": "cdn.example"})
        stream = xray_config.stream(row(Network="xhttp", StreamSecurity="tls", TransportExtra=extra, Alpn="h2"))
        self.assertEqual(stream["xhttpSettings"], {"path": "/x", "mode": "packet-up", "host": "cdn.example"})
        self.assertEqual(stream["tlsSettings"]["alpn"], ["h2"])

    def test_servers_side_by_side_and_custom_skipped(self):
        rows = {"1": row(), "2": row(IndexId="2", Network="grpc", TransportExtra=json.dumps({"GrpcServiceName": "s"})),
                "3": row(IndexId="3", ConfigType=2, Address="")}
        config, ok, skipped = xray_config.build(rows, {"1": 20001, "2": 20002, "3": 20003, "4": 20004})
        self.assertEqual(ok, ["1", "2"])
        self.assertEqual(set(skipped), {"3", "4"})
        self.assertEqual([item["port"] for item in config["inbounds"]], [20001, 20002])
        self.assertEqual(config["routing"]["rules"][1], {"type": "field", "inboundTag": ["in-1"], "outboundTag": "out-1"})


class RouteTest(unittest.TestCase):
    def test_direct_rule_drops_server_settings(self):
        rule = routing_rules.make_rule("site", "Bank", "bank.example", "7", keep_server=True, route="direct")
        self.assertEqual((rule.route, rule.profile, rule.keep_server), ("direct", None, False))
        self.assertEqual(routing_rules.make_rule("site", "A", "a.example", route="odd").route, "vpn")

    def test_a_site_keeps_its_rule_in_any_program(self):
        import strict_gate
        app = routing_rules.make_rule("app", "Telegram", r"C:\Apps\Telegram.exe", must_exist=False)
        site = routing_rules.make_rule("site", "GitHub", "github.com", route="direct")
        policy = strict_gate.Policy(rules=lambda: [app, site])
        self.assertIs(policy.rule_for("github.com", r"C:\Apps\Telegram.exe"), site)
        self.assertIs(policy.rule_for("telegram.org", r"C:\Apps\Telegram.exe"), app)


if __name__ == "__main__":
    unittest.main()
