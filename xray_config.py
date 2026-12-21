"""Our own xray for rules with their own server: one local HTTP port per server, all at the same time.

v2rayN keeps running on its server untouched; Yaytsegate reads its server list (guiNDB.db, read only) and
starts v2rayN's xray.exe with a config of its own (ENV/tunnels/xray.json). The strict gate sends each rule
to its server's port, so several servers work at once and v2rayN is never switched.
"""
import json
import subprocess
from pathlib import Path

NO_WINDOW = 0x08000000
# v2rayN ConfigType numbers.
VMESS, CUSTOM, SHADOWSOCKS, SOCKS, VLESS, TROJAN, HTTP = 1, 2, 3, 4, 5, 6, 10
NETWORKS = {"": "raw", "tcp": "raw", "raw": "raw", "ws": "ws", "grpc": "grpc", "xhttp": "xhttp",
            "splithttp": "xhttp", "httpupgrade": "httpupgrade"}


def _extra(value):
    try:
        data = json.loads(value) if value else {}
        return data if isinstance(data, dict) else {}
    except ValueError:
        return {}


def _text(row, key):
    keys = row.keys()
    value = row[key] if key in keys else None
    return "" if value is None else str(value)


def stream(row):
    """streamSettings for a profile row; ValueError when the transport is not supported."""
    transport = _extra(_text(row, "TransportExtra"))
    network = NETWORKS.get(_text(row, "Network").casefold())
    if not network:
        raise ValueError("transport " + _text(row, "Network"))
    host = transport.get("Host") or _text(row, "RequestHost")
    path = transport.get("Path") or _text(row, "Path")
    settings = {"network": network}
    if network == "ws":
        settings["wsSettings"] = {"path": path or "/", **({"host": host} if host else {})}
    elif network == "httpupgrade":
        settings["httpupgradeSettings"] = {"path": path or "/", **({"host": host} if host else {})}
    elif network == "grpc":
        grpc = {"serviceName": transport.get("GrpcServiceName") or path,
                "multiMode": (transport.get("GrpcMode") or "").casefold() == "multi"}
        if transport.get("GrpcAuthority"):
            grpc["authority"] = transport["GrpcAuthority"]
        settings["grpcSettings"] = grpc
    elif network == "xhttp":
        xhttp = {"path": path or "/", "mode": transport.get("XhttpMode") or "auto"}
        if host:
            xhttp["host"] = host
        extra = _extra(transport.get("XhttpExtra") or "")
        if extra:
            xhttp["extra"] = extra
        settings["xhttpSettings"] = xhttp
    elif (transport.get("RawHeaderType") or _text(row, "HeaderType")).casefold() == "http":
        raise ValueError("raw http header")
    security = _text(row, "StreamSecurity").casefold()
    server_name = _text(row, "Sni") or (host.split(",")[0] if host else "") or _text(row, "Address")
    fingerprint = _text(row, "Fingerprint")
    if security == "tls":
        tls = {"serverName": server_name,
               "allowInsecure": _text(row, "AllowInsecure").casefold() in ("true", "1")}
        if fingerprint:
            tls["fingerprint"] = fingerprint
        if _text(row, "Alpn"):
            tls["alpn"] = [item.strip() for item in _text(row, "Alpn").split(",") if item.strip()]
        settings["security"] = "tls"
        settings["tlsSettings"] = tls
    elif security == "reality":
        reality = {"serverName": server_name, "fingerprint": fingerprint or "chrome",
                   "publicKey": _text(row, "PublicKey"), "shortId": _text(row, "ShortId"),
                   "spiderX": _text(row, "SpiderX")}
        if _text(row, "Mldsa65Verify"):
            reality["mldsa65Verify"] = _text(row, "Mldsa65Verify")
        settings["security"] = "reality"
        settings["realitySettings"] = reality
    elif security:
        raise ValueError("security " + security)
    return settings


def outbound(row, tag):
    """The xray outbound for a v2rayN profile row; ValueError when it can't be expressed here."""
    kind = int(row["ConfigType"] or 0)
    core = _text(row, "CoreType")
    if core not in ("", "0", "2"):          # 2: xray; other cores (sing-box, mihomo) are not ours to run
        raise ValueError("core " + core)
    address, port = _text(row, "Address"), int(row["Port"] or 0)
    if not address or not port:
        raise ValueError("no address")
    proto = _extra(_text(row, "ProtoExtra"))
    secret = _text(row, "Password") or _text(row, "Id")
    if kind == VLESS:
        user = {"id": secret, "encryption": proto.get("VlessEncryption") or "none"}
        flow = proto.get("Flow") or _text(row, "Flow")
        if flow:
            user["flow"] = flow
        settings = {"vnext": [{"address": address, "port": port, "users": [user]}]}
        protocol = "vless"
    elif kind == VMESS:
        user = {"id": secret, "alterId": int(row["AlterId"] or 0) if "AlterId" in row.keys() else 0,
                "security": proto.get("VmessSecurity") or _text(row, "Security") or "auto"}
        settings = {"vnext": [{"address": address, "port": port, "users": [user]}]}
        protocol = "vmess"
    elif kind == TROJAN:
        settings = {"servers": [{"address": address, "port": port, "password": secret}]}
        protocol = "trojan"
    elif kind == SHADOWSOCKS:
        method = proto.get("SsMethod") or _text(row, "Security")
        if not method:
            raise ValueError("no method")
        settings = {"servers": [{"address": address, "port": port, "method": method, "password": secret}]}
        protocol = "shadowsocks"
    elif kind in (SOCKS, HTTP):
        server = {"address": address, "port": port}
        if _text(row, "Username"):
            server["users"] = [{"user": _text(row, "Username"), "pass": secret}]
        settings = {"servers": [server]}
        protocol = "socks" if kind == SOCKS else "http"
    else:
        raise ValueError(f"type {kind}")
    result = {"tag": tag, "protocol": protocol, "settings": settings}
    if kind in (VLESS, VMESS, TROJAN, SHADOWSOCKS):
        result["streamSettings"] = stream(row)
    return result


def xray_exe(root):
    for candidate in (Path(root) / "bin" / "xray" / "xray.exe", Path(root) / "bin" / "xray.exe"):
        if candidate.is_file():
            return candidate
    return None


def build(rows, ports):
    """rows: profile id -> row; ports: profile id -> local port. Returns (config, ok ids, skipped {id: why})."""
    inbounds, outbounds, routes, ok, skipped = [], [], [], [], {}
    for number, (profile, port) in enumerate(sorted(ports.items())):
        row = rows.get(profile)
        if row is None:
            skipped[profile] = "missing"
            continue
        try:
            out = outbound(row, f"out-{number}")
        except (ValueError, TypeError, KeyError) as error:
            skipped[profile] = str(error)
            continue
        inbounds.append({"tag": f"in-{number}", "listen": "127.0.0.1", "port": int(port), "protocol": "http",
                         "settings": {}})
        outbounds.append(out)
        routes.append({"type": "field", "inboundTag": [f"in-{number}"], "outboundTag": f"out-{number}"})
        ok.append(profile)
    outbounds.append({"tag": "block", "protocol": "blackhole"})
    config = {"log": {"loglevel": "warning"}, "inbounds": inbounds, "outbounds": outbounds,
              "routing": {"domainStrategy": "AsIs", "rules": routes}}
    return config, ok, skipped


def rows_for(root, ids):
    import catalog
    with catalog.db(root) as connection:
        marks = ",".join("?" * len(ids))
        return {row["IndexId"]: row for row in
                connection.execute(f"SELECT * FROM ProfileItem WHERE IndexId IN ({marks})", list(ids))}


def write(root, ports, folder):
    """Write folder/xray.json for these servers and check it with xray itself.
    Returns {"xray": exe, "config": path, "ok": [...], "skipped": {...}} or {"error": text}."""
    exe = xray_exe(root)
    if not exe:
        return {"error": "xray.exe not found", "ok": [], "skipped": {key: "no xray" for key in ports}}
    config, ok, skipped = build(rows_for(root, list(ports)), ports)
    if not ok:
        return {"error": "nothing to run", "ok": [], "skipped": skipped}
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / "xray.json"
    import tempfile
    with tempfile.NamedTemporaryFile(dir=folder, suffix=".json", mode="w", encoding="utf-8",
                                     delete=False) as draft:
        candidate = Path(draft.name)
    try:
        candidate.write_text(json.dumps(config, ensure_ascii=False), encoding="utf-8")
        test = subprocess.run([str(exe), "run", "-test", "-c", str(candidate)],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              timeout=30, creationflags=NO_WINDOW, cwd=str(exe.parent))
        if test.returncode:
            return {"error": "xray -test failed", "ok": [],
                    "skipped": {key: "config" for key in ports}}
        candidate.replace(path)
    finally:
        candidate.unlink(missing_ok=True)
    return {"xray": str(exe), "config": str(path), "ok": ok, "skipped": skipped}
