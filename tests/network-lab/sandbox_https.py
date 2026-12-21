"""Real HTTPS checks in Windows Sandbox, disposable preconfigured Xray core only.
The tool never prints URL paths, browser content, server details or the test profile.
"""

import collections
import concurrent.futures
import ipaddress
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

import psutil

if (
    __name__ != "__main__"
    or not __debug__
    or os.environ.get("YG_ISOLATED_LAB") != "1"
    or not Path("C:/Evidence").is_dir()
    or os.environ.get("USERNAME", "").lower() not in ("wdagutilityaccount", "sandboxuser")
):
    raise SystemExit("Use only inside a dedicated Windows Sandbox")
if sys.argv[1:] not in (["sites"], ["sites-headless"], ["shop-control"], ["exits"], ["loss"]):
    raise SystemExit("Specify sites, sites-headless, shop-control, exits or loss")
base = Path("C:/YG")
exe = "C:/Tools/xray.exe"


def monitor(gate, vpn, stop):
    tracked = set()
    try:
        web = {a[4][0] for a in socket.getaddrinfo("www.ozon.ru", 443, type=socket.SOCK_STREAM)}
        ifs = {a.address: name for name, ll in psutil.net_if_addrs().items() for a in ll}
        while not stop.is_set():
            for name, proc in [("gate", gate), ("vpn", vpn)]:
                try:
                    for cn in psutil.Process(proc.pid).net_connections(kind="tcp"):
                        if not cn.raddr or cn.status not in ("ESTABLISHED", "SYN_SENT"):
                            continue
                        src = ifs.get(cn.laddr.ip)
                        dev = (
                            "Ethernet"
                            if src == "Ethernet"
                            else "loopback"
                            if cn.laddr.ip == "127.0.0.1"
                            else "other"
                        )
                        if name == "gate" and cn.raddr.ip in web and cn.raddr.port == 443:
                            tracked.add((name, "shop:443", dev, cn.status))
                        if name == "gate" and cn.raddr.port == 19081:
                            tracked.add((name, "vpn-proxy", dev, cn.status))
                        if name == "vpn" and cn.raddr.ip != "127.0.0.1":
                            tracked.add((name, "transport", dev, cn.status))
                except (psutil.Error, OSError):
                    pass
            time.sleep(0.075)
    except (OSError, psutil.Error) as e:
        print("monitor error", type(e).__name__)
    print("connections", sorted(tracked))


def observe(proc):
    events = collections.Counter()
    for line in proc.stdout:
        if b"accepted" in line:
            events["all"] += 1
            for domain in [
                b"www.ozon.ru",
                b"ozon.ru",
                b"ir.ozone.ru",
                b"cdn.ozone.ru",
                b"cdn1.ozone.ru",
                b"chatgpt.com",
                b"www.cloudflare.com",
                b"st.ozone.ru",
            ]:
                if (
                    b"//" + domain + b":" in line
                    or b"tcp:" + domain + b":" in line
                    or b" " + domain + b":" in line
                ):
                    events[domain.decode()] += 1
    print("Xray accepted", dict(events))


def runvpn():
    cfg = json.loads((base / "first.json").read_text())
    assert len(cfg["inbounds"]) == 1
    inbound = cfg["inbounds"][0]
    assert (
        inbound["listen"] == "127.0.0.1" and inbound["port"] == 19081 and inbound["protocol"] == "http"
    )
    assert [o["protocol"] for o in cfg["outbounds"]] == ["vless", "blackhole"]
    cfg["log"] = {"loglevel": "info", "access": ""}

    proc = subprocess.Popen(
        [exe, "run", "-c", "stdin:"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        creationflags=0x08000000,
        cwd=base,
    )
    proc.stdin.write(json.dumps(cfg).encode())
    proc.stdin.close()
    return proc


def begin():
    global tunnel, logger
    with socket.socket() as test:
        test.bind(("127.0.0.1", 19081))
    tunnel = runvpn()
    logger = threading.Thread(target=observe, args=(tunnel,))
    logger.start()
    for _ in range(60):
        assert tunnel.poll() is None
        try:
            with socket.create_connection(("127.0.0.1", 19081), timeout=0.1):
                return
        except OSError:
            time.sleep(0.05)
    end()
    raise RuntimeError("Xray did not start")


def end():
    tunnel.kill()
    tunnel.wait()
    logger.join(3)


sys.path.insert(0, "C:/WS")


edge = Path(os.environ["ProgramFiles(x86)"]) / "Microsoft/Edge/Application/msedge.exe"


def request_json(url, verb="GET"):
    return json.loads(urllib.request.urlopen(urllib.request.Request(url, method=verb), timeout=4).read())


def page(addr, name, url, duration=22):
    tab = request_json(addr + "/json/new?about:blank", "PUT")
    ws = websocket.create_connection(tab["webSocketDebuggerUrl"], suppress_origin=True, timeout=2)

    def send(i, method, **kwargs):
        ws.send(json.dumps({"id": i, "method": method, "params": kwargs}))

    send(1, "Network.enable")
    send(2, "Page.enable")
    send(3, "Page.navigate", url=url)
    deadline = time.time() + duration
    tls = False
    docs = []
    top = None
    challenges = 0
    images = collections.Counter()
    errors = []
    ok = collections.Counter()
    expr = """(() => {
    const text = (document.title + " " + (document.body?.innerText || "").slice(0,2000)).replace(/\\s+/g," ")
    return JSON.stringify({
    denialHints: [
        "доступ к сайту ограничен", "доступ ограничен", "подозрительн", "отключите vpn",
        "выключите vpn", "попробуйте позже", "ошибка 403", "ограничили доступ", "другую сеть",
        "проверяем ваш браузер", "verify you are human", "just a moment", "network connection",
        "disable vpn", "disable your vpn", "disable the vpn", "connection error", "change your network",
        "switch networks", "contact support", "check your network", "vpn", "proxy", "access restricted"
    ].filter(k => text.toLowerCase().includes(k)),
    headlessUA: navigator.userAgent.includes("Headless"),
    page: location.protocol === "https:" ? "https" : "other",
    denied: /доступ (?:к сайту )?(?:временно )?(?:ограничен|запрещен|заблокирован)|access denied|request blocked|blocked|unusual activity/i.test(text),
    humanCheck: /вы (не )?робот|проверка|подтвердите|капч|captcha|human|just a moment|verify|проверяем|робот|подозрительн/i.test(text),
    mentionsVPN: /vpn|прокси|proxy/i.test(text),
    geo: /недоступен в вашей стране|not available in your country|unsupported country/i.test(text),
    ready: document.readyState,
    shop: !!document.querySelector('[data-widget*=Product],[data-widget*=Shelf],[href*="/product/"]'),
    pictures: [...document.images].filter(x=>x.naturalWidth>10).length,
    chat: !!document.querySelector('textarea,#prompt-textarea,[contenteditable=true]')
    })})()"""
    result = {}
    while time.time() < deadline + 4:
        if time.time() > deadline and not result:
            send(9, "Runtime.evaluate", expression=expr, returnByValue=True)
            result = {"evaluate": False}
        try:
            item = json.loads(ws.recv())
        except websocket.WebSocketTimeoutException:
            continue
        if item.get("id") == 9:
            v = item.get("result", {}).get("result", {}).get("value")
            if v:
                result = json.loads(v)
            break
        if item.get("id") == 3:
            top = item.get("result", {}).get("frameId")
        p = item.get("params", {})
        if item.get("method") == "Network.requestWillBeSent" and p.get("type") == "Document":
            if top is None:
                top = p.get("frameId")
            if p.get("redirectResponse"):
                docs.append({"redirect": int(p["redirectResponse"]["status"])})
        if (
            item.get("method") == "Network.requestWillBeSent"
            and urllib.parse.urlsplit(p["request"]["url"]).hostname == "challenges.cloudflare.com"
        ):
            challenges += 1
        if item.get("method") == "Network.responseReceived":
            response = p["response"]
            host = urllib.parse.urlsplit(response["url"]).hostname or ""
            if p["type"] == "Document":
                headers = {k.lower(): v for k, v in response["headers"].items()}
                docs.append(
                    {
                        "main": bool(top and p.get("frameId") == top),
                        "site": host
                        if host in {"www.ozon.ru", "ozon.ru", "chatgpt.com", "challenges.cloudflare.com"}
                        else "other",
                        "status": int(response["status"]),
                        "secure": response.get("securityState") == "secure",
                        "cf_challenge": headers.get("cf-mitigated") == "challenge",
                        "cf_ray": "cf-ray" in headers,
                        "cache": response.get("fromDiskCache", False),
                        "service_worker": response.get("fromServiceWorker", False),
                    }
                )
                if (
                    host in ["www.ozon.ru", "ozon.ru", "chatgpt.com"]
                    and response.get("securityState") == "secure"
                ):
                    tls = True
            if response["status"] < 400:
                if host in [
                    "ozon.ru",
                    "www.ozon.ru",
                    "cdn.ozone.ru",
                    "ir.ozone.ru",
                    "cdn1.ozone.ru",
                    "chatgpt.com",
                ]:
                    ok[host] += 1
                if p["type"] == "Image" and (host.endswith((".ozone.ru", ".ozon.ru"))):
                    images[
                        host
                        if host in ["ir.ozone.ru", "cdn.ozone.ru", "cdn1.ozone.ru"]
                        else "st.ozone.ru"
                        if host == "st.ozone.ru"
                        else "other-shop"
                    ] += 1
        if item.get("method") == "Network.loadingFailed" and p.get("type") == "Document":
            errors.append(p.get("errorText", "").split(" ")[0][:38])
    top_doc = next((doc for doc in reversed(docs) if doc.get("main")), {})
    usable = bool(
        top_doc.get("status") == 200
        and top_doc.get("secure")
        and not top_doc.get("cf_challenge")
        and result.get(name)
    )
    print(
        name,
        "UI detected on successful page",
        usable,
        "secure document",
        tls,
        "documents",
        docs[:8],
        "CF verification requests",
        challenges,
        "errors",
        errors[:2],
        "ok",
        dict(ok),
        "images",
        dict(images),
        "DOM",
        result,
    )
    ws.close()


def browse(vpn=True):
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        work = Path(folder)
        rules = [
            {"kind": "site", "name": h, "id": str(i), "target": "https://" + h, "route": r}
            for i, (h, r) in enumerate([("ozon.ru", "direct"), ("chatgpt.com", "vpn")])
        ]
        (work / "routing-rules.json").write_text(json.dumps(rules))
        proxy_arg = "--no-proxy-server"
        if vpn:
            gate = subprocess.Popen(
                ["C:/Tools/fixture_gate.exe", "19081"],
                cwd=work,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                text=True,
            )
            port = int(gate.stdout.readline())
            stop = threading.Event()
            watcher = threading.Thread(target=monitor, args=(gate, tunnel, stop))
            watcher.start()
            proxy_arg = "--proxy-server=http://127.0.0.1:" + str(port)
        profile = work / "edge"
        proc = subprocess.Popen(
            [
                edge,
                *(["--headless", "--disable-gpu"] if sys.argv[1] == "sites-headless" else []),
                "--disable-background-networking",
                "--no-first-run",
                "--no-default-browser-check",
                "--user-data-dir=" + str(profile),
                "--remote-debugging-port=0",
                proxy_arg,
                "about:blank",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            for _ in range(140):
                if (profile / "DevToolsActivePort").exists():
                    break
                time.sleep(0.1)
            addr = "http://127.0.0.1:" + (profile / "DevToolsActivePort").read_text().splitlines()[0]
            version = request_json(addr + "/json/version")
            print("Edge", version["Browser"], "headless flag", "--headless" in proc.args)
            if sys.argv[1] != "sites-headless":
                import ctypes
                from ctypes import wintypes

                user32 = ctypes.windll.user32
                wins = []

                @ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
                def check_window(hwnd, _):
                    pid = wintypes.DWORD()
                    user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
                    if pid.value == proc.pid and user32.IsWindowVisible(hwnd):
                        wins.append(hwnd)
                    return True

                for _ in range(50):
                    user32.EnumWindows(check_window, 0)
                    if wins:
                        break
                    time.sleep(0.1)
                print("visible native window", bool(wins))
                if not wins:
                    raise RuntimeError("No visible Edge window")
            with concurrent.futures.ThreadPoolExecutor(2) as pool:
                tasks = [pool.submit(page, addr, "shop", "https://www.ozon.ru/")]
                if vpn:
                    tasks.append(pool.submit(page, addr, "chat", "https://chatgpt.com/"))
                for t in tasks:
                    t.result()
        finally:
            proc.terminate()
            proc.wait()
            if vpn:
                stop.set()
                watcher.join(timeout=6)
                gate.stdin.close()
                gate.wait(timeout=6)


def probe(proxy, host="www.cloudflare.com/cdn-cgi/trace", limit=15):
    args = ["--proxy", f"http://127.0.0.1:{proxy}"] if proxy else ["--noproxy", "*"]
    r = subprocess.run(
        [
            "curl.exe",
            "--silent",
            "--ipv4",
            "--proto",
            "=https",
            "--max-time",
            str(limit),
            *args,
            "-w",
            "\ncode=%{http_code} connect=%{http_connect}",
            "https://" + host,
        ],
        check=False,
        capture_output=True,
        timeout=limit + 3,
    )
    ip = None
    for ln in r.stdout.splitlines():
        if ln.startswith(b"ip="):
            ip = True
    return r.returncode, ip, r.stdout.rsplit(b"\n", 1)[-1][:25] if b"code=" in r.stdout else b""


def measure_exit(service, via):
    # No addresses, raw responses, browser credentials or request IDs in the report.
    nonce = uuid.uuid4().hex[:16]
    host = {
        "trace": "www.cloudflare.com/cdn-cgi/trace?test=",
        "echo": "httpbin.org/anything?test=",
        "ipify": "api.ipify.org/?format=json&test=",
    }[service]
    args = ["--proxy", "http://127.0.0.1:19081", "--noproxy", ""] if via else ["--noproxy", "*"]
    r = subprocess.run(
        [
            "curl.exe",
            "--silent",
            "--ipv4",
            "--proto",
            "=https",
            "--max-time",
            "15",
            "-H",
            "Cache-Control: no-cache",
            *args,
            "-w",
            "\n%{http_code}:%{http_connect}",
            "https://" + host + nonce,
        ],
        check=False,
        capture_output=True,
        timeout=18,
    )
    body, _, status = r.stdout.rpartition(b"\n")
    if r.returncode or status != (b"200:200" if via else b"200:000"):
        return None
    try:
        if service == "trace":
            data = dict(line.split(b"=", 1) for line in body.splitlines() if b"=" in line)
            if not abs(time.time() - float(data[b"ts"])) < 300:
                return None
            raw = data[b"ip"].decode()
        elif service == "echo":
            payload = json.loads(body)
            if payload["args"]["test"] != nonce:
                return None
            raw = payload["origin"].split(",")[0].strip()
        else:
            raw = json.loads(body)["ip"]
        ip = ipaddress.ip_address(raw)
        return ip if ip.is_global else None
    except (ValueError, KeyError, TypeError, AttributeError):
        return None


def compare_exits():
    peers = set()
    proc = psutil.Process(tunnel.pid)
    services = ["trace", "echo", "ipify"]
    with concurrent.futures.ThreadPoolExecutor(6) as pool:
        jobs = {(k, v): pool.submit(measure_exit, k, v) for k in services for v in (False, True)}
        while not all(job.done() for job in jobs.values()):
            for conn in proc.net_connections(kind="tcp"):
                if conn.raddr and conn.status == "ESTABLISHED":
                    ip = ipaddress.ip_address(conn.raddr.ip)
                    if ip.is_global:
                        peers.add(ip)
            time.sleep(0.075)
    print("Xray external peer count", len(peers))
    for k in services:
        direct = jobs[k, False].result()
        via = jobs[k, True].result()
        complete = direct is not None and via is not None
        print(
            k,
            "valid",
            complete,
            "equal",
            direct == via if complete else None,
            "direct matches Xray peer",
            direct in peers if direct and peers else None,
            "proxied matches Xray peer",
            via in peers if via and peers else None,
        )


if sys.argv[1] == "exits":
    begin()
    try:
        compare_exits()
    finally:
        end()
    raise SystemExit()


if sys.argv[1] == "shop-control":
    import websocket

    browse(False)
    raise SystemExit()

if sys.argv[1] in ("sites", "sites-headless"):
    import websocket

    begin()
    try:
        browse(True)
    finally:
        end()
    raise SystemExit()
work = Path(tempfile.mkdtemp(dir=base))
(work / "routing-rules.json").write_text(
    json.dumps(
        [
            {
                "id": "vpn",
                "kind": "site",
                "target": "https://www.cloudflare.com",
                "name": "control",
                "route": "vpn",
            },
            {
                "id": "direct",
                "kind": "site",
                "target": "https://www.microsoft.com",
                "name": "control direct",
                "route": "direct",
            },
        ]
    )
)
gate = subprocess.Popen(
    ["C:/Tools/fixture_gate.exe", "19081"],
    cwd=work,
    stdin=subprocess.PIPE,
    stdout=subprocess.PIPE,
    text=True,
)
port = int(gate.stdout.readline())


def control(phase):
    with concurrent.futures.ThreadPoolExecutor(2) as t:
        a, b = t.map(
            lambda host: probe(port, host), ["www.cloudflare.com/cdn-cgi/trace", "www.microsoft.com/"]
        )
        print(phase, a[0], a[2], bool(a[1]), "DIRECT", b[0], b[2])
        if phase == "vpn up":
            assert a[0] == 0 and a[1] and a[2] == b"code=200 connect=200"
        else:
            assert a[0] != 0 and not a[1] and a[2] == b"code=000 connect=403"
        assert b[0] == 0 and b[2] == b"code=200 connect=200"


try:
    control("before")
    for n in range(3):
        begin()
        try:
            control("vpn up")
            with socket.create_connection(("127.0.0.1", port), timeout=10) as c:
                c.sendall(
                    b"CONNECT www.cloudflare.com:443 HTTP/1.1\r\nHost: www.cloudflare.com:443\r\n\r\n"
                )
                established = b"200" in c.recv(1024)
                end()
                try:
                    closed = not c.recv(1)
                except ConnectionResetError:
                    closed = True
                except TimeoutError:
                    closed = False
                print("open tunnel", established, "closed after loss", closed)
                assert established and closed
        finally:
            if tunnel.poll() is None:
                end()
        control("vpn down")
finally:
    gate.stdin.close()
    gate.wait(timeout=10)
