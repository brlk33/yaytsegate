"""Only in an offline, disposable Windows Sandbox. Real Edge, synthetic HTTP origins."""
import http.server
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
from urllib.parse import urlsplit

SHOP, CHAT = "ozon.ru", "chatgpt.com"
ASSETS = ["ir.ozone.ru", "cdn.ozone.ru", "cdn1.ozone.ru"]
names = [SHOP, CHAT, *ASSETS]
events = []


class Receiver(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_CONNECT(self):
        if self.path.partition(":")[0] == CHAT:
            events.append((CHAT, self.server.kind, self.connection.getsockname()[0]))
        # No TLS interception or external forwarding in this lab.
        self.send_error(502)

    def do_GET(self):
        host = self.headers["Host"].partition(":")[0]
        if host not in names:
            self.send_error(404)
            return
        path = urlsplit(self.path).path
        if path not in ("/card", "/image", "/reply"):
            self.send_error(404)
            return
        events.append((host, self.server.kind, self.connection.getsockname()[0]))
        mime = "text/html"
        if path == "/card":
            body = "<h1>LAB-CARD</h1>" + "".join(
                f'<img src="http://{a}:{direct.server_port}/image">' for a in ASSETS)
            body += f'<iframe src="https://{CHAT}/reply"></iframe>'
            body += '<script>onload=()=>document.title="images-"+[...document.images].filter(x=>x.naturalWidth).length</script>'
        elif path == "/image":
            mime = "image/svg+xml"
            body = '<svg xmlns="http://www.w3.org/2000/svg" width="32" height="32"><circle r="10"/></svg>'
        else:
            body = "LAB-REPLY"
        self.send_response(200)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body.encode())


def start(kind):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Receiver)
    server.kind = kind
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def exercise(root):
    rules = [dict(kind="site", name=h, id=str(i), target="https://" + h, route=r)
             for i, (h, r) in enumerate([(SHOP, "direct"), (CHAT, "vpn"), (ASSETS[0], "vpn")])]
    policy = root / "routing-rules.json"
    policy.write_text(json.dumps(rules[:2]))
    edge = Path(os.environ["ProgramFiles(x86)"]) / "Microsoft/Edge/Application/msedge.exe"
    exe = Path(__file__).with_name("fixture_gate.exe")
    with subprocess.Popen([exe, str(relay.server_port)], cwd=root, stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, text=True) as gate:
        port = int(gate.stdout.readline())
        try:
            for index, records in enumerate([rules[:2], rules[::-1], rules[:2]]):
                policy.write_text(json.dumps(records))
                gate.stdin.write("refresh\n")
                gate.stdin.flush()
                assert gate.stdout.readline().strip() == "ready"
                events.clear()
                run = subprocess.run([edge, "--headless", "--no-first-run", "--disable-background-networking",
                                      "--disable-gpu", "--no-default-browser-check",
                                      f"--user-data-dir={root / ('profile' if index < 2 else 'separate')}",
                                      f"--proxy-server=http://127.0.0.1:{port}", "--dump-dom",
                                      f"http://{SHOP}:{direct.server_port}/card"],
                                     capture_output=True, timeout=40)
                print(index, run.returncode, "card", b"LAB-CARD" in run.stdout,
                      "images", b"images-3" in run.stdout, sorted(events))
                expected = {(h, "proxy" if h == CHAT or (index == 1 and h == ASSETS[0]) else "direct",
                             "127.0.0.1") for h in names}
                assert set(events) == expected and b"LAB-CARD" in run.stdout and b"images-3" in run.stdout
        finally:
            gate.stdin.close()
            gate.wait(timeout=8)


if __name__ == "__main__":
    if os.getenv("YG_ISOLATED_LAB") != "1" or not Path("C:/Evidence").is_dir():
        raise SystemExit("Offline disposable VM only")
    if subprocess.run(["powershell", "-NoProfile", "-Command",
                       "$ErrorActionPreference='Stop'; if (@(Get-NetAdapter | Where-Object Status -eq Up).Count) {exit 2}"],
                      creationflags=subprocess.CREATE_NO_WINDOW).returncode:
        raise SystemExit("Networking must be disabled")
    hosts = Path(os.environ["SystemRoot"]) / "System32/drivers/etc/hosts"
    before = hosts.read_bytes() if hosts.is_file() else b""
    direct, relay = start("direct"), start("proxy")
    try:
        hosts.write_bytes(before + b"\r\n127.0.0.1 " + " ".join(names).encode() + b"\r\n")
        assert all(socket.gethostbyname(h) == "127.0.0.1" for h in names)
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
            exercise(Path(folder))
    finally:
        hosts.write_bytes(before)
        direct.shutdown()
        relay.shutdown()
