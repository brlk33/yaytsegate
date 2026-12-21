"""Only loopback in an isolated guest. Compare unavailable and stalled proxies with a direct control."""
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile


def probe(root, gate, port, family, host, stalled):
    exe = str(Path(sys.executable).resolve())
    with socket.socket(family) as receiver:
        receiver.bind((host, 0))
        receiver.listen()
        receiver.settimeout(0.20)
        target = ("[" + host + "]" if ":" in host else host) + ":" + str(receiver.getsockname()[1])

        def check(action, expected):
            (root / "routing-rules.json").write_text(json.dumps([
                dict(kind="app", id="a", name="probe", target=exe, route="vpn" if action == "vpn" else "direct")
            ]))
            (root / "network-blocked.json").write_text(json.dumps([exe] if action == "block" else []))
            gate.stdin.write("refresh\n")
            gate.stdin.flush()
            assert gate.stdout.readline().strip() == "ready"
            with socket.create_connection(("127.0.0.1", port), timeout=26) as client:
                client.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
                try:
                    code = int(client.recv(1024).split()[1])
                except TimeoutError:
                    code = 0
                assert code == expected, (action, code, expected)
                if action == "direct":
                    with receiver.accept()[0] as incoming:
                        client.sendall(b"x")
                        incoming.settimeout(2)
                        assert incoming.recv(1) == b"x"
                    return
                try:
                    unexpected, _ = receiver.accept()
                except TimeoutError:
                    return
                unexpected.close()
                raise AssertionError("Unexpected direct connection")

        check("direct", 200)
        check("vpn", 502 if stalled else 403)
        check("block", 403)
        check("direct", 200)
        print(host, "VPN-only", 502 if stalled else 403, "BLOCK 403, direct leaks 0, direct controls 2/2")


if __name__ == "__main__":
    if os.getenv("YG_ISOLATED_LAB") != "1" or not Path("C:/Evidence").is_dir():
        raise SystemExit("VM only")
    with tempfile.TemporaryDirectory() as work, socket.socket() as proxy:
        proxy.bind(("127.0.0.1", 0))
        fixture = Path(__file__).with_name("fixture_gate.exe")
        with subprocess.Popen([fixture, str(proxy.getsockname()[1])], cwd=work, stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, text=True) as gate:
            port = int(gate.stdout.readline())
            try:
                for stalled in (False, True):
                    if stalled:
                        proxy.listen(16)  # kernel accepts TCP, application never responds
                    for family, host in [(socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")]:
                        probe(Path(work), gate, port, family, host, stalled)
            finally:
                gate.stdin.close()
                gate.wait(timeout=8)
