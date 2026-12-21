"""Windows Sandbox only. Uses the real Firewall helper and a dedicated split TUN.
See tests/network-lab/README.md for the guest layout and limitations.
"""

import collections
import concurrent.futures
import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path

if os.environ.get("YG_ISOLATED_LAB") != "1" or not Path("C:/Evidence").is_dir():
    raise SystemExit("Disposable VM only")


def ps(cmd):
    s = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", cmd],
        check=False,
        capture_output=True,
        timeout=25,
    )
    return s.stdout.decode("utf-8", "replace").strip()


def config():
    return {
        "log": {"level": "warn"},
        "inbounds": [
            {
                "type": "tun",
                "tag": "in",
                "interface_name": "YG-Tun",
                "address": ["172.30.121.1/30", "fd00:231::1/126"],
                "mtu": 1400,
                "auto_route": True,
                "route_address": ["198.18.0.2/32", "2001:db8:1::2/128"],
                "stack": "mixed",
            }
        ],
        "outbounds": [{"type": "direct", "tag": "lab"}],
        "route": {
            "auto_detect_interface": True,
            "rules": [
                {
                    "ip_cidr": ["198.18.0.2/32", "2001:db8:1::2/128"],
                    "action": "route",
                    "outbound": "lab",
                    "override_address": "127.0.0.1",
                }
            ],
            "final": "lab",
        },
    }


box = str(Path("C:/Tools/sing-box.exe"))


def launch(data):
    Path("tun.json").write_text(json.dumps(data))
    r = subprocess.run([box, "check", "-c", "tun.json"], check=False, capture_output=True)
    if r.returncode:
        print(r.stderr.decode("utf8", "replace")[:400])
        raise SystemExit(1)
    return subprocess.Popen(
        [box, "run", "-c", "tun.json"], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE
    )


if not Path("C:/Code1/defs.ps1").exists() or not __debug__:
    raise SystemExit("Need helper definitions and assertions")
if __name__ != "__main__":
    raise SystemExit("Run as a guest script")
if (
    os.environ["USERNAME"].lower() not in {"wdagutilityaccount", "sandboxuser"}
    or ps("(Get-CimInstance Win32_ComputerSystem).Model") != "Virtual Machine"
):
    raise SystemExit("Refusing to change a non-Sandbox network")
if sys.argv[1:] not in [["tun"], ["wan"]]:
    raise SystemExit("Specify tun or wan")
root = Path("C:/YG")
root.mkdir(exist_ok=True)
group = "YG-Test-" + uuid.uuid4().hex[:8]
work = root / group
work.mkdir()
os.chdir(work)

wan = sys.argv[1] == "wan"
for name in "AB":
    d = work / name
    d.mkdir()
    if wan:
        shutil.copyfile(Path("C:/Windows/System32/curl.exe"), d / "same.exe")
        continue
    for f in ("python.exe", "python312.dll", "python3.dll", "vcruntime140.dll", "vcruntime140_1.dll"):
        shutil.copyfile(Path("C:/Runtime") / f, d / ("same.exe" if f == "python.exe" else f))


def sync(prog):
    (work / "wanted").write_text(json.dumps([str(work / prog / "same.exe")] if prog else []))
    cmd = r"""
$ErrorActionPreference='Stop'
$group='@@'
$base='##'
$p = @{group=$group; kgroup="$group-kill"; tungroup="$group-tun"; wanted="$base\wanted"; request="$base\req";
       result="$base\res"; kill="$base\kill"; strict="$base\strict"; previous="$base\prev"; muted="$base\muted"; tunfile="$base\tun"}
$s=YgApplyNow $p 0
if(!$s.ok){throw 'apply failed'}
$rules=@(Get-NetFirewallRule -Group $group -PolicyStore ActiveStore -ErrorAction SilentlyContinue)
Write-Output ("done "+$rules.Count)
""".replace("@@", group).replace("##", str(work))
    defs = Path("C:/Code1/defs.ps1").read_text(encoding="utf-8-sig")
    r = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "-"],
        input=("& {\n" + defs + "\n" + cmd + "\n}\n\n").encode("utf-8"),
        check=False,
        capture_output=True,
        timeout=40,
    )
    if b"done " not in r.stdout:
        print("sync error", r.returncode, len(r.stderr))
        raise RuntimeError("sync")
    assert r.stdout.strip().endswith(b"1" if prog else b"0")
    print("active block", prog or "none")


if wan:

    def connect(name):
        r = subprocess.run(
            [
                work / name / "same.exe",
                "--silent",
                "--ipv4",
                "--max-time",
                "9",
                "--noproxy",
                "*",
                "-w",
                "%{http_code} %{time_connect}",
                "-o",
                "NUL",
                "https://www.microsoft.com/",
            ],
            check=False,
            capture_output=True,
            timeout=12,
        )
        return (r.returncode, r.stdout.decode("ascii", "ignore")[:30])

    def pair(phase):
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            results = list(pool.map(connect, "AB"))
        print(phase, *results)
        for app, (rc, output) in zip("AB", results):
            if phase.startswith("deny " + app):
                assert rc == 7 and output.startswith("000 ")
            else:
                assert rc == 0 and output.startswith("200 ")

    try:
        pair("control")
        sync("A")
        pair("deny A")
        tun = launch(config())
        try:
            time.sleep(3)
            assert ps("(Get-NetAdapter -Name 'YG-Tun').Status") == "Up"
            print("TUN Up")
            pair("deny A while up")
        finally:
            tun.kill()
            tun.wait()
        pair("deny A after loss")
        sync("B")
        pair("deny B")
    finally:
        sync("")
    pair("restored")
    raise SystemExit()
events = []


def incoming(c):
    try:
        echo(c)
    except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
        pass


def echo(c):
    # Each client sends a fixed four-byte message, including a trailing space.
    with c, c.makefile("rb") as stream:
        while data := stream.read(4):
            if len(data) != 4:
                break
            events.append(data.decode().strip())
            c.sendall(data)


def receive(udp):
    with socket.socket(type=socket.SOCK_DGRAM if udp else socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 18081 if udp else 18080))
        if not udp:
            s.listen(32)
        while True:
            if udp:
                events.append(s.recvfrom(1024)[0].decode().strip())
            else:
                threading.Thread(target=incoming, args=(s.accept()[0],), daemon=True).start()


for udp in [True, False]:
    threading.Thread(target=receive, args=(udp,), daemon=True).start()
client = r"""
import socket, threading, time, sys


def send(ip, kind):
    s = None
    msg = (sys.argv[1] + ("4" if ip == "198.18.0.2" else "6") + kind + " ").encode()
    while True:
        try:
            if kind == "U":
                with socket.socket(
                    socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_DGRAM
                ) as d:
                    d.sendto(msg, (ip, 18081))
            else:
                if s is None:
                    s = socket.create_connection((ip, 18080), timeout=0.4)
                s.sendall(msg)
                if s.recv(4) != msg:
                    raise RuntimeError()
                if kind == "N":
                    s.close()
                    s = None
        except Exception:
            if s:
                s.close()
                s = None
        time.sleep(0.08)


for ip in ("198.18.0.2", "2001:db8:1::2"):
    for kind in "NPU":
        threading.Thread(target=send, args=(ip, kind), daemon=True).start()
time.sleep(360)
"""


def sample(label, t=1.5):
    i = len(events)
    time.sleep(t)
    counts = collections.Counter(events[i:])
    if label == "tun down":
        assert not counts, counts
    else:
        expected = (
            "B"
            if label in ("A blocked", "after guest restart", "reconnected")
            else "A"
            if label == "B blocked"
            else "AB"
        )
        assert set(counts) == {
            app + family + kind for app in expected for family in "46" for kind in "NPU"
        }, (label, counts)
    print(label, " ".join(k + "=" + str(n) for k, n in sorted(counts.items())) or "none")


def routes(name):
    r = ps(
        "Get-NetRoute -InterfaceAlias '"
        + name
        + "' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty DestinationPrefix"
    )
    assert "198.18.0.2/32" in r and "2001:db8:1::2/128" in r
    print("tun index", ps("(Get-NetAdapter -Name '" + name + "').ifIndex"))


processes = []
tun = None
try:
    guard = ps(
        "New-NetFirewallRule -DisplayName 'lab reserved only' -Group '"
        + group
        + "-guard' -Direction Outbound -Action Block -InterfaceAlias Ethernet -RemoteAddress '198.18.0.2','2001:db8:1::2' | Select-Object -ExpandProperty Enabled"
    )
    if guard != "True":
        raise RuntimeError("Missing Ethernet guard")
    tun = launch(config())
    time.sleep(3)
    routes("YG-Tun")
    for app in "AB":
        processes.append(
            subprocess.Popen(
                [work / app / "same.exe", "-c", client, app],
                env=dict(os.environ, PYTHONHOME="C:/Runtime"),
            )
        )
    time.sleep(0.7)
    sample("before")
    sync("A")
    start = len(events)
    sample("A blocked")
    for n in range(3):
        tun.kill()
        tun.wait()
        sample("tun down", 0.65)
        data = config()
        name = "YG-Change" + str(n)
        data["inbounds"][0]["interface_name"] = name
        tun = launch(data)
        time.sleep(3)
        routes(name)
        sample("reconnected")
        if n == 1:
            assert os.environ["USERNAME"].lower() in {"wdagutilityaccount", "sandboxuser"}
            print(
                "Ethernet guest restart",
                ps(
                    "$ErrorActionPreference='Stop'; $nic=Get-NetAdapter -Name 'Ethernet'; if($nic.InterfaceDescription -notlike '*Hyper-V*'){throw 'unexpected adapter'}; Restart-NetAdapter -Name 'Ethernet' -Confirm:$false; Start-Sleep 3; (Get-NetAdapter -Name 'Ethernet').Status"
                ),
            )
            sample("after guest restart")
    counts = collections.Counter(events[start:])
    print("continuous", dict(sorted(counts.items())))
    assert not any(k.startswith("A") for k in counts)
    assert all("B" + family + protocol in counts for family in "46" for protocol in "NPU")
    sync("B")
    sample("B blocked")
    sync("")
    sample("after")
finally:
    for proc in processes:
        proc.kill()
        proc.wait()
    if tun:
        tun.kill()
        tun.wait()
    ps(
        "Get-NetFirewallRule -Group '"
        + group
        + "','"
        + group
        + "-guard' -ErrorAction SilentlyContinue | Remove-NetFirewallRule"
    )
