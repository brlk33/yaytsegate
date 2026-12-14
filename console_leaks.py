"""Do console programs go through the VPN? Each tool (curl, PowerShell, Python, Node, Git, WSL) asks one address
service "what is my address" the way that tool normally connects, and the answer is compared with the VPN's exit.

What leaves the computer: one HTTPS request per tool to api.ipify.org. That service sees the address the request
came from (the VPN's, or the real one when the tool goes around the VPN) and the tool's name in User-Agent.
Nothing else is sent, nothing is stored: addresses are shown masked and kept only in memory.

Results: "vpn" (went through the VPN), "leak" (went out with another address: around the VPN), "offline" (no
connection: fine with the kill switch), "proxy-only" (Git: it can't be asked for an address, only its proxy
setting is read), "missing" (the tool is not installed), "error".
"""
from dataclasses import dataclass
import ipaddress
import os
from pathlib import Path
import shutil
import subprocess

from i18n import tr

SERVICE = "https://api.ipify.org"
TIMEOUT = 12
NO_WINDOW = 0x08000000


@dataclass
class Result:
    tool: str
    state: str
    address: str = ""      # masked
    note: str = ""


def mask(address):
    """185.12.33.4 -> 185.12.*.*; an IPv6 keeps its first two groups."""
    try:
        parsed = ipaddress.ip_address(address.strip())
    except ValueError:
        return ""
    if parsed.version == 4:
        return ".".join(str(parsed).split(".")[:2] + ["*", "*"])
    return ":".join(parsed.exploded.split(":")[:2]) + ":…"


def _system(name):
    return Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / name


def commands():
    """(tool, argv) for every tool found. Each asks the service the way the tool behaves by default: curl and Node
    ignore the system proxy, PowerShell and Python follow it, WSL has its own network."""
    found = []
    curl = _system("curl.exe")
    if curl.is_file():
        found.append(("curl", [str(curl), "-s", "-m", str(TIMEOUT), SERVICE]))
    powershell = _system(r"WindowsPowerShell\v1.0\powershell.exe")
    if powershell.is_file():
        found.append(("PowerShell", [str(powershell), "-NoProfile", "-NonInteractive", "-Command",
                                     f"(Invoke-WebRequest -UseBasicParsing -TimeoutSec {TIMEOUT} '{SERVICE}').Content"]))
    python = shutil.which("python") or shutil.which("py")
    if python and "WindowsApps" not in python:   # the Store stub opens the Store instead of running
        found.append(("Python", [python, "-I", "-c",
                                 f"import urllib.request as u;print(u.urlopen('{SERVICE}',timeout={TIMEOUT}).read().decode())"]))
    node = shutil.which("node")
    if node:
        found.append(("Node.js", [node, "-e",
                                  f"require('https').get('{SERVICE}',r=>{{let d='';r.on('data',c=>d+=c);"
                                  f"r.on('end',()=>console.log(d))}}).on('error',()=>process.exit(2))"
                                  f".setTimeout({TIMEOUT * 1000},function(){{this.destroy()}})"]))
    wsl = _system("wsl.exe")
    if wsl.is_file() and wsl_ready(wsl):
        found.append(("WSL", [str(wsl), "-e", "sh", "-c", f"curl -s -m {TIMEOUT} {SERVICE} || wget -qO- -T {TIMEOUT} {SERVICE}"]))
    return found


def wsl_ready(wsl):
    """A distribution is installed (wsl.exe alone offers to install one, which is not a test)."""
    try:
        output = subprocess.run([str(wsl), "-l", "-q"], capture_output=True, timeout=10, creationflags=NO_WINDOW)
    except (OSError, subprocess.SubprocessError):
        return False
    text = output.stdout.decode("utf-16-le", "ignore").replace("\x00", "").strip()
    return output.returncode == 0 and bool(text)


def git_proxy():
    """Git is checked by its settings: http.proxy or the HTTPS_PROXY variable, or none (direct)."""
    git = shutil.which("git")
    if not git:
        return None
    try:
        output = subprocess.run([git, "config", "--global", "--get", "http.proxy"], capture_output=True, text=True,
                                timeout=10, creationflags=NO_WINDOW)
        configured = output.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        configured = ""
    return configured or os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy") or ""


def set_git_proxy(port):
    """Git through the VPN app's local proxy (only on the button «Через VPN»)."""
    git = shutil.which("git")
    if not git or not port:
        raise OSError(tr("Git или VPN не найдены.", "Git or the VPN was not found."))
    for key in ("http.proxy", "https.proxy"):
        subprocess.run([git, "config", "--global", key, f"http://127.0.0.1:{int(port)}"], check=True, timeout=10,
                       capture_output=True, creationflags=NO_WINDOW)


def ask(argv, runner=subprocess.run):
    """The address a tool got, "" when it had no connection."""
    try:
        output = runner(argv, capture_output=True, timeout=TIMEOUT + 8, creationflags=NO_WINDOW)
    except subprocess.TimeoutExpired:
        return ""
    raw = output.stdout if isinstance(output.stdout, bytes) else (output.stdout or "").encode()
    text = raw.decode("utf-8", "ignore").strip().splitlines()
    candidate = text[-1].strip() if text else ""
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return ""


def check(vpn_address, *, tools=None, runner=subprocess.run, git=git_proxy):
    """Every tool against the VPN's exit address (from leak_check.exit_info through the VPN)."""
    results = []
    for tool, argv in (commands() if tools is None else tools):
        try:
            address = ask(argv, runner)
        except OSError as error:
            results.append(Result(tool, "error", note=str(error)))
            continue
        if not address:
            results.append(Result(tool, "offline"))
        elif vpn_address and address == vpn_address:
            results.append(Result(tool, "vpn", mask(address)))
        else:
            results.append(Result(tool, "leak", mask(address)))
    proxy = git()
    if proxy is None:
        results.append(Result("Git", "missing"))
    else:
        results.append(Result("Git", "proxy-only", note=proxy))
    return results


def items(results, *, kill_on=False, tun_on=None):
    """Rows for the leak-check dialog: (state, title, detail, fix)."""
    if tun_on is None:
        import firewall
        tun_on = firewall.tun_up()
    rows = []
    for result in results:
        if result.state == "vpn":
            rows.append(("ok", tr(f"{result.tool}: через VPN", f"{result.tool}: through the VPN"),
                         tr(f"Адрес {result.address} — это VPN.", f"Address {result.address} is the VPN."), None))
        elif result.state == "leak":
            rows.append(("bad", tr(f"{result.tool}: мимо VPN", f"{result.tool}: around the VPN"), tr(
                f"Выходит в интернет со своим адресом {result.address}, не через VPN.",
                f"Goes online with its own address {result.address}, not through the VPN."), "strict"))
        elif result.state == "offline":
            rows.append(("ok" if kill_on else "warn", tr(f"{result.tool}: нет соединения", f"{result.tool}: no connection"),
                         tr("Мимо VPN не выходит — это и делает блокировка «Для всех программ».",
                            "It does not get out around the VPN: that is what “For all programs” does.") if kill_on else
                         tr("Соединиться не удалось: нет сети или программа не умеет работать через прокси.",
                            "Could not connect: no network, or the program cannot use a proxy."), None))
        elif result.state == "proxy-only" and not result.note and tun_on:
            rows.append(("ok", tr("Git: через VPN", "Git: through the VPN"),
                         tr("Включён режим TUN: Git идёт через VPN вместе со всеми программами.",
                            "TUN mode is on: Git goes through the VPN like every program."), None))
        elif result.state == "proxy-only":
            rows.append(("ok" if result.note or kill_on else "warn", tr("Git: настройки", "Git: settings"),
                         tr(f"Ходит через прокси {result.note}.", f"Goes through the proxy {result.note}.") if result.note else
                         tr("Прокси не задан: Git ходит напрямую, мимо VPN.",
                            "No proxy set: Git goes direct, around the VPN."), None if result.note or kill_on else "git"))
        elif result.state == "error":
            rows.append(("warn", tr(f"{result.tool}: не проверено", f"{result.tool}: not checked"), result.note, None))
    return rows


EXPLAIN = tr(
    "Каждая консольная программа (curl, PowerShell, Python, Node.js, WSL) сама спросит у сервиса api.ipify.org свой "
    "адрес — так, как она обычно выходит в интернет. Сервис увидит только адрес, с которого пришёл запрос (при утечке — "
    "настоящий), и название программы. Адреса показываются частично и нигде не сохраняются.",
    "Each console program (curl, PowerShell, Python, Node.js, WSL) asks api.ipify.org for its address the way it "
    "normally goes online. The service sees only the address the request came from (the real one if it leaks) and "
    "the program's name. Addresses are shown partly and are not stored anywhere.")
