"""Prepare the interface check in Windows Sandbox: the installer, the scenario, a stand-in v2rayN (its database and
settings). `.venv/Scripts/python tests/windows-sandbox/prepare_ui.py <empty folder> [--tun <sing-box.exe>]`, then
open the written .wsb. With --tun the stand-in v2rayN runs in TUN mode: sing-box holds a TUN adapter and sends
everything to the stand-in proxy, as v2rayN does.
Results: <folder>/out-ui/results.txt and a screenshot per phase."""
import json
import pathlib
import shutil
import sqlite3
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent
folder = pathlib.Path(sys.argv[1]).resolve()
tun = sys.argv[sys.argv.index("--tun") + 1] if "--tun" in sys.argv else None
if "--discord" in sys.argv:
    # the elevated install as the app would run it, with the sandbox's own paths
    import os
    os.environ["LOCALAPPDATA"] = r"C:\Users\WDAGUtilityAccount\AppData\Local"
    sys.path.insert(0, str(ROOT))
    import discord_fix
    shutil.copytree(ROOT / "assets" / "zapret", folder / "zapret", dirs_exist_ok=True)
    real = discord_fix.source
    sums = discord_fix.hashes(real())
    discord_fix.source = lambda: pathlib.Path(r"C:\sbx\zapret")
    discord_fix.hashes = lambda folder=None, sums=sums: sums
    import firewall
    firewall.current_user = lambda: "WDAGUtilityAccount"
    (folder / "discord-install.ps1").write_text("$ErrorActionPreference='Stop'; " + discord_fix.install_code(),
                                                encoding="utf-8-sig")
    # Windows PowerShell 5.1 needs the BOM to read a UTF-8 script
    (folder / "discord.ps1").write_text((HERE / "discord.ps1").read_text(encoding="utf-8"), encoding="utf-8-sig")
    if "--discord-only" in sys.argv:
        (folder / "only.ps1").write_text("New-Item 'C:\\sbx\\out-ui' -ItemType Directory -Force | Out-Null; "
                                         "Add-Content 'C:\\sbx\\out-ui\\boot.txt' ('start ' + (Get-Date -Format s)); "
                                         "Set-MpPreference -DisableRealtimeMonitoring $true -ErrorAction SilentlyContinue; "
                                         "& 'C:\\sbx\\discord.ps1'; New-Item 'C:\\sbx\\out-ui\\finished.txt' "
                                         "-ItemType File -Force | Out-Null", encoding="utf-8-sig")
folder.mkdir(parents=True, exist_ok=True)
for name in ("ui.ps1", "proxy.ps1"):
    shutil.copy(HERE / name, folder / name)
shutil.copy(ROOT / "Windows" / "Yaytsegate" / "YaytsegateSetup.exe", folder / "YaytsegateSetup.exe")
db = folder / "guiNDB.db"
db.unlink(missing_ok=True)
with sqlite3.connect(db) as c:
    c.execute("CREATE TABLE SubItem (Id TEXT, Remarks TEXT, Url TEXT, Sort INTEGER)")
    c.execute("CREATE TABLE ProfileItem (IndexId TEXT, Remarks TEXT, Address TEXT, Port INTEGER, Network TEXT, "
              "ConfigType INTEGER, StreamSecurity TEXT, Security TEXT, AllowInsecure TEXT, Fingerprint TEXT, "
              "Subid TEXT)")
    c.execute("CREATE TABLE ProfileExItem (IndexId TEXT, Sort INTEGER, Delay INTEGER)")
    for index, (name, address) in enumerate((("Test A", "a.example.net"), ("Test B", "b.example.net"))):
        c.execute("INSERT INTO ProfileItem VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                  (f"s{index + 1}", name, address, 443, "tcp", 5, "tls", "", "false", "chrome", ""))
        c.execute("INSERT INTO ProfileExItem VALUES (?,?,?)", (f"s{index + 1}", index, 50 + index * 20))
config = {"IndexId": "s1", "Inbound": [{"LocalPort": 10808}]}
if tun:
    config["TunModeItem"] = {"EnableTun": True}
    shutil.copy(tun, folder / "sing-box.exe")
    (folder / "tun.json").write_text(json.dumps({
        "log": {"level": "warn", "output": "C:\\sbx\\out-ui\\sing-box.log"},
        "inbounds": [{"type": "tun", "tag": "tun-in", "interface_name": "singbox_tun", "address": ["172.18.0.1/30"],
                      "auto_route": True, "strict_route": True, "stack": "mixed"}],
        "outbounds": [{"type": "http", "tag": "vpn", "server": "127.0.0.1", "server_port": 10808},
                      {"type": "direct", "tag": "direct"}],
        "route": {"auto_detect_interface": True, "final": "vpn",
                  "rules": [{"process_name": ["v2rayN.exe"], "outbound": "direct"},
                            {"network": "udp", "outbound": "direct"}]}}), encoding="utf-8")
(folder / "guiNConfig.json").write_text(json.dumps(config), encoding="utf-8")
command = "powershell -NoProfile -ExecutionPolicy Bypass -File C:\\sbx\\" + ("only.ps1" if "--discord-only" in sys.argv else "ui.ps1")
(folder / "yg-ui.wsb").write_text(f"""<Configuration>
  <Networking>Default</Networking>
  <MappedFolders><MappedFolder><HostFolder>{folder}</HostFolder><SandboxFolder>C:\\sbx</SandboxFolder>
  <ReadOnly>false</ReadOnly></MappedFolder></MappedFolders>
  <LogonCommand><Command>{command}</Command></LogonCommand>
</Configuration>
""", encoding="utf-8")
print(folder / "yg-ui.wsb")
