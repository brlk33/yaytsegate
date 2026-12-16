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
