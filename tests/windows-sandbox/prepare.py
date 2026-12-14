"""Prepare a Windows Sandbox run of the firewall checks (real Windows Firewall, copies of curl as apps).

    .venv/Scripts/python tests/windows-sandbox/prepare.py <empty folder> [run|kill|diag]

then open the written yg-<name>.wsb. Results land in <folder>/out*/results.txt; the sandbox shuts itself down.
common.ps1 is generated from firewall.SYNC_FUNCTIONS, so the sandbox runs exactly the shipped sync code."""
import pathlib
import shutil
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent.parent))
import firewall  # noqa: E402

folder = pathlib.Path(sys.argv[1]).resolve()
name = sys.argv[2] if len(sys.argv) > 2 else "run"
folder.mkdir(parents=True, exist_ok=True)
for script in HERE.glob("*.ps1"):
    shutil.copy(script, folder / script.name)
remote = ",".join(f"'{x}'" for x in firewall.REMOTE)
lan = ",".join(f"'{x}'" for x in firewall.LAN)
(folder / "common.ps1").write_text(firewall.SYNC_FUNCTIONS + f"\n$REMOTE=@({remote})\n$LAN=@({lan})\n",
                                   encoding="utf-8-sig")
(folder / f"yg-{name}.wsb").write_text(f"""<Configuration>
  <Networking>Default</Networking>
  <MappedFolders><MappedFolder><HostFolder>{folder}</HostFolder><SandboxFolder>C:\\sbx</SandboxFolder>
  <ReadOnly>false</ReadOnly></MappedFolder></MappedFolders>
  <LogonCommand><Command>powershell -NoProfile -ExecutionPolicy Bypass -File C:\\sbx\\{name}.ps1</Command></LogonCommand>
</Configuration>
""", encoding="utf-8")
print(folder / f"yg-{name}.wsb")
