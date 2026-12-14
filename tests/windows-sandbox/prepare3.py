"""Prepare the stage 3 Sandbox run: the installer, the helper task registration with the sandbox user's paths,
the scenarios. `.venv/Scripts/python tests/windows-sandbox/prepare3.py <empty folder> [offline]`, then open
the written .wsb. Results: <folder>/out-stage3 (or out-offline)/results.txt."""
import os
import pathlib
import shutil
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent
folder = pathlib.Path(sys.argv[1]).resolve()
offline = len(sys.argv) > 2 and sys.argv[2] == "offline"
folder.mkdir(parents=True, exist_ok=True)
for name in ("stage3.ps1", "proxy.ps1"):
    shutil.copy(HERE / name, folder / name)
shutil.copy(ROOT / "Windows" / "Yaytsegate" / "YaytsegateSetup.exe", folder / "YaytsegateSetup.exe")
# the registration code as the app makes it, for the sandbox account and its data folder
env = dict(os.environ, LOCALAPPDATA=r"C:\Users\WDAGUtilityAccount\AppData\Local")
code = subprocess.run([sys.executable, "-c", "import firewall,sys; sys.stdout.write(firewall.helper_install_code('WDAGUtilityAccount'))"],
                      cwd=ROOT, env=env, capture_output=True, text=True, check=True).stdout
(folder / "helper-install.ps1").write_text("$ErrorActionPreference='Stop'; " + code, encoding="utf-8-sig")
command = r"powershell -NoProfile -ExecutionPolicy Bypass -File C:\sbx\stage3.ps1" + (" -Offline" if offline else "")
(folder / "yg-stage3.wsb").write_text(f"""<Configuration>
  <Networking>{"Disable" if offline else "Default"}</Networking>
  <MappedFolders><MappedFolder><HostFolder>{folder}</HostFolder><SandboxFolder>C:\\sbx</SandboxFolder>
  <ReadOnly>false</ReadOnly></MappedFolder></MappedFolders>
  <LogonCommand><Command>{command}</Command></LogonCommand>
</Configuration>
""", encoding="utf-8")
print(folder / "yg-stage3.wsb")
