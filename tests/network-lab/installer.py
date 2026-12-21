"""Exercise only the disposable lab bundle inside a clean offline Windows Sandbox."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


def check(installer, base):
    local = base / "Local"
    local.mkdir()
    env = dict(os.environ, LOCALAPPDATA=str(local), APPDATA=str(base / "Roaming"),
               QT_QPA_FONTDIR=r"C:\Windows\Fonts", QT_QPA_PLATFORM="offscreen")
    (base / "Roaming").mkdir()
    copied = base / installer.name
    shutil.copyfile(installer, copied)
    with copied.open("rb") as stream:
        print("installer sha256", hashlib.file_digest(stream, "sha256").hexdigest())

    def run(arg, expected):
        status = subprocess.run([copied, arg], cwd=base, env=env, timeout=100).returncode
        print(arg, status)
        assert status == expected, (arg, status, expected)

    run("--restart-update", 2)
    run("--lab-install", 0)
    root = local / "Programs" / ("Yaytsegate-Lab-" + installer.stem.split("-")[-1])
    app, = root.glob("*/Yaytsegate.exe")
    with app.with_name("yaytsegate-core.exe").open("rb") as stream:
        print("core sha256", hashlib.file_digest(stream, "sha256").hexdigest())
    files = [p for p in root.rglob("*") if p.is_file()]
    print("installed", len(files), "files")
    run("--lab-install", 4)
    png = base / "preview.png"
    rc = subprocess.run([app, "--verify", png], cwd=app.parent, env=env, timeout=90).returncode
    print("ui --verify", rc, "image", png.is_file())
    assert rc == 0 and png.read_bytes().startswith(b"\x89PNG")
    sample = min(files, key=lambda p: p.stat().st_size)
    original = sample.read_bytes()
    sample.write_bytes(original + b"lab")
    run("--remove", 1)
    assert all(p.exists() for p in files)
    sample.write_bytes(original)
    run("--remove", 0)
    assert not root.exists()
    stable = local / "Yaytsegate"
    stable.mkdir(exist_ok=True)
    marker = stable / "sentinel"
    marker.write_bytes(b"stable")
    run("--lab-install", 4)
    assert marker.read_bytes() == b"stable" and not root.exists()
    print("PASS removal, refusal on changed payload and existing profile")


if __name__ == "__main__":
    installer = Path(sys.argv[1]).resolve()
    if not (Path("C:/Evidence").is_dir() and installer.match("YaytsegateLab-????????????.exe")):
        raise SystemExit("VM and versioned lab installer required")
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        check(installer, Path(folder))
