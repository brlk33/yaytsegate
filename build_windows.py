"""Build a standalone Windows installer from this checkout."""
from pathlib import Path
import subprocess
import sys
from zipfile import ZIP_LZMA, ZipFile

import product

LAB = "--lab" in sys.argv
ROOT = Path(__file__).resolve().parent
BUILD = ROOT / ".build" / (product.APP_ID + "-v" + product.VERSION)
DIST = ROOT / "Windows" / product.APP_ID


def freeze(name, script, dist, *arguments):
    work = BUILD / name
    subprocess.run(
        [sys.executable, "-m", "PyInstaller", "--log-level", "WARN", "--noconfirm", "--windowed",
         "--name", name, "--icon", str(ROOT / "gate.ico"), "--distpath", str(dist),
         "--workpath", str(work), "--specpath", str(work), *arguments, str(ROOT / script)],
        cwd=ROOT, check=True,
    )


def version_file(description):
    """Version details Windows shows in Task Manager (the "Description" column) and in file properties."""
    numbers = tuple(int(part) for part in product.VERSION.split(".")) + (0,) * (4 - len(product.VERSION.split(".")))
    text = f"""VSVersionInfo(
  ffi=FixedFileInfo(filevers={numbers}, prodvers={numbers}, mask=0x3f, flags=0x0, OS=0x40004, fileType=0x1,
                    subtype=0x0, date=(0, 0)),
  kids=[StringFileInfo([StringTable('041904B0', [
      StringStruct('CompanyName', 'Yaytsa Cloud'),
      StringStruct('FileDescription', {description!r}),
      StringStruct('FileVersion', {product.VERSION!r}),
      StringStruct('ProductName', {product.NAME!r}),
      StringStruct('ProductVersion', {product.VERSION!r})])]),
    VarFileInfo([VarStruct('Translation', [0x0419, 1200])])])
"""
    target = BUILD / ("version-" + str(abs(hash(description))) + ".txt")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")
    return str(target)


def build_core(destination):
    """yaytsegate-core.exe (Rust, see docs/REWRITE.md), put next to Yaytsegate.exe."""
    import os
    import shutil
    if LAB or not Path("D:/dev/cargo/bin/cargo.exe").is_file():
        env = dict(os.environ, YG_VERSION=product.VERSION, RUSTFLAGS="-C target-feature=+crt-static",
                   CARGO_TARGET_DIR=str(ROOT / "core" / "target"))
        subprocess.run(["cargo", "build", "--release", "--locked", "--bin", "yaytsegate-core"],
                       cwd=ROOT / "core", env=env, check=True)
        shutil.copy2(Path(env["CARGO_TARGET_DIR"]) / "release" / "yaytsegate-core.exe", destination)
        return
    dev = Path("D:/dev")
    env = dict(os.environ, RUSTUP_HOME=str(dev / "rustup"), CARGO_HOME=str(dev / "cargo"),
               CARGO_TARGET_DIR=str(dev / "target"), YG_VERSION=product.VERSION)
    env["PATH"] = os.pathsep.join([str(dev / "cargo" / "bin"), str(dev / "llvm-mingw" / "bin"), env.get("PATH", "")])
    subprocess.run([str(dev / "cargo" / "bin" / "cargo.exe"), "build", "--release", "--bin", "yaytsegate-core"], cwd=ROOT / "core", env=env, check=True)
    shutil.copy2(Path(env["CARGO_TARGET_DIR"]) / "release" / "yaytsegate-core.exe", destination / "yaytsegate-core.exe")


def main():
    if sys.platform != "win32":
        raise SystemExit("The Windows installer must be built on Windows.")
    # the build id in crash reports: the commit this installer was built from (+ "-dirty" with local changes)
    try:
        commit = subprocess.run(["git", "rev-parse", "--short=12", "HEAD"], cwd=ROOT, capture_output=True,
                                text=True, check=True).stdout.strip()
        dirty = subprocess.run(["git", "status", "--porcelain", "--untracked-files=no"], cwd=ROOT,
                               capture_output=True, text=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        commit, dirty = "unknown", ""
    if LAB and (dirty or commit == "unknown"):
        raise SystemExit("Commit changes before making a lab build.")
    suffix = "-dirty" if dirty else ""
    (ROOT / "build_info.py").write_text(f'COMMIT = "{commit}{suffix}"\nLAB = {LAB}\n', encoding="utf-8")
    package = BUILD / "app"
    import comtypes.client          # extension_setup: the accessibility interface is packed ready-made
    comtypes.client.GetModule("UIAutomationCore.dll")
    ready = ("comtypes.stream", "comtypes.gen.UIAutomationClient", "comtypes.gen.stdole",
             "comtypes.gen._944DE083_8FB8_45CF_BCB7_C477ACB2F897_0_1_0",
             "comtypes.gen._00020430_0000_0000_C000_000000000046_0_2_0")
    freeze(product.APP_ID, "settings_app.py", package,
           "--add-data", str(ROOT / "checked.png") + ":.",
           "--add-data", str(ROOT / "assets") + ":assets",
           "--version-file", version_file(product.NAME),
           *(part for name in ready for part in ("--hidden-import", name)))
    files = package / product.APP_ID
    build_core(files)
    import firewall
    (files / "recovery.ps1").write_text(firewall.recovery_script(), encoding="utf-8-sig")
    package_installer(files)


def package_installer(files):
    payload = BUILD / "payload.zip"
    with ZipFile(payload, "w", compression=ZIP_LZMA) as archive:
        for file in sorted(files.rglob("*")):
            # Pure Qt Widgets with raster painting. No OpenGL contexts or Qt Quick.
            rel = file.relative_to(files).as_posix()
            if rel in {"_internal/PySide6/opengl32sw.dll",
                       "_internal/PySide6/plugins/platforms/qdirect2d.dll",
                       "_internal/PySide6/plugins/platforms/qminimal.dll"}:
                continue
            if rel.startswith("_internal/PySide6/translations/") and not file.stem.endswith(("_ru", "_en")):
                continue
            if file.is_file():
                archive.write(file, file.relative_to(files).as_posix())
    if LAB:
        import build_info
        name = f"YaytsegateLab-{build_info.COMMIT}"
    else:
        name = Path(product.INSTALLER).stem
    freeze(name, "lab_setup.py" if LAB else "setup_launcher.py", DIST,
           "--onefile", "--version-file", version_file(product.NAME + " — установка"), "--add-data", str(payload) + ":.", 
           *(part for side in (92, 138, 184)
             for part in ("--add-data", str(ROOT / "assets" / f"setup-{side}.png") + ":assets")))
    print(DIST / (name + ".exe"))


if __name__ == "__main__":
    main()
