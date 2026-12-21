"""Standalone VM build. Never register Windows integration or update a stable installation."""
import hashlib
from pathlib import Path
import subprocess
import sys
from zipfile import ZipFile

import build_info
import product
import setup_launcher as setup


def digest(stream):
    return hashlib.file_digest(stream, "sha256").digest()


def verify_files(payload, folder):
    files = []
    with ZipFile(payload) as archive:
        for entry in archive.infolist():
            if entry.is_dir():
                continue
            path = folder / entry.filename
            if not path.resolve().is_relative_to(folder.resolve()) or path.is_symlink():
                raise ValueError("Unexpected path")
            with path.open("rb") as installed, archive.open(entry) as source:
                if digest(installed) != digest(source):
                    raise ValueError("Changed file")
            files.append(path)
    return files


def main():
    if not getattr(sys, "frozen", False) or not build_info.LAB:
        return 2
    payload = Path(__file__).with_name("payload.zip")
    local = product.data_dir().parent
    root = local / "Programs" / ("Yaytsegate-Lab-" + build_info.COMMIT)
    folder = setup.version_folder(payload, root)
    if root.resolve() != root.absolute() or folder.resolve() != folder.absolute():
        return 3
    if sys.argv[1:] == ["--remove"]:
        # Refuse any modified file before the first deletion. Never delete recursively.
        files = verify_files(payload, folder)
        directories = {root, folder}
        for path in files:
            path.unlink()
            directories.update(p for p in path.parents if p.is_relative_to(folder))
        for path in sorted(directories, key=lambda p: len(p.parts), reverse=True):
            if not any(path.iterdir()):
                path.rmdir()
        return 0
    if sys.argv[1:] not in ([], ["--lab-install"]):
        return 2
    if product.data_dir().exists() or (local / "Programs" / product.NAME).exists() or root.exists():
        if not sys.argv[1:]:
            setup.show_error("Тестовая сборка устанавливается только в чистый профиль Windows.")
        return 4
    setup.install(payload, root)
    verify_files(payload, folder)
    if not sys.argv[1:]:
        subprocess.Popen([str(folder / product.EXECUTABLE)], cwd=folder)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError):
        raise SystemExit(1)
