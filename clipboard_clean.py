"""Clean whatever is copied for sending, by itself (the "Clean what I send" switch on the Sending page).

Whenever the clipboard changes while Yaytsegate runs:
- copied picture files (Ctrl+C in Explorer, "Copy" in a photo app) are swapped for clean copies with the same
  names: no place, camera, date or other hidden data. A paste into Telegram, Discord or mail sends the copy;
  the originals are never touched. Other files in the same selection stay as they are.
- a copied picture (a screenshot, "Copy image" in a browser) is put back as the bare picture: the browser's
  source address and any text chunks that came along are left out.
Copies live in Yaytsegate's own temp folder (send_prep.OUTBOX) and are removed after a day.
What is dragged with the mouse straight from Explorer into a messenger never passes the clipboard: the Sending
page cleans such files before they are sent.
"""
from pathlib import Path

PICTURES = {".jpg", ".jpeg", ".png", ".webp"}
FLAG = "application/x-yaytsegate-clean"     # marks what we put on the clipboard, so it is not cleaned twice


def enabled():
    try:
        import settings_app
        return bool(settings_app.appearance().get("clean_sending"))
    except Exception:
        return False


def inside(path, folder):
    try:
        Path(path).resolve().relative_to(Path(folder).resolve())
        return True
    except (OSError, ValueError):
        return False


def needs_cleaning(path):
    """A picture file that carries hidden data worth removing."""
    path = Path(path)
    if path.suffix.casefold() not in PICTURES or not path.is_file():
        return False
    try:
        import image_meta
        report = image_meta.inspect(path.read_bytes())
    except Exception:          # a broken or unknown file is left alone
        return False
    return bool(image_meta.leftovers(report))


def clean_files(paths, outbox):
    """[(original, clean or None)]: a clean copy for every picture with hidden data."""
    import image_meta
    import send_prep
    folder = None
    result = []
    for path in paths:
        clean = None
        if not inside(path, outbox) and needs_cleaning(path):
            if folder is None:
                folder = send_prep.fresh_folder()
            try:
                clean = Path(image_meta.clean_file(Path(path), folder, Path(path).stem).target)
            except Exception:
                clean = None
        result.append((Path(path), clean))
    return result


class Watcher:
    """Lives in the running app; reacts to clipboard changes only while the switch is on."""

    def __init__(self, app, log=None):
        self.app, self.log = app, log or (lambda text: None)
        self.clipboard = app.clipboard()
        self.clipboard.dataChanged.connect(self.changed)

    def stop(self):
        try:
            self.clipboard.dataChanged.disconnect(self.changed)
        except (RuntimeError, TypeError):
            pass

    def changed(self):
        if not enabled():
            return
        try:
            self.clean()
        except Exception as error:     # never break copying for the person
            self.log(f"clipboard: {type(error).__name__}: {error}")

    def clean(self):
        from PySide6.QtCore import QMimeData, QUrl
        import send_prep
        data = self.clipboard.mimeData()
        if data is None or data.hasFormat(FLAG):
            return
        if data.hasUrls():
            local = [url.toLocalFile() for url in data.urls() if url.isLocalFile()]
            if not local or len(local) != len(data.urls()):
                return
            pairs = clean_files(local, send_prep.OUTBOX)
            if not any(clean for _original, clean in pairs):
                return
            fresh = QMimeData()
            fresh.setUrls([QUrl.fromLocalFile(str(clean or original)) for original, clean in pairs])
            fresh.setData(FLAG, b"1")
            self.clipboard.setMimeData(fresh)
            self.log(f"clipboard: {sum(bool(c) for _o, c in pairs)} picture(s) cleaned")
            return
        if data.hasImage():
            extra = [name for name in data.formats() if not name.startswith(("image/", "application/x-qt-image"))
                     and name not in ("PNG", "DeviceIndependentBitmap", "Format17", "CF_DIB", "CF_DIBV5")]
            if not extra:
                return       # already a bare picture (a screenshot): pixels carry no hidden data
            image = self.clipboard.image()
            if image.isNull():
                return
            fresh = QMimeData()
            fresh.setImageData(image)
            fresh.setData(FLAG, b"1")
            self.clipboard.setMimeData(fresh)
            self.log("clipboard: picture without its source data")
