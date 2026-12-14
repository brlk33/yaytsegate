import tempfile
import unittest
from pathlib import Path
from unittest import mock

from PySide6.QtCore import QMimeData, QUrl
from PySide6.QtGui import QImage
from PySide6.QtWidgets import QApplication

import clipboard_clean
import image_meta
from test_image_meta import exif_tiff, picture, segment

APP = QApplication.instance() or QApplication([])


def dirty_jpeg():
    plain = picture("JPG")
    return plain[:2] + segment(0xE1, b"Exif\x00\x00" + exif_tiff()) + plain[2:]


class ClipboardTests(unittest.TestCase):
    def setUp(self):
        self.folder = Path(tempfile.mkdtemp(prefix="yg-clip-"))
        self.outbox = self.folder / "outbox"
        self.photo = self.folder / "IMG_1.jpg"
        self.photo.write_bytes(dirty_jpeg())
        self.note = self.folder / "notes.txt"
        self.note.write_text("hi", encoding="utf-8")
        fresh = lambda: (self.outbox / "now").mkdir(parents=True, exist_ok=True) or self.outbox / "now"
        self.patches = [mock.patch("send_prep.OUTBOX", self.outbox), mock.patch("send_prep.fresh_folder", fresh),
                        mock.patch.object(clipboard_clean, "enabled", return_value=True)]
        for patch in self.patches:
            patch.start()

    def tearDown(self):
        for watcher in getattr(self, "watchers", []):
            watcher.stop()
        if APP.platformName() == "offscreen":
            APP.clipboard().clear()  # release QMimeData before the offscreen platform shuts down
        for patch in self.patches:
            patch.stop()
        import shutil
        shutil.rmtree(self.folder, ignore_errors=True)

    def test_copied_photo_is_swapped_for_a_clean_copy_with_the_same_name(self):
        pairs = clipboard_clean.clean_files([str(self.photo), str(self.note)], self.outbox)
        (photo, clean), (note, kept) = pairs
        self.assertEqual(clean.name, "IMG_1.jpg")
        self.assertEqual(image_meta.inspect(clean).found, {})
        self.assertIn("gps", image_meta.inspect(self.photo).found)       # the original is untouched
        self.assertIsNone(kept)

    def test_watcher_puts_clean_files_on_the_clipboard_once(self):
        watcher = clipboard_clean.Watcher(APP)
        self.watchers = [watcher]
        data = QMimeData()
        data.setUrls([QUrl.fromLocalFile(str(self.photo))])
        APP.clipboard().setMimeData(data)
        watcher.changed()
        urls = [Path(url.toLocalFile()) for url in APP.clipboard().mimeData().urls()]
        self.assertEqual(len(urls), 1)
        self.assertTrue(clipboard_clean.inside(urls[0], self.outbox))
        self.assertTrue(APP.clipboard().mimeData().hasFormat(clipboard_clean.FLAG))
        watcher.changed()      # our own change: nothing more happens
        self.assertEqual(len(list((self.outbox / "now").iterdir())), 1)

    def test_bare_screenshot_is_left_alone(self):
        watcher = clipboard_clean.Watcher(APP)
        self.watchers = [watcher]
        image = QImage(20, 20, QImage.Format.Format_RGB32)
        image.fill(0xFF00FF)
        APP.clipboard().setImage(image)
        watcher.changed()
        self.assertFalse(APP.clipboard().mimeData().hasFormat(clipboard_clean.FLAG))

    def test_off_switch_changes_nothing(self):
        watcher = clipboard_clean.Watcher(APP)
        self.watchers = [watcher]
        data = QMimeData()
        data.setUrls([QUrl.fromLocalFile(str(self.photo))])
        with mock.patch.object(clipboard_clean, "enabled", return_value=False):
            APP.clipboard().setMimeData(data)
            watcher.changed()
        self.assertEqual(Path(APP.clipboard().mimeData().urls()[0].toLocalFile()), self.photo)


if __name__ == "__main__":
    unittest.main()
