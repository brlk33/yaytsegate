"""Prepare for sending: clean copies with neutral names, painted areas, the temp outbox tidied. Temp folders only."""
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest import mock

from PySide6.QtCore import QRect
from PySide6.QtGui import QColor, QImage
from PySide6.QtWidgets import QApplication

import image_meta
import send_prep
from test_image_meta import exif_tiff, segment, picture

APP = QApplication.instance() or QApplication([])


class PrepareTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        plain = picture("JPG")
        self.photo = self.root / "IMG_20260101_120000.jpg"
        self.photo.write_bytes(plain[:2] + segment(0xE1, b"Exif\x00\x00" + exif_tiff(1)) + segment(0xFE, b"note") + plain[2:])
        self.out = self.root / "out"
        self.out.mkdir()

    def test_neutral_names_and_nothing_hidden(self):
        paths, removed, failed = send_prep.prepare([self.photo], self.out)
        self.assertEqual(failed, [])
        self.assertEqual(paths[0].name, "image-1.jpg")
        self.assertIn("gps", removed)
        self.assertEqual(image_meta.inspect(paths[0]).found, {})
        keep, _removed, _failed = send_prep.prepare([self.photo], self.out, neutral=False)
        self.assertEqual(keep[0].stem, self.photo.stem)

    def test_painted_area_is_solid_and_clean(self):
        paths, removed, _failed = send_prep.prepare([self.photo], self.out, rects={0: [QRect(0, 0, 10, 10)]})
        image = QImage(str(paths[0]))
        self.assertLess(image.pixelColor(4, 4).value(), 30)          # painted (JPEG may shift a little)
        self.assertGreater(image.pixelColor(30, 15).red(), 150)       # the rest is as it was
        self.assertIn("gps", removed)
        self.assertEqual(image_meta.inspect(paths[0]).found, {})

    def test_clipboard_picture(self):
        image = QImage(20, 20, QImage.Format.Format_RGB32)
        image.fill(QColor("white"))
        paths, _removed, failed = send_prep.prepare([image], self.out)
        self.assertEqual((failed, paths[0].suffix), ([], ".png"))

    def test_broken_file_is_reported_not_raised(self):
        bad = self.root / "bad.jpg"
        bad.write_bytes(b"\xff\xd8\xff\xe1\x00")
        paths, _removed, failed = send_prep.prepare([bad], self.out)
        self.assertEqual(paths, [])
        self.assertEqual(len(failed), 1)

    def test_outbox_keeps_only_a_day(self):
        with mock.patch.object(send_prep, "OUTBOX", self.root / "outbox"):
            old = send_prep.fresh_folder()
            new = send_prep.fresh_folder()
            os.utime(old, (time.time() - 2 * 86400,) * 2)
            send_prep.tidy_outbox()
            self.assertFalse(old.exists())
            self.assertTrue(new.exists())


if __name__ == "__main__":
    unittest.main()
