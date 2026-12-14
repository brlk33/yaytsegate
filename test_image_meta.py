"""Hidden data in pictures: found, removed byte-exactly, orientation and colour profile kept, checked after.
Pictures are made here with Qt and written only to temp folders."""
from pathlib import Path
import struct
import tempfile
import unittest
import zlib

from PySide6.QtCore import QBuffer, QByteArray, QIODevice
from PySide6.QtGui import QColor, QImage, QImageWriter
from PySide6.QtWidgets import QApplication

import image_meta

APP = QApplication.instance() or QApplication([])


def picture(fmt):
    image = QImage(40, 20, QImage.Format.Format_RGB32)
    image.fill(QColor(200, 60, 30))
    data = QByteArray()
    buffer = QBuffer(data)
    buffer.open(QIODevice.OpenModeFlag.WriteOnly)
    image.save(buffer, fmt)
    return bytes(data)


def exif_tiff(orientation=6):
    """IFD0: Make, Orientation, GPS pointer; GPS IFD with latitude; Exif IFD with a body serial; an IFD1."""
    entries = []
    # offsets: header 8, IFD0 at 8 with 4 entries -> 2 + 48 + 4 = 54 -> data from 62
    ifd0_count = 4
    ifd0_end = 8 + 2 + ifd0_count * 12 + 4
    gps_at = ifd0_end
    gps = struct.pack("<H", 1) + struct.pack("<HHII", 0x0002, 5, 3, 0) + struct.pack("<I", 0)
    exif_at = gps_at + len(gps)
    exif = struct.pack("<H", 1) + struct.pack("<HHI4s", 0xA431, 2, 4, b"SN1\x00") + struct.pack("<I", 0)
    ifd1_at = exif_at + len(exif)
    ifd1 = struct.pack("<H", 0) + struct.pack("<I", 0)
    entries.append(struct.pack("<HHI4s", 0x010F, 2, 4, b"CAM\x00"))
    entries.append(struct.pack("<HHIHH", 0x0112, 3, 1, orientation, 0))
    entries.append(struct.pack("<HHII", 0x8769, 4, 1, exif_at))
    entries.append(struct.pack("<HHII", 0x8825, 4, 1, gps_at))
    ifd0 = struct.pack("<H", ifd0_count) + b"".join(entries) + struct.pack("<I", ifd1_at)
    return b"II*\x00" + struct.pack("<I", 8) + ifd0 + gps + exif + ifd1


def segment(marker, body):
    return bytes((0xFF, marker)) + struct.pack(">H", len(body) + 2) + body


def scan_data(jpeg):
    """From the first SOS to the end: the compressed picture itself."""
    return jpeg[jpeg.index(b"\xff\xda"):]


class JpegTests(unittest.TestCase):
    def setUp(self):
        plain = picture("JPG")
        extra = (segment(0xE1, b"Exif\x00\x00" + exif_tiff()) +
                 segment(0xE1, b"http://ns.adobe.com/xap/1.0/\x00<x:xmpmeta/>") +
                 segment(0xE2, b"ICC_PROFILE\x00\x01\x01fakeprofile") +
                 segment(0xED, b"Photoshop 3.0\x008BIM") + segment(0xFE, b"my comment"))
        self.dirty = plain[:2] + extra + plain[2:] + b"SECRET TRAILER"
        self.plain = plain

    def test_everything_is_found(self):
        report = image_meta.inspect(self.dirty)
        self.assertEqual(report.orientation, 6)
        self.assertTrue(report.icc)
        for key in ("gps", "camera", "serial", "thumbnail", "xmp", "iptc", "comment", "trailing"):
            self.assertIn(key, report.found)

    def test_strip_keeps_pixels_profile_and_orientation(self):
        clean = image_meta.strip(self.dirty)
        report = image_meta.inspect(clean)
        self.assertEqual(report.found, {})
        self.assertEqual(report.orientation, 6)
        self.assertTrue(report.icc)
        self.assertEqual(scan_data(clean), scan_data(self.plain))   # not recompressed: byte for byte
        for secret in (b"CAM", b"SN1", b"xmpmeta", b"my comment", b"SECRET", b"8BIM"):
            self.assertNotIn(secret, clean)
        self.assertFalse(QImage.fromData(clean).isNull())

    def test_clean_file_writes_a_checked_copy(self):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "IMG_1.jpg"
            source.write_bytes(self.dirty)
            done = image_meta.clean_file(source)
            self.assertEqual(source.read_bytes(), self.dirty)       # the original is untouched
            self.assertTrue(done.lossless)
            self.assertIn("gps", done.removed)
            self.assertEqual(image_meta.inspect(done.target).found, {})
            again = image_meta.clean_file(source)
            self.assertNotEqual(again.target, done.target)          # never over an earlier copy

    def test_broken_file_is_refused(self):
        with self.assertRaises(image_meta.Unsupported):
            image_meta.strip(self.dirty[:40])


def chunk(kind, body):
    return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body) & 0xFFFFFFFF)


class PngTests(unittest.TestCase):
    def test_text_prompt_xmp_and_time_go_profile_stays(self):
        plain = picture("PNG")
        ihdr_end = 8 + 25
        extra = (chunk(b"iCCP", b"profile\x00\x00" + zlib.compress(b"x")) +
                 chunk(b"tEXt", b"parameters\x00a cat, by a secret person") +
                 chunk(b"iTXt", b"XML:com.adobe.xmp\x00\x00\x00\x00\x00<x/>") +
                 chunk(b"tIME", b"\x07\xe9\x01\x01\x00\x00\x00") + chunk(b"eXIf", exif_tiff(3)) +
                 chunk(b"prVt", b"private"))
        dirty = plain[:ihdr_end] + extra + plain[ihdr_end:]
        report = image_meta.inspect(dirty)
        for key in ("prompt", "xmp", "time", "gps", "extra"):
            self.assertIn(key, report.found)
        clean = image_meta.strip(dirty)
        after = image_meta.inspect(clean)
        self.assertEqual(after.found, {})
        self.assertEqual(after.orientation, 3)
        self.assertTrue(after.icc)
        self.assertNotIn(b"secret", clean)
        self.assertIn(plain[plain.index(b"IDAT") - 4:], clean)       # the picture data and end, unchanged
        self.assertFalse(QImage.fromData(clean).isNull())


@unittest.skipUnless(b"webp" in [bytes(f) for f in QImageWriter.supportedImageFormats()], "no WebP in this Qt")
class WebpTests(unittest.TestCase):
    def test_exif_and_xmp_go(self):
        plain = picture("WEBP")
        body = plain[12:]
        if not body.startswith(b"VP8X"):
            width, height = 40, 20
            vp8x = b"VP8X" + struct.pack("<I", 10) + bytes([0x0C, 0, 0, 0]) + \
                (width - 1).to_bytes(3, "little") + (height - 1).to_bytes(3, "little")
            body = vp8x + body
        exif = b"EXIF" + struct.pack("<I", len(exif_tiff(1))) + exif_tiff(1)
        xmp = b"XMP " + struct.pack("<I", 4) + b"<x/>"
        content = b"WEBP" + body + exif + xmp
        dirty = b"RIFF" + struct.pack("<I", len(content)) + content
        self.assertIn("gps", image_meta.inspect(dirty).found)
        clean = image_meta.strip(dirty)
        self.assertEqual(image_meta.inspect(clean).found, {})
        self.assertEqual(clean[12:12 + 4], b"VP8X")
        self.assertEqual(clean[20] & 0x0C, 0)                          # the flags no longer promise EXIF/XMP
        self.assertFalse(QImage.fromData(clean).isNull())


class OtherFormatTests(unittest.TestCase):
    def test_bmp_is_drawn_again(self):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "scan.bmp"
            source.write_bytes(picture("BMP"))
            done = image_meta.clean_file(source)
            self.assertFalse(done.lossless)
            self.assertEqual(done.target.suffix, ".png")
            self.assertEqual(image_meta.inspect(done.target).found, {})


if __name__ == "__main__":
    unittest.main()
