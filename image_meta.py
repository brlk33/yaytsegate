"""Hidden data in pictures, found and removed without touching the pixels.

JPEG, PNG and WebP are rewritten block by block: the compressed picture and its colour profile (ICC) are copied
byte for byte, so nothing is recompressed and colours stay exact. Everything else goes: EXIF (GPS place, camera,
serial numbers, dates, software, the thumbnail that may still show a cropped-out part), XMP (edit history,
author), IPTC, comments, PNG text keys (some image generators put their whole prompt there), timestamps and data
hidden after the end of the picture. The orientation is kept as a tiny new EXIF with that one value, so the
picture does not turn sideways. Other formats are drawn again into PNG or JPEG.

Every cleaned file is checked again by the same reader: if anything removable is still there, the copy is
deleted and an error is raised. Nothing is ever written over the original.
"""
from dataclasses import dataclass, field
from pathlib import Path
import struct
import zlib

from i18n import tr

LOSSLESS = {".jpg", ".jpeg", ".jfif", ".png", ".webp"}
TYPES = ("*.jpg", "*.jpeg", "*.jfif", "*.png", "*.webp", "*.bmp", "*.tif", "*.tiff", "*.heic", "*.heif", "*.avif")

LABELS = {
    "gps": ("Место съёмки (GPS)", "Location (GPS)"),
    "camera": ("Модель камеры или телефона", "Camera or phone model"),
    "serial": ("Серийный номер устройства", "Device serial number"),
    "owner": ("Имя владельца или автора", "Owner or author name"),
    "date": ("Дата и время съёмки", "Date and time taken"),
    "software": ("Программа обработки", "Editing software"),
    "unique": ("Уникальный номер снимка", "Unique image id"),
    "thumbnail": ("Миниатюра (может показать обрезанное)", "Thumbnail (may show what was cropped)"),
    "exif": ("Другие данные EXIF", "Other EXIF data"),
    "xmp": ("XMP: история правок, автор", "XMP: edit history, author"),
    "iptc": ("IPTC: подписи, автор, место", "IPTC: captions, author, place"),
    "comment": ("Комментарий в файле", "Comment in the file"),
    "text": ("Текстовые поля", "Text fields"),
    "prompt": ("Запрос генерации изображения", "Image generation prompt"),
    "time": ("Время изменения внутри файла", "Modification time inside the file"),
    "trailing": ("Данные после конца картинки", "Data after the end of the picture"),
    "extra": ("Прочие служебные блоки", "Other service blocks"),
}


class Unsupported(ValueError):
    pass


@dataclass
class Report:
    kind: str
    found: dict = field(default_factory=dict)   # key -> short detail (never coordinates or serials themselves)
    orientation: int = 1
    icc: bool = False

    def titles(self):
        return [tr(*LABELS[key]) for key in LABELS if key in self.found]


# ------------------------------------------------------------------ EXIF (TIFF structure)

IFD0_TAGS = {0x010F: "camera", 0x0110: "camera", 0x0131: "software", 0x0132: "date", 0x013B: "owner",
             0x8298: "owner", 0x9C9D: "owner", 0x9C9C: "comment", 0x9C9B: "comment", 0x9C9F: "comment",
             0x010E: "comment"}
EXIF_TAGS = {0x9003: "date", 0x9004: "date", 0xA431: "serial", 0xA435: "serial", 0xA430: "owner",
             0xA420: "unique", 0xA434: "camera", 0xA433: "camera", 0x927C: "exif", 0x9286: "comment"}


def read_exif(tiff, report):
    """Note what a TIFF/EXIF block holds; returns its orientation."""
    if len(tiff) < 8 or tiff[:2] not in (b"II", b"MM"):
        report.found.setdefault("exif", "")
        return 1
    order = "<" if tiff[:2] == b"II" else ">"

    def entries(offset):
        if offset <= 0 or offset + 2 > len(tiff):
            return [], 0
        count = struct.unpack_from(order + "H", tiff, offset)[0]
        items = []
        for index in range(min(count, 512)):
            at = offset + 2 + index * 12
            if at + 12 > len(tiff):
                break
            tag, kind, number = struct.unpack_from(order + "HHI", tiff, at)
            items.append((tag, kind, number, at + 8))
        end = offset + 2 + count * 12
        following = struct.unpack_from(order + "I", tiff, end)[0] if end + 4 <= len(tiff) else 0
        return items, following

    orientation = 1
    first, next_ifd = entries(struct.unpack_from(order + "I", tiff, 4)[0])
    other = False
    for tag, kind, number, value_at in first:
        if tag == 0x0112 and kind == 3:
            orientation = struct.unpack_from(order + "H", tiff, value_at)[0]
        elif tag in IFD0_TAGS:
            report.found[IFD0_TAGS[tag]] = ""
        elif tag == 0x8825:
            gps, _next = entries(struct.unpack_from(order + "I", tiff, value_at)[0])
            if any(item[0] in (0x0002, 0x0004, 0x0006) for item in gps):
                report.found["gps"] = ""
            elif gps:
                other = True
        elif tag == 0x8769:
            exif, _next = entries(struct.unpack_from(order + "I", tiff, value_at)[0])
            for inner, _kind, _number, _at in exif:
                if inner in EXIF_TAGS:
                    report.found[EXIF_TAGS[inner]] = ""
                else:
                    other = True
        elif tag not in (0x011A, 0x011B, 0x0128, 0x0213):   # resolution and positioning say nothing about you
            other = True
    if next_ifd:
        report.found["thumbnail"] = ""
    if other:
        report.found.setdefault("exif", "")
    return orientation if 1 <= orientation <= 8 else 1


def orientation_tiff(orientation):
    """A TIFF block with the orientation and nothing else."""
    return b"II*\x00" + struct.pack("<IH", 8, 1) + struct.pack("<HHIHH", 0x0112, 3, 1, orientation, 0) + b"\x00" * 4


# ------------------------------------------------------------------ JPEG

def _jpeg(data, clean):
    if data[:2] != b"\xff\xd8":
        raise Unsupported("not a JPEG")
    report = Report("jpeg")
    out = bytearray(b"\xff\xd8")
    exif_at = None
    position = 2
    size = len(data)
    while position < size:
        if data[position] != 0xFF:
            raise Unsupported("broken JPEG")
        while position < size and data[position] == 0xFF:
            position += 1
        if position >= size:
            break
        marker = data[position]
        position += 1
        if marker == 0xD9:
            out += b"\xff\xd9"
            if data[position:].strip(b"\x00"):
                report.found["trailing"] = f"{size - position} B"
            break
        if 0xD0 <= marker <= 0xD7 or marker == 0x01:
            out += bytes((0xFF, marker))
            continue
        if position + 2 > size:
            raise Unsupported("broken JPEG")
        length = struct.unpack_from(">H", data, position)[0]
        body = data[position + 2: position + length]
        segment = data[position - 2: position + length]
        position += length
        keep = True
        if marker == 0xE1 and body.startswith(b"Exif\x00\x00"):
            report.orientation = read_exif(body[6:], report)
            keep = False
            if exif_at is None:
                exif_at = len(out)
        elif marker == 0xE1:
            report.found["xmp" if b"adobe" in body[:64].lower() or b"xmp" in body[:64].lower() else "extra"] = ""
            keep = False
        elif marker == 0xE2 and body.startswith(b"ICC_PROFILE\x00"):
            report.icc = True
        elif marker == 0xED:
            report.found["iptc"] = ""
            keep = False
        elif marker == 0xFE:
            report.found["comment"] = ""
            keep = False
        elif marker == 0xE0:
            keep = body.startswith(b"JFIF\x00")
            if not keep:
                report.found["extra"] = ""
        elif marker == 0xEE:
            keep = body.startswith(b"Adobe")        # colour transform: needed to show CMYK pictures right
            if not keep:
                report.found["extra"] = ""
        elif 0xE2 <= marker <= 0xEF:
            report.found["extra"] = ""             # MPF previews, FlashPix, maker blocks
            keep = False
        if keep:
            out += segment
        if marker == 0xDA:
            # Entropy-coded data up to the next marker that is not a stuffed byte or a restart.
            start = position
            while position < size - 1:
                if data[position] == 0xFF and data[position + 1] not in (0x00, *range(0xD0, 0xD8)) \
                        and data[position + 1] != 0xFF:
                    break
                position += 1
            out += data[start:position]
    else:
        raise Unsupported("JPEG without an end")
    if clean and report.orientation != 1:
        block = b"Exif\x00\x00" + orientation_tiff(report.orientation)
        at = exif_at if exif_at is not None else 2
        out[at:at] = b"\xff\xe1" + struct.pack(">H", len(block) + 2) + block
    return report, bytes(out)


# ------------------------------------------------------------------ PNG

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
PNG_KEEP = {b"IHDR", b"PLTE", b"IDAT", b"IEND", b"tRNS", b"iCCP", b"sRGB", b"gAMA", b"cHRM", b"sBIT", b"pHYs",
            b"bKGD", b"acTL", b"fcTL", b"fdAT", b"cICP", b"mDCv", b"cLLi", b"hIST", b"sPLT"}
PROMPT_KEYS = (b"parameters", b"prompt", b"workflow", b"dream", b"sd-metadata", b"invokeai", b"comfy", b"negative")


def _chunk(kind, body):
    return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body) & 0xFFFFFFFF)


def _png(data, clean):
    if not data.startswith(PNG_SIGNATURE):
        raise Unsupported("not a PNG")
    report = Report("png")
    out = bytearray(PNG_SIGNATURE)
    position = 8
    exif_written = False
    while position + 8 <= len(data):
        length, kind = struct.unpack_from(">I4s", data, position)
        body = data[position + 8: position + 8 + length]
        whole = data[position: position + 12 + length]
        position += 12 + length
        if kind in PNG_KEEP:
            if kind == b"iCCP":
                report.icc = True
            if kind == b"IDAT" and clean and report.orientation != 1 and not exif_written:
                out += _chunk(b"eXIf", orientation_tiff(report.orientation))
                exif_written = True
            out += whole
            if kind == b"IEND":
                if data[position:].strip(b"\x00"):
                    report.found["trailing"] = f"{len(data) - position} B"
                break
            continue
        if kind in (b"tEXt", b"zTXt", b"iTXt"):
            keyword = body.split(b"\x00", 1)[0].lower()
            if keyword.startswith(b"xml:com.adobe.xmp"):
                report.found["xmp"] = ""
            elif any(word in keyword for word in PROMPT_KEYS):
                report.found["prompt"] = ""
            elif keyword in (b"author", b"copyright"):
                report.found["owner"] = ""
            elif keyword == b"software":
                report.found["software"] = ""
            elif keyword in (b"creation time", b"date:create", b"date:modify"):
                report.found["date"] = ""
            else:
                report.found["text"] = ""
        elif kind == b"eXIf":
            report.orientation = read_exif(body, report)
        elif kind == b"tIME":
            report.found["time"] = ""
        elif kind[0:1].isupper():
            out += whole              # an unknown critical chunk: the picture may need it
            continue
        else:
            report.found["extra"] = ""
    else:
        raise Unsupported("PNG without an end")
    return report, bytes(out)


# ------------------------------------------------------------------ WebP

WEBP_KEEP = {b"VP8 ", b"VP8L", b"VP8X", b"ALPH", b"ANIM", b"ANMF", b"ICCP"}


def _webp(data, clean):
    if data[:4] != b"RIFF" or data[8:12] != b"WEBP":
        raise Unsupported("not a WebP")
    report = Report("webp")
    chunks = []
    position = 12
    end = min(len(data), 8 + struct.unpack_from("<I", data, 4)[0])
    while position + 8 <= end:
        kind, length = struct.unpack_from("<4sI", data, position)
        body = data[position + 8: position + 8 + length]
        position += 8 + length + (length & 1)
        if kind == b"EXIF":
            report.orientation = read_exif(body[6:] if body.startswith(b"Exif\x00\x00") else body, report)
        elif kind == b"XMP ":
            report.found["xmp"] = ""
        elif kind in WEBP_KEEP:
            if kind == b"ICCP":
                report.icc = True
            chunks.append([kind, bytearray(body)])
        else:
            report.found["extra"] = ""
    if data[end:].strip(b"\x00"):
        report.found["trailing"] = f"{len(data) - end} B"
    orientation = clean and report.orientation != 1
    for chunk in chunks:
        if chunk[0] == b"VP8X" and len(chunk[1]) >= 1:
            chunk[1][0] &= ~(0x08 | 0x04) & 0xFF        # no EXIF, no XMP
            if orientation:
                chunk[1][0] |= 0x08
    if orientation and any(chunk[0] == b"VP8X" for chunk in chunks):
        chunks.append([b"EXIF", bytearray(orientation_tiff(report.orientation))])
    body = b"WEBP"
    for kind, content in chunks:
        body += kind + struct.pack("<I", len(content)) + bytes(content) + (b"\x00" if len(content) & 1 else b"")
    return report, b"RIFF" + struct.pack("<I", len(body)) + body


# ------------------------------------------------------------------ public

def _reader(data):
    if data[:2] == b"\xff\xd8":
        return _jpeg
    if data.startswith(PNG_SIGNATURE):
        return _png
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return _webp
    raise Unsupported("format")


def inspect(data):
    """What hidden data a picture holds (bytes or a path)."""
    if not isinstance(data, (bytes, bytearray)):
        data = Path(data).read_bytes()
    try:
        return _reader(data)(bytes(data), False)[0]
    except Unsupported:
        return Report("other")
    except (struct.error, IndexError) as error:
        raise Unsupported(f"broken file: {error}") from error


def strip(data):
    """The picture without hidden data (bytes). Raises Unsupported for other formats or broken files."""
    try:
        return _reader(data)(bytes(data), True)[1]
    except (struct.error, IndexError) as error:
        raise Unsupported(f"broken file: {error}") from error


def leftovers(report):
    """What would still have to go: everything found. (Orientation and ICC are kept on purpose.)"""
    return sorted(report.found)


def same_picture(before, after):
    """The decoded pictures match in size (and decode at all). Qt is used when available."""
    try:
        from PySide6.QtGui import QImage
    except ImportError:
        return True
    one, two = QImage.fromData(before), QImage.fromData(after)
    return not two.isNull() and one.size() == two.size()


def free_name(path):
    number = 1
    candidate = path
    while candidate.exists():
        number += 1
        candidate = path.with_name(f"{path.stem} {number}{path.suffix}")
    return candidate


def bare(image):
    """The same pixels and colour space without the text keys Qt read from the file (it would write them back)."""
    from PySide6.QtGui import QImage, QPainter
    fresh = QImage(image.size(), QImage.Format.Format_ARGB32 if image.hasAlphaChannel() else QImage.Format.Format_RGB32)
    if image.colorSpace().isValid():
        fresh.setColorSpace(image.colorSpace())
    fresh.fill(0)
    painter = QPainter(fresh)
    painter.drawImage(0, 0, image)
    painter.end()
    return fresh


def write_clean(image, target, quality=95):
    """Write with Qt, then strip whatever Qt added; the file is closed before anything reads it."""
    from PySide6.QtGui import QImageWriter
    writer = QImageWriter(str(target))
    if target.suffix.lower() in (".jpg", ".jpeg", ".webp"):
        writer.setQuality(quality)
    ok = writer.write(bare(image))
    error = writer.errorString()
    del writer
    if not ok:
        Path(target).unlink(missing_ok=True)
        raise OSError(error)
    data = Path(target).read_bytes()
    try:
        Path(target).write_bytes(strip(data))
    except Unsupported:
        pass
    return Path(target)


def reencode(source, target_dir=None, stem=None):
    """Formats without a lossless way (TIFF, HEIC, BMP…): drawn again into PNG or JPEG, orientation applied."""
    from PySide6.QtGui import QImageReader
    reader = QImageReader(str(source))
    reader.setAutoTransform(True)
    image = reader.read()
    if image.isNull():
        raise OSError(reader.errorString() or str(source))
    suffix = ".png" if image.hasAlphaChannel() or Path(source).suffix.lower() in (".png", ".bmp") else ".jpg"
    folder = Path(target_dir) if target_dir else Path(source).parent
    target = free_name(folder / f"{stem or Path(source).stem + ' (clean)'}{suffix}")
    return write_clean(image, target)


@dataclass
class Cleaned:
    source: Path
    target: Path
    removed: list            # keys of LABELS
    lossless: bool


def clean_file(source, target_dir=None, stem=None):
    """A clean copy (never over the original), checked again after writing."""
    source = Path(source)
    data = source.read_bytes()
    folder = Path(target_dir) if target_dir else source.parent
    name = stem or f"{source.stem} (clean)"
    try:
        before = inspect(data)
    except Unsupported:
        before = Report("other")
    if before.kind == "other":
        target = reencode(source, folder, name)
        lossless = False
        removed = [tr("всё, кроме самой картинки", "everything but the picture itself")]
    else:
        cleaned = strip(data)
        suffix = {"jpeg": ".jpg", "png": ".png", "webp": ".webp"}[before.kind]
        target = free_name(folder / f"{name}{suffix}")
        target.write_bytes(cleaned)
        lossless = True
        removed = leftovers(before)
        if not same_picture(data, cleaned):
            target.unlink(missing_ok=True)
            raise OSError(tr("Картинка не сохранилась, поэтому Яйцегейт удалил копию. Оригинал на месте.",
                             "The picture wasn't saved properly, so Yaytsegate deleted the copy. The original is in "
                             "place."))
    after = inspect(target)
    if leftovers(after):
        target.unlink(missing_ok=True)
        raise OSError(tr("Убрать получилось не всё, поэтому Яйцегейт удалил копию. Не отправляйте этот файл.",
                         "Not everything was removed, so Yaytsegate deleted the copy. Don't send this file."))
    return Cleaned(source, target, removed, lossless)
