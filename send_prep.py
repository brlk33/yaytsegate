"""Prepare pictures for sending: hidden data removed (image_meta), optional areas painted over, neutral names,
the clean copies put on the clipboard as files, ready for Ctrl+V in a messenger.

The originals are never changed. Copies for the clipboard live in a temp folder of Yaytsegate's own and are
deleted after a day.
"""
from pathlib import Path
import shutil
import tempfile
import time

from PySide6.QtCore import QMimeData, QRect, QRectF, Qt, QUrl
from PySide6.QtGui import QColor, QImage, QImageReader, QPainter, QPen
from PySide6.QtWidgets import (QApplication, QCheckBox, QFileDialog, QHBoxLayout, QLabel, QPushButton, QSizePolicy,
                               QWidget)

import image_meta
from i18n import tr
from interface import C, px
from widgets import Dialog, alert, label, run_task, wrapped

OUTBOX = Path(tempfile.gettempdir()) / "Yaytsegate send"
KEEP = 86400


def tidy_outbox(now=None):
    """Copies made for sending are not kept: folders older than a day go (only inside our own temp folder)."""
    now = time.time() if now is None else now
    if not OUTBOX.is_dir():
        return
    for folder in OUTBOX.iterdir():
        try:
            if folder.is_dir() and now - folder.stat().st_mtime > KEEP:
                shutil.rmtree(folder, ignore_errors=True)
        except OSError:
            continue


def fresh_folder():
    folder = OUTBOX / time.strftime("%Y%m%d-%H%M%S")
    number = 1
    while folder.exists():
        number += 1
        folder = OUTBOX / f"{time.strftime('%Y%m%d-%H%M%S')}-{number}"
    folder.mkdir(parents=True)
    return folder


def painted(source, rects, folder, stem):
    """The picture with the chosen areas painted solid, written fresh (no metadata), orientation applied."""
    if isinstance(source, QImage):
        image = QImage(source)
        suffix = ".png"
    else:
        reader = QImageReader(str(source))
        reader.setAutoTransform(True)
        image = reader.read()
        if image.isNull():
            raise OSError(reader.errorString() or str(source))
        suffix = ".jpg" if Path(source).suffix.lower() in (".jpg", ".jpeg", ".jfif") and not image.hasAlphaChannel() \
            else ".png"
    if rects:
        painter = QPainter(image)
        for rect in rects:
            painter.fillRect(rect, QColor(0, 0, 0))
        painter.end()
    target = image_meta.write_clean(image, image_meta.free_name(Path(folder) / f"{stem}{suffix}"))
    if image_meta.leftovers(image_meta.inspect(target)):
        target.unlink(missing_ok=True)
        raise OSError(tr("Проверка после очистки нашла скрытые данные — копия удалена.",
                         "The check after cleaning still found hidden data — the copy was deleted."))
    return target


def prepare(sources, folder, *, neutral=True, rects=None):
    """Clean copies of every source into `folder`. Returns (paths, removed keys, failures)."""
    rects = rects or {}
    done, removed, failed = [], set(), []
    for index, source in enumerate(sources, 1):
        stem = f"image-{index}" if neutral or isinstance(source, QImage) else Path(source).stem
        try:
            if isinstance(source, QImage) or rects.get(index - 1):
                if not isinstance(source, QImage):
                    removed.update(image_meta.inspect(source).found)
                done.append(painted(source, rects.get(index - 1, []), folder, stem))
            else:
                result = image_meta.clean_file(source, folder, stem)
                removed.update(key for key in result.removed if key in image_meta.LABELS)
                done.append(result.target)
        except (OSError, image_meta.Unsupported) as error:
            failed.append(f"{getattr(source, 'name', tr('картинка', 'picture'))}: {error}")
    return done, removed, failed


class Canvas(QWidget):
    """The picture, scaled to fit; dragging marks areas to paint over (kept in the picture's own pixels)."""

    def __init__(self):
        super().__init__()
        self.image = QImage()
        self.rects = []
        self.start = None
        self.current = QRect()
        self.setMinimumHeight(px(220))
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        self.setCursor(Qt.CursorShape.CrossCursor)

    def show_image(self, image):
        self.image = image
        self.rects = []
        self.update()

    def frame(self):
        if self.image.isNull():
            return QRectF()
        scale = min(self.width() / self.image.width(), self.height() / self.image.height(), 1.0)
        width, height = self.image.width() * scale, self.image.height() * scale
        return QRectF((self.width() - width) / 2, (self.height() - height) / 2, width, height)

    def to_image(self, rect):
        frame = self.frame()
        scale = self.image.width() / frame.width() if frame.width() else 1
        moved = QRectF(rect).translated(-frame.topLeft()).normalized()
        exact = QRectF(moved.x() * scale, moved.y() * scale, moved.width() * scale, moved.height() * scale)
        return exact.toAlignedRect().intersected(self.image.rect())

    def to_screen(self, rect):
        frame = self.frame()
        scale = frame.width() / self.image.width() if self.image.width() else 1
        return QRectF(frame.x() + rect.x() * scale, frame.y() + rect.y() * scale,
                      rect.width() * scale, rect.height() * scale)

    def mousePressEvent(self, event):
        if not self.image.isNull() and event.button() == Qt.MouseButton.LeftButton:
            self.start = event.position().toPoint()

    def mouseMoveEvent(self, event):
        if self.start is not None:
            self.current = QRect(self.start, event.position().toPoint()).normalized()
            self.update()

    def mouseReleaseEvent(self, event):
        if self.start is not None:
            rect = self.to_image(QRect(self.start, event.position().toPoint()).normalized())
            if rect.width() > 2 and rect.height() > 2:
                self.rects.append(rect)
            self.start, self.current = None, QRect()
            self.update()

    def undo(self):
        if self.rects:
            self.rects.pop()
            self.update()

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform)
        if self.image.isNull():
            painter.setPen(QColor(C["text3"]))
            painter.drawText(self.rect(), Qt.AlignmentFlag.AlignCenter,
                             tr("Здесь появится картинка", "The picture shows here"))
            return
        painter.drawImage(self.frame(), self.image)
        for rect in self.rects:
            painter.fillRect(self.to_screen(rect), QColor(0, 0, 0))
        if not self.current.isNull():
            painter.setPen(QPen(QColor(C["blue"]), 2))
            painter.drawRect(self.current)
        painter.end()


def preview(source):
    if isinstance(source, QImage):
        return source
    reader = QImageReader(str(source))
    reader.setAutoTransform(True)
    return reader.read()


class SendPrep(Dialog):
    def __init__(self, window):
        super().__init__(window)
        self.setWindowTitle(tr("Подготовить к отправке", "Prepare for sending"))
        self.setMinimumWidth(px(620))
        self.resize(px(700), px(680))
        self.sources = []
        body = self.content()
        body.setContentsMargins(px(26), 0, px(26), px(22))
        body.setSpacing(px(10))
        body.addWidget(label(tr("Подготовить к отправке", "Prepare for sending"), "big"))
        body.addWidget(wrapped(tr(
            "Скриншоты и фото без скрытых данных: места съёмки, модели и серийного номера камеры, даты, программы, "
            "истории правок. Сама картинка не пережимается. Можно закрасить лишнее — номер, адрес, лицо. "
            "Оригиналы не меняются.",
            "Screenshots and photos without hidden data: place, camera model and serial, date, software, edit "
            "history. The picture itself is not recompressed. You can paint over what should not be seen — a "
            "number, an address, a face. Originals stay as they are."), "muted"))
        pick = QHBoxLayout()
        pick.setSpacing(px(8))
        paste = QPushButton(tr("Из буфера обмена", "From the clipboard"), objectName="quiet")
        paste.clicked.connect(self.from_clipboard)
        files = QPushButton(tr("Выбрать файлы…", "Pick files…"), objectName="quiet")
        files.clicked.connect(self.from_files)
        for button in (paste, files):
            button.setCursor(Qt.CursorShape.PointingHandCursor)
            pick.addWidget(button)
        pick.addStretch()
        body.addLayout(pick)
        self.found = wrapped("", "desc")
        body.addWidget(self.found)
        self.canvas = Canvas()
        body.addWidget(self.canvas, 1)
        tools = QHBoxLayout()
        self.hint = QLabel(tr("Выдели мышью, что закрасить", "Drag over what to paint over"), objectName="desc")
        tools.addWidget(self.hint)
        tools.addStretch()
        self.undo_button = QPushButton(tr("Отменить закраску", "Undo painting"), objectName="link")
        self.undo_button.clicked.connect(self.canvas.undo)
        tools.addWidget(self.undo_button)
        body.addLayout(tools)
        self.neutral = QCheckBox(tr("Нейтральные имена файлов (image-1, image-2…)", "Neutral file names (image-1, image-2…)"))
        self.neutral.setChecked(True)
        self.neutral.setToolTip(tr("Имя вроде IMG_20260101_120000 выдаёт дату и устройство.",
                                   "A name like IMG_20260101_120000 gives away the date and device."))
        body.addWidget(self.neutral)
        self.status = wrapped("", "desc")
        body.addWidget(self.status)
        bottom = QHBoxLayout()
        bottom.addStretch()
        self.save_button = QPushButton(tr("Сохранить копии…", "Save copies…"), objectName="quiet")
        self.save_button.clicked.connect(self.save_copies)
        self.copy_button = QPushButton(tr("Скопировать для отправки", "Copy for sending"), objectName="primary")
        self.copy_button.clicked.connect(self.copy_for_sending)
        for button in (self.save_button, self.copy_button):
            button.setCursor(Qt.CursorShape.PointingHandCursor)
            bottom.addWidget(button)
        body.addLayout(bottom)
        tidy_outbox()
        self.use([])

    # ---------------------------------------------------------------- sources

    def use(self, sources):
        self.sources = sources
        single = len(sources) == 1
        self.canvas.setVisible(single or not sources)
        self.hint.setVisible(single)
        self.undo_button.setVisible(single)
        self.canvas.show_image(preview(sources[0]) if single else QImage())
        for button in (self.save_button, self.copy_button):
            button.setEnabled(bool(sources))
        self.status.setText("")
        if not sources:
            self.found.setText(tr("Возьми картинку из буфера обмена (например, после Win+Shift+S) или выбери файлы.",
                                  "Take a picture from the clipboard (e.g. after Win+Shift+S) or pick files."))
            return
        found = set()
        clipboard_only = True
        for source in sources:
            if isinstance(source, QImage):
                continue
            clipboard_only = False
            try:
                found.update(image_meta.inspect(source).found)
            except (OSError, image_meta.Unsupported):
                pass
        names = [tr(*image_meta.LABELS[key]) for key in image_meta.LABELS if key in found]
        if names:
            self.found.setStyleSheet(f"color: {C['orange']};")
            self.found.setText(tr("Найдено скрытого: ", "Hidden data found: ") + "; ".join(names) + ".")
        else:
            self.found.setStyleSheet("")
            self.found.setText(tr("Картинка из буфера обмена: скрытых данных в ней нет, можно закрасить лишнее.",
                                  "A clipboard picture has no hidden data; you can paint over what is not needed.")
                               if clipboard_only else
                               tr("Скрытых данных не найдено. Копия всё равно будет проверена.",
                                  "No hidden data found. The copy is checked anyway."))

    def from_clipboard(self):
        data = QApplication.clipboard().mimeData()
        files = []
        if data is not None and data.hasUrls():
            files = [Path(url.toLocalFile()) for url in data.urls() if url.isLocalFile()]
            files = [path for path in files if path.is_file() and f"*{path.suffix.lower()}" in image_meta.TYPES]
        if files:
            self.use(files)
        elif data is not None and data.hasImage():
            image = QImage(QApplication.clipboard().image())
            self.use([image] if not image.isNull() else [])
        else:
            alert(self, tr("Буфер обмена", "Clipboard"), tr("В буфере обмена нет картинки.", "No picture on the clipboard."))

    def from_files(self):
        files, _filter = QFileDialog.getOpenFileNames(self, tr("Картинки", "Pictures"), str(Path.home() / "Pictures"),
                                                      tr("Изображения", "Images") + f" ({' '.join(image_meta.TYPES)})")
        if files:
            self.use([Path(item) for item in files])

    # ---------------------------------------------------------------- results

    def run(self, folder, finished):
        rects = {0: list(self.canvas.rects)} if len(self.sources) == 1 and self.canvas.rects else {}
        sources, neutral = list(self.sources), self.neutral.isChecked()
        for button in (self.save_button, self.copy_button):
            button.setEnabled(False)
        self.status.setText(tr("Очищаю…", "Cleaning…"))

        def done(result, error):
            for button in (self.save_button, self.copy_button):
                button.setEnabled(True)
            if error:
                self.status.setText(str(error))
                return
            finished(*result)
        run_task(self, lambda: prepare(sources, folder, neutral=neutral, rects=rects), done)

    def report(self, paths, removed, failed, where):
        parts = []
        if paths:
            parts.append(where)
            names = [tr(*image_meta.LABELS[key]) for key in image_meta.LABELS if key in removed]
            if names:
                parts.append(tr("Убрано: ", "Removed: ") + "; ".join(names) + ".")
            parts.append(tr("Проверено после очистки: скрытых данных нет.", "Checked after cleaning: no hidden data."))
        if failed:
            parts.append(tr("Не получилось: ", "Failed: ") + "; ".join(failed))
        self.status.setStyleSheet("" if paths and not failed else f"color: {C['orange']};")
        self.status.setText(" ".join(parts))

    def copy_for_sending(self):
        folder = fresh_folder()

        def finished(paths, removed, failed):
            if paths:
                data = QMimeData()
                data.setUrls([QUrl.fromLocalFile(str(path)) for path in paths])
                if len(paths) == 1:
                    data.setImageData(QImage(str(paths[0])))
                QApplication.clipboard().setMimeData(data)
            self.report(paths, removed, failed, tr(
                f"Скопировано: {len(paths)}. Вставь в мессенджер или письмо (Ctrl+V).",
                f"Copied: {len(paths)}. Paste into a messenger or e-mail (Ctrl+V)."))
        self.run(folder, finished)

    def save_copies(self):
        start = next((str(source.parent) for source in self.sources if isinstance(source, Path)), str(Path.home()))
        folder = QFileDialog.getExistingDirectory(self, tr("Куда сохранить копии", "Where to save the copies"), start)
        if not folder:
            return

        def finished(paths, removed, failed):
            self.report(paths, removed, failed, tr(f"Сохранено копий: {len(paths)} в {folder}.",
                                                   f"Copies saved: {len(paths)} in {folder}."))
        self.run(Path(folder), finished)


def open_tool(window, files=None):
    dialog = SendPrep(window)
    if files:
        dialog.use([Path(item) for item in files])
    dialog.exec()

