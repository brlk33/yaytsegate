"""The window for system-wide blocks (system_block): sites that don't open and programs that don't start, even with
Yaytsegate closed. Two lists, an "Apply" that hands them to Windows, and the limits said plainly."""
from PySide6.QtCore import Qt
from PySide6.QtWidgets import (QFileDialog, QHBoxLayout, QLineEdit, QListWidget, QListWidgetItem, QPushButton,
                               QVBoxLayout, QWidget)

from i18n import tr
from interface import Dialog, px
import system_block
from widgets import alert, label, run_task, wrapped


class Editor(QWidget):
    """One list with an entry field (or a file picker) and "Remove"."""

    def __init__(self, title, hint, placeholder, normalise, pick=None):
        super().__init__()
        self.normalise = normalise
        column = QVBoxLayout(self)
        column.setContentsMargins(0, 0, 0, 0)
        column.setSpacing(px(6))
        column.addWidget(label(title, "section"))
        column.addWidget(wrapped(hint, "desc"))
        row = QHBoxLayout()
        row.setSpacing(px(8))
        self.field = QLineEdit(placeholderText=placeholder)
        self.field.returnPressed.connect(self.add_typed)
        row.addWidget(self.field, 1)
        add = QPushButton(tr("Добавить", "Add"), objectName="quiet")
        add.clicked.connect(self.add_typed)
        row.addWidget(add)
        if pick is not None:
            choose = QPushButton(tr("Выбрать файл…", "Choose file…"), objectName="quiet")
            choose.clicked.connect(lambda: self.add(pick(self)))
            row.addWidget(choose)
        column.addLayout(row)
        self.items = QListWidget()
        self.items.setMinimumHeight(px(110))
        column.addWidget(self.items)
        remove = QPushButton(tr("Убрать выбранное", "Remove selected"), objectName="quiet")
        remove.clicked.connect(lambda: [self.items.takeItem(self.items.row(item)) for item in
                                        self.items.selectedItems()])
        column.addWidget(remove, 0, Qt.AlignmentFlag.AlignLeft)

    def values(self):
        return [self.items.item(index).text() for index in range(self.items.count())]

    def set_values(self, values):
        self.items.clear()
        for value in values:
            self.items.addItem(QListWidgetItem(value))

    def add(self, text):
        if not text:
            return
        try:
            value = self.normalise(text)
        except ValueError as error:
            alert(self.window(), tr("Запреты", "Blocks"), str(error))
            return
        if value not in self.values():
            self.items.addItem(QListWidgetItem(value))
        self.field.clear()

    def add_typed(self):
        self.add(self.field.text())


def pick_program(parent):
    path, _ = QFileDialog.getOpenFileName(parent, tr("Программа, которую запретить", "Program to block"), "",
                                          tr("Программы (*.exe)", "Programs (*.exe)"))
    return path


def open_blocks(window):
    dialog = Dialog(window)
    dialog.setWindowTitle(tr("Запреты на уровне Windows", "Windows-level blocks"))
    dialog.setMinimumWidth(px(560))
    body = dialog.content()
    body.setContentsMargins(px(28), 0, px(28), px(24))
    body.setSpacing(px(12))
    title = label(tr("Запреты на уровне Windows", "Windows-level blocks"), "sheetTitle")
    body.addWidget(title)
    body.addWidget(wrapped(tr(
        "Записываются в саму Windows и действуют, даже когда Яйцегейт закрыт, выключен или удалён. Снять запрет "
        "можно только здесь. Нужно разрешение администратора.",
        "Written into Windows itself: they hold even when Yaytsegate is closed, turned off or removed. A block is "
        "lifted only here. Administrator permission is needed."), "muted"))
    saved = system_block.load()
    sites = Editor(tr("Сайты", "Sites"), tr(
        "Не открываются ни в браузерах, ни в программах. Поддомены тоже закрываются.",
        "Don't open in browsers or apps. Subdomains are closed too."), "example.com", system_block.site)
    sites.set_values(saved["sites"])
    body.addWidget(sites)
    apps = Editor(tr("Программы", "Programs"), tr(
        "Не запускаются ни ярлыком, ни из папки, ни из другой программы. Части Windows, антивирус, VPN и Яйцегейт "
        "запретить нельзя.",
        "Won't start from a shortcut, a folder or another app. Parts of Windows, antivirus, VPN and Yaytsegate "
        "can't be blocked."), "steam.exe", system_block.app, pick_program)
    apps.set_values(saved["apps"])
    body.addWidget(apps)
    body.addWidget(wrapped(tr(
        "Ограничения: программу можно переименовать; сайт можно открыть по IP-адресу или в браузере, который не "
        "читает политики Windows. Браузер применяет запрет после перезапуска.",
        "Limits: a program can be renamed; a site can be opened by its IP address or in a browser that ignores "
        "Windows policies. A browser applies the block after a restart."), "desc"))
    row = QHBoxLayout()
    row.addStretch()
    cancel = QPushButton(tr("Отмена", "Cancel"), objectName="quiet")
    cancel.clicked.connect(dialog.reject)
    row.addWidget(cancel)
    apply = QPushButton(tr("Применить", "Apply"), objectName="primary")
    row.addWidget(apply)
    body.addLayout(row)

    def go():
        apply.setEnabled(False)
        apply.setText(tr("Применяю…", "Applying…"))
        wanted_sites, wanted_apps = sites.values(), apps.values()

        def done(result, error):
            apply.setEnabled(True)
            apply.setText(tr("Применить", "Apply"))
            if error:
                alert(dialog, tr("Запреты", "Blocks"), str(error))
                return
            dialog.accept()
            notify = getattr(window, "notify", None)
            if notify:
                notify(tr(f"Запреты в Windows: сайтов {result[0]}, программ {result[1]}",
                          f"Windows blocks: {result[0]} sites, {result[1]} programs"))
        run_task(dialog, lambda: system_block.apply(wanted_sites, wanted_apps), done)
    apply.clicked.connect(go)
    dialog.exec()
