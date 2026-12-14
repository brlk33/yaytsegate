"""Linked accounts: which program is tied to which site on this computer, and erasing that (linked_accounts).

Each row says: the site, what is kept (sign-in, token, connector), the account name when known and where it is kept.
"Стереть" removes exactly that entry after a confirmation that says it can't be undone and that the site itself
keeps its side of the link; "Отозвать на сайте" opens the site's own page for that.
"""
from PySide6.QtCore import QUrl, Qt, Signal
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import QFrame, QHBoxLayout, QLabel, QPushButton, QScrollArea, QSizePolicy, QVBoxLayout, QWidget

from i18n import tr
import linked_accounts as la
from ui import icons, motion, tokens
from widgets import Grouped, alert, confirm, label, run_task, wrapped

CACHE = {"links": None}


def scaled(value):
    from interface import px
    return px(value)


def site_line(link):
    parts = [link.kind_title]
    if link.account:
        parts.append(link.account)
    parts.append(link.source)
    return " · ".join(parts)


def ask_and_erase(parent, link, done):
    server = tr(f"\n\nПривязка на стороне сайта ({link.site}) останется: её отзывают на самом сайте"
                + (f" — {link.revoke_url}" if link.revoke_url else "") + ".",
                f"\n\nThe link on the site's side ({link.site}) stays: revoke it on the site itself"
                + (f" — {link.revoke_url}" if link.revoke_url else "") + ".")
    if not confirm(parent, tr("Стереть привязку", "Erase the link"),
                   tr(f"Стереть «{link.site}» из {link.program}?", f"Erase “{link.site}” from {link.program}?"),
                   tr("Удаляется только эта запись: ", "Only this entry is removed: ") + link.source + ". " +
                   tr("Резервная копия не делается — иначе ключ остался бы на диске. Вернуть нельзя: программе "
                      "понадобится войти заново.",
                      "No backup is kept, or the key would stay on the disk. It can't be undone: the app will need "
                      "to sign in again.") + server,
                   action=tr("Стереть", "Erase"), danger=True, hold=2):
        return

    def finished(result, error):
        if error:
            alert(parent, tr("Стереть привязку", "Erase the link"), str(error))
        done(link, bool(result) and not error)
    run_task(parent, lambda: la.erase(link), finished)


class Elided(QLabel):
    """One line that shortens with "…" instead of pushing the buttons out of a narrow window."""

    def __init__(self, text, name="setLabel"):
        super().__init__(objectName=name)
        self.full = text
        self.setToolTip(text)
        self.setMinimumWidth(scaled(60))
        self.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.setText(text)

    def resizeEvent(self, event):
        super().resizeEvent(event)
        self.setText(self.fontMetrics().elidedText(self.full, Qt.TextElideMode.ElideRight, self.width()))


class LinkRow(QFrame):
    def __init__(self, link, erased):
        super().__init__(objectName="setRow")
        self.link = link
        line = QHBoxLayout(self)
        line.setContentsMargins(0, scaled(9), 0, scaled(9))
        line.setSpacing(scaled(12))
        words = QVBoxLayout()
        words.setSpacing(scaled(1))
        title = Elided(link.site)
        words.addWidget(title)
        words.addWidget(Elided(site_line(link), "desc"))
        if link.plain:
            warn = wrapped(tr("Ключ лежит открытым текстом: любая программа может его прочитать.",
                              "The key is in plain text: any app can read it."), "desc")
            warn.setStyleSheet(f"color: {tokens.color('attention')};")
            words.addWidget(warn)
        if link.details:
            title.setToolTip(link.site + chr(10) + ", ".join(link.details))
        line.addLayout(words, 1)
        if link.revoke_url:
            revoke = QPushButton(tr("Отозвать на сайте", "Revoke on the site"), objectName="quiet")
            revoke.setCursor(Qt.CursorShape.PointingHandCursor)
            revoke.setToolTip(link.revoke_url)
            revoke.clicked.connect(lambda: QDesktopServices.openUrl(QUrl(link.revoke_url)))
            line.addWidget(revoke, 0, Qt.AlignmentFlag.AlignVCenter)
        erase = QPushButton(tr("Стереть", "Erase"), objectName="danger")
        erase.setCursor(Qt.CursorShape.PointingHandCursor)
        erase.clicked.connect(lambda: ask_and_erase(self.window(), link, erased))
        line.addWidget(erase, 0, Qt.AlignmentFlag.AlignVCenter)


def link_block(links, erased):
    block = Grouped()
    for link in links:
        block.add(LinkRow(link, erased))
    return block


class AccountsView(QWidget):
    """Every program with what it keeps about sites and accounts."""
    back = Signal()

    def __init__(self):
        super().__init__(objectName="list")
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(scaled(8))
        head = QHBoxLayout()
        back = QPushButton(icons.qicon("back", tokens.color("accent"), 16), tr("Все программы", "All apps"),
                           objectName="quiet")
        back.setCursor(Qt.CursorShape.PointingHandCursor)
        back.clicked.connect(self.back.emit)
        head.addWidget(back)
        head.addStretch()
        self.again = QPushButton(tr("Найти заново", "Search again"), objectName="quiet")
        self.again.setCursor(Qt.CursorShape.PointingHandCursor)
        self.again.clicked.connect(self.refresh)
        head.addWidget(self.again)
        outer.addLayout(head)
        outer.addWidget(label(tr("Привязанные аккаунты", "Linked accounts"), "section"))
        outer.addWidget(wrapped(tr(
            "Какие программы на этом компьютере связаны с сайтами и аккаунтами: входы, токены, подключённые сервисы. "
            "Сами ключи не читаются и не показываются. «Стереть» убирает запись с компьютера; связь на стороне сайта "
            "отзывается на самом сайте.",
            "Which apps on this computer are tied to sites and accounts: sign-ins, tokens, connected services. The "
            "keys themselves are never read or shown. “Erase” removes the entry from the computer; the site's side of "
            "the link is revoked on the site."), "desc"))
        self.status = wrapped("", "desc")
        outer.addWidget(self.status)
        scroll = QScrollArea(widgetResizable=True)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        holder = QWidget(objectName="list")
        self.column = QVBoxLayout(holder)
        self.column.setContentsMargins(0, 0, scaled(6), scaled(16))
        self.column.setSpacing(scaled(8))
        self.column.addStretch()
        scroll.setWidget(holder)
        outer.addWidget(scroll, 1)
        self.scroll = scroll
        self.searching = False

    def showEvent(self, event):
        super().showEvent(event)
        if CACHE["links"] is None and not self.searching:
            self.refresh()
        elif CACHE["links"] is not None:
            self.show_links(CACHE["links"])

    def refresh(self):
        if self.searching:
            return
        self.searching = True
        self.again.setEnabled(False)
        self.status.setText(tr("Ищу привязки…", "Looking for links…"))

        def finished(links, error):
            self.searching = False
            self.again.setEnabled(True)
            if error:
                self.status.setText(tr("Не удалось проверить: ", "Could not check: ") + str(error))
                return
            CACHE["links"] = links
            self.show_links(links)
        run_task(self, la.scan, finished)

    def erased(self, link, ok):
        if ok and CACHE["links"] is not None:
            CACHE["links"] = [item for item in CACHE["links"] if item.id != link.id]
            place = self.scroll.verticalScrollBar().value()       # stay where the person was
            self.show_links(CACHE["links"], animate=False)
            from PySide6.QtCore import QTimer
            QTimer.singleShot(0, lambda: self.scroll.verticalScrollBar().setValue(place))
            notify = getattr(self.window(), "notify", None)
            if notify:
                notify(tr(f"Стёрто: {link.site} в {link.program}", f"Erased: {link.site} in {link.program}"))

    def show_links(self, links, animate=True):
        from privacy_center import clear
        clear(self.column)
        grouped = la.by_program(links)
        plain = sum(link.plain for link in links)
        self.status.setText(tr(f"Программ: {len(grouped)} · привязок: {len(links)}", f"Apps: {len(grouped)} · "
                               f"links: {len(links)}") + (tr(f" · открытым текстом: {plain}",
                                                             f" · in plain text: {plain}") if plain else ""))
        blocks = []
        if not links:
            self.column.addWidget(wrapped(tr("Привязок не найдено.", "No links found."), "desc"))
        for program, members in sorted(grouped.items(), key=lambda pair: (-sum(l.plain for l in pair[1]),
                                                                          pair[0].lower())):
            self.column.addWidget(label(program, "section"))
            block = link_block(members, self.erased)
            self.column.addWidget(block)
            blocks.append(block)
        self.column.addStretch()
        if animate:
            motion.stagger(blocks[:10], step=40)
