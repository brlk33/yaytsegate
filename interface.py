"""Notion-like look shared by every window: themes, frameless windows and a few small widgets.

Notion's quiet pages and type with Apple's touch: soft 10–18px corners, system accent colours, an
iOS-like switch, windows that rise in on a gentle spring, a short dim on press and AirDrop-like waves
for hand-overs. Nothing animates by itself in the background; motion costs nothing while the window
is closed. Ctrl + / Ctrl − scale everything.
"""
import ctypes
from ctypes import wintypes
from functools import lru_cache
import os
from pathlib import Path
import re

from PySide6.QtCore import (QEasingCurve, QEvent, QObject, QPoint, QPointF, QPropertyAnimation, QRectF, QSize, Qt,
                            QTimer, QVariantAnimation, Signal)
from PySide6.QtGui import (QBrush, QColor, QTransform, QCursor, QIcon, QPainter, QPainterPath, QPen, QPixmap, QPolygonF,
                           )
from PySide6.QtWidgets import (QAbstractButton, QAbstractScrollArea, QApplication, QCheckBox, QDialog,
                               QGraphicsOpacityEffect, QHBoxLayout, QLabel, QLineEdit, QListView, QMenu,
                               QPushButton, QScrollArea, QSizePolicy, QStackedWidget, QVBoxLayout, QWidget)

ASSETS = Path(__file__).with_name("assets")
def _themes():
    """The old colour keys, derived from the design tokens (ui/tokens.py), so every window shares one palette."""
    from ui import tokens

    def build(c, dark):
        return {
            "bg": c["canvas"], "side": c["sidebar"], "hover": c["hover"], "active": c["selected"],
            "callout": c["surface"], "surface": c["surface"], "raised": c["raised"], "input": c["hover"],
            "menu": c["dialog"], "dialog": c["dialog"], "canvas": c["canvas"],
            "glow1": c["glow1"], "glow2": c["glow2"], "pill": c["pill"],
            "gtop": c["grad_top"], "gbottom": c["grad_bottom"], "gtoph": c["grad_top_hover"],
            "gbottomh": c["grad_bottom_hover"],
            "text": c["text"], "text2": c["text2"], "text3": c["text3"],
            "border": c["line"], "strong": c["line_strong"],
            "blue": c["accent"], "bluehover": c["grad_top_hover"], "bluesoft": c["accent_soft"],
            "sunken": c["sunken"], "line2": c["line2"], "steel": c["steel"], "steelsoft": c["steel_soft"],
            "toast": c["toast"], "swoff": c["sw_off"],
            "appbg": c["app_bg"], "apptx": c["app_tx"], "privbg": c["priv_bg"], "privtx": c["priv_tx"],
            "green": c["ok"], "greensoft": c["ok_soft"], "red": c["danger"], "redsoft": c["danger_soft"],
            "yellow": c["egg"], "orange": c["attention"], "orangesoft": c["attention_soft"],
            "track": c["sw_off"], "tag": c["sunken"], "selection": c["accent_soft"],
            "scroll": c["focus"], "scrollhover": c["focus"], "focus": c["focus"],
        }
    return {"dark": build(tokens.DARK, True), "light": build(tokens.LIGHT, False)}


THEMES = _themes()
C = dict(THEMES["dark"], name="dark")
TEXT = C["text"]
MUTED = C["text2"]
ACCENT = C["blue"]
WARM = "#e8a23c"
GOOD = C["green"]
SCALE = [1.0]


def px(value):
    """A size in the current interface scale."""
    return round(value * SCALE[0])


def set_scale(value):
    SCALE[0] = max(.8, min(1.6, round(value, 2)))
    icon.cache_clear()
    return SCALE[0]


def system_theme():
    return "dark"


def use_theme(name):
    global TEXT, MUTED, ACCENT, GOOD
    C.clear()
    C.update(THEMES[name if name in THEMES else "dark"])
    C["name"] = name if name in THEMES else "dark"
    TEXT, MUTED, ACCENT, GOOD = C["text"], C["text2"], C["blue"], C["green"]
    icon.cache_clear()
    from ui import tokens
    tokens.use(C["name"])


def stylesheet():
    return """
QWidget { background: transparent; color: %(text)s; font-size: 14px; font-family: "FONT_FAMILY"; }
QWidget#window { background: %(bg)s; }
QDialog#dialog, QWidget#dialog { background: %(dialog)s; }
QWidget#sidebar { background: %(side)s; }
QWidget#page, QWidget#list, QScrollArea, QStackedWidget, QAbstractScrollArea > QWidget > QWidget { background: transparent; border: none; }
QLabel { background: transparent; }
QLabel#appName { font-size: 16px; font-weight: 600; font-family: "TITLE_FAMILY"; }
QLabel#status { font-size: 13px; color: %(text2)s; }
QLabel#pageTitle { font-size: 30px; font-weight: 700; font-family: "TITLE_FAMILY"; }
QLabel#pageSub, QLabel#muted, QLabel#detail, QLabel#desc { color: %(text2)s; }
QLabel#pageSub { font-size: 14px; }
QLabel#desc { font-size: 13px; }
QLabel#risk { color: %(orange)s; font-size: 13px; font-weight: 800; padding-right: 4px; }
QLabel#flag { color: %(text3)s; font-size: 10px; font-weight: 600; }
QPushButton#more { border: none; border-radius: 10px; background: transparent; color: %(text2)s; padding: 0 14px;
    min-height: 38px; margin-top: 6px; font-size: 13px; }
QPushButton#more:hover { background: %(hover)s; color: %(text)s; }
QLabel#bannerText { color: %(text)s; font-size: 14px; }
QLabel#section { font-size: 15px; font-weight: 600; color: %(text)s; padding: 6px 2px 4px 2px; }
QLabel#big { font-size: 22px; font-weight: 600; font-family: "TITLE_FAMILY"; }
QLabel#setLabel { font-size: 15px; font-weight: 400; }
QLabel#serverName { font-size: 16px; font-weight: 500; font-family: "TITLE_FAMILY"; }
QLabel#active { color: %(green)s; font-size: 13px; font-weight: 500; }
QLabel#warning { color: %(orange)s; }
QLabel#topTitle { color: %(text2)s; font-size: 13px; }
QLabel#tag { background: %(tag)s; border-radius: 9px; padding: 1px 8px; font-size: 13px; color: %(text)s; }
QFrame#callout { background: %(surface)s; border: 1px solid %(border)s; border-radius: 12px; }
QFrame#card, QWidget#card { background: %(surface)s; border: 1px solid %(border)s; border-radius: 16px; }
QFrame#tile { background: %(surface)s; border: 1px solid %(border)s; border-radius: 16px; }
QFrame#tile:hover { background: %(raised)s; border: 1px solid %(strong)s; }
QFrame#tourBubble { background: %(dialog)s; border: 1px solid %(border)s; border-radius: 16px; }
QFrame#finderPanel { background: %(dialog)s; border: 1px solid %(border)s; border-radius: 14px; }
QPushButton#finderRow { background: transparent; border: none; border-radius: 10px; text-align: left; padding: 0; }
QPushButton#finderRow:hover { background: %(hover)s; }
QPushButton#finderRow[current="true"] { background: %(hover)s; }
QPlainTextEdit { background: %(input)s; border: 1px solid %(border)s; border-radius: 12px; padding: 6px 8px; }
QPlainTextEdit:focus { border: 1px solid %(focus)s; }
QFrame#row { background: transparent; border: none; border-radius: 12px; }
QFrame#ruleCard { background: %(surface)s; border: 1px solid %(border)s; border-radius: 16px; }
QFrame#group { background: %(surface)s; border: 1px solid %(border)s; border-radius: 12px; }
QFrame#groupLine { background: %(border)s; min-height: 1px; max-height: 1px; margin: 0 14px; }
QLabel#ruleSub { color: %(text2)s; font-size: 13px; }
QLabel#sheetTitle { font-size: 22px; font-weight: 700; font-family: "TITLE_FAMILY"; }
QFrame#ruleLine { background: %(border)s; min-height: 1px; max-height: 1px; margin: 0 16px 0 64px; }
QLabel#prop { color: %(text2)s; font-size: 14px; min-width: 110px; }
QFrame#row:hover { background: %(hover)s; }
QFrame#setRow { background: transparent; }
QFrame#disclosure { background: transparent; border-radius: 10px; }
QFrame#disclosure:hover { background: %(hover)s; }
QFrame#disclosure:focus { border: 1px solid %(text3)s; }
QPushButton#nav { text-align: left; padding: 0 12px; border: none; border-radius: 10px;
    color: %(text2)s; font-size: 15px; font-weight: 500; background: transparent; min-height: 38px; max-height: 38px; }
QPushButton#nav:hover { background: %(hover)s; color: %(text)s; }
QPushButton#nav:checked { background: %(active)s; color: %(text)s; }
QPushButton#lang { border: none; border-radius: 10px; background: transparent; padding: 0; color: %(text2)s;
    font-size: 12px; font-weight: 600; min-height: 36px; max-height: 36px; min-width: 36px; max-width: 36px; }
QPushButton#lang:hover { background: %(hover)s; color: %(text)s; }
QPushButton#tool { border: none; border-radius: 10px; background: transparent; padding: 0; min-height: 36px; max-height: 36px; min-width: 36px; max-width: 36px; }
QPushButton#tool:hover { background: %(hover)s; }
QPushButton#tool:pressed { background: %(active)s; }
QPushButton#tab { border: none; border-radius: 0; background: transparent; padding: 6px 2px; color: %(text2)s;
    font-weight: 500; border-bottom: 2px solid transparent; }
QPushButton#tab:hover { color: %(text)s; }
QPushButton#link { background: transparent; border: none; padding: 2px 0; min-height: 0; color: %(text2)s;
    font-size: 13px; font-weight: 400; }
QPushButton#link:hover { color: %(text)s; text-decoration: underline; }
QPushButton#tab:checked { color: %(text)s; border-bottom: 2px solid %(text)s; }
QPushButton#winctl, QPushButton#winclose { border: none; border-radius: 0; background: transparent;
    padding: 0; color: %(text2)s; font-family: "GLYPH_FAMILY"; font-size: 10px; }
QPushButton#winctl:hover { background: %(hover)s; color: %(text)s; }
QPushButton#winctl:pressed { background: %(active)s; }
QPushButton#winclose:hover { background: #c42b1c; color: #ffffff; }
QPushButton#winclose:pressed { background: #b22a1b; color: #ffffff; }
QPushButton#dialogClose { border: none; border-radius: 14px; background: transparent; padding: 0; color: %(text2)s;
    font-family: "GLYPH_FAMILY"; font-size: 9px; }
QPushButton#dialogClose:hover { background: %(hover)s; color: %(text)s; }
QPushButton { background: %(input)s; border: none; border-radius: 17px; padding: 7px 16px; font-size: 13px;
    font-weight: 500; min-height: 20px; }
QPushButton:hover { background: %(hover)s; }
QPushButton:pressed { background: %(active)s; }
QPushButton:disabled { color: %(text3)s; }
QPushButton#primary { background: %(blue)s; border: none; color: #ffffff; padding: 7px 18px; font-weight: 600; border-radius: 17px; }
QPushButton#primary:hover { background: %(bluehover)s; }
QPushButton#primary:disabled { background: %(bluesoft)s; color: %(text3)s; }
QPushButton#danger, QPushButton#privacy { color: %(red)s; background: %(redsoft)s; }
QPushButton#danger:hover, QPushButton#privacy:hover { background: %(redsoft)s; border: 1px solid %(red)s; }
QPushButton#quiet, QPushButton#icon, QPushButton#priority, QPushButton#ghost {
    border: none; background: transparent; padding: 4px 8px; color: %(text2)s; }
QPushButton#quiet:hover, QPushButton#icon:hover, QPushButton#priority:hover, QPushButton#ghost:hover {
    background: %(hover)s; color: %(text)s; }
QPushButton#select { border: none; background: transparent; border-radius: 10px; padding: 4px 24px 4px 8px;
    color: %(text2)s; font-weight: 400; text-align: left; }
QPushButton#select:hover { background: %(hover)s; color: %(text)s; }
QPushButton#field { text-align: left; background: %(input)s; border: 1px solid transparent; border-radius: 10px;
    padding: 6px 26px 6px 10px; font-weight: 400; }
QPushButton#field:hover { background: %(hover)s; }
QLineEdit { background: %(input)s; border: 1px solid transparent; border-radius: 10px; padding: 7px 12px;
    selection-background-color: %(selection)s; }
QLineEdit:focus { border: 1px solid %(focus)s; }
QLineEdit#search { background: %(input)s; border: 1px solid transparent; border-radius: 10px; padding: 5px 8px 5px 30px; }
QLineEdit#search:hover { background: %(hover)s; }
QLineEdit#search:focus { border: 1px solid %(focus)s; background: %(input)s; }
QListWidget { background: transparent; border: none; outline: none; }
QListWidget::item { padding: 8px 8px; border: none; border-radius: 10px; }
QListWidget::item:hover { background: %(hover)s; }
QListWidget::item:selected { background: %(active)s; color: %(text)s; }
QCheckBox { spacing: 8px; }
QCheckBox::indicator { width: 16px; height: 16px; border: 1.5px solid %(text3)s; border-radius: 8px; background: transparent; }
QCheckBox::indicator:hover { background: %(hover)s; border-color: %(text2)s; }
QCheckBox::indicator:checked { background: %(blue)s; border-color: %(blue)s; image: url("CHECK_PATH"); }
QScrollBar:vertical { width: 10px; background: transparent; margin: 2px 1px 2px 1px; }
QScrollBar::handle:vertical { background: %(scroll)s; min-height: 32px; border-radius: 3px; margin: 0 2px; }
QScrollBar::handle:vertical:hover { background: %(scrollhover)s; }
QScrollBar:horizontal { height: 0; }
QScrollBar::add-line, QScrollBar::sub-line { height: 0; width: 0; }
QScrollBar::add-page, QScrollBar::sub-page { background: transparent; }
QProgressBar { background: %(active)s; border: none; border-radius: 2px; min-height: 4px; max-height: 4px; }
QProgressBar::chunk { background: %(blue)s; border-radius: 2px; }
QTreeWidget#appTree { background: %(surface)s; border: 1px solid %(border)s; border-radius: 12px; outline: none; padding: 4px 6px;
    selection-background-color: %(active)s; selection-color: %(text)s; }
QTreeWidget#appTree::item { padding: 4px 2px; border: none; border-radius: 6px; }
QLabel#heroTitle { font-size: 22px; font-weight: 600; font-family: "TITLE_FAMILY"; }
QLabel#cardTitle { font-size: 15px; font-weight: 600; }
QLabel#caption { font-size: 11px; font-weight: 600; color: %(text2)s; }
QLabel#count { font-size: 12px; color: %(text2)s; background: %(tag)s; border-radius: 9px; padding: 0 7px; }
QFrame#inset { background: %(raised)s; border: 1px solid %(border)s; border-radius: 10px; }
QFrame#vline { background: %(border)s; min-width: 1px; max-width: 1px; margin: 6px 4px; }
QTreeWidget#appTree::item:hover { background: %(hover)s; }
QTreeWidget#appTree::item:selected { background: %(active)s; color: %(text)s; }
QHeaderView { background: transparent; }
QHeaderView::section { background: transparent; color: %(text2)s; border: none; border-bottom: 1px solid %(border)s; padding: 5px 6px; font-size: 13px; }
QSplitter::handle { background: transparent; height: 8px; }
QMenu { background: %(menu)s; border: 1px solid %(strong)s; border-radius: 12px; padding: 6px; }
QMenu::item { padding: 7px 28px 7px 12px; border-radius: 8px; margin: 0; }
QMenu::item:selected { background: %(hover)s; }
QMenu::item:disabled { color: %(text3)s; }
QMenu::icon { padding-left: 8px; }
QMenu::indicator { width: 0; }
QMenu::separator { height: 1px; background: %(border)s; margin: 6px 4px; }
QFrame#popup { background: %(menu)s; border: 1px solid %(border)s; }
QListWidget#pickList { border: none; background: transparent; }
QListWidget#pickList::item { border: none; border-radius: 8px; padding: 7px 10px; }
QListWidget#pickList::item:hover { background: %(hover)s; }
QListWidget#pickList::item:selected { background: %(active)s; color: %(text)s; }
QToolTip { background: %(menu)s; color: %(text)s; border: 1px solid %(strong)s; border-radius: 8px; padding: 5px 9px; font-size: 13px; }
/* ---------- Яйцегейт 2 (docs/design/v2/HANDOFF.md): neutral background, white surfaces, status colours only ---------- */
QWidget#window { background: %(bg)s; }
QWidget#sidebar { background: %(side)s; border: none; }
QLabel#pageTitle { font-size: 24px; font-weight: 600; font-family: "TITLE_FAMILY"; }
QLabel#pageSub { font-size: 14px; color: %(text2)s; }
QLabel#sheetTitle { font-size: 20px; font-weight: 600; font-family: "TITLE_FAMILY"; }
QLabel#groupTitle { font-size: 19px; font-weight: 600; font-family: "TITLE_FAMILY"; }
QLabel#heroTitle { font-size: 21px; font-weight: 600; font-family: "TITLE_FAMILY"; }
QLabel#heroText { font-size: 14px; color: %(text2)s; }
QLabel#section { font-size: 13px; font-weight: 600; color: %(text2)s; padding: 18px 4px 6px 4px; }
QLabel#desc, QLabel#detail { font-size: 12.5px; color: %(text2)s; }
QLabel#small { font-size: 12px; color: %(text3)s; }
QLabel#setLabel { font-size: 14px; font-weight: 400; }
QFrame#callout { background: %(surface)s; border: 1px solid %(border)s; border-radius: 12px; }
QFrame#card, QWidget#card, QFrame#ruleCard { background: %(surface)s; border: none; border-radius: 16px; }
QFrame#hero { background: %(surface)s; border: none; border-radius: 16px; }
QFrame#tile { background: %(surface)s; border: 1px solid %(border)s; border-radius: 12px; }
QFrame#tile:hover { background: %(sunken)s; }
QFrame#group { background: %(surface)s; border: none; border-radius: 12px; }
QFrame#groupLine { background: %(border)s; }
QFrame#record { background: %(surface)s; border: none; border-radius: 12px; }
QFrame#recordLine { background: %(border)s; min-height: 1px; max-height: 1px; }
QPushButton { background: %(surface)s; border: 1px solid %(line2)s; border-radius: 8px; padding: 6px 14px;
    font-size: 14px; font-weight: 500; min-height: 20px; color: %(text)s; }
QPushButton:hover { background: %(sunken)s; }
QPushButton:pressed { background: %(hover)s; }
QPushButton:focus { border: 1px solid %(blue)s; }
QPushButton#primary { border: 1px solid %(blue)s; border-radius: 8px; color: #ffffff; font-weight: 600;
    padding: 6px 16px; background: %(blue)s; }
QPushButton#primary:hover { background: %(bluehover)s; border-color: %(bluehover)s; }
QPushButton#primary:pressed { background: %(blue)s; }
QPushButton#primary:disabled { background: %(bluesoft)s; color: %(text3)s; border-color: transparent; }
QPushButton#big { border: 1px solid %(blue)s; border-radius: 22px; color: #ffffff; font-weight: 600; font-size: 15px;
    padding: 10px 26px; min-height: 22px; background: %(blue)s; }
QPushButton#big:hover { background: %(bluehover)s; border-color: %(bluehover)s; }
QPushButton#big:disabled { background: %(bluesoft)s; color: %(text2)s; border-color: transparent; }
QPushButton#danger, QPushButton#privacy { color: %(red)s; background: %(surface)s; border: 1px solid %(line2)s; }
QPushButton#danger:hover, QPushButton#privacy:hover { background: %(redsoft)s; border: 1px solid %(redsoft)s; }
QPushButton#quiet, QPushButton#icon, QPushButton#priority, QPushButton#ghost {
    border: 1px solid transparent; background: transparent; border-radius: 8px; padding: 5px 10px; color: %(blue)s; }
QPushButton#quiet:hover, QPushButton#icon:hover, QPushButton#priority:hover, QPushButton#ghost:hover {
    background: %(hover)s; color: %(blue)s; border: 1px solid transparent; }
QPushButton#link { color: %(blue)s; border: none; background: transparent; padding: 2px 0; }
QPushButton#link:hover { text-decoration: underline; background: transparent; }
QPushButton#back { border: none; background: transparent; color: %(blue)s; padding: 4px 6px; font-weight: 500; }
QPushButton#back:hover { background: %(hover)s; }
QLineEdit, QLineEdit#search { background: %(surface)s; border: 1px solid %(line2)s; border-radius: 8px; }
QLineEdit:hover, QLineEdit#search:hover { background: %(surface)s; }
QLineEdit:focus, QLineEdit#search:focus { border: 1px solid %(focus)s; background: %(surface)s; }
QPlainTextEdit { background: %(surface)s; border: 1px solid %(line2)s; border-radius: 8px; }
QPlainTextEdit:focus { border: 1px solid %(focus)s; }
QListWidget::item:selected, QTreeWidget#appTree::item:selected { background: %(hover)s; color: %(text)s; }
QTreeWidget#appTree { background: %(surface)s; border: none; border-radius: 12px; }
QMenu { background: %(surface)s; border: 1px solid %(line2)s; border-radius: 10px; padding: 5px; }
QMenu::item { border-radius: 6px; padding: 7px 26px 7px 12px; }
QMenu::item:selected { background: %(hover)s; color: %(text)s; }
QProgressBar { background: %(sunken)s; border: none; border-radius: 2px; min-height: 4px; max-height: 4px; }
QProgressBar::chunk { border-radius: 2px; background: %(blue)s; }
QScrollBar:vertical { width: 0px; background: transparent; margin: 0; }
QScrollBar::handle:vertical { width: 0px; min-height: 0; background: transparent; }
QToolTip { background: %(surface)s; color: %(text)s; border: 1px solid %(line2)s; border-radius: 8px; }
QDialog#dialog, QWidget#dialog { background: transparent; }
QCheckBox::indicator { width: 18px; height: 18px; border: 1px solid %(line2)s; border-radius: 5px; background: %(surface)s; }
QCheckBox::indicator:hover { border-color: %(focus)s; }
QCheckBox::indicator:checked { background: %(blue)s; border-color: %(blue)s; image: url("CHECK_PATH"); }
QFrame#group QPushButton#field, QFrame#group QPushButton#select { background: transparent; border: none;
    text-align: right; color: %(text2)s; padding: 6px 28px 6px 8px; font-weight: 400; }
QFrame#group QPushButton#field:hover, QFrame#group QPushButton#select:hover { background: %(hover)s; color: %(text)s; }
QPushButton#field { text-align: left; background: %(surface)s; border: 1px solid %(line2)s; border-radius: 8px;
    padding: 6px 26px 6px 10px; font-weight: 400; }
QPushButton#field:hover { background: %(sunken)s; }
QFrame#group QLabel { font-size: 14px; }
QFrame#group QLabel#desc { font-size: 12.5px; }
QFrame#group QLabel#prop { color: %(text)s; }
""" % C


MOTION = {"reduce": None, "paused": False}   # reduce: the user's choice (None = follow Windows); paused: window hidden


@lru_cache(maxsize=1)
def system_reduces_motion():
    """Windows "Show animations in Windows" switched off (SPI_GETCLIENTAREAANIMATION)."""
    try:
        value = ctypes.c_int(1)
        if ctypes.windll.user32.SystemParametersInfoW(0x1042, 0, ctypes.byref(value), 0):
            return not value.value
    except (AttributeError, OSError):
        pass
    return False


def reduce_motion():
    return system_reduces_motion() if MOTION["reduce"] is None else bool(MOTION["reduce"])


def animations_enabled():
    """Motion runs only on a real screen, while the window is visible and the user has not reduced it."""
    return os.environ.get("QT_QPA_PLATFORM") != "offscreen" and not MOTION["paused"] and not reduce_motion()


def spring():
    """Apple's gentle spring: a quick rise that settles with a hint of overshoot."""
    curve = QEasingCurve(QEasingCurve.Type.OutBack)
    curve.setOvershoot(1.15)
    return curve


def reveal(window, rise=12):
    """A window fades in and rises into place on a spring (only while it is being shown)."""
    if not animations_enabled():
        return
    fade = QPropertyAnimation(window, b"windowOpacity", window)
    fade.setDuration(200)
    fade.setEasingCurve(QEasingCurve.Type.OutCubic)
    fade.setStartValue(0.0)
    fade.setEndValue(1.0)
    group = [fade]
    if rise and window.isWindow():
        end = window.pos()
        move = QPropertyAnimation(window, b"pos", window)
        move.setDuration(340)
        move.setEasingCurve(spring())
        move.setStartValue(end + QPoint(0, px(rise)))
        move.setEndValue(end)
        group.append(move)
    window._reveal = group
    for item in group:
        item.start()


def round_corners(widget, small=False):
    """Windows 11 draws rounded corners and a soft shadow, like Notion's popovers."""
    try:
        preference = ctypes.c_int(3 if small else 2)
        ctypes.windll.dwmapi.DwmSetWindowAttribute(int(widget.winId()), 33, ctypes.byref(preference),
                                                   ctypes.sizeof(preference))
    except (AttributeError, OSError):
        pass


def dark_frame(widget):
    try:
        dark = ctypes.c_int(1 if C.get("name") == "dark" else 0)
        ctypes.windll.dwmapi.DwmSetWindowAttribute(int(widget.winId()), 20, ctypes.byref(dark), ctypes.sizeof(dark))
    except (AttributeError, OSError):
        pass


# ------------------------------------------------------------------ frameless windows

WM_NCCALCSIZE, WM_NCHITTEST = 0x0083, 0x0084
HT = {"client": 1, "caption": 2, "left": 10, "right": 11, "top": 12, "topleft": 13, "topright": 14,
      "bottom": 15, "bottomleft": 16, "bottomright": 17}


class NCCALCSIZE_PARAMS(ctypes.Structure):
    _fields_ = [("rgrc", wintypes.RECT * 3), ("lppos", ctypes.c_void_p)]


class Frameless:
    """Hides the Windows title strip but keeps native resizing, snapping, shadow and rounded corners.

    Subclasses list widgets that drag the window in `self.drag_areas` and may set `self.resizable`.
    """
    resizable = True

    def make_frameless(self):
        self.setWindowFlag(Qt.WindowType.FramelessWindowHint, True)
        self.drag_areas = []

    def native_setup(self):
        try:
            hwnd = int(self.winId())
            user32 = ctypes.windll.user32
            style = user32.GetWindowLongW(hwnd, -16)
            style |= 0x00C00000 | 0x00020000 | (0x00040000 | 0x00010000 if self.resizable else 0)  # caption, min, thick frame, max
            user32.SetWindowLongW(hwnd, -16, style)
            margins = (ctypes.c_int * 4)(0, 0, 1, 0)
            ctypes.windll.dwmapi.DwmExtendFrameIntoClientArea(hwnd, margins)
            dark = ctypes.c_int(1 if C.get("name", "dark") == "dark" else 0)
            ctypes.windll.dwmapi.DwmSetWindowAttribute(hwnd, 20, ctypes.byref(dark), ctypes.sizeof(dark))
            user32.SetWindowPos(hwnd, 0, 0, 0, 0, 0, 0x0027)  # frame changed, no move/size/zorder
        except (AttributeError, OSError):
            pass

    def frameless_event(self, event_type, message):
        if bytes(event_type) != b"windows_generic_MSG":
            return None
        msg = wintypes.MSG.from_address(int(message))
        if msg.message == WM_NCCALCSIZE and msg.wParam:
            if self.isMaximized():
                user32 = ctypes.windll.user32
                frame = user32.GetSystemMetrics(32) + user32.GetSystemMetrics(92)  # size frame + padded border
                params = NCCALCSIZE_PARAMS.from_address(msg.lParam)
                rect = params.rgrc[0]
                rect.left += frame
                rect.top += frame
                rect.right -= frame
                rect.bottom -= frame
            return True, 0
        if msg.message == WM_NCHITTEST:
            pos = self.mapFromGlobal(QCursor.pos())
            x, y, w, h, edge = pos.x(), pos.y(), self.width(), self.height(), 6
            if self.resizable and not self.isMaximized():
                left, right, top, bottom = x < edge, x >= w - edge, y < edge, y >= h - edge
                for name, hit in (("topleft", top and left), ("topright", top and right),
                                  ("bottomleft", bottom and left), ("bottomright", bottom and right),
                                  ("left", left), ("right", right), ("top", top), ("bottom", bottom)):
                    if hit:
                        return True, HT[name]
            child = self.childAt(pos)
            for area in self.drag_areas:
                if area.isVisible() and area.rect().contains(area.mapFrom(self, pos)):
                    if child is None or child is area or not isinstance(child, (QAbstractButton,)) and \
                            child.objectName() not in ("nav",) and not hasattr(child, "clicked"):
                        return True, HT["caption"]
            return True, HT["client"]
        return None


def paint_glow(widget, painter=None, base="canvas", radius=0):
    """The Apple canvas: a near-black (or soft grey) base lit by two wide colour glows, blue top-left and violet
    bottom-right, like the reference app. Painted once per frame of the window, nothing animated."""
    from PySide6.QtGui import QPainter, QRadialGradient
    own = painter is None
    p = painter or QPainter(widget)
    rect = widget.rect()
    if radius:
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        clip = QPainterPath()
        clip.addRoundedRect(QRectF(rect), radius, radius)
        p.setClipPath(clip)
    p.fillRect(rect, rgba(C[base]))
    for cx, cy, radius, key in ((.2, .02, .75, "glow1"), (.9, .95, .7, "glow2")):
        centre = QPointF(rect.width() * cx, rect.height() * cy)
        gradient = QRadialGradient(centre, max(rect.width(), rect.height()) * radius)
        gradient.setColorAt(0, rgba(C[key]))
        gradient.setColorAt(1, QColor(0, 0, 0, 0))
        p.fillRect(rect, gradient)
    if own:
        p.end()


def rgba(text):
    """QColor from "#RRGGBB" or "rgba(r,g,b,a)" (QColor itself does not read the CSS form)."""
    match = re.match(r"rgba?\(([^)]*)\)", str(text).strip())
    if not match:
        return QColor(text)
    parts = [float(item) for item in match.group(1).split(",")]
    color = QColor(int(parts[0]), int(parts[1]), int(parts[2]))
    if len(parts) > 3:
        color.setAlphaF(parts[3])
    return color


def keep_labels(root):
    """No button may be squeezed below its own text: the layout grows the window instead of clipping words."""
    for button in root.findChildren(QPushButton):
        if isinstance(button, CaptionButton) or button.maximumWidth() < 16777215 or not button.text():
            continue
        need = button.sizeHint().width()
        if button.minimumWidth() < need:
            button.setMinimumWidth(need)


GLYPHS = {"min": "\ue921", "max": "\ue922", "restore": "\ue923", "close": "\ue8bb"}


class CaptionButton(QPushButton):
    """A caption button keeps its own size whatever the stylesheet says about buttons."""

    def __init__(self, text, name, height):
        super().__init__(text, objectName=name)
        self.box = QSize(46, height)
        self.setFixedSize(self.box)

    def sizeHint(self):
        return self.box

    def minimumSizeHint(self):
        return self.box

    def polish(self):
        self.setFixedSize(self.box)

    def event(self, event):
        result = super().event(event)
        if event.type() in (event.Type.Polish, event.Type.StyleChange) and self.size() != self.box:
            self.setFixedSize(self.box)
        return result


class WindowControls(QWidget):
    """Minimize, maximize and close with the same glyphs Windows uses."""

    def __init__(self, window, *, maximize=True, height=40):
        super().__init__()
        self.window = window
        row = QHBoxLayout(self)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(0)
        self.buttons = {}
        for kind in ("min", "max", "close") if maximize else ("close",):
            button = CaptionButton(GLYPHS[kind], "winclose" if kind == "close" else "winctl", height)
            button.setFocusPolicy(Qt.FocusPolicy.NoFocus)
            button.setToolTip({"min": "Свернуть", "max": "Развернуть", "close": "Закрыть"}[kind])
            row.addWidget(button)
            self.buttons[kind] = button
        self.buttons["close"].clicked.connect(window.close)
        if maximize:
            self.buttons["min"].clicked.connect(window.showMinimized)
            self.buttons["max"].clicked.connect(self.toggle)

    def toggle(self):
        if self.window.isMaximized():
            self.window.showNormal()
        else:
            self.window.showMaximized()

    def sync(self):
        if "max" in self.buttons:
            self.buttons["max"].setText(GLYPHS["restore" if self.window.isMaximized() else "max"])


def fonts():
    """Notion's stack on Windows: Segoe UI Variable, falling back to Segoe UI."""
    from PySide6.QtGui import QFontDatabase
    available = set(QFontDatabase.families())
    pick = lambda *names: next((name for name in names if name in available), "Segoe UI")
    return {"FONT_FAMILY": pick("Segoe UI Variable Text", "Segoe UI Variable Display", "Segoe UI"),
            "TITLE_FAMILY": pick("Segoe UI Variable Display", "Segoe UI"),
            "GLYPH_FAMILY": pick("Segoe Fluent Icons", "Segoe MDL2 Assets")}


def styled():
    text = stylesheet()
    for key, value in fonts().items():
        text = text.replace(key, value)
    if SCALE[0] != 1:
        text = re.sub(r"(\d+(?:\.\d+)?)px", lambda m: (str(round(float(m.group(1)) * SCALE[0])) if float(m.group(1)) > 2
                                                     else m.group(1)) + "px", text)
    return text


class Dialog(Frameless, QDialog):
    """A Notion-style modal: no title strip, just a small close cross; drag it by its top edge."""
    resizable = False

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("dialog")
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.make_frameless()
        self.shell = QVBoxLayout(self)
        self.shell.setContentsMargins(0, 0, 0, 0)
        self.shell.setSpacing(0)
        strip = QWidget()
        strip.setFixedHeight(px(36))
        line = QHBoxLayout(strip)
        line.setContentsMargins(0, px(8), px(8), 0)
        line.addStretch()
        close = QPushButton(GLYPHS["close"], objectName="dialogClose")
        close.setFixedSize(px(28), px(28))
        close.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        close.clicked.connect(self.reject)
        line.addWidget(close, 0, Qt.AlignmentFlag.AlignTop)
        self.shell.addWidget(strip)
        self.drag_areas = [strip]
        # The content sits in a scroll area: a dialog never grows past the screen, and what does not fit
        # scrolls instead of being cut off.
        self.scroll = QScrollArea(widgetResizable=True)
        self.scroll.setObjectName("dialogScroll")
        self.scroll.setFrameShape(QScrollArea.Shape.NoFrame)
        self.scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.scroll.setStyleSheet("QScrollArea#dialogScroll, QScrollArea#dialogScroll > QWidget > QWidget "
                                  "{ background: transparent; border: none; }")
        self.scroll.viewport().setAutoFillBackground(False)
        self.body = QWidget()
        self.body.installEventFilter(self)
        self.scroll.setWidget(self.body)
        self.shell.addWidget(self.scroll, 1)
        self.fitting = False
        self.placed = False

    def paintEvent(self, event):
        paint_glow(self, base="dialog")

    def eventFilter(self, watched, event):
        if watched is self.body and event.type() == QEvent.Type.LayoutRequest and self.isVisible()                 and not self.fitting:
            self.fitting = True
            QTimer.singleShot(0, self.fit)
        return super().eventFilter(watched, event)

    def fit(self):
        """Size the dialog to its content: never narrower than the widest thing that can't wrap (a minimum
        width set on the dialog would otherwise stop Qt from doing that, and the right side got cut off), as tall
        as the wrapped text needs at that width, and never larger than the screen (then it scrolls)."""
        self.fitting = False
        layout = self.body.layout()
        if layout is None:
            return
        layout.activate()
        host = self.parentWidget().window() if self.parentWidget() is not None else self
        screen = host.screen() or QApplication.primaryScreen()
        area = screen.availableGeometry()
        room_w, room_h = area.width() - px(32), area.height() - px(32)
        least = layout.totalMinimumSize()
        bar = self.scroll.verticalScrollBar().sizeHint().width()
        width = min(max(self.width(), self.minimumWidth(), least.width()), room_w)
        content = layout.totalHeightForWidth(width) if layout.hasHeightForWidth() else layout.totalSizeHint().height()
        content = max(content, least.height())
        top = px(36)
        height = min(top + content, room_h)
        if top + content > room_h:   # it will scroll: leave room for the bar so nothing hides under it
            width = min(max(width, least.width() + bar), room_w)
        self.scroll.setMinimumWidth(min(least.width(), room_w))
        if (width, height) != (self.width(), self.height()):
            self.resize(width, height)
        frame = self.frameGeometry()
        if not self.placed:
            self.placed = True
            frame.moveCenter(host.frameGeometry().center() if host is not self else area.center())
        frame.moveLeft(max(area.left() + px(16), min(frame.left(), area.right() - px(16) - frame.width())))
        frame.moveTop(max(area.top() + px(16), min(frame.top(), area.bottom() - px(16) - frame.height())))
        if frame.topLeft() != self.frameGeometry().topLeft():
            self.move(frame.topLeft())

    fit_height = fit

    def content(self):
        """Layout for the dialog's own widgets (use instead of QVBoxLayout(dialog))."""
        if self.body.layout() is None:
            QVBoxLayout(self.body)
        return self.body.layout()

    def showEvent(self, event):
        keep_labels(self)
        self.fit()
        super().showEvent(event)
        if not getattr(self, "_native", False):
            self._native = True
            self.native_setup()
            round_corners(self)
        reveal(self)

    def nativeEvent(self, event_type, message):
        result = self.frameless_event(event_type, message)
        return result if result is not None else super().nativeEvent(event_type, message)


class Menu(QMenu):
    """Notion's popover: rounded corners and a soft shadow from Windows."""

    def showEvent(self, event):
        super().showEvent(event)
        round_corners(self)


class Switch(QCheckBox):
    """The switch of the design (42 × 24, 260 ms). `tone="steel"`: the enhanced protection's own colour."""

    def __init__(self, text="", tone="ok"):
        super().__init__(text)
        self.tone = tone
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        if text:   # a long caption may get shorter ("…", full text in the tooltip) instead of widening the window
            self.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Fixed)
            self.setToolTip(text)
        self.position = 0.0
        self.slide = QVariantAnimation(self)
        self.slide.setDuration(260)
        self.slide.setEasingCurve(spring())
        self.slide.valueChanged.connect(self.move_knob)
        self.toggled.connect(self.glide)

    def move_knob(self, value):
        self.position = float(value)
        self.update()

    def glide(self, checked):
        target = 1.0 if checked else 0.0
        if not animations_enabled() or not self.isVisible():
            self.position = target
            self.update()
            return
        self.slide.stop()
        self.slide.setStartValue(self.position)
        self.slide.setEndValue(target)
        self.slide.start()

    def showEvent(self, event):
        super().showEvent(event)
        if self.slide.state() != QVariantAnimation.State.Running:
            self.position = 1.0 if self.isChecked() else 0.0

    def sizeHint(self):
        text = self.fontMetrics().horizontalAdvance(self.text()) + 10 if self.text() else 0
        return QSize(44 + text, 26)

    def minimumSizeHint(self):
        return QSize(44, 26)

    def hitButton(self, pos):
        return self.rect().contains(pos)

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        y = (self.height() - 24) / 2
        off, on = QColor(C["track"]), QColor(C["steel"] if self.tone == "steel" else C["green"])
        amount = max(0.0, min(1.0, self.position))
        track = QColor(round(off.red() + (on.red() - off.red()) * amount),
                       round(off.green() + (on.green() - off.green()) * amount),
                       round(off.blue() + (on.blue() - off.blue()) * amount))
        if not self.isEnabled():
            track.setAlpha(110)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(track)
        p.drawRoundedRect(QRectF(1, y, 42, 24), 12, 12)
        knob = 2 + 18 * self.position
        p.setBrush(QColor(0, 0, 0, 40))
        p.drawEllipse(QRectF(1 + knob, y + 2.8, 20, 20))
        p.setBrush(QColor("#ffffff"))
        p.drawEllipse(QRectF(1 + knob, y + 2, 20, 20))
        if self.hasFocus() and self.focusPolicy() != Qt.FocusPolicy.NoFocus and self.property("keyboard"):
            p.setPen(QColor(C["blue"]))
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.drawRoundedRect(QRectF(0, y - 1, 44, 26), 13, 13)
        if self.text():
            p.setPen(QColor(C["text"] if self.isEnabled() else C["text3"]))
            text = self.fontMetrics().elidedText(self.text(), Qt.TextElideMode.ElideRight, self.width() - 54)
            p.drawText(QRectF(54, 0, self.width() - 54, self.height()),
                       int(Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft), text)
        p.end()


Toggle = Switch


class FadeStack(QStackedWidget):
    """Pages appear like Notion's: a short fade and a 6px rise, only when the user switches."""

    def show_page(self, index):
        if index == self.currentIndex():
            return
        self.setCurrentIndex(index)
        page = self.currentWidget()
        if not animations_enabled():
            return
        effect = QGraphicsOpacityEffect(page)
        page.setGraphicsEffect(effect)
        fade = QPropertyAnimation(effect, b"opacity", page)
        fade.setDuration(240)
        fade.setStartValue(0.0)
        fade.setEndValue(1.0)
        fade.setEasingCurve(QEasingCurve.Type.OutCubic)
        fade.finished.connect(lambda: page.setGraphicsEffect(None))
        rise = QPropertyAnimation(page, b"pos", page)
        rise.setDuration(380)
        rise.setStartValue(page.pos() + QPoint(0, px(10)))
        rise.setEndValue(page.pos())
        rise.setEasingCurve(spring())
        page._transition = (fade, rise)
        fade.start()
        rise.start()


class Dot(QLabel):
    """A still status dot with text (no pulsing)."""

    def __init__(self, style="status"):
        super().__init__(objectName=style)
        self.color = QColor(C["text3"])
        self.setContentsMargins(12, 0, 0, 0)

    def set_state(self, text, color, _pulsing=False):
        self.setText(text)
        self.color = QColor(color)
        self.update()

    def paintEvent(self, event):
        super().paintEvent(event)
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(self.color)
        p.drawEllipse(QPointF(3, self.height() / 2 + .5), 3, 3)
        p.end()


Pill = Dot


class OnlineIndicator(QLabel):
    """Latency text, or a still green dot for the active server."""

    def __init__(self):
        super().__init__(objectName="muted")
        self.connected = False
        self.setMinimumHeight(20)

    def set_online(self, connected):
        self.connected = connected
        self.update()

    def paintEvent(self, event):
        if not self.connected:
            super().paintEvent(event)
            return
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor(C["green"]))
        p.drawEllipse(QPointF(self.width() - 8, self.height() / 2), 4, 4)
        p.end()


@lru_cache(maxsize=1)
def logo_pixmap():
    return QPixmap(str(ASSETS / "logo.png"))


class Logo(QLabel):
    def __init__(self, size=38):
        super().__init__()
        self.setFixedSize(size, size)
        self.setPixmap(logo_pixmap().scaled(size * 2, size * 2, Qt.AspectRatioMode.KeepAspectRatio,
                                            Qt.TransformationMode.SmoothTransformation))
        self.setScaledContents(True)


class IconButton(QPushButton):
    pass


@lru_cache(maxsize=1024)   # both themes' icons stay: switching back and forth draws nothing again
def icon(name, color=None, filled=False):
    color = color or C["text2"]
    pixmap = QPixmap(96, 96)
    pixmap.fill(Qt.GlobalColor.transparent)
    pen = QPen(QColor(color), 1.7, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin)
    p = QPainter(pixmap)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    p.scale(4, 4)
    p.setPen(pen)

    def line(*points):
        p.drawPolyline(QPolygonF([QPointF(x, y) for x, y in points]))

    def box(x, y, width, height, radius=2):
        p.drawRoundedRect(QRectF(x, y, width, height), radius, radius)

    def circle(x, y, radius):
        p.drawEllipse(QPointF(x, y), radius, radius)

    if name == "brand":
        p.end()
        return QIcon(str(Path(__file__).with_name("assets") / "logo.png"))
    if name == "globe":
        circle(12, 12, 9)
        p.drawEllipse(QRectF(8.5, 3, 7, 18))
        line((3, 12), (21, 12))
    elif name == "rules":
        for y, x in ((6, 8), (12, 15), (18, 10)):
            line((3, y), (x - 2, y))
            line((x + 2, y), (21, y))
            circle(x, y, 2)
    elif name == "search":
        circle(10.5, 10.5, 5.5)
        line((14.5, 14.5), (20, 20))
    elif name == "shield":
        line((12, 3), (20, 6), (20, 13), (17, 17), (12, 21), (7, 17), (4, 13), (4, 6), (12, 3))
        line((8.5, 12), (11, 14.5), (15.5, 9.5))
    elif name == "more":
        p.setBrush(QColor(color))
        for x in (5, 12, 19):
            circle(x, 12, .9)
    elif name == "close":
        line((7, 7), (17, 17))
        line((17, 7), (7, 17))
    elif name == "chevron":
        line((9.5, 6), (15.5, 12), (9.5, 18))
    elif name == "activity":
        line((2, 12), (7, 12), (10, 5), (14, 19), (17, 12), (22, 12))
    elif name == "power":
        p.drawArc(QRectF(4, 4, 16, 16), 120 * 16, 300 * 16)
        line((12, 3), (12, 11))
    elif name == "star":
        import math
        star = QPolygonF()
        for index in range(10):
            radius = 8.6 if index % 2 == 0 else 4.4
            angle = math.radians(-90 + index * 36)
            star.append(QPointF(12 + radius * math.cos(angle), 12.8 + radius * math.sin(angle)))
        p.setPen(QPen(QColor(color), 2.4 if filled else 1.8, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap,
                      Qt.PenJoinStyle.RoundJoin))
        if filled:
            p.setBrush(QColor(color))
        p.drawPolygon(star)
    elif name == "app":
        box(3, 4, 18, 14, 2)
        line((8, 21), (16, 21))
    elif name == "plus":
        line((5, 12), (19, 12))
        line((12, 5), (12, 19))
    elif name == "edit":
        line((4, 16), (16, 4), (20, 8), (8, 20), (4, 20), (4, 16))
        line((13, 7), (17, 11))
    elif name == "trash":
        line((4, 7), (20, 7))
        line((7, 7), (8, 20), (16, 20), (17, 7))
        line((9, 7), (9, 4), (15, 4), (15, 7))
    elif name == "open":
        line((13, 4), (20, 4), (20, 11))
        line((20, 4), (11, 13))
        line((9, 5), (4, 5), (4, 20), (19, 20), (19, 15))
    elif name == "lock":
        box(5, 11, 14, 10, 2.5)
        p.drawArc(QRectF(8, 4, 8, 12), 0, 180 * 16)
        line((8, 10), (8, 10.5))
        line((16, 10), (16, 10.5))
    elif name == "clock":
        circle(12, 12, 9)
        line((12, 7), (12, 12), (15.5, 14))
    elif name == "broom":
        line((15, 3), (11, 13))
        line((6, 13), (17, 13), (19, 21), (4, 21), (6, 13))
        line((9, 17), (9, 21))
        line((13.5, 17), (13.5, 21))
    elif name == "server":
        box(4, 4, 16, 7, 2)
        box(4, 13, 16, 7, 2)
        circle(8, 7.5, .6)
        circle(8, 16.5, .6)
    elif name == "network":
        circle(12, 5, 2.2)
        circle(5, 19, 2.2)
        circle(19, 19, 2.2)
        line((11, 7), (6, 17))
        line((13, 7), (18, 17))
        line((7.2, 19), (16.8, 19))
    elif name == "key":
        circle(8, 14, 4)
        line((11, 11), (20, 4))
        line((17, 7), (19.5, 9.5))
    elif name == "moon":
        outer, inner = QPainterPath(), QPainterPath()
        outer.addEllipse(QPointF(11.5, 12.5), 8, 8)
        inner.addEllipse(QPointF(16, 8), 7, 7)
        p.drawPath(outer.subtracted(inner))
    elif name == "sun":
        import math
        circle(12, 12, 4)
        for index in range(8):
            angle = math.radians(index * 45)
            line((12 + 7 * math.cos(angle), 12 + 7 * math.sin(angle)), (12 + 9.4 * math.cos(angle), 12 + 9.4 * math.sin(angle)))
    elif name == "sort":
        line((7, 4), (7, 20))
        line((3.5, 7.5), (7, 4), (10.5, 7.5))
        line((17, 20), (17, 4))
        line((13.5, 16.5), (17, 20), (20.5, 16.5))
    elif name == "cookie":
        circle(12, 12, 8.5)
        for x, y in ((9, 8), (15, 10), (8, 14), (13, 16)):
            circle(x, y, .55)
    elif name == "egg":
        egg = QPainterPath()
        egg.moveTo(12, 3)
        egg.cubicTo(16.5, 3, 19.5, 10, 19.5, 14)
        egg.cubicTo(19.5, 18.5, 16, 21, 12, 21)
        egg.cubicTo(8, 21, 4.5, 18.5, 4.5, 14)
        egg.cubicTo(4.5, 10, 7.5, 3, 12, 3)
        p.drawPath(egg)
        p.drawLine(QPointF(5.5, 9.5), QPointF(18.5, 9.5))       # the hat's brim
        p.drawPolyline(QPolygonF([QPointF(8, 9.5), QPointF(9, 4.8), QPointF(15, 4.8), QPointF(16, 9.5)]))
        line((9, 13), (11, 13))                                  # dark glasses
        line((13, 13), (15, 13))
    elif name == "wall":
        box(3, 5, 18, 14, 1.5)
        line((3, 9.7), (21, 9.7))
        line((3, 14.3), (21, 14.3))
        line((9, 5), (9, 9.7))
        line((15, 5), (15, 9.7))
        line((12, 9.7), (12, 14.3))
        line((7, 14.3), (7, 19))
        line((17, 14.3), (17, 19))
    elif name == "plug":
        line((9, 3), (9, 8))
        line((15, 3), (15, 8))
        box(6, 8, 12, 6, 2)
        line((12, 14), (12, 17), (12, 21))
    elif name == "block":
        circle(12, 12, 8.5)
        line((6, 18), (18, 6))
    elif name == "link":
        box(3, 9, 9, 6, 3)
        box(12, 9, 9, 6, 3)
        line((9, 12), (15, 12))
    elif name == "windows":
        for x, y in ((4, 4), (12.8, 4), (4, 12.8), (12.8, 12.8)):
            box(x, y, 7.2, 7.2, 1)
    elif name == "help":
        circle(12, 12, 9)
        path = QPainterPath()
        path.moveTo(9.3, 9.6)
        path.cubicTo(9.3, 6.6, 14.7, 6.6, 14.7, 9.6)
        path.cubicTo(14.7, 11.6, 12, 11.6, 12, 14)
        p.drawPath(path)
        circle(12, 17, .35)
    elif name == "eye":
        path = QPainterPath()
        path.moveTo(2.5, 12)
        path.quadTo(12, 3, 21.5, 12)
        path.quadTo(12, 21, 2.5, 12)
        p.drawPath(path)
        circle(12, 12, 3)
    elif name == "check":
        line((5, 12.5), (10, 17.5), (19, 7))
    elif name == "download":
        line((12, 3), (12, 15))
        line((7, 10.5), (12, 15.5), (17, 10.5))
        line((4, 20), (20, 20))
    p.end()
    return QIcon(pixmap)


def spy_egg(size, color=None):
    """The mascot: an egg in a hat and a coat with dark glasses, the incognito sign of Yaytsegate.
    One solid colour (the text colour of the theme); glasses, hat band and collar are cut out."""
    pixmap = QPixmap(size * 2, size * 2)
    pixmap.setDevicePixelRatio(2)
    pixmap.fill(Qt.GlobalColor.transparent)
    p = QPainter(pixmap)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    p.scale(size / 100, size / 100)
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(QColor(color or C["text"]))
    egg = QPainterPath()                       # the egg
    egg.moveTo(50, 14)
    egg.cubicTo(70, 14, 82, 44, 82, 60)
    egg.cubicTo(82, 80, 68, 92, 50, 92)
    egg.cubicTo(32, 92, 18, 80, 18, 60)
    egg.cubicTo(18, 44, 30, 14, 50, 14)
    p.drawPath(egg)
    p.drawRoundedRect(QRectF(14, 36, 72, 7), 3.5, 3.5)   # the hat
    hat = QPainterPath()
    hat.moveTo(27, 38)
    hat.cubicTo(27, 22, 32, 10, 50, 13)
    hat.cubicTo(68, 10, 73, 22, 73, 38)
    hat.closeSubpath()
    p.drawPath(hat)
    p.setCompositionMode(QPainter.CompositionMode.CompositionMode_Clear)
    p.drawRect(QRectF(27.5, 31, 45, 3.2))     # hat band
    p.drawRect(QRectF(14, 43, 72, 2.6))       # gap under the brim
    p.drawRoundedRect(QRectF(29, 50, 17, 10), 4, 4)      # dark glasses
    p.drawRoundedRect(QRectF(54, 50, 17, 10), 4, 4)
    p.drawRect(QRectF(45, 53, 10, 2.4))
    collar = QPainterPath()                    # the turned-up collar of the coat
    collar.moveTo(19, 66)
    collar.cubicTo(30, 70, 40, 66, 50, 80)
    collar.cubicTo(60, 66, 70, 70, 81, 66)
    p.setBrush(Qt.BrushStyle.NoBrush)
    p.setPen(QPen(QColor(0, 0, 0), 2.6, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
    p.drawPath(collar)
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(QColor(0, 0, 0))
    p.drawEllipse(QPointF(50, 86), 1.8, 1.8)  # buttons
    p.end()
    return pixmap


def icon_button(symbol, tooltip, text="", *, style="icon", color=None):
    widget = IconButton if style in {"icon", "priority"} else QPushButton
    button = widget(icon(symbol, color), text, objectName=style)
    button.setIconSize(QSize(18, 18))
    button.setMinimumHeight(34)
    if not text:
        button.setFixedWidth(35)
    button.setToolTip(tooltip)
    button.setAccessibleName(tooltip)
    button.setCursor(Qt.CursorShape.PointingHandCursor)
    return button


def content_box(image):
    """Bounds of the visible part of a picture (transparent margins trimmed)."""
    width, height = image.width(), image.height()
    left, top, right, bottom = width, height, -1, -1
    for y in range(height):
        for x in range(width):
            if image.pixelColor(x, y).alpha() > 24:
                left, right = min(left, x), max(right, x)
                top, bottom = min(top, y), max(bottom, y)
    if right < 0:
        return None
    return left, top, right - left + 1, bottom - top + 1


def light_content(picture):
    """True for a white logo that would vanish on a white tile."""
    image = picture.toImage().scaled(24, 24)
    seen = bright = 0
    for y in range(24):
        for x in range(24):
            color = image.pixelColor(x, y)
            if color.alpha() > 128:
                seen += 1
                bright += color.lightnessF() > .86
    return seen > 0 and bright / seen > .8


def tile(source, size):
    """Every site and app logo as the same rounded square.

    Square logos (YouTube, Discord, most apps) fill the whole tile; round or loose ones
    (Telegram, ChatGPT) sit on a white tile, so nothing ends up as a square inside a circle.
    """
    ratio = QApplication.instance().devicePixelRatio() if QApplication.instance() else 1.0
    side = round(size * ratio)
    if isinstance(source, QIcon):
        picture = source.pixmap(QSize(256, 256))
    elif isinstance(source, QPixmap):
        picture = source
    else:
        picture = QPixmap(str(source))
    if picture.isNull():
        return QPixmap()
    thumb = picture.toImage().scaled(12, 12)
    key = (side, picture.width(), picture.height(), bytes(thumb.constBits()))
    cached = _TILES.get(key)
    if cached is not None:
        return cached
    result = _tile(picture, side, ratio)
    if len(_TILES) > 300:
        _TILES.clear()
    _TILES[key] = result
    return result


_TILES = {}


def _tile(picture, side, ratio):
    probe = picture.toImage().scaled(48, 48, Qt.AspectRatioMode.IgnoreAspectRatio,
                                     Qt.TransformationMode.SmoothTransformation)
    box = content_box(probe)
    scale_x, scale_y = picture.width() / 48, picture.height() / 48
    full = False
    if box:
        x, y, w, h = box
        corners = [(x + w * .1, y + h * .1), (x + w * .9, y + h * .1), (x + w * .1, y + h * .9), (x + w * .9, y + h * .9)]
        full = .8 < w / h < 1.25 and all(probe.pixelColor(min(47, int(cx)), min(47, int(cy))).alpha() > 200
                                        for cx, cy in corners)
        crop = QRectF(x * scale_x, y * scale_y, w * scale_x, h * scale_y).toRect()
        picture = picture.copy(crop)
    result = QPixmap(side, side)
    result.fill(Qt.GlobalColor.transparent)
    p = QPainter(result)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    p.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform)
    path = QPainterPath()
    radius = side * .24
    path.addRoundedRect(QRectF(0, 0, side, side), radius, radius)
    p.setClipPath(path)
    if full:
        p.drawPixmap(QRectF(0, 0, side, side).toRect(), picture)
    else:
        p.fillPath(path, QColor("#37352f" if light_content(picture) else "#ffffff"))
        inset = side * .17
        area = QRectF(inset, inset, side - 2 * inset, side - 2 * inset)
        shown = picture.size().scaled(area.size().toSize(), Qt.AspectRatioMode.KeepAspectRatio)
        target = QRectF(0, 0, shown.width(), shown.height())
        target.moveCenter(area.center())
        p.drawPixmap(target.toRect(), picture)
    p.end()
    result.setDevicePixelRatio(ratio)
    return result


circular = tile


def draw_chevron(widget):
    """The small down chevron of Notion's dropdowns, at the right edge of a button."""
    p = QPainter(widget)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    p.setPen(QPen(QColor(C["text2"]), 1.4, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap,
                  Qt.PenJoinStyle.RoundJoin))
    x, y = widget.width() - px(14), widget.height() / 2
    p.drawPolyline(QPolygonF([QPointF(x - 3.5, y - 1.5), QPointF(x, y + 2), QPointF(x + 3.5, y - 1.5)]))
    p.end()


class Select(QPushButton):
    """A quiet Notion dropdown: the current value with a small chevron, choices in a rounded popover.

    Speaks the part of QComboBox the app uses, so it can replace it.
    """
    activated = Signal(int)

    def __init__(self, style="select"):
        super().__init__(objectName=style)
        self.entries = []
        self.hints = {}
        self.index = -1
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setIconSize(QSize(px(16), px(16)))
        self.clicked.connect(self.popup)

    # QComboBox-like API
    def addItem(self, *args):
        if args and isinstance(args[0], QIcon):
            item_icon, text, *rest = args
        else:
            item_icon, (text, *rest) = None, args
        self.entries.append((item_icon, text, rest[0] if rest else None))
        if self.index < 0:
            self.setCurrentIndex(0)

    def addItems(self, texts):
        for text in texts:
            self.addItem(text, text)

    def clear(self):
        self.entries.clear()
        self.hints.clear()
        self.index = -1
        self.setText("")
        self.setIcon(QIcon())

    def count(self):
        return len(self.entries)

    def itemText(self, index):
        return self.entries[index][1]

    def itemData(self, index, role=None):
        if role is not None:
            return self.hints.get(index)
        return self.entries[index][2]

    def setItemData(self, index, value, _role=None):
        """A hint shown when the pointer rests on this choice."""
        self.hints[index] = value

    def setItemNote(self, index, note):
        """A short word shown only in the open list (e.g. «recommended»), never on the closed control."""
        self.notes = getattr(self, "notes", {})
        self.notes[index] = note

    def findData(self, data):
        return next((i for i, entry in enumerate(self.entries) if entry[2] == data), -1)

    def currentIndex(self):
        return self.index

    def currentData(self):
        return self.entries[self.index][2] if 0 <= self.index < len(self.entries) else None

    def currentText(self):
        return self.entries[self.index][1] if 0 <= self.index < len(self.entries) else ""

    def setCurrentText(self, text):
        index = next((i for i, entry in enumerate(self.entries) if entry[1] == text), -1)
        if index >= 0:
            self.setCurrentIndex(index)

    def setCurrentIndex(self, index):
        if not 0 <= index < len(self.entries):
            return
        self.index = index
        item_icon, text, _data = self.entries[index]
        self.setText(text)
        self.setIcon(item_icon or QIcon())

    def setSizeAdjustPolicy(self, _policy):
        pass

    def sizeHint(self):
        hint = super().sizeHint()
        text = self.fontMetrics().horizontalAdvance(self.text())
        extra = self.iconSize().width() + px(8) if not self.icon().isNull() else 0
        return QSize(max(hint.width(), text + extra + px(40)), hint.height())

    def minimumSizeHint(self):
        return self.sizeHint()

    def popup(self):
        menu = Menu(self)
        menu.setMinimumWidth(max(self.width(), px(180)))
        for index, (item_icon, text, _data) in enumerate(self.entries):
            note = getattr(self, "notes", {}).get(index)
            action = menu.addAction(item_icon or QIcon(), text + (f"   ·  {note}" if note else ""))
            if self.hints.get(index):
                action.setToolTip(self.hints[index])
            if index == self.index:
                font = action.font()
                font.setWeight(font.Weight.DemiBold)
                action.setFont(font)
            action.triggered.connect(lambda _checked=False, index=index: self.choose(index))
        menu.setToolTipsVisible(True)
        menu.exec(self.mapToGlobal(QPoint(0, self.height() + px(4))))

    def choose(self, index):
        self.setCurrentIndex(index)
        self.activated.emit(index)

    def paintEvent(self, event):
        super().paintEvent(event)
        draw_chevron(self)


class SearchField(QLineEdit):
    """Notion's search box: soft background, magnifier on the left, blue ring on focus."""

    def __init__(self, placeholder=""):
        super().__init__(placeholderText=placeholder, objectName="search")
        self.setClearButtonEnabled(True)

    def paintEvent(self, event):
        super().paintEvent(event)
        p = QPainter(self)
        size = px(15)
        p.drawPixmap(px(9), (self.height() - size) // 2, icon("search").pixmap(size, size))
        p.end()


class SmoothScroll(QObject):
    """Wheel scrolling that glides instead of jumping, everywhere in the app."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.motions = {}

    def eventFilter(self, watched, event):
        if event.type() != QEvent.Type.Wheel or not animations_enabled():
            return False
        area = watched.parent() if isinstance(watched, QWidget) else None
        if not isinstance(area, QAbstractScrollArea) or watched is not area.viewport():
            return False
        if event.modifiers() or not event.pixelDelta().isNull() or not event.angleDelta().y():
            return False
        if isinstance(area, QListView):
            area.setVerticalScrollMode(QListView.ScrollMode.ScrollPerPixel)
        bar = area.verticalScrollBar()
        if bar.maximum() <= bar.minimum():
            return False
        motion = self.motions.get(id(bar))
        if motion is None:
            motion = QPropertyAnimation(bar, b"value", bar)
            motion.setDuration(320)
            motion.setEasingCurve(QEasingCurve.Type.OutCubic)
            motion.destroyed.connect(lambda *_: self.motions.pop(id(bar), None))
            self.motions[id(bar)] = motion
        running = motion.state() == QPropertyAnimation.State.Running
        start = bar.value()
        target = (motion.endValue() if running else start) - event.angleDelta().y() / 120 * px(110)
        target = max(bar.minimum(), min(bar.maximum(), round(target)))
        motion.stop()
        motion.setStartValue(start)
        motion.setEndValue(target)
        motion.start()
        return True


class CrossFade(QWidget):
    """The old look dissolves into the new one: used when the language changes."""

    def __init__(self, host, old):
        super().__init__(host)
        self.old, self.opacity = old, 1.0
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        self.setGeometry(host.rect())
        self.motion = QVariantAnimation(self)
        self.motion.setStartValue(1.0)
        self.motion.setEndValue(0.0)
        self.motion.setDuration(280)
        self.motion.setEasingCurve(QEasingCurve.Type.OutCubic)
        self.motion.valueChanged.connect(self.fade)
        self.motion.finished.connect(self.deleteLater)
        self.show()
        self.raise_()

    def start(self):
        if animations_enabled():
            self.motion.start()
        else:
            self.deleteLater()

    def fade(self, value):
        self.opacity = float(value)
        self.update()

    def paintEvent(self, event):
        p = QPainter(self)
        p.setOpacity(self.opacity)
        p.drawPixmap(0, 0, self.old)
        p.end()


class ThemeReveal(QWidget):
    """The old look shrinks away through a growing circle that starts at the theme button."""

    def __init__(self, host, old, origin):
        super().__init__(host)
        self.old, self.origin, self.radius = old, QPointF(origin), 0.0
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        self.setGeometry(host.rect())
        corners = (QPointF(0, 0), QPointF(self.width(), 0), QPointF(0, self.height()),
                   QPointF(self.width(), self.height()))
        far = max(((corner.x() - self.origin.x()) ** 2 + (corner.y() - self.origin.y()) ** 2) ** .5
                  for corner in corners)
        self.motion = QVariantAnimation(self)
        self.motion.setStartValue(0.0)
        self.motion.setEndValue(far + 2)
        self.motion.setDuration(620)
        self.motion.setEasingCurve(QEasingCurve.Type.InOutCubic)
        self.motion.valueChanged.connect(self.grow)
        self.motion.finished.connect(self.deleteLater)
        self.show()
        self.raise_()

    def start(self):
        if animations_enabled():
            self.motion.start()
        else:
            self.deleteLater()

    def grow(self, value):
        self.radius = float(value)
        self.update()

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        path = QPainterPath()
        path.addRect(QRectF(self.rect()))
        hole = QPainterPath()
        hole.addEllipse(self.origin, self.radius, self.radius)
        brush = QBrush(self.old)
        ratio = self.old.devicePixelRatio()
        brush.setTransform(QTransform.fromScale(1 / ratio, 1 / ratio))
        p.fillPath(path.subtracted(hole), brush)
        p.end()


# ------------------------------------------------------------------ Apple-like motion

class PressFeedback(QObject):
    """Buttons and clickable rows dim for a moment when pressed and brighten back on release, like iOS.
    One app-wide filter; an effect lives only while a press lasts."""

    KINDS = ("row", "nav", "tool", "primary", "quiet", "field", "tile", "finderRow", "lang", "")

    def eventFilter(self, watched, event):
        kind = event.type()
        if kind not in (QEvent.Type.MouseButtonPress, QEvent.Type.MouseButtonRelease):
            return False
        if not isinstance(watched, QWidget) or not animations_enabled():
            return False
        clickable = isinstance(watched, QAbstractButton) or watched.objectName() == "row"
        if not clickable or watched.objectName() not in self.KINDS or not watched.isEnabled():
            return False
        effect = watched.graphicsEffect()
        if kind == QEvent.Type.MouseButtonPress:
            if effect is None:
                effect = QGraphicsOpacityEffect(watched)
                watched.setGraphicsEffect(effect)
                watched._pressed_effect = effect
            if getattr(watched, "_pressed_effect", None) is effect:
                effect.setOpacity(0.62)
        elif getattr(watched, "_pressed_effect", None) is effect and effect is not None:
            back = QPropertyAnimation(effect, b"opacity", effect)
            back.setDuration(220)
            back.setEasingCurve(QEasingCurve.Type.OutCubic)
            back.setStartValue(effect.opacity())
            back.setEndValue(1.0)

            def done(widget=watched, effect=effect):
                try:
                    if widget.graphicsEffect() is effect:
                        widget.setGraphicsEffect(None)
                except RuntimeError:
                    pass
            back.finished.connect(done)
            watched._pressed_effect = None
            back.start()
        return False


def install_motion(app):
    if animations_enabled() and not hasattr(app, "_press_feedback"):
        app._press_feedback = PressFeedback(app)
        app.installEventFilter(app._press_feedback)


class Waves(QWidget):
    """AirDrop-like rings that spread from a point and fade out; plays a few times, then stops."""

    def __init__(self, parent=None, color=None, rings=3, duration=1600, loops=2):
        super().__init__(parent)
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        self.color = QColor(color or C["blue"])
        self.rings, self.phase = rings, 0.0
        self.center = None
        self.clock = QVariantAnimation(self)
        self.clock.setStartValue(0.0)
        self.clock.setEndValue(1.0)
        self.clock.setDuration(duration)
        self.clock.setLoopCount(loops)
        self.clock.valueChanged.connect(self.tick)
        self.clock.finished.connect(self.update)

    def play(self, center=None):
        self.center = center
        if not animations_enabled():
            return
        self.clock.stop()
        self.clock.start()

    def tick(self, value):
        self.phase = float(value)
        self.update()

    def paintEvent(self, event):
        if self.clock.state() != QVariantAnimation.State.Running:
            return
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        center = QPointF(self.center) if self.center is not None else QPointF(self.width() / 2, self.height() / 2)
        reach = max(self.width(), self.height()) * 0.62
        for ring in range(self.rings):
            t = (self.phase + ring / self.rings) % 1.0
            radius = reach * QEasingCurve(QEasingCurve.Type.OutCubic).valueForProgress(t)
            color = QColor(self.color)
            color.setAlphaF(0.38 * (1 - t) ** 1.6)
            p.setPen(QPen(color, max(1.0, 2.6 * (1 - t))))
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.drawEllipse(center, radius, radius)
        p.end()


class Handoff(QWidget):
    """Two app icons with a soft pulse travelling from one to the other, like AirDrop between phones:
    the left one dims, the right one grows a little and glows."""

    def __init__(self, left, right, parent=None, size=56):
        super().__init__(parent)
        self.left, self.right, self.size = left, right, px(size)
        self.setFixedHeight(self.size + px(36))
        self.setMinimumWidth(self.size * 4)
        self.phase = 0.0
        self.clock = QVariantAnimation(self)
        self.clock.setStartValue(0.0)
        self.clock.setEndValue(1.0)
        self.clock.setDuration(1500)
        self.clock.setEasingCurve(QEasingCurve.Type.InOutSine)
        self.clock.valueChanged.connect(self.tick)
        self.done = 0

    def showEvent(self, event):
        super().showEvent(event)
        if animations_enabled():
            self.clock.start()
        else:
            self.phase = 1.0

    def tick(self, value):
        self.phase = float(value)
        self.update()

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform)
        s, w, h = self.size, self.width(), self.height()
        gap = max(s * 2.2, w * 0.42)
        left = QPointF(w / 2 - gap / 2, h / 2)
        right = QPointF(w / 2 + gap / 2, h / 2)
        t = self.phase
        accent = QColor(C["blue"])
        # the path between them: a dotted line that fills as the pulse passes
        steps = 9
        for index in range(steps):
            x = left.x() + s * 0.75 + (right.x() - left.x() - s * 1.5) * index / (steps - 1)
            lit = max(0.0, 1 - abs(t * (steps + 2) - 1 - index) / 2.2)
            dot = QColor(C["text3"])
            dot = QColor(round(dot.red() + (accent.red() - dot.red()) * lit),
                         round(dot.green() + (accent.green() - dot.green()) * lit),
                         round(dot.blue() + (accent.blue() - dot.blue()) * lit))
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(dot)
            radius = px(2.2) + px(1.6) * lit
            p.drawEllipse(QPointF(x, h / 2), radius, radius)
        # rings around the receiving icon once the pulse arrives
        arrive = max(0.0, (t - 0.55) / 0.45)
        if arrive > 0:
            for ring in range(2):
                k = min(1.0, arrive * 1.1 - ring * 0.25)
                if k <= 0:
                    continue
                color = QColor(accent)
                color.setAlphaF(0.45 * (1 - k))
                p.setPen(QPen(color, 2))
                p.setBrush(Qt.BrushStyle.NoBrush)
                radius = s * (0.55 + 0.5 * k)
                p.drawEllipse(right, radius, radius)
        def draw(pixmap, center, scale, opacity):
            if pixmap is None or pixmap.isNull():
                return
            side = s * scale
            p.setOpacity(opacity)
            p.drawPixmap(QRectF(center.x() - side / 2, center.y() - side / 2, side, side), pixmap,
                         QRectF(pixmap.rect()))
            p.setOpacity(1.0)
        draw(self.left, left, 1.0 - 0.12 * t, 1.0 - 0.45 * t)
        grow = QEasingCurve(QEasingCurve.Type.OutBack).valueForProgress(min(1.0, arrive * 1.2))
        draw(self.right, right, 1.0 + 0.08 * grow, 0.75 + 0.25 * min(1.0, t * 1.6))
        p.end()
