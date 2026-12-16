"""Adds Yaytsegate's own extension to a Chromium browser with the person watching.

Browsers don't let programs add extensions silently, and Yaytsegate doesn't go around that. It presses the same
buttons a person would (extensions page → Developer mode → Load unpacked → the folder) through Windows' accessibility
interface, in a separate window of the browser, and only after «Добавить» is pressed in Yaytsegate. Nothing else on
any page is read. If a step can't be found (a new browser version), the caller shows the same steps to do by hand.
"""
import ctypes
from ctypes import wintypes
from pathlib import Path
import subprocess
import time

from i18n import tr

PAGE = {"Edge": "edge://extensions/", "Brave": "brave://extensions/"}
WINDOW = "Chrome_WidgetWin_1"
EDIT, BUTTON, CONTAINER = 50004, 50000, 50026
CONTROL_TYPE, AUTOMATION_ID = 30003, 30011
INVOKE, VALUE, TOGGLE = 10000, 10002, 10015
DESCENDANTS = 4


class NotDone(OSError):
    """The browser looks different from what this module knows."""


def _automation():
    import comtypes
    import comtypes.client
    comtypes.CoInitialize()
    comtypes.client.GetModule("UIAutomationCore.dll")
    from comtypes.gen import UIAutomationClient as api
    return comtypes.client.CreateObject("{ff48dba4-60ef-4201-aa87-54103eef594e}", interface=api.IUIAutomation), api


def _windows(kind=WINDOW):
    user32, found = ctypes.windll.user32, set()

    @ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    def look(window, _):
        name = ctypes.create_unicode_buffer(64)
        user32.GetClassNameW(wintypes.HWND(window), name, 64)
        if name.value == kind and user32.IsWindowVisible(wintypes.HWND(window)):
            found.add(window)
        return True
    user32.EnumWindows(look, 0)
    return found


def _wait(get, seconds, what):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        try:
            value = get()
        except OSError:            # the page is being rebuilt
            value = None
        if value:
            return value
        time.sleep(.15)
    raise NotDone(what)


class Hand:
    def __init__(self, window):
        self.ui, self.api = _automation()
        self.window = window
        self.root = self.ui.ElementFromHandle(window)

    def find(self, ident=None, kind=None, root=None, name=None):
        condition = self.ui.CreatePropertyCondition(AUTOMATION_ID, ident) if ident else \
            self.ui.CreatePropertyCondition(CONTROL_TYPE, kind)
        items = (root or self.root).FindAll(DESCENDANTS, condition)
        for index in range(items.Length):
            item = items.GetElement(index)
            if name is None or (item.CurrentClassName or "").endswith(name):
                return item
        return None

    def button(self, ident):
        """The pressable thing with this id, or the one inside it."""
        item = self.find(ident)
        if item is None or item.CurrentControlType == BUTTON:
            return item
        return self.find(kind=BUTTON, root=item) or item

    def next_button(self, ident):
        """The button right after the one with this id (Edge gives «Load unpacked» no id of its own)."""
        condition = self.ui.CreatePropertyCondition(CONTROL_TYPE, BUTTON)
        items = self.root.FindAll(DESCENDANTS, condition)
        for index in range(items.Length - 1):
            if items.GetElement(index).CurrentAutomationId == ident:
                following = items.GetElement(index + 1)
                return None if (following.CurrentAutomationId or "").startswith("view_") else following
        return None

    def load_button(self):
        found = self.button("loadUnpacked")
        if found is None and self.find("dev-switch"):
            state = self.pattern(self.find("dev-switch"), TOGGLE, "IUIAutomationTogglePattern")
            found = self.next_button("dev-switch") if state is not None and state.CurrentToggleState == 1 else None
        return found

    def pattern(self, item, number, name):
        raw = item.GetCurrentPattern(number)
        return raw.QueryInterface(getattr(self.api, name)) if raw else None

    def press(self, item):
        act = self.pattern(item, INVOKE, "IUIAutomationInvokePattern")
        if act is None:
            raise NotDone("invoke")
        act.Invoke()

    def write(self, item, text):
        self.pattern(item, VALUE, "IUIAutomationValuePattern").SetValue(text)


def _enter(window):
    user32 = ctypes.windll.user32
    for message, keys in ((0x100, 0x1C0001), (0x102, 0x1C0001), (0x101, 0xC01C0001)):     # down, char, up
        user32.PostMessageW(wintypes.HWND(window), message, 13, keys)


def add(browser, exe, folder, done, say=lambda text: None, arguments=()):
    """Press through the browser's own page. done(): True once the browser has the extension."""
    user32 = ctypes.windll.user32
    say(tr(f"Открываем {browser}…", f"Opening {browser}…"))
    before = _windows()
    subprocess.Popen([str(exe), *arguments, "--new-window", "about:blank"], creationflags=subprocess.CREATE_NO_WINDOW)
    window = _wait(lambda: next(iter(_windows() - before), None), 20, "window")
    try:
        hand = Hand(window)
        user32.ShowWindow(wintypes.HWND(window), 9)                 # a narrow page hides the buttons in a menu
        user32.SetWindowPos(wintypes.HWND(window), 0, 0, 0, 1280, 860, 0x16)
        bar = _wait(lambda: hand.find(kind=EDIT, name="OmniboxViewViews"), 10, "address bar")
        say(tr("Открываем страницу расширений…", "Opening the extensions page…"))
        bar.SetFocus()
        hand.write(bar, PAGE.get(browser, "chrome://extensions/"))
        time.sleep(.25)
        _enter(window)
        mode = _wait(lambda: hand.button("devMode") or hand.button("dev-switch"), 10, "developer mode")
        load = hand.load_button()
        if load is None:
            say(tr("Включаем режим разработчика…", "Turning on developer mode…"))
            switch = hand.pattern(mode, TOGGLE, "IUIAutomationTogglePattern")
            switch.Toggle() if switch else hand.press(mode)
            time.sleep(.6)
            load = _wait(hand.load_button, 6, "load button")
        say(tr("Добавляем расширение…", "Adding the extension…"))
        dialogs = _windows("#32770")
        hand.press(load)
        picker = _wait(lambda: next(iter(_windows("#32770") - dialogs), None), 8, "folder window")
        if user32.GetWindow(wintypes.HWND(picker), 4) not in (window, 0):       # GW_OWNER: somebody else's dialog
            raise NotDone("folder window")
        box = Hand(picker)
        field = _wait(lambda: box.find("1152"), 5, "folder field")
        field = field if field.CurrentControlType == EDIT else box.find(kind=EDIT, root=field) or field
        box.write(field, str(Path(folder)))
        time.sleep(.2)
        box.press(_wait(lambda: box.find("1", name="Button"), 3, "folder button"))      # files in the list have numbers too
        _wait(done, 12, "extension")
    finally:
        user32.PostMessageW(wintypes.HWND(window), 0x10, 0, 0)      # the window opened for this; the rest stays
