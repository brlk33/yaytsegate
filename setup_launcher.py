"""Self-contained per-user Windows installer."""
from i18n import tr
import base64
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import shutil
import sys
from contextlib import contextmanager
from uuid import uuid4
from zipfile import ZipFile

import product
import windows_shortcuts


def active_executable(local_data):
    state = local_data / product.APP_ID / product.STATE_FILE
    try:
        record = json.loads(state.read_text(encoding="utf-8"))
        executable = Path(record["exe"])
        if (record.get("ready") and executable.is_absolute() and len(executable.drive) == 2
                and executable.name.casefold() == product.EXECUTABLE.casefold()
                and re.fullmatch(r"app-[a-f0-9]{16}", executable.parent.name)):
            return executable
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        pass
    return None


def with_app_folder(path):
    """The app always gets a folder of its own inside the one chosen: D:/Programs becomes D:/Programs/Яйцегейт."""
    path = Path(path)
    return path if path.name.casefold() in (product.NAME.casefold(), product.APP_ID.casefold()) else path / product.NAME


def installation_folder(value):
    path = Path(value.strip().strip('"')).expanduser()
    if path.is_absolute():
        path = with_app_folder(path.resolve())
        if len(path.drive) == 2 and path != Path(path.anchor):
            return path
    raise ValueError(tr("Укажите подпапку на локальном диске, например D:\\Program Files\\Яйцегейт.",
                        "Choose a folder on a local drive, for example D:\\Program Files\\Яйцегейт."))


LIGHT = {"bg": "#F4EFEE", "card": "#FDFBFA", "field": "#F4EFEE", "text": "#2B2829", "text2": "#686264", "soft": "#EAE3E2",
         "soft2": "#E0D8D7", "blue": "#0A66D8", "blue2": "#0B5BC0", "red": "#B8322A", "white": "#FFFFFF"}
DARK = {"bg": "#1E1C1D", "card": "#2B292A", "field": "#333132", "text": "#EBE8E8", "text2": "#ABA6A7", "soft": "#3B393A",
        "soft2": "#464344", "blue": "#2F74E8", "blue2": "#4C8DFF", "red": "#FF6B60", "white": "#FFFFFF"}
INK = dict(LIGHT)
SCALE = [1.0]


def px(value):
    return round(value * SCALE[0])


def look():
    """The same light or dark look as Windows and the app, drawn at the real size of the screen."""
    import ctypes
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                            r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize") as key:
            dark = winreg.QueryValueEx(key, "AppsUseLightTheme")[0] == 0
    except OSError:
        dark = False
    INK.update(DARK if dark else LIGHT)
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
        SCALE[0] = max(1.0, ctypes.windll.user32.GetDpiForSystem() / 96)
    except (OSError, AttributeError):
        pass


def calm_titlebar(window):
    """The caption takes the colour of the window; its words would only repeat the big title."""
    try:
        import ctypes
        window.update_idletasks()
        hwnd = ctypes.windll.user32.GetParent(window.winfo_id())
        red, green, blue = (int(INK["bg"][i:i + 2], 16) for i in (1, 3, 5))
        tone = red | green << 8 | blue << 16
        for attribute, value in ((20, int(INK["bg"] == DARK["bg"])), (35, tone), (36, tone)):
            data = ctypes.c_int(value)
            ctypes.windll.dwmapi.DwmSetWindowAttribute(hwnd, attribute, ctypes.byref(data), 4)
    except (OSError, AttributeError):
        pass


def font(size, weight="normal"):
    """size in pixels of a 100 % screen."""
    import tkinter.font as tkfont
    families = set(tkfont.families())
    bold = weight != "normal"
    for name in (("Segoe UI Variable Display Semib",) if bold else ()) + ("Segoe UI Variable Display", "Segoe UI"):
        if name in families:
            return (name, -px(size), "normal" if name.endswith("Semib") else weight)
    return ("TkDefaultFont", -px(size), weight)


def blend(first, second, amount):
    return "#" + "".join(f"{round(int(first[i:i + 2], 16) * (1 - amount) + int(second[i:i + 2], 16) * amount):02x}"
                         for i in (1, 3, 5))


def rounded(window, width, height, radius, fill, under):
    """A smooth rounded shape: Tk itself draws corners with steps."""
    import tkinter as tk
    image = tk.PhotoImage(master=window, width=width, height=height)
    radius = min(radius, height / 2, width / 2)
    image.put(fill, to=(0, 0, width, height))
    edge = int(radius + 1)
    for y in range(edge):
        for x in range(edge):
            distance = ((radius - x - .5) ** 2 + (radius - y - .5) ** 2) ** .5
            cover = 1.0 if x >= radius or y >= radius else min(1.0, max(0.0, radius - distance + .5))
            if cover < 1:
                tone = blend(under, fill, cover)
                for left, top in ((x, y), (width - 1 - x, y), (x, height - 1 - y), (width - 1 - x, height - 1 - y)):
                    image.put(tone, to=(left, top, left + 1, top + 1))
    return image


class Button:
    """The app's soft button; its colour flows when the pointer comes."""
    TONES = 6

    def __init__(self, parent, text, command, primary=False, width=128, under="bg", height=40):
        import tkinter as tk
        self.command, self.primary, self.enabled = command, primary, True
        self.width, self.height, self.text = px(width), px(height), text
        self.canvas = tk.Canvas(parent, width=self.width, height=self.height, bg=INK[under], highlightthickness=0, bd=0,
                                cursor="hand2")
        calm, near = (INK["blue"], INK["blue2"]) if primary else (INK["soft"], INK["soft2"])
        self.tones = [rounded(parent, self.width, self.height, px(12 if height > 34 else 10),
                              blend(calm, near, step / (self.TONES - 1)), INK[under]) for step in range(self.TONES)]
        self.off = rounded(parent, self.width, self.height, px(12 if height > 34 else 10),
                           blend(calm, INK[under], .45), INK[under])
        self.tone, self.goal = 0, 0
        self.plate = self.canvas.create_image(0, 0, anchor="nw", image=self.tones[0])
        self.words = self.canvas.create_text(self.width / 2, self.height / 2, text=text, font=font(14 if height > 34 else 13))
        self.canvas.bind("<Enter>", lambda _e: self.flow(self.TONES - 1))
        self.canvas.bind("<Leave>", lambda _e: self.flow(0))
        self.canvas.bind("<ButtonRelease-1>", lambda _e: self.enabled and self.command())
        self.draw()

    def flow(self, goal):
        self.goal = goal
        self.step()

    def step(self):
        if self.tone == self.goal or not self.canvas.winfo_exists():
            return
        self.tone += 1 if self.goal > self.tone else -1
        self.draw()
        self.canvas.after(16, self.step)

    def draw(self):
        self.canvas.itemconfigure(self.plate, image=self.tones[self.tone] if self.enabled else self.off)
        self.canvas.itemconfigure(self.words, text=self.text, fill=INK["white"] if self.primary else
                                  INK["text"] if self.enabled else INK["text2"])

    def set(self, text=None, enabled=None):
        if text is not None:
            self.text = text
        if enabled is not None:
            self.enabled = enabled
            self.canvas.configure(cursor="hand2" if enabled else "arrow")
        self.draw()


class Progress:
    """A thin rounded line with a light that runs along it."""

    def __init__(self, parent, width):
        import tkinter as tk
        self.width, self.height, self.run = px(width), px(6), px(width * .34)
        self.canvas = tk.Canvas(parent, width=self.width, height=self.height, bg=INK["bg"], highlightthickness=0, bd=0)
        self.track = rounded(parent, self.width, self.height, self.height / 2, INK["soft"], INK["bg"])
        self.light = rounded(parent, self.run, self.height, self.height / 2, INK["blue"], INK["soft"])
        self.since = None

    def start(self):
        from time import perf_counter
        self.canvas.delete("all")
        self.canvas.create_image(0, 0, anchor="nw", image=self.track)
        self.item = self.canvas.create_image(0, 0, anchor="nw", image=self.light)
        self.since = perf_counter()
        self.move()

    def move(self):
        from math import cos, pi
        from time import perf_counter
        if self.since is None or not self.canvas.winfo_exists():
            return
        there = (1 - cos((perf_counter() - self.since) / 1.5 * 2 * pi)) / 2      # there and back, slow at the ends
        self.canvas.coords(self.item, (self.width - self.run) * there, 0)
        self.canvas.after(15, self.move)

    def stop(self):
        self.since = None
        self.canvas.delete("all")


def logo_image(window, size=92):
    import tkinter as tk
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).parent)) / "assets"
    for wanted in sorted((92, 138, 184), key=lambda side: abs(side - px(size))):
        try:
            return tk.PhotoImage(master=window, file=str(base / f"setup-{wanted}.png"))
        except (tk.TclError, OSError):
            continue
    return None


WIDTH = 420


def shell(title_text, words=""):
    """The egg, the name and one quiet line, in the middle, with a lot of air round them."""
    import tkinter as tk
    look()
    window = tk.Tk()
    window.attributes("-alpha", 0.0)
    window.title(tr("Установка ", "Installing ") + product.NAME)
    window.configure(bg=INK["bg"])
    window.resizable(False, False)
    calm_titlebar(window)
    panel = tk.Frame(window, bg=INK["bg"], padx=px(44))
    panel.pack(fill="both", expand=True, pady=(px(14), px(36)))
    picture = logo_image(window)
    if picture is not None:
        window.logo = picture
        tk.Label(panel, image=picture, bg=INK["bg"], bd=0).pack(pady=(0, px(16)))
        try:
            window.iconphoto(True, picture)
        except tk.TclError:
            pass
    tk.Label(panel, text=title_text, bg=INK["bg"], fg=INK["text"], font=font(26, "bold"), wraplength=px(WIDTH),
             justify="center").pack()
    if words:
        tk.Label(panel, text=words, bg=INK["bg"], fg=INK["text2"], font=font(14), wraplength=px(WIDTH - 30),
                 justify="center").pack(pady=(px(10), 0))
    return window, panel


def center(window):
    """In the middle of the screen, coming in softly."""
    from time import perf_counter
    window.update_idletasks()
    w, h = window.winfo_reqwidth(), window.winfo_reqheight()
    x = (window.winfo_screenwidth() - w) // 2
    y = (window.winfo_screenheight() - h) // 3
    window.geometry(f"+{x}+{y}")
    began = perf_counter()

    def appear():
        part = min(1.0, (perf_counter() - began) / .18)
        window.attributes("-alpha", 1 - (1 - part) ** 3)
        if part < 1:
            window.after(15, appear)
    window.after(1, appear)


def run_installer(default, work, update=False):
    """Ask for the folder, then run work(folder) with a calm progress line. Returns the folder or None.
    With `update` the app is already installed: keep its folder by default."""
    import threading
    import tkinter as tk
    from tkinter import filedialog

    outcome = {"folder": None, "error": None}
    window, panel = shell(
        tr(f"Обновление {product.NAME}а", f"Update {product.NAME}") if update else product.NAME,
        tr(f"Установится версия {product.VERSION}. Настройки и список сайтов останутся.",
           f"Version {product.VERSION} will be installed. Your settings and list of sites stay.") if update else
        tr("Решает, какие сайты и программы открывать через VPN, и закрывает утечки.",
           "Decides which sites and programs use the VPN and closes leaks."))
    value = tk.StringVar(value=str(default))
    card = tk.Canvas(panel, width=px(WIDTH), height=px(84), bg=INK["bg"], highlightthickness=0, bd=0)
    window.card = rounded(window, px(WIDTH), px(84), px(18), INK["card"], INK["bg"])
    card.create_image(0, 0, anchor="nw", image=window.card)
    card.create_text(px(20), px(28), anchor="w", text=tr("Папка", "Folder"), font=font(13), fill=INK["text2"])
    field = tk.Entry(card, textvariable=value, bg=INK["card"], fg=INK["text"], insertbackground=INK["text"],
                     relief="flat", bd=0, highlightthickness=0, font=font(14), selectbackground=INK["blue"],
                     selectforeground=INK["white"])
    card.create_window(px(20), px(54), anchor="w", window=field, width=px(WIDTH - 150), height=px(26))
    card.pack(pady=(px(30), 0))
    change = Button(card, tr("Изменить", "Change"), lambda: browse(), width=98, under="card", height=34)
    card.create_window(px(WIDTH - 18), px(42), anchor="e", window=change.canvas)
    hint = (tr("Для записи в Program Files Windows может запросить разрешение. Можно выбрать другую папку.",
               "Windows may ask permission to write to Program Files. You can choose another folder.")
            if update else tr(f"Внутри появится папка «{product.NAME}».", f"A “{product.NAME}” folder appears inside it."))
    message = tk.Label(panel, text=hint, bg=INK["bg"], fg=INK["text2"], font=font(13), wraplength=px(WIDTH - 20),
                       justify="center")
    message.pack(pady=(px(14), 0))
    bar = Progress(panel, WIDTH)
    bar.canvas.pack(pady=(px(12), px(20)))
    buttons = tk.Frame(panel, bg=INK["bg"])
    buttons.pack()
    action = tr("Обновить", "Update") if update else tr("Установить", "Install")
    cancel = Button(buttons, tr("Отмена", "Cancel"), window.destroy, width=124)
    cancel.canvas.pack(side="left", padx=(0, px(10)))
    install_button = Button(buttons, action, lambda: accept(), primary=True, width=156)
    install_button.canvas.pack(side="left")
    busy = {"on": False}

    def browse():
        if busy["on"]:
            return
        current = Path(value.get())
        folder = filedialog.askdirectory(parent=window, initialdir=current if current.is_dir() else current.parent)
        if folder:
            value.set(str(with_app_folder(Path(folder))))

    def finished():
        busy["on"] = False
        bar.stop()
        if outcome["error"] is None:
            window.destroy()
            return
        message.configure(text=str(outcome["error"]), fg=INK["red"])
        install_button.set(action, True)
        cancel.set(enabled=True)
        change.set(enabled=True)
        field.configure(state="normal")

    def accept(_event=None):
        if busy["on"]:
            return
        try:
            folder = default if update and Path(value.get()) == default else installation_folder(value.get())
            value.set(str(folder))
        except (OSError, ValueError, RuntimeError) as error:
            message.configure(text=str(error), fg=INK["red"])
            return
        busy["on"] = True
        outcome["error"] = None
        message.configure(text=tr("Обновляем. Это займёт меньше минуты.", "Updating. It takes less than a minute.")
                          if update else tr("Устанавливаем. Это займёт меньше минуты.",
                                            "Installing. It takes less than a minute."), fg=INK["text2"])
        install_button.set(tr("Подождите…", "Please wait…"), False)
        cancel.set(enabled=False)
        change.set(enabled=False)
        field.configure(state="disabled", disabledbackground=INK["card"], disabledforeground=INK["text2"])
        bar.start()

        def job():
            try:
                work(folder)
                outcome["folder"] = folder
            except PermissionError as error:
                denied = error.filename or folder
                outcome["error"] = tr(f"Нет доступа к «{denied}». Выберите другую папку кнопкой «Изменить».",
                                      f"Access denied to “{denied}”. Select another folder with Change.")
            except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
                outcome["error"] = error
            window.after(0, finished)
        threading.Thread(target=job, daemon=True).start()

    window.bind("<Return>", accept)
    window.bind("<Escape>", lambda _event: None if busy["on"] else window.destroy())
    window.protocol("WM_DELETE_WINDOW", lambda: None if busy["on"] else window.destroy())
    center(window)
    field.focus_set()
    field.icursor("end")
    window.mainloop()
    return outcome["folder"]


@contextmanager
def staging_folder(install_root):
    # Use the installation folder's ACL so the standard-user background task can read the app.
    staging = install_root / (".install-" + uuid4().hex)
    staging.mkdir()
    try:
        yield staging
    finally:
        shutil.rmtree(staging)


def version_folder(zip_path, install_root):
    with zip_path.open("rb") as source:
        version = hashlib.file_digest(source, "sha256").hexdigest()[:16]
    return install_root / ("app-" + version)


def install(zip_path, install_root):
    install_root.mkdir(parents=True, exist_ok=True)
    target = version_folder(zip_path, install_root)
    if (target / product.EXECUTABLE).is_file() and (target / "_internal").is_dir():
        return target
    with staging_folder(install_root) as root:
        payload = root / "payload"
        payload.mkdir()
        with ZipFile(zip_path) as archive:
            entries = archive.infolist()
            for item in entries:
                path = PurePosixPath(item.filename)
                if path.is_absolute() or not path.parts or ".." in path.parts or ":" in item.filename or "\\" in item.filename:
                    raise ValueError("Install archive contains an invalid path.")
            for item in entries:
                if item.is_dir():
                    continue
                relative = PurePosixPath(item.filename)
                destination = payload.joinpath(*relative.parts)
                destination.parent.mkdir(parents=True, exist_ok=True)
                with archive.open(item) as source, destination.open("xb") as output:
                    shutil.copyfileobj(source, output)
        if not (payload / product.EXECUTABLE).is_file() or not (payload / "_internal").is_dir():
            raise ValueError("Install archive is incomplete.")
        try:
            payload.rename(target)
        except FileExistsError:
            if not (target / product.EXECUTABLE).is_file() or not (target / "_internal").is_dir():
                raise
    return target


def close_previous_window(executable):
    base = str(executable.parent.parent).replace("'", "''")
    code = (
        "$ErrorActionPreference='Stop'; "
        f"$base='{base}'+[IO.Path]::DirectorySeparatorChar; "
        f"foreach($old in (Get-Process -Name {product.APP_ID} -ErrorAction SilentlyContinue)){{ "
        "if($old.Path -and $old.Path.StartsWith($base,[StringComparison]::OrdinalIgnoreCase) "
        f"-and $old.MainWindowTitle -eq '{product.NAME}'){{ "
        "if(!$old.CloseMainWindow() -or !$old.WaitForExit(4500)){exit 2} } }; exit 0"
    )
    powershell = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    args = base64.b64encode(code.encode("utf-16-le")).decode("ascii")
    result = subprocess.run([str(powershell), "-NoProfile", "-NonInteractive", "-EncodedCommand", args],
                            capture_output=True, timeout=45, creationflags=subprocess.CREATE_NO_WINDOW)
    if result.returncode == 2:
        raise OSError(tr(f"Закройте окно «{product.NAME}» и запустите установщик ещё раз.",
                         f"Close {product.NAME} and run the installer again."))
    if result.returncode:
        raise OSError(tr(f"Проверка предыдущей версии завершилась с кодом Windows {result.returncode}.",
                         f"The previous installation check returned Windows code {result.returncode}."))


RECOVERY_NAME = "Восстановление сети"


def recovery_command(executable):
    """Start menu → Яйцегейт → Восстановление сети: a console script next to the app that needs no window,
    tray, core or internet (see recovery_body.ps1)."""
    script = executable.with_name("recovery.ps1")
    shell = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    return shell, f'-NoProfile -ExecutionPolicy Bypass -File "{script}"'


def shortcuts(executable, programs):
    folder = programs / product.NAME
    folder.mkdir(parents=True, exist_ok=True)
    shortcut = folder / (product.NAME + ".lnk")
    windows_shortcuts.write(shortcut, executable)
    if executable.with_name("recovery.ps1").is_file():
        windows_shortcuts.write(folder / (RECOVERY_NAME + ".lnk"), *recovery_command(executable))
    return shortcut


def refresh_shortcuts(executable):
    report = executable.parent.parent / "shortcut-error.txt"
    try:
        shortcuts(executable, windows_shortcuts.programs_folder())
        report.unlink(missing_ok=True)
    except OSError as error:
        try:
            report.write_text(str(error), encoding="utf-8")
        except OSError:
            pass


def show_error(error):
    window, panel = shell(tr("Не получилось установить", "The installation failed"), str(error))
    close = Button(panel, tr("Закрыть", "Close"), window.destroy, primary=True, width=140)
    close.canvas.pack(pady=(px(30), 0))
    window.bind("<Escape>", lambda _event: window.destroy())
    window.bind("<Return>", lambda _event: window.destroy())
    center(window)
    window.mainloop()


def protected_folder(root):
    """Only the app's own fixed Program Files locations qualify for elevated unpacking."""
    import ctypes
    if not re.fullmatch(r"[a-zA-Z]:", root.drive) or not root.is_absolute():
        return False
    if root not in (Path(root.anchor) / base / name for base in ("Program Files", "Program Files (x86)")
                    for name in (product.NAME, product.APP_ID)):
        return False
    return (ctypes.windll.kernel32.GetDriveTypeW(root.anchor) == 3 and root.is_dir()
            and root.resolve() == root and not root.is_junction() and not root.parent.is_junction())


def request_unpack(root):
    """Only extract files with administrator rights. The caller updates settings and starts the app."""
    import ctypes as ct
    from ctypes import wintypes as wt

    class ExecuteInfo(ct.Structure):
        _fields_ = [("size", wt.DWORD), ("mask", wt.ULONG), ("window", wt.HWND),
                    ("verb", wt.LPCWSTR), ("file", wt.LPCWSTR), ("params", wt.LPCWSTR),
                    ("directory", wt.LPCWSTR), ("show", ct.c_int), ("instance", wt.HINSTANCE),
                    ("id_list", ct.c_void_p), ("class_name", wt.LPCWSTR), ("key", wt.HKEY),
                    ("hot_key", wt.DWORD), ("icon", wt.HANDLE), ("process", wt.HANDLE)]

    shell = ct.WinDLL("shell32", use_last_error=True)
    kernel = ct.WinDLL("kernel32", use_last_error=True)
    info = ExecuteInfo(size=ct.sizeof(ExecuteInfo), mask=0x40 | 0x100, verb="runas", file=sys.executable,
                       params=subprocess.list2cmdline(["--unpack-update", str(root)]), show=1)
    if not shell.ShellExecuteExW(ct.byref(info)):
        code = ct.get_last_error()
        if code == 1223:
            raise OSError(tr("Разрешение отменено. Выберите другую папку или повторите обновление.",
                             "Permission cancelled. Choose another folder or retry the update."))
        raise ct.WinError(code)
    process = wt.HANDLE(info.process)
    try:
        result = wt.DWORD()
        if kernel.WaitForSingleObject(process, wt.DWORD(0xFFFFFFFF)) != 0 or not kernel.GetExitCodeProcess(
                process, ct.byref(result)):
            raise ct.WinError(ct.get_last_error())
        if result.value:
            raise OSError(tr(f"Не удалось записать файлы в {root}. Выберите другую папку.",
                             f"Could not write files to {root}. Choose a different folder."))
    finally:
        kernel.CloseHandle(process)


def install_interactive(payload, root, previous):
    try:
        return install(payload, root)
    except PermissionError:
        if not (previous and previous.parent.parent == root and getattr(sys, "frozen", False)
                and protected_folder(root)):
            raise
    request_unpack(root)
    target = version_folder(payload, root)
    if not (target / product.EXECUTABLE).is_file() or not (target / "_internal").is_dir():
        raise PermissionError(13, "Access denied", str(target))
    return target


def finish(payload, root, previous):
    folder = install_interactive(payload, root, previous)
    exe = folder / product.EXECUTABLE
    close_previous_window(previous or exe)
    changed = previous is not None and previous != exe
    if changed:
        code = subprocess.run([str(exe), "--apply-install-location"], cwd=folder, timeout=240,
                              creationflags=subprocess.CREATE_NO_WINDOW).returncode
        if code == 2:
            raise OSError(tr(f"{product.NAME} сейчас что-то настраивает или чистит. Подождите минуту и запустите "
                             f"установщик ещё раз. Прежняя версия пока работает.",
                             f"{product.NAME} is setting up or cleaning something now. Wait a minute and run the "
                             f"installer again. The old version keeps working."))
        if code:
            raise OSError(tr(f"Новая версия установлена, но защита ещё работает на старой. Откройте {product.NAME} и "
                             f"нажмите «Настроить» на главной.",
                             f"The new version is installed, but protection still runs on the old one. Open "
                             f"{product.NAME} and press Set up on Home."))
    refresh_shortcuts(exe)
    subprocess.Popen([str(exe)] if previous else [str(exe), "--first-run"], cwd=folder)


def main():
    payload = Path(__file__).with_name("payload.zip")
    if len(sys.argv) == 3 and sys.argv[1] == "--unpack-update":
        import ctypes
        root = Path(sys.argv[2])
        try:
            if not (getattr(sys, "frozen", False) and ctypes.windll.shell32.IsUserAnAdmin()
                    and protected_folder(root)):
                return 1
            install(payload, root)
            return 0
        except (OSError, ValueError, KeyError):
            return 1
    test = len(sys.argv) == 3 and sys.argv[1] == "--verify"
    restart = len(sys.argv) == 3 and sys.argv[1] == "--restart-update"
    if len(sys.argv) != 1 and not (test or restart):
        return 1
    try:
        if restart:
            if not getattr(sys, "frozen", False) or not re.fullmatch(r"[a-f0-9]{64}", sys.argv[2]):
                return 1
            with open(sys.executable, "rb") as source:
                if hashlib.file_digest(source, "sha256").hexdigest() != sys.argv[2]:
                    return 1
        local_data = product.data_dir().parent
        previous = None if test else active_executable(local_data)
        if restart and (previous is None or not previous.is_file()):
            return 1
        root = previous.parent.parent if previous else local_data / "Programs" / product.NAME
        if test:
            root = Path(sys.argv[2])
        elif not restart:
            def setup(folder_root):
                finish(payload, folder_root, previous)
            run_installer(root, setup, update=previous is not None)
            return 0
        folder = install(payload, root)
        exe = folder / product.EXECUTABLE
        if test:
            close_previous_window(exe)
            shortcut = shortcuts(exe, root / "Пробное меню Пуск" / "Programs")
            if windows_shortcuts.read(shortcut) != (exe, ""):
                return 1
            recovery = shortcut.with_name(RECOVERY_NAME + ".lnk")
            if not recovery.is_file() or windows_shortcuts.read(recovery) != recovery_command(exe):
                return 1
            image = root / "setup-preview.png"
            result = subprocess.run([str(exe), "--verify", str(image)], cwd=folder, timeout=35)
            return 0 if result.returncode == 0 and image.is_file() else 1
        close_previous_window(previous or exe)
        if restart:
            result = subprocess.run([str(exe), "--apply-update"], cwd=folder, timeout=240)
            if result.returncode:
                subprocess.Popen([str(previous)], cwd=previous.parent)
                show_error(tr("Прежняя версия запущена снова.", "The previous version reopened."))
                return result.returncode
            refresh_shortcuts(exe)
            # the background part was restarted by --apply-update; an update never opens a window by itself
            subprocess.Popen([str(exe), "--updated"], cwd=folder)
            return 0
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        if not test:
            show_error(error)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
