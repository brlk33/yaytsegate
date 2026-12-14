"""A small private log and a report the user can send to the developer when something doesn't work.

Nothing here leaves the computer by itself: the report is copied or saved only when the user asks.
Before anything is written, the user's name and home folder, IP addresses, e-mails, server addresses
and keys are masked, so the report says what happened without saying who or where.
"""
import ctypes
import json
import os
from pathlib import Path
import platform
import re
import sys
import threading
import time
import traceback

import gate
import product

FOLDER = gate.ENV / "logs"
LOG = FOLDER / "yaytsegate.log"
LIMIT = 512 * 1024
LOCK = threading.Lock()

_USER = os.environ.get("USERNAME", "")
_HOME = os.environ.get("USERPROFILE", "")
MASKS = [
    (re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"),
     lambda m: m.group(0) if m.group(0).startswith(("127.", "0.0.0.0")) else "<ip>"),
    (re.compile(r"\b(?:[0-9a-f]{1,4}:){3,7}[0-9a-f]{1,4}\b", re.I), lambda m: "<ipv6>"),
    (re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+"), lambda m: "<email>"),
    (re.compile(r"\b(?:vless|vmess|trojan|ss|ssr|hysteria2?|hy2|tuic|wireguard)://\S+", re.I), lambda m: "<link>"),
    (re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I), lambda m: "<uuid>"),
    (re.compile(r"(?i)(secret|password|token|key)([\"'=: ]+)[^\s\"',;]{4,}"), lambda m: m.group(1) + m.group(2) + "<hidden>"),
]


def mask(text):
    text = str(text)
    if _HOME:
        text = re.sub(re.escape(_HOME), "%USERPROFILE%", text, flags=re.I)
    if _USER and len(_USER) > 2:
        text = re.sub(r"(?<![\w])" + re.escape(_USER) + r"(?![\w])", "<user>", text, flags=re.I)
    for pattern, replace in MASKS:
        text = pattern.sub(replace, text)
    return text


def log(area, message):
    """One masked line in the log; never raises."""
    try:
        line = f"{time.strftime('%Y-%m-%d %H:%M:%S')} [{os.getpid()}] {area}: {mask(message)}\n"
        with LOCK:
            FOLDER.mkdir(parents=True, exist_ok=True)
            if LOG.exists() and LOG.stat().st_size > LIMIT:
                LOG.replace(LOG.with_suffix(".old.log"))
            with open(LOG, "a", encoding="utf-8") as handle:
                handle.write(line)
    except Exception:
        pass


def log_error(area, error):
    log(area, "".join(traceback.format_exception(type(error), error, error.__traceback__))[-3000:])


def install_hooks():
    """Unhandled errors go to the log as well as wherever they went before."""
    previous = sys.excepthook

    def hook(kind, value, trace):
        log("crash", "".join(traceback.format_exception(kind, value, trace))[-4000:])
        try:
            import incident
            incident.record("app", "crash", False, incident.code_for(value))
        except Exception:
            pass
        previous(kind, value, trace)
    sys.excepthook = hook

    def thread_hook(args):
        if args.exc_type is not SystemExit:
            log("thread", "".join(traceback.format_exception(args.exc_type, args.exc_value,
                                                             args.exc_traceback))[-4000:])
    threading.excepthook = thread_hook


def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def tail(lines=250):
    text = ""
    for path in (LOG.with_suffix(".old.log"), LOG):
        try:
            text += path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            pass
    return "\n".join(text.splitlines()[-lines:])


# The report for the user is incident.report(): built from safe fields only. This log stays on the computer
# and is never exported (it may hold more than the report allows).
