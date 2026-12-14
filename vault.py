"""Sensitive values at rest: sealed with Windows DPAPI, so only this Windows user on this computer can read them.

seal("text") -> "dpapi:<base64>"; unseal() also accepts plain text written by older versions.
"""
import base64
import ctypes
from ctypes import wintypes as wt

PREFIX = "dpapi:"
ENTROPY = b"Yaytsegate vault v1"


class BLOB(ctypes.Structure):
    _fields_ = [("size", wt.DWORD), ("data", ctypes.POINTER(ctypes.c_char))]


def _blob(data):
    buffer = ctypes.create_string_buffer(data, len(data))
    return BLOB(len(data), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_char))), buffer


def _call(name, data):
    crypt = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32")
    kernel.LocalFree.argtypes = [ctypes.c_void_p]
    source, _keep = _blob(data)
    entropy, _keep2 = _blob(ENTROPY)
    result = BLOB()
    function = getattr(crypt, name)
    function.argtypes = [ctypes.POINTER(BLOB), ctypes.c_void_p, ctypes.POINTER(BLOB), ctypes.c_void_p,
                         ctypes.c_void_p, wt.DWORD, ctypes.POINTER(BLOB)]
    if not function(ctypes.byref(source), None, ctypes.byref(entropy), None, None, 0x1, ctypes.byref(result)):
        raise OSError(ctypes.get_last_error(), "DPAPI " + name)
    try:
        return ctypes.string_at(result.data, result.size)
    finally:
        kernel.LocalFree(result.data)


def seal(text):
    if not text or is_sealed(text):
        return text
    return PREFIX + base64.b64encode(_call("CryptProtectData", text.encode("utf-8"))).decode("ascii")


def unseal(value):
    if not is_sealed(value):
        return value
    try:
        return _call("CryptUnprotectData", base64.b64decode(value[len(PREFIX):])).decode("utf-8")
    except (OSError, ValueError):
        return ""


def is_sealed(value):
    return isinstance(value, str) and value.startswith(PREFIX)
