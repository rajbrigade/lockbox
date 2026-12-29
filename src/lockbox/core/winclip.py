"""Native Windows clipboard access through user32.

`clip.exe` guesses the encoding of its input (mangling non-ASCII passwords) and
reading back through PowerShell takes a third of a second. Neither can tell
Windows to keep a secret out of the Win+V history or the cloud clipboard, which
is the main reason this module exists: a timed clear is worth little if the
password stays listed in the history afterwards.

Import only on Windows.
"""

from __future__ import annotations

import ctypes
import time
from contextlib import contextmanager
from ctypes import wintypes
from typing import Optional

CF_UNICODETEXT = 13
GMEM_MOVEABLE = 0x0002

# Documented formats. The first hides the entry from clipboard monitors; the
# other two are DWORD flags, where 0 means "do not".
_PRIVATE_FORMATS = (
    "ExcludeClipboardContentFromMonitorProcessing",
    "CanIncludeInClipboardHistory",
    "CanUploadToCloudClipboard",
)

_user32 = ctypes.WinDLL("user32", use_last_error=True)
_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)


def _declare(function, restype, *argtypes):
    function.restype = restype
    function.argtypes = argtypes
    return function


_open = _declare(_user32.OpenClipboard, wintypes.BOOL, wintypes.HWND)
_close = _declare(_user32.CloseClipboard, wintypes.BOOL)
_empty = _declare(_user32.EmptyClipboard, wintypes.BOOL)
_get = _declare(_user32.GetClipboardData, wintypes.HANDLE, wintypes.UINT)
_put = _declare(_user32.SetClipboardData, wintypes.HANDLE, wintypes.UINT, wintypes.HANDLE)
_has = _declare(_user32.IsClipboardFormatAvailable, wintypes.BOOL, wintypes.UINT)
_register = _declare(_user32.RegisterClipboardFormatW, wintypes.UINT, wintypes.LPCWSTR)
_create_window = _declare(
    _user32.CreateWindowExW, wintypes.HWND, wintypes.DWORD, wintypes.LPCWSTR,
    wintypes.LPCWSTR, wintypes.DWORD, ctypes.c_int, ctypes.c_int, ctypes.c_int,
    ctypes.c_int, wintypes.HWND, wintypes.HMENU, wintypes.HINSTANCE, wintypes.LPVOID)
_destroy_window = _declare(_user32.DestroyWindow, wintypes.BOOL, wintypes.HWND)
_alloc = _declare(_kernel32.GlobalAlloc, wintypes.HGLOBAL, wintypes.UINT, ctypes.c_size_t)
_free = _declare(_kernel32.GlobalFree, wintypes.HGLOBAL, wintypes.HGLOBAL)
_lock = _declare(_kernel32.GlobalLock, wintypes.LPVOID, wintypes.HGLOBAL)
_unlock = _declare(_kernel32.GlobalUnlock, wintypes.BOOL, wintypes.HGLOBAL)


@contextmanager
def _clipboard():
    """Hold the clipboard open, retrying briefly while another process has it.

    A window is needed to own the data: with a NULL owner, SetClipboardData is
    documented to fail after EmptyClipboard.
    """
    window = _create_window(0, "STATIC", None, 0, 0, 0, 0, 0, None, None, None, None)
    if not window:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        for attempt in range(10):
            if _open(window):
                break
            time.sleep(0.01)
        else:
            raise OSError("the clipboard is in use by another program")
        try:
            yield
        finally:
            _close()
    finally:
        _destroy_window(window)


def _set_data(fmt: int, data: bytes) -> None:
    handle = _alloc(GMEM_MOVEABLE, len(data))
    if not handle:
        raise MemoryError("GlobalAlloc failed")
    pointer = _lock(handle)
    if not pointer:
        _free(handle)
        raise MemoryError("GlobalLock failed")
    ctypes.memmove(pointer, data, len(data))
    _unlock(handle)
    if not _put(fmt, handle):  # on success the system owns the handle
        error = ctypes.get_last_error()
        _free(handle)
        raise ctypes.WinError(error)


def write(text: str) -> None:
    """Replace the clipboard with `text`; an empty string just empties it."""
    with _clipboard():
        if not _empty():
            raise ctypes.WinError(ctypes.get_last_error())
        if not text:
            return
        # Flags first, so the text is never present without them.
        for name in _PRIVATE_FORMATS:
            _set_data(_register(name), b"\0\0\0\0")
        _set_data(CF_UNICODETEXT, (text + "\0").encode("utf-16-le", "surrogatepass"))


def read() -> Optional[str]:
    """The clipboard text, or "" when it holds something that is not text."""
    with _clipboard():
        if not _has(CF_UNICODETEXT):
            return ""
        handle = _get(CF_UNICODETEXT)
        pointer = _lock(handle) if handle else None
        if not pointer:
            return None
        try:
            return ctypes.wstring_at(pointer)
        finally:
            _unlock(handle)
