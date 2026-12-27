"""Real Windows capture/input adapter for Opensky, built on ctypes and Pillow only.

Never exercised against a real desktop by tests: hub/control/opensky.py and command_center.py take
an injected adapter instead, and tests inject fakes. pywinauto/pyautogui/mss are not
installed and are not required here. This file is not run against the real desktop
during this work; it is unverified until Owner enables Opensky and desktop control.
"""

import ctypes
from ctypes import wintypes

from .opensky import OpenskyDenied, WindowInfo, verify_window

user32 = ctypes.windll.user32 if hasattr(ctypes, "windll") else None
kernel32 = ctypes.windll.kernel32 if hasattr(ctypes, "windll") else None

PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
INPUT_MOUSE = 0
INPUT_KEYBOARD = 1
KEYEVENTF_KEYUP = 0x0002
KEYEVENTF_UNICODE = 0x0004
MOUSEEVENTF_MOVE = 0x0001
MOUSEEVENTF_ABSOLUTE = 0x8000
MOUSEEVENTF_LEFTDOWN = 0x0002
MOUSEEVENTF_LEFTUP = 0x0004
MOUSEEVENTF_WHEEL = 0x0800
VK_CONTROL = 0x11
VK_MENU = 0x12
HOTKEY_VK = {
    "copy": (VK_CONTROL, ord("C")),
    "save": (VK_CONTROL, ord("S")),
    "alt_tab": (VK_MENU, 0x09),
}


class _MouseInput(ctypes.Structure):
    _fields_ = [
        ("dx", wintypes.LONG),
        ("dy", wintypes.LONG),
        ("mouseData", wintypes.DWORD),
        ("dwFlags", wintypes.DWORD),
        ("time", wintypes.DWORD),
        ("dwExtraInfo", ctypes.POINTER(wintypes.ULONG)),
    ]


class _KeyboardInput(ctypes.Structure):
    _fields_ = [
        ("wVk", wintypes.WORD),
        ("wScan", wintypes.WORD),
        ("dwFlags", wintypes.DWORD),
        ("time", wintypes.DWORD),
        ("dwExtraInfo", ctypes.POINTER(wintypes.ULONG)),
    ]


class _InputUnion(ctypes.Union):
    _fields_ = [("mi", _MouseInput), ("ki", _KeyboardInput)]


class _Input(ctypes.Structure):
    _fields_ = [("type", wintypes.DWORD), ("u", _InputUnion)]


def _send_inputs(*inputs):
    array = (_Input * len(inputs))(*inputs)
    if user32.SendInput(len(inputs), array, ctypes.sizeof(_Input)) != len(inputs):
        raise OpenskyDenied("Windows input failed or was partial")


def _key_input(vk, *, up=False):
    return _Input(
        INPUT_KEYBOARD,
        _InputUnion(ki=_KeyboardInput(vk, 0, KEYEVENTF_KEYUP if up else 0, 0, None)),
    )


def _unicode_key_input(char, *, up=False):
    flags = KEYEVENTF_UNICODE | (KEYEVENTF_KEYUP if up else 0)
    return _Input(
        INPUT_KEYBOARD, _InputUnion(ki=_KeyboardInput(0, ord(char), flags, 0, None))
    )


class OpenskyWindowsAdapter:
    """Best-effort real adapter. Window identification is the load-bearing part for
    the blocklist; capture and input are kept intentionally simple and honest."""

    def __init__(self):
        if user32 is not None:
            for function in (
                user32.GetForegroundWindow,
                user32.FindWindowW,
                user32.WindowFromPoint,
                user32.GetAncestor,
            ):
                function.restype = wintypes.HWND
            user32.WindowFromPoint.argtypes = [wintypes.POINT]
            user32.GetAncestor.argtypes = [wintypes.HWND, wintypes.UINT]
            kernel32.OpenProcess.restype = wintypes.HANDLE
            kernel32.OpenProcess.argtypes = [
                wintypes.DWORD,
                wintypes.BOOL,
                wintypes.DWORD,
            ]
            kernel32.QueryFullProcessImageNameW.argtypes = [
                wintypes.HANDLE,
                wintypes.DWORD,
                wintypes.LPWSTR,
                ctypes.POINTER(wintypes.DWORD),
            ]
            kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
            user32.GetWindowTextLengthW.argtypes = [wintypes.HWND]
            user32.GetWindowTextLengthW.restype = ctypes.c_int
            for name in ("GetWindowTextW", "GetClassNameW"):
                getattr(user32, name).argtypes = [
                    wintypes.HWND,
                    wintypes.LPWSTR,
                    ctypes.c_int,
                ]
            user32.GetWindowThreadProcessId.argtypes = [
                wintypes.HWND,
                ctypes.POINTER(wintypes.DWORD),
            ]
            user32.GetWindowRect.argtypes = [
                wintypes.HWND,
                ctypes.POINTER(wintypes.RECT),
            ]
            user32.IsWindowVisible.argtypes = [wintypes.HWND]
            user32.IsIconic.argtypes = [wintypes.HWND]
            user32.SetForegroundWindow.argtypes = [wintypes.HWND]

    def foreground_window(self):
        return self.window_info(user32.GetForegroundWindow())

    def window_info(self, handle):
        if not handle:
            return None
        title_buf = ctypes.create_unicode_buffer(1024)
        if (
            not 0
            < user32.GetWindowTextW(handle, title_buf, len(title_buf))
            < len(title_buf) - 1
        ):
            return None
        class_buf = ctypes.create_unicode_buffer(256)
        if not user32.GetClassNameW(handle, class_buf, len(class_buf)):
            return None
        pid = wintypes.DWORD()
        if not user32.GetWindowThreadProcessId(handle, ctypes.byref(pid)):
            return None
        process_handle = kernel32.OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION, False, pid.value
        )
        if not process_handle:
            return None
        try:
            name_buf = ctypes.create_unicode_buffer(32768)
            size = wintypes.DWORD(len(name_buf))
            if not kernel32.QueryFullProcessImageNameW(
                process_handle, 0, name_buf, ctypes.byref(size)
            ):
                return None
            process_name = name_buf.value.rsplit("\\", 1)[-1]
        finally:
            kernel32.CloseHandle(process_handle)
        return WindowInfo(
            title_buf.value, process_name, class_buf.value, handle, pid.value
        )

    def bounds(self, handle):
        rect = wintypes.RECT()
        if not user32.GetWindowRect(handle, ctypes.byref(rect)):
            raise OpenskyDenied("Windows window bounds unavailable")
        return rect.left, rect.top, rect.right, rect.bottom

    def visible_windows(self):
        windows = []
        callback_type = ctypes.WINFUNCTYPE(
            wintypes.BOOL, wintypes.HWND, wintypes.LPARAM
        )

        @callback_type
        def collect(handle, _):
            try:
                if user32.IsWindowVisible(handle) and not user32.IsIconic(handle):
                    # Untitled shell/system windows are not app surfaces.
                    # Identification failures on titled windows still append
                    # None so verify_window stays fail-closed.
                    if user32.GetWindowTextLengthW(handle) == 0:
                        class_buf = ctypes.create_unicode_buffer(256)
                        class_name = ""
                        if user32.GetClassNameW(handle, class_buf, len(class_buf)):
                            class_name = class_buf.value.casefold()
                        if class_name in {
                            "shell_traywnd",
                            "shell_secondarytraywnd",
                            "progman",
                            "workerw",
                        }:
                            return True
                        windows.append(None)
                        return True
                    windows.append(self.window_info(handle))
                return True
            except Exception:
                windows.append(None)
                return False

        if not user32.EnumWindows(collect, 0):
            raise OpenskyDenied("Windows window enumeration failed")
        return windows

    def screenshot(self):
        window = verify_window(self)
        left, top, right, bottom = self.bounds(window.handle)
        if right <= left or bottom <= top:
            raise OpenskyDenied("invalid window bounds")
        return f"[Opensky] foreground window bounds ({left}, {top}, {right}, {bottom}); no OCR installed."

    def screenshot_png_bytes(self, window):
        """Capture isolated window pixels for local use only."""
        from PIL import ImageGrab
        import io

        verify_window(self, window)
        bounds = self.bounds(window.handle)
        # Pillow's HWND capture is required: never fall back to a desktop grab.
        image = ImageGrab.grab(window=window.handle)
        verify_window(self, window)
        if self.bounds(window.handle) != bounds or image.size != (
            bounds[2] - bounds[0],
            bounds[3] - bounds[1],
        ):
            raise OpenskyDenied("window capture geometry changed")
        buffer = io.BytesIO()
        image.save(buffer, format="PNG")
        return buffer.getvalue()

    def validate_target(self, window, command, params):
        verify_window(self, window)
        if command == "focus_window":
            # Only the approved current window may be focused.
            if params["title"] != window.title:
                raise OpenskyDenied("unapproved focus destination")
        elif command == "hotkey" and params["chord"] == "alt_tab":
            raise OpenskyDenied("Alt+Tab destination cannot be verified")
        elif command in ("click", "scroll"):
            point = wintypes.POINT()
            if command == "click":
                point.x, point.y = params["x"], params["y"]
                if not (
                    0 <= point.x < user32.GetSystemMetrics(0)
                    and 0 <= point.y < user32.GetSystemMetrics(1)
                ):
                    raise OpenskyDenied("click outside primary display")
            elif not user32.GetCursorPos(ctypes.byref(point)):
                raise OpenskyDenied("cursor position unavailable")
            child = user32.WindowFromPoint(point)
            handle = user32.GetAncestor(child, 2)
            pid = wintypes.DWORD()
            if (
                not child
                or not user32.GetWindowThreadProcessId(child, ctypes.byref(pid))
                or pid.value != window.pid
                or not handle
                or self.window_info(handle) != window
            ):
                raise OpenskyDenied("unapproved pointer destination")

    def focus_window(self, title):
        window = self.foreground_window()
        if (
            not window
            or window.title != title
            or not user32.SetForegroundWindow(window.handle)
        ):
            raise OpenskyDenied("Windows focus failed")

    def hotkey(self, chord):
        if chord not in HOTKEY_VK:
            raise OpenskyDenied("unsupported Opensky hotkey")
        vk_modifier, vk_key = HOTKEY_VK[chord]
        _send_inputs(
            _key_input(vk_modifier),
            _key_input(vk_key),
            _key_input(vk_key, up=True),
            _key_input(vk_modifier, up=True),
        )

    def click(self, x, y):
        width, height = user32.GetSystemMetrics(0), user32.GetSystemMetrics(1)
        if not (0 <= x < width and 0 <= y < height):
            raise OpenskyDenied("invalid display coordinates")
        screen_x = (x * 65536 + 32768) // width
        screen_y = (y * 65536 + 32768) // height
        move = _Input(
            INPUT_MOUSE,
            _InputUnion(
                mi=_MouseInput(
                    screen_x,
                    screen_y,
                    0,
                    MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE,
                    0,
                    None,
                )
            ),
        )
        down = _Input(
            INPUT_MOUSE,
            _InputUnion(mi=_MouseInput(0, 0, 0, MOUSEEVENTF_LEFTDOWN, 0, None)),
        )
        up = _Input(
            INPUT_MOUSE,
            _InputUnion(mi=_MouseInput(0, 0, 0, MOUSEEVENTF_LEFTUP, 0, None)),
        )
        _send_inputs(move, down, up)

    def type_text(self, text):
        units = text.encode("utf-16-le")
        inputs = []
        for index in range(0, len(units), 2):
            char = chr(int.from_bytes(units[index : index + 2], "little"))
            inputs.extend((_unicode_key_input(char), _unicode_key_input(char, up=True)))
        _send_inputs(*inputs)

    def scroll(self, amount):
        wheel = _Input(
            INPUT_MOUSE,
            _InputUnion(mi=_MouseInput(0, 0, amount * 120, MOUSEEVENTF_WHEEL, 0, None)),
        )
        _send_inputs(wheel)
