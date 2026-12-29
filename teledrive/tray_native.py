"""Small Windows notification-area icon; no third-party GUI dependencies."""
import ctypes as C
from ctypes import wintypes as W
import os
import threading


class TrayIcon:
    def __init__(self, show):
        self.show = show
        self.ready = threading.Event()
        self.available = False
        self.hwnd = None
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self):
        try:
            self._windows_loop()
        except Exception:
            self.available = False
        finally:
            self.ready.set()

    def _windows_loop(self):
        if os.name != "nt":
            return
        user = C.WinDLL("user32", use_last_error=True)
        shell = C.WinDLL("shell32", use_last_error=True)
        kernel = C.WinDLL("kernel32", use_last_error=True)
        LRESULT = C.c_ssize_t
        WNDPROC = C.WINFUNCTYPE(LRESULT, W.HWND, W.UINT, W.WPARAM, W.LPARAM)

        class WindowClass(C.Structure):
            _fields_ = [("style", W.UINT), ("lpfnWndProc", WNDPROC),
                        ("cbClsExtra", C.c_int), ("cbWndExtra", C.c_int),
                        ("hInstance", W.HINSTANCE), ("hIcon", W.HICON),
                        ("hCursor", W.HANDLE), ("hbrBackground", W.HBRUSH),
                        ("lpszMenuName", W.LPCWSTR), ("lpszClassName", W.LPCWSTR)]

        # V1 notification structure suffices for callbacks and a tooltip.
        class Notify(C.Structure):
            _fields_ = [("cbSize", W.DWORD), ("hWnd", W.HWND),
                        ("uID", W.UINT), ("uFlags", W.UINT), ("uCallbackMessage", W.UINT),
                        ("hIcon", W.HICON), ("szTip", W.WCHAR * 64)]

        def signature(obj, name, args, result):
            fn = getattr(obj, name)
            fn.argtypes, fn.restype = args, result
            return fn

        get_module = signature(kernel, "GetModuleHandleW", [W.LPCWSTR], W.HMODULE)
        register = signature(user, "RegisterClassW", [C.POINTER(WindowClass)], W.ATOM)
        unregister = signature(user, "UnregisterClassW", [W.LPCWSTR, W.HINSTANCE], W.BOOL)
        create = signature(user, "CreateWindowExW", [W.DWORD, W.LPCWSTR, W.LPCWSTR,
                           W.DWORD, C.c_int, C.c_int, C.c_int, C.c_int, W.HWND,
                           W.HMENU, W.HINSTANCE, C.c_void_p], W.HWND)
        default = signature(user, "DefWindowProcW", [W.HWND, W.UINT, W.WPARAM, W.LPARAM], LRESULT)
        destroy = signature(user, "DestroyWindow", [W.HWND], W.BOOL)
        quit_message = signature(user, "PostQuitMessage", [C.c_int], None)
        taskbar_created = signature(user, "RegisterWindowMessageW", [W.LPCWSTR], W.UINT)("TaskbarCreated")
        load_icon = signature(user, "LoadIconW", [W.HINSTANCE, C.c_void_p], W.HICON)
        notify = signature(shell, "Shell_NotifyIconW", [W.DWORD, C.POINTER(Notify)], W.BOOL)
        get_message = signature(user, "GetMessageW", [C.POINTER(W.MSG), W.HWND, W.UINT, W.UINT], C.c_int)
        translate = signature(user, "TranslateMessage", [C.POINTER(W.MSG)], W.BOOL)
        dispatch = signature(user, "DispatchMessageW", [C.POINTER(W.MSG)], LRESULT)

        data = Notify()
        callback = 0x8001

        @WNDPROC
        def window_proc(hwnd, msg, wp, lp):
            if msg == callback:
                if lp in (0x0202, 0x0205):  # left/right click opens controls
                    self.show()
                return 0
            if taskbar_created and msg == taskbar_created:
                self.available = bool(notify(0, C.byref(data)))
                if not self.available:
                    self.show()
                return 0
            if msg == 0x0010:  # WM_CLOSE
                destroy(hwnd)
                return 0
            if msg == 0x0002:  # WM_DESTROY
                notify(2, C.byref(data))
                quit_message(0)
                return 0
            return default(hwnd, msg, wp, lp)

        name = f"TeleDriveTray-{os.getpid()}"
        module = get_module(None)
        klass = WindowClass()
        klass.lpfnWndProc, klass.hInstance, klass.lpszClassName = window_proc, module, name
        if not register(C.byref(klass)):
            return
        try:
            hwnd = create(0, name, "TeleDrive", 0, 0, 0, 0, 0, None, None, module, None)
            if not hwnd:
                return
            self.hwnd = hwnd
            data.cbSize, data.hWnd, data.uID = C.sizeof(data), hwnd, 1
            data.uFlags, data.uCallbackMessage = 7, callback
            data.hIcon, data.szTip = load_icon(None, C.c_void_p(32512)), "TeleDrive — open controls"
            self.available = bool(notify(0, C.byref(data)))
            self.ready.set()
            if not self.available:
                destroy(hwnd)
                return
            message = W.MSG()
            while get_message(C.byref(message), None, 0, 0) > 0:
                translate(C.byref(message))
                dispatch(C.byref(message))
        finally:
            self.hwnd = None
            self.available = False
            unregister(name, module)

    def close(self):
        if self.hwnd and os.name == "nt":
            post = C.WinDLL("user32").PostMessageW
            post.argtypes = [W.HWND, W.UINT, W.WPARAM, W.LPARAM]
            post.restype = W.BOOL
            post(self.hwnd, 0x0010, 0, 0)
            self.thread.join(timeout=2)
