"""Send a normal interrupt to the dedicated console of our own mount child."""
import ctypes
from ctypes import wintypes
import os
import sys


def interrupt_child(pid):
    if os.name != "nt" or type(pid) is not int or pid <= 0:
        return False
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.AttachConsole.argtypes = [wintypes.DWORD]
    kernel.AttachConsole.restype = wintypes.BOOL
    kernel.GetConsoleProcessList.argtypes = [ctypes.POINTER(wintypes.DWORD), wintypes.DWORD]
    kernel.GetConsoleProcessList.restype = wintypes.DWORD
    kernel.GenerateConsoleCtrlEvent.argtypes = [wintypes.DWORD, wintypes.DWORD]
    kernel.GenerateConsoleCtrlEvent.restype = wintypes.BOOL
    kernel.SetConsoleCtrlHandler.argtypes = [ctypes.c_void_p, wintypes.BOOL]
    kernel.SetConsoleCtrlHandler.restype = wintypes.BOOL
    kernel.FreeConsole()
    if not kernel.AttachConsole(pid):
        return False
    try:
        # Never interrupt an ordinary console shared with unrelated processes.
        processes = (wintypes.DWORD * 4)()
        count = kernel.GetConsoleProcessList(processes, len(processes))
        if count != 2 or set(processes[:count]) != {pid, os.getpid()}:
            return False
        if not kernel.SetConsoleCtrlHandler(None, True):
            return False
        if not kernel.GenerateConsoleCtrlEvent(0, 0):
            return False
        import time
        time.sleep(0.5)
        return True
    finally:
        kernel.FreeConsole()


if __name__ == "__main__":
    sys.exit(0 if len(sys.argv) == 2 and sys.argv[1].isdigit()
             and interrupt_child(int(sys.argv[1])) else 1)
