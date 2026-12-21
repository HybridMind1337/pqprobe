from __future__ import annotations

import os
import sys

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"

FG_RED = "\033[31m"
FG_GREEN = "\033[32m"
FG_YELLOW = "\033[33m"
FG_BLUE = "\033[34m"
FG_MAGENTA = "\033[35m"
FG_CYAN = "\033[36m"
FG_WHITE = "\033[97m"
FG_GRAY = "\033[90m"

BOLD_RED = "\033[1;31m"
BOLD_GREEN = "\033[1;32m"
BOLD_YELLOW = "\033[1;33m"
BOLD_CYAN = "\033[1;36m"
BOLD_WHITE = "\033[1;97m"

# Badge background/foreground styles
BG_RED = "\033[1;97;41m"
BG_GREEN = "\033[1;30;42m"
BG_YELLOW = "\033[1;30;43m"
BG_CYAN = "\033[1;30;46m"
BG_MAGENTA = "\033[1;97;45m"
BG_GRAY = "\033[1;97;100m"
BG_DARK_RED = "\033[1;97;101m"

_VT_ENABLED = False


def enable_windows_vt() -> None:
    """Enable ANSI escape processing in Windows consoles when attached to a TTY."""
    global _VT_ENABLED
    if _VT_ENABLED or os.name != "nt":
        return
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        for handle_id in (-11, -12):  # STD_OUTPUT_HANDLE, STD_ERROR_HANDLE
            handle = kernel32.GetStdHandle(handle_id)
            mode = ctypes.c_uint32()
            if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
                kernel32.SetConsoleMode(handle, mode.value | 0x0004)
        _VT_ENABLED = True
    except Exception:
        pass


def supports_unicode(stream: object = None) -> bool:
    target = stream if stream is not None else sys.stdout
    enc = (getattr(target, "encoding", None) or "").lower()
    return "utf" in enc


def paint(text: str, code: str, enabled: bool) -> str:
    return f"{code}{text}{RESET}" if enabled else text


def badge(label: str, style: str, enabled: bool) -> str:
    if enabled:
        return f"{style} {label} {RESET}"
    return f"[{label}]"


def score_color(score: int) -> str:
    if score >= 85:
        return BOLD_GREEN
    if score >= 70:
        return BOLD_YELLOW
    return BOLD_RED


def progress_bar(ratio: float, width: int = 16, color: bool = True, unicode_ok: bool = True) -> str:
    clamped = max(0.0, min(1.0, ratio))
    filled = round(clamped * width)
    empty = width - filled
    fill_ch = "█" if unicode_ok else "#"
    empty_ch = "░" if unicode_ok else "-"
    fill_str = fill_ch * filled
    empty_str = empty_ch * empty
    if color:
        bar_col = score_color(round(clamped * 100))
        return f"{paint(fill_str, bar_col, True)}{paint(empty_str, FG_GRAY, True)}"
    return f"[{fill_str}{empty_str}]"
