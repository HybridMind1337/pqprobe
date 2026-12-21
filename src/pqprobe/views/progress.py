from __future__ import annotations

import sys
import threading
import time
from typing import TextIO

from pqprobe.views.ansi import (
    BOLD_CYAN,
    DIM,
    FG_CYAN,
    FG_GRAY,
    enable_windows_vt,
    paint,
    supports_unicode,
)

_SPINNER_UNICODE = ("⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏")
_SPINNER_ASCII = ("-", "\\", "|", "/")


class TerminalProgress:
    """Thread-safe stderr progress bar that never pollutes stdout pipelines."""

    def __init__(
        self,
        enabled: bool = True,
        color: bool = True,
        stream: TextIO | None = None,
    ) -> None:
        self._stream = stream if stream is not None else sys.stderr
        self._enabled = enabled and bool(getattr(self._stream, "isatty", lambda: False)())
        self._color = color and self._enabled
        self._unicode = supports_unicode(self._stream)
        self._lock = threading.Lock()
        self._start = time.monotonic()
        self._tick = 0
        self._active = False
        if self._color:
            enable_windows_vt()

    def update(self, done: int, total: int, label: str = "") -> None:
        if not self._enabled or total <= 0:
            return
        with self._lock:
            self._active = True
            frames = _SPINNER_UNICODE if self._unicode else _SPINNER_ASCII
            spin = frames[self._tick % len(frames)]
            self._tick += 1

            ratio = max(0.0, min(1.0, done / total))
            width = 20
            filled = round(ratio * width)
            fill_ch = "█" if self._unicode else "#"
            empty_ch = "░" if self._unicode else "-"
            bar = (
                paint(fill_ch * filled, FG_CYAN, self._color)
                + paint(empty_ch * (width - filled), FG_GRAY, self._color)
            )
            elapsed = time.monotonic() - self._start
            short_label = (label[:36] + "...") if len(label) > 39 else label
            pct = int(ratio * 100)
            line = (
                f"\r\033[K{paint(spin, BOLD_CYAN, self._color)} "
                f"{bar} {pct:3d}% ({done}/{total}) "
                f"{paint(f'{elapsed:.1f}s', DIM, self._color)}  {short_label}"
            )
            self._stream.write(line)
            self._stream.flush()

    def finish(self) -> None:
        if not self._enabled:
            return
        with self._lock:
            if self._active:
                self._stream.write("\r\033[K")
                self._stream.flush()
                self._active = False
