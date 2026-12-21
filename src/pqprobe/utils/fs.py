from __future__ import annotations

import os
from collections.abc import Iterator
from pathlib import Path

DEFAULT_MAX_BYTES = 512 * 1024


def resolve_under_root(root: Path, relative: str) -> Path:
    """Resolve an absolute-style Linux path (e.g. '/etc/ssh') safely under root."""
    rel = relative.lstrip("/\\")
    base = root.resolve()
    candidate = (base / rel).resolve()
    try:
        candidate.relative_to(base)
    except ValueError as exc:
        raise ValueError(f"path escapes root boundary: {relative}") from exc
    return candidate


def read_text_bounded(path: Path, max_bytes: int = DEFAULT_MAX_BYTES) -> str | None:
    """Read a text file safely without following symlinks when O_NOFOLLOW is supported."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    try:
        raw = os.read(fd, max_bytes)
    except OSError:
        return None
    finally:
        os.close(fd)
    return raw.decode("utf-8", errors="replace")


def read_head_text(path: Path, max_bytes: int = 512) -> str | None:
    return read_text_bounded(path, max_bytes=max_bytes)


def iter_files_safe(
    directory: Path,
    suffixes: tuple[str, ...] | None = None,
    max_files: int = 500,
) -> Iterator[Path]:
    """Walk directory without following symlinks and cap file count to avoid DoS."""
    if not directory.is_dir():
        return
    seen = 0
    for dirpath, dirnames, filenames in os.walk(directory, followlinks=False):
        dirnames.sort()
        filenames.sort()
        base = Path(dirpath)
        for name in filenames:
            if suffixes and not name.lower().endswith(suffixes):
                continue
            path = base / name
            if path.is_symlink():
                continue
            yield path
            seen += 1
            if seen >= max_files:
                return


def display_path(path: Path, root: Path) -> str:
    """Format a path relative to an audit root as a Linux-style absolute path."""
    try:
        rel = path.resolve().relative_to(root.resolve())
        return "/" + rel.as_posix()
    except ValueError:
        return str(path)


def is_group_or_world_readable(path: Path) -> bool:
    if os.name == "nt":
        return False
    try:
        mode = path.stat().st_mode
    except OSError:
        return False
    return bool(mode & 0o044)
