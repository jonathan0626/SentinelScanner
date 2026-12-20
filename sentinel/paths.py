"""Filesystem boundary used by the CLI only. No uploads touch this module."""

from __future__ import annotations

import os
import stat
from collections.abc import Iterable, Iterator
from pathlib import Path

from .engine import MAX_FILE_BYTES, Report, make_report, scan_bytes, skipped

MAX_FILES = 512
MAX_TOTAL_BYTES = 256 * 1024 * 1024
MAX_ENTRIES = 4_096
MAX_DEPTH = 64
ENTRY_LIMIT_NOTICE = "Too many directory entries. Select a smaller subtree."


class ScanLimitError(ValueError):
    """The whole selection exceeded a bound. Do not present a partial result."""


def _link(info: os.stat_result) -> bool:
    # Reparse points include Windows junctions, not just symbolic links.
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    )


def _unsafe_root(path: Path) -> bool:
    if os.name == "nt":
        if path.drive.startswith("\\\\") or ":" in str(path)[len(path.drive):]:
            return True  # UNC paths, device prefixes, alternate data streams
    return any(_link(parent.lstat()) for parent in reversed(path.parents))


def _walk(roots: Iterable[Path]) -> Iterator[tuple[Path, os.stat_result | None]]:
    """Stable depth-first order. Never open a link, junction, pipe or device."""
    remaining = MAX_ENTRIES

    def visit(path: Path, depth: int) -> Iterator[tuple[Path, os.stat_result | None]]:
        nonlocal remaining
        if depth > MAX_DEPTH:
            raise ScanLimitError("Folder depth exceeds 64. Select a smaller subtree.")
        remaining -= 1
        if remaining < 0:
            raise ScanLimitError(ENTRY_LIMIT_NOTICE)
        try:
            if not depth and _unsafe_root(path):
                yield path, None
                return
            info = path.lstat()
            if _link(info) or not stat.S_ISDIR(info.st_mode):
                yield path, info
                return
            children: list[Path] = []
            with os.scandir(path) as entries:
                for entry in entries:
                    if len(children) >= remaining:
                        raise ScanLimitError(ENTRY_LIMIT_NOTICE)
                    children.append(path / entry.name)
        except OSError:
            yield path, None
            return
        for child in sorted(children, key=lambda item: (item.name.casefold(), item.name)):
            yield from visit(child, depth + 1)

    for root in roots:
        yield from visit(root, 0)


def _read(path: Path, info: os.stat_result) -> bytes:
    # Verify the opened file before reading, even where O_NOFOLLOW is unavailable.
    flags = os.O_RDONLY
    for name in ("O_NOFOLLOW", "O_NONBLOCK", "O_BINARY"):
        flags |= getattr(os, name, 0)
    fd = os.open(path, flags)
    try:
        opened = os.fstat(fd)
        if not stat.S_ISREG(opened.st_mode) or not os.path.samestat(opened, info):
            raise OSError("File replaced")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            data = stream.read(MAX_FILE_BYTES + 1)
        end = os.fstat(fd)
        if len(data) != info.st_size or end.st_mtime_ns != info.st_mtime_ns:
            raise OSError("File changed")
        return data
    finally:
        os.close(fd)


def scan_paths(roots: Iterable[Path]) -> Report:
    results = []
    remaining = MAX_TOTAL_BYTES
    for path, info in _walk(roots):
        if len(results) >= MAX_FILES:
            raise ScanLimitError("At most 512 files per scan. Split the selection.")
        name = path.name or "Unnamed item"
        if info is None:
            result = skipped(name, 0, "Path is unavailable or unsupported.")
        elif _link(info):
            result = skipped(name, 0, "Links and junctions are not followed.")
        elif not stat.S_ISREG(info.st_mode):
            result = skipped(name, 0, "Only regular files are supported.")
        elif info.st_size > MAX_FILE_BYTES:
            result = skipped(name, info.st_size, "File exceeds the 8 MiB limit.")
        elif info.st_size > remaining:
            raise ScanLimitError("At most 256 MiB per scan. Split the selection.")
        else:
            remaining -= info.st_size
            try:
                data = _read(path, info)
            except OSError:
                result = skipped(name, info.st_size, "Unreadable or changed during scanning.")
            else:
                result = scan_bytes(name, data)
                del data
        results.append(result)
    return make_report(results, "cli")
