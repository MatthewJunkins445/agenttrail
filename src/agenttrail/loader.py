"""Find and read session logs without trusting their names, size or schema."""

from __future__ import annotations

import json
import os
import stat
import sys
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from agenttrail.sanitize import clean_name

DEFAULT_MAX_LINE_BYTES = 1 << 20
DEFAULT_MAX_FILE_BYTES = 50 << 20

_NAME_KEYS = ("tool_name", "toolName", "tool", "name")
_INPUT_KEYS = ("input", "tool_input", "toolInput", "arguments", "args", "parameters", "params")
_FLAT_KEYS = ("command", "cmd", "file_path", "filePath", "path")


class TargetError(Exception):
    """The scan target itself cannot be used."""


@dataclass(frozen=True)
class Event:
    """One tool call. index counts tool calls within a file, from 0."""

    index: int
    line: int
    tool: str
    input: dict[str, Any]


@dataclass
class LogWarning:
    kind: str
    file: str
    count: int = 0
    lines: list[int] = field(default_factory=list)


class Warnings:
    """Problems aggregated per file and kind, so a hostile log cannot flood output."""

    MAX_LINES = 5

    def __init__(self) -> None:
        self._items: dict[tuple[str, str], LogWarning] = {}

    def add(self, kind: str, file: str, line: int | None = None) -> None:
        item = self._items.setdefault((file, kind), LogWarning(kind, file))
        item.count += 1
        if line is not None and len(item.lines) < self.MAX_LINES:
            item.lines.append(line)

    def sorted(self) -> list[LogWarning]:
        return [self._items[key] for key in sorted(self._items)]


def discover(target: str, warnings: Warnings) -> list[tuple[Path, str]]:
    """Return (resolved path, display name) for each log under target, sorted.

    A symlink is only honoured if it resolves inside the target root. Every
    entry is resolved, which also covers Windows junctions.
    """
    try:
        root = Path(target).resolve(strict=True)
        mode = root.stat().st_mode
    except (OSError, RuntimeError, ValueError) as error:
        raise TargetError(f"cannot read target: {clean_name(os.fspath(target))}") from error
    if not stat.S_ISDIR(mode):
        if root.suffix.lower() != ".jsonl":
            raise TargetError(f"target is not a .jsonl file or a directory: {clean_name(os.fspath(target))}")
        return [(root, Path(target).name)]

    found: set[Path] = set()
    pending = [root]
    while pending:
        directory = pending.pop()
        try:
            with os.scandir(directory) as entries:
                names = [entry.name for entry in entries]
        except OSError as error:
            if directory == root:
                raise TargetError(f"cannot read target: {clean_name(os.fspath(target))}") from error
            warnings.add("unreadable-directory", _label(directory, root))
            continue
        for name in names:
            entry = directory / name
            try:
                resolved = entry.resolve(strict=True)
                mode = resolved.stat().st_mode
            except (OSError, RuntimeError):
                kind = "broken-symlink" if entry.is_symlink() else "unreadable-file"
                warnings.add(kind, _label(entry, root))
                continue
            if not resolved.is_relative_to(root):
                warnings.add("symlink-outside-root", _label(entry, root))
            elif stat.S_ISDIR(mode):
                # In-root links are skipped: the real directory is walked anyway.
                if resolved == entry:
                    pending.append(entry)
            elif name.lower().endswith(".jsonl"):
                found.add(resolved)
    return sorted(((path, _label(path, root)) for path in found), key=lambda item: item[1])


def _label(path: Path, root: Path) -> str:
    return path.relative_to(root).as_posix()


class LogFile:
    """Streams the tool calls of one log; `scanned` says whether it was read."""

    def __init__(
        self, path: Path, name: str, warnings: Warnings, max_line_bytes: int, max_file_bytes: int
    ) -> None:
        self.name = name
        self.scanned = False
        self.lines_skipped = 0
        self._path = path
        self._warnings = warnings
        self._max_line = max_line_bytes
        self._max_file = max_file_bytes

    def events(self) -> Iterator[Event]:
        # discover() resolved this path. O_NOFOLLOW stops a link swapped in
        # since then, and O_NONBLOCK stops a FIFO from hanging the open.
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            with open(os.open(self._path, flags), "rb") as stream:
                info = os.fstat(stream.fileno())
                if not stat.S_ISREG(info.st_mode):
                    self._warnings.add("not-a-regular-file", self.name)
                    return
                if info.st_size > self._max_file:
                    self._warnings.add("oversized-file", self.name)
                    return
                self.scanned = True
                yield from self._parse(self._lines(stream))
        except OSError:
            self._warnings.add("unreadable-file", self.name)

    def _skip(self, kind: str, line: int) -> None:
        self.lines_skipped += 1
        self._warnings.add(kind, self.name, line)

    def _lines(self, stream: Any) -> Iterator[tuple[int, bytes]]:
        budget = self._max_file
        number = 0
        limit = min(self._max_line + 2, sys.maxsize)  # readline() rejects anything larger.
        while raw := stream.readline(limit):
            number += 1
            budget -= len(raw)
            oversized = len(raw.rstrip(b"\r\n")) > self._max_line
            # Discard the rest of a long line. At end of file there is no rest.
            tail = raw
            while not tail.endswith(b"\n") and (tail := stream.readline(1 << 16)):
                oversized = True
                budget -= len(tail)
            if budget < 0:  # The file grew after its size was checked.
                self._warnings.add("oversized-file", self.name)
                return
            if oversized:
                self._skip("oversized-line", number)
            else:
                yield number, raw

    def _parse(self, lines: Iterator[tuple[int, bytes]]) -> Iterator[Event]:
        index = 0
        seen: set[tuple[str, str, str]] = set()
        for number, raw in lines:
            text = raw.decode("utf-8-sig", errors="replace").strip()
            if not text:
                continue
            try:
                record = json.loads(text)
            except (ValueError, RecursionError):
                self._skip("malformed-json", number)
                continue
            if not isinstance(record, dict):
                self._skip("non-object", number)
                continue
            for block, tool, arguments in _tool_calls(record):
                # Resumed sessions replay earlier calls under the same id.
                call_id = block.get("id")
                if isinstance(call_id, str):
                    key = (call_id, tool, repr(arguments))
                    if key in seen:
                        continue
                    seen.add(key)
                yield Event(index, number, tool, arguments)
                index += 1


def _tool_calls(record: dict[str, Any]) -> Iterator[tuple[dict[str, Any], str, dict[str, Any]]]:
    blocks: list[Any] = [record]
    for holder in (record, record.get("message")):
        if isinstance(holder, dict):
            for key in ("content", "tool_calls"):
                if isinstance(holder.get(key), list):
                    blocks += holder[key]
    for block in blocks:
        if isinstance(block, dict) and (call := _as_call(block)):
            yield block, *call


def _as_call(block: dict[str, Any]) -> tuple[str, dict[str, Any]] | None:
    """Interpret a block as a tool call, across the layouts seen in the wild."""
    kind = str(block.get("type") or block.get("event") or "").lower()
    if any(word in kind for word in ("result", "output", "response")):
        return None
    for key in ("function", "tool"):  # {"tool": {"name": ..., "input": ...}}
        if isinstance(block.get(key), dict):
            block = block[key]
            break
    name_key = next((k for k in _NAME_KEYS if isinstance(block.get(k), str) and block[k]), None)
    if name_key is None:
        return None
    for key in _INPUT_KEYS:
        arguments = block.get(key)
        if isinstance(arguments, str):
            try:
                arguments = json.loads(arguments)
            except (ValueError, RecursionError):
                continue
        if isinstance(arguments, dict):
            return block[name_key], arguments
    looks_like_tool = name_key != "name" or "tool" in kind or "function" in kind
    if looks_like_tool and any(key in block for key in _FLAT_KEYS):
        return block[name_key], block
    return None
