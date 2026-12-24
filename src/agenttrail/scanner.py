"""Tie discovery, loading and rules together."""

from __future__ import annotations

import os
from collections.abc import Iterator
from dataclasses import dataclass, field

from agenttrail.actions import Action, actions_for
from agenttrail.loader import (
    DEFAULT_MAX_FILE_BYTES,
    DEFAULT_MAX_LINE_BYTES,
    Event,
    LogFile,
    LogWarning,
    Warnings,
    discover,
)
from agenttrail.rules import DEFAULT_WINDOW, Finding, evaluate


@dataclass
class Report:
    target: str
    files_scanned: int = 0
    files_skipped: int = 0
    lines_skipped: int = 0
    events: int = 0
    findings: list[Finding] = field(default_factory=list)
    warnings: list[LogWarning] = field(default_factory=list)


def scan(
    target: str | os.PathLike[str],
    window: int = DEFAULT_WINDOW,
    max_line_bytes: int = DEFAULT_MAX_LINE_BYTES,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> Report:
    """Scan a log file or directory. Raises TargetError if target is unusable."""
    warnings = Warnings()
    report = Report(os.fspath(target))

    def with_actions(log: LogFile) -> Iterator[tuple[Event, list[Action]]]:
        for event in log.events():
            report.events += 1
            actions, complete = actions_for(event)
            if not complete:
                warnings.add("analysis-truncated", log.name, event.line)
            yield event, actions

    for path, name in discover(report.target, warnings):
        log = LogFile(path, name, warnings, max_line_bytes, max_file_bytes)
        report.findings += evaluate(name, with_actions(log), window)
        report.lines_skipped += log.lines_skipped
        if log.scanned:
            report.files_scanned += 1
        else:
            report.files_skipped += 1
    report.warnings = warnings.sorted()
    return report
