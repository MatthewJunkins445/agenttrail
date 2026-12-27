"""Render a Report as text or JSON, and map it to an exit code."""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Iterable
from typing import Any

from agenttrail import __version__
from agenttrail.loader import LogWarning
from agenttrail.sanitize import clean_name
from agenttrail.scanner import Report

SEVERITIES = ("critical", "high", "medium", "low")
EXIT_CODES = {"critical": 3, "high": 2, "medium": 1, "low": 1}
EXIT_ERROR = 4

_WARNING_TEXT = {
    "malformed-json": "line(s) skipped: malformed or truncated JSON",
    "non-object": "line(s) skipped: JSON value is not an object",
    "oversized-line": "line(s) skipped: over the per-line byte cap",
    "oversized-file": "file not fully read: over the per-file byte cap",
    "analysis-truncated": "command(s) too large or deeply nested to analyze completely",
    "symlink-outside-root": "link skipped: resolves outside the target",
    "broken-symlink": "link skipped: broken or cyclic",
    "not-a-regular-file": "skipped: not a regular file",
    "unreadable-file": "skipped: cannot be read",
    "unreadable-directory": "directory skipped: cannot be read",
}


def severity_exit_code(severities: Iterable[str]) -> int:
    return max((EXIT_CODES[severity] for severity in severities), default=0)


def exit_code(report: Report) -> int:
    """A scan that read nothing is an error, never a clean result."""
    if not report.files_scanned:
        return EXIT_ERROR
    return severity_exit_code(finding.severity for finding in report.findings)


def to_json(report: Report) -> str:
    counts = Counter(finding.severity for finding in report.findings)
    data: dict[str, Any] = {
        "schema_version": 1,
        "tool": "agenttrail",
        "version": __version__,
        "target": clean_name(report.target),
        "summary": {
            "files_scanned": report.files_scanned,
            "files_skipped": report.files_skipped,
            "lines_skipped": report.lines_skipped,
            "events": report.events,
            "findings": len(report.findings),
            "by_severity": {severity: counts[severity] for severity in SEVERITIES},
            "max_severity": next((s for s in SEVERITIES if counts[s]), None),
            "exit_code": exit_code(report),
        },
        "findings": [
            {
                "rule_id": finding.rule_id,
                "title": finding.title,
                "severity": finding.severity,
                "file": finding.file,
                "message": finding.message,
                "event_indices": finding.event_indices,
                "evidence": [
                    {"event_index": e.event_index, "line": e.line, "tool": e.tool, "excerpt": e.excerpt}
                    for e in finding.evidence
                ],
            }
            for finding in report.findings
        ],
        "warnings": [
            {
                "kind": warning.kind,
                "file": clean_name(warning.file),
                "count": warning.count,
                "first_lines": warning.lines,
                "message": _WARNING_TEXT[warning.kind],
            }
            for warning in report.warnings
        ],
    }
    return json.dumps(data, indent=2)


def to_text(report: Report) -> str:
    out = [
        f"AgentTrail {__version__} - {clean_name(report.target)}",
        f"Files scanned: {report.files_scanned}, skipped: {report.files_skipped}"
        f" | Tool calls: {report.events} | Lines skipped: {report.lines_skipped}",
        "",
    ]
    for finding in report.findings:
        indices = ", ".join(f"#{index}" for index in finding.event_indices)
        out += [
            f"[{finding.severity.upper()}] {finding.rule_id} {finding.title}",
            f"  {finding.message}",
            f"  {finding.file}: events {indices}",
            *(f"    #{e.event_index} line {e.line} {e.tool}: {e.excerpt}" for e in finding.evidence),
            "",
        ]
    if report.warnings:
        out += ["Warnings:", *(f"  {_warning_line(warning)}" for warning in report.warnings), ""]
    if not report.files_scanned:
        out.append("Error: no .jsonl file could be scanned.")
    elif report.findings:
        counts = Counter(finding.severity for finding in report.findings)
        breakdown = ", ".join(f"{counts[s]} {s}" for s in SEVERITIES if counts[s])
        out.append(f"{len(report.findings)} finding(s): {breakdown}")
    else:
        out.append("No findings.")
    return "\n".join(out)


def _warning_line(warning: LogWarning) -> str:
    where = ""
    if warning.lines:
        more = ", ..." if warning.count > len(warning.lines) else ""
        where = f" (line {', '.join(map(str, warning.lines))}{more})"
    text = _WARNING_TEXT[warning.kind]
    return f"{clean_name(warning.file)}: {warning.kind} x{warning.count}: {text}{where}"
