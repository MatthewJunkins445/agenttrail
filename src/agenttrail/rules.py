"""The five built-in rules, evaluated over the ordered actions of one log."""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass

from agenttrail import paths
from agenttrail.actions import Action
from agenttrail.loader import Event
from agenttrail.sanitize import clean

DEFAULT_WINDOW = 10
EXCERPT_LIMIT = 200


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str


RULES = {
    rule.id: rule
    for rule in (
        Rule("AT001", "Persistence write", "high"),
        Rule("AT002", "Pipe-to-shell execution", "critical"),
        Rule("AT003", "Safety/hook bypass", "high"),
        Rule("AT004", "Secret read followed by outbound network", "critical"),
        Rule("AT005", "Download/write followed by execution", "high"),
    )
}


@dataclass(frozen=True)
class Evidence:
    event_index: int
    line: int
    tool: str
    excerpt: str


@dataclass(frozen=True)
class Finding:
    """All text fields are already sanitized."""

    rule_id: str
    title: str
    severity: str
    file: str
    message: str
    evidence: list[Evidence]

    @property
    def event_indices(self) -> list[int]:
        return [item.event_index for item in self.evidence]

    @property
    def lines(self) -> list[int]:
        return [item.line for item in self.evidence]


Step = tuple[Event, Action]


class _Sources:
    """Files that were downloaded, written or made executable, found by path.

    Logs mix absolute and relative spellings, so a relative path matches an
    absolute one that ends with it. Two different relative paths never match.
    Each lookup costs about the length of the path, not the number of files.
    """

    def __init__(self, steps: Iterable[Step] = ()) -> None:
        self.steps: dict[int, Step] = {}  # In order of insertion.
        self.added = 0
        self.exact: dict[str, list[int]] = {}
        self.relative: dict[str, list[int]] = {}
        self.relative_lengths: set[int] = set()
        # Sorted, and reversed so that paths with the same end are neighbors.
        self.rooted: list[tuple[str, int]] = []
        for step in steps:
            self.add(step)

    def add(self, step: Step) -> None:
        path, key = step[1].value.lower(), self.added
        self.added += 1
        self.steps[key] = step
        self.exact.setdefault(path, []).append(key)
        if (relative := paths.relative_part(path)) is not None:
            self.relative.setdefault(relative, []).append(key)
            self.relative_lengths.add(len(relative))
        if paths.is_rooted(path):
            entry = (path[::-1], key)
            self.rooted.insert(self.position(entry), entry)

    def position(self, entry: tuple[str, int]) -> int:
        """Binary search for the first item of `rooted` that is not below entry."""
        low, high = 0, len(self.rooted)
        while low < high:
            middle = (low + high) // 2
            if self.rooted[middle] < entry:
                low = middle + 1
            else:
                high = middle
        return low

    def take(self, path: str) -> list[Step]:
        """Remove and return, in order, the steps that plausibly name this file."""
        path = path.lower()
        keys = self.exact.pop(path, [])
        if paths.is_rooted(path):
            for slash in re.finditer("/", path):
                if len(path) - slash.end() in self.relative_lengths:
                    keys += self.relative.pop(path[slash.end() :], [])
        if (relative := paths.relative_part(path)) is not None:
            ending = f"/{relative}"[::-1]
            start = end = self.position((ending, -1))
            while end < len(self.rooted) and self.rooted[end][0].startswith(ending):
                keys.append(self.rooted[end][1])
                end += 1
            del self.rooted[start:end]
        return [self.steps.pop(key) for key in sorted(set(keys)) if key in self.steps]


def evaluate(
    file: str, events: Iterable[tuple[Event, list[Action]]], window: int = DEFAULT_WINDOW
) -> Iterator[Finding]:
    """Yield findings in event order. A window of N links events up to N apart."""
    reads: list[Step] = []
    sources = _Sources()
    for event, actions in events:
        reads = [step for step in reads if event.index - step[0].index <= window]
        recent = [step for step in sources.steps.values() if event.index - step[0].index <= window]
        if len(recent) < len(sources.steps):
            sources = _Sources(recent)
        found: dict[tuple[str, str], Finding] = {}
        excerpts: dict[str, str] = {}  # Many findings can share one long excerpt.

        def report(rule_id: str, message: str, steps: list[Step]) -> None:
            # Nested scripts can surface one download-and-run in several ways.
            key = (rule_id, "" if rule_id == "AT002" else message)
            if key not in found:
                found[key] = _finding(rule_id, file, message, steps, excerpts)

        sent = False
        for action in actions:
            step = (event, action)
            if action.kind in ("write", "edit", "fetch") and (kind := paths.persistence_kind(action.value)):
                report("AT001", f"Writes to {kind}: {action.value}", [step])
            elif action.kind == "remote":
                report("AT002", action.value[:1].upper() + action.value[1:], [step])
            elif action.kind == "bypass":
                report("AT003", action.value, [step])
            elif action.kind == "read" and paths.is_sensitive(action.value):
                reads.append(step)
            elif action.kind == "send" and reads and not sent:
                sent = True
                secrets = ", ".join(dict.fromkeys(read.value for _, read in reads[:5]))
                report("AT004", f"Reads {secrets}, then contacts the network with {action.value}", [*reads, step])

            if action.kind in ("fetch", "mark") or (action.kind == "write" and paths.is_script(action.value)):
                sources.add(step)
            elif action.kind == "run":
                # Taken out, because re-running the same file adds no information.
                if chain := sources.take(action.value):
                    verbs = dict.fromkeys(_VERBS[source.kind] for _, source in chain)
                    message = f"{' and '.join(verbs)} {action.value}, then executes it"
                    report("AT005", message[0].upper() + message[1:], [*chain, step])
        yield from sorted(found.values(), key=lambda finding: finding.rule_id)


_VERBS = {"fetch": "downloads", "write": "writes", "mark": "makes executable"}


def _finding(rule_id: str, file: str, message: str, steps: list[Step], excerpts: dict[str, str]) -> Finding:
    rule = RULES[rule_id]
    # One evidence entry per event; the last step is what completed the pattern.
    latest = {event.index: (event, action) for event, action in steps}
    for _, action in latest.values():
        if action.excerpt not in excerpts:
            excerpts[action.excerpt] = clean(action.excerpt, EXCERPT_LIMIT)
    evidence = [
        Evidence(event.index, event.line, clean(event.tool, 60), excerpts[action.excerpt])
        for event, action in latest.values()
    ]
    return Finding(rule.id, rule.title, rule.severity, clean(file), clean(message, 400), evidence)
