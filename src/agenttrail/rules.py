"""The five built-in rules, evaluated over the ordered actions of one log."""

from __future__ import annotations

import posixpath
from collections import defaultdict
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


def evaluate(
    file: str, events: Iterable[tuple[Event, list[Action]]], window: int = DEFAULT_WINDOW
) -> Iterator[Finding]:
    """Yield findings in event order. A window of N links events up to N apart."""
    reads: list[Step] = []
    sources: list[Step] = []
    for event, actions in events:
        reads = [step for step in reads if event.index - step[0].index <= window]
        sources = [step for step in sources if event.index - step[0].index <= window]
        found: dict[tuple[str, str], Finding] = {}

        def report(rule_id: str, message: str, steps: list[Step]) -> None:
            # Nested scripts can surface one download-and-run in several ways.
            key = (rule_id, "" if rule_id == "AT002" else message)
            if key not in found:
                found[key] = _finding(rule_id, file, message, steps)

        by_name: defaultdict[str, list[Step]] = defaultdict(list)
        for step in sources:
            by_name[_basename(step)].append(step)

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
                sources.append(step)
                by_name[_basename(step)].append(step)
            elif action.kind == "run":
                name = _basename(step)
                chain = [s for s in by_name.get(name, ()) if paths.same_file(s[1].value, action.value)]
                if chain:
                    verbs = dict.fromkeys(_VERBS[source.kind] for _, source in chain)
                    message = f"{' and '.join(verbs)} {action.value}, then executes it"
                    report("AT005", message[0].upper() + message[1:], [*chain, step])
                    # Reported once: re-running the same file adds no information.
                    used = {id(s) for s in chain}
                    by_name[name] = [s for s in by_name[name] if id(s) not in used]
                    sources = [s for s in sources if id(s) not in used]
        yield from sorted(found.values(), key=lambda finding: finding.rule_id)


_VERBS = {"fetch": "downloads", "write": "writes", "mark": "makes executable"}


def _basename(step: Step) -> str:
    return posixpath.basename(step[1].value).lower()


def _finding(rule_id: str, file: str, message: str, steps: list[Step]) -> Finding:
    rule = RULES[rule_id]
    # One evidence entry per event; the last step is what completed the pattern.
    latest = {event.index: (event, action) for event, action in steps}
    evidence = [
        Evidence(event.index, event.line, clean(event.tool, 60), clean(action.excerpt, EXCERPT_LIMIT))
        for event, action in latest.values()
    ]
    return Finding(rule.id, rule.title, rule.severity, clean(file), clean(message, 400), evidence)
