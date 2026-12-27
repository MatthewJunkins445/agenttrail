import json
import time
from pathlib import Path

import pytest

from agenttrail.scanner import scan

FIXTURES = Path(__file__).parent / "fixtures"


def call(tool, **inputs):
    """One Claude Code style assistant record holding a single tool call."""
    block = {"type": "tool_use", "name": tool, "input": inputs}
    return {"type": "assistant", "message": {"content": [block]}}


def write_log(path, records):
    lines = [r if isinstance(r, str) else json.dumps(r) for r in records]
    path.write_bytes(("\n".join(lines) + "\n").encode("utf-8"))
    return path


# Control-string introducers, C1 and 7-bit, that a hostile log may never terminate.
INTRODUCERS = [
    "\x90", "\x98", "\x9b", "\x9d", "\x9e", "\x9f",
    "\x1bP", "\x1bX", "\x1b[", "\x1b]", "\x1b^", "\x1b_",
    "\x90\x98\x9d\x9e\x9f", "\x9d\x9b0;", "\x1b]\x9d\x9d\x9d",
]  # fmt: skip


def growth(work, small, large):
    """How many times longer work(large) takes than work(small), best of several runs."""

    def best(argument):
        times = []
        for _ in range(3):
            start = time.perf_counter()
            work(argument)
            times.append(time.perf_counter() - start)
        return min(times)

    return best(large) / best(small)


@pytest.fixture
def run(tmp_path):
    """Scan the given steps; a plain string is a Bash command."""

    def _run(*steps, **options):
        records = [call("Bash", command=s) if isinstance(s, str) else s for s in steps]
        return scan(write_log(tmp_path / "s.jsonl", records), **options)

    return _run


@pytest.fixture
def hits(run):
    """Like run, but returns [(rule_id, event_indices)]."""

    def _hits(*steps, **options):
        return [(f.rule_id, f.event_indices) for f in run(*steps, **options).findings]

    return _hits
