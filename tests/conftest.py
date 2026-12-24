import json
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
