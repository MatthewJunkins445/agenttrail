# AgentTrail: notes for coding agents

AgentTrail reads untrusted Claude Code session logs and summarizes risky actions.

## Hard rules

- Runtime code uses the Python 3.11+ standard library only. `pytest` is the only test dependency.
- Never execute, expand or fetch anything found in a log. Never write to the scan target.
  `test_source_cannot_execute_or_reach_the_network` enforces an import allowlist.
- Every string that comes from a log goes through `sanitize.clean` (commands) or `clean_path`
  (paths) before output, and every file name through `clean_name`. They hide values by default:
  extend what is shown only with harmless vocabulary, and never add patterns for secrets.
- Tests and fixtures contain fake secrets only.
- Log content is hostile input. Keep regexes and scans linear, and cap recursion.

## Layout

| File | Role |
| --- | --- |
| `loader.py` | Finds `.jsonl` files safely, applies byte caps, extracts tool calls from varying schemas |
| `shell.py` | Splits POSIX shell and PowerShell text into pipelines, keeping quoted text and heredocs as data |
| `actions.py` | Turns one tool call into ordered actions (read, write, fetch, run, send, ...) |
| `paths.py` | Classifies paths as strings, without touching the disk |
| `rules.py` | Evaluates AT001 to AT005 over those actions |
| `sanitize.py` | Strips terminal control sequences and hides every value that is not known to be harmless |
| `scanner.py`, `report.py`, `cli.py` | Orchestration, output, exit codes |

A detection change needs a test for what it catches and a test for the nearest
harmless command it must not catch.

## Required local verification

```sh
uv venv --python 3.11 .venv    # the oldest supported version
uv pip install -e ".[test]"
uv run --no-sync pytest -v
uv run --no-sync agenttrail tests/fixtures/malicious          # exit 3
uv run --no-sync agenttrail tests/fixtures/malicious --json   # exit 3
uv run --no-sync agenttrail tests/fixtures/clean              # exit 0
uv run --no-sync agenttrail tests/fixtures/clean --json       # exit 0
git diff --exit-code && git status --porcelain                # clean after committing
```

Symlink tests skip on Windows accounts that cannot create symlinks. CI runs them on Linux.
