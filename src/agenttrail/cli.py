"""Command-line entry point."""

from __future__ import annotations

import argparse
import re
import sys
from collections.abc import Callable
from typing import NoReturn

from agenttrail import __version__
from agenttrail.loader import DEFAULT_MAX_FILE_BYTES, DEFAULT_MAX_LINE_BYTES, TargetError
from agenttrail.report import EXIT_ERROR, exit_code, to_json, to_text
from agenttrail.rules import DEFAULT_WINDOW
from agenttrail.sanitize import HIDDEN, clean, printable
from agenttrail.scanner import scan


class _ArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        # argparse exits with 2 by default, which here means "high severity".
        self.print_usage(sys.stderr)
        # Messages quote what was typed, which may hold a secret too.
        message, separator, typed = message.partition("unrecognized arguments: ")
        message = re.sub(r"'.*'", HIDDEN, message, flags=re.S) + separator + clean(typed)
        self.exit(EXIT_ERROR, f"{self.prog}: error: {printable(message)}\n")


def _integer(minimum: int, maximum: int | None = None) -> Callable[[str], int]:
    def integer(text: str) -> int:
        value = int(text)
        if value < minimum:
            raise argparse.ArgumentTypeError(f"must be at least {minimum}")
        if maximum is not None and value > maximum:
            raise argparse.ArgumentTypeError(f"must be at most {maximum}")
        return value

    return integer


def _parser() -> argparse.ArgumentParser:
    parser = _ArgumentParser(
        prog="agenttrail",
        description="Summarize risky actions in Claude Code JSONL session logs. Offline and read-only.",
        epilog="exit codes: 0 clean, 1 low/medium, 2 high, 3 critical, 4 usage error or nothing could be scanned",
    )
    parser.add_argument("target", help="a .jsonl file, or a directory to search recursively")
    parser.add_argument("--json", action="store_true", help="print structured JSON instead of text")
    parser.add_argument(
        "--window",
        type=_integer(0),
        default=DEFAULT_WINDOW,
        metavar="N",
        help="how many tool calls apart the steps of a chain may be (default: %(default)s)",
    )
    parser.add_argument(
        "--max-line-bytes",
        type=_integer(1, sys.maxsize),
        default=DEFAULT_MAX_LINE_BYTES,
        metavar="N",
        help="default: %(default)s",
    )
    parser.add_argument(
        "--max-file-bytes",
        type=_integer(1, sys.maxsize),
        default=DEFAULT_MAX_FILE_BYTES,
        metavar="N",
        help="default: %(default)s",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        report = scan(args.target, args.window, args.max_line_bytes, args.max_file_bytes)
    except TargetError as error:
        print(f"agenttrail: error: {printable(str(error))}", file=sys.stderr)
        return EXIT_ERROR
    print(to_json(report) if args.json else to_text(report))
    return exit_code(report)


def entry() -> NoReturn:
    # Log text may not fit the console encoding (cp1252 on Windows).
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(errors="backslashreplace")  # type: ignore[union-attr]
    sys.exit(main())
