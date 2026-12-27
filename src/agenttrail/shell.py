"""A small, tolerant, quote-aware reader for POSIX shell and PowerShell text.

It never runs or expands anything. Its purpose is to tell a command from text
that only mentions one: quoted strings, comments and heredoc bodies stay data.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

MAX_DEPTH = 8
MAX_CHARS = 16 << 20
MAX_JOINED = 1 << 20

_PLAIN = re.compile(r"""[^\s\\'"`$<>|&;(){}#]+""")
_QUOTED_PLAIN = re.compile(r"""[^"\\`$]+""")
_REDIRECT = re.compile(r"&>>|&>|<<<|<<-|<<|<>|>>|>\||>&|<&|<|>")
_HEREDOC = re.compile(r"""<<(-?)[ \t]*(?:'([^'\n]+)'|"([^"\n]+)"|\\?([\w.-]+))""")


class Budget:
    """Bounds total work per tool call; `exhausted` marks an incomplete analysis.

    Both allowances scale with the command, so a log of many small commands
    cannot buy more work than its size justifies.
    """

    def __init__(self, size: int) -> None:
        allowance = 64 * size + (16 << 10)
        self.chars = min(MAX_CHARS, allowance)
        self.joined = min(MAX_JOINED, allowance)
        self.exhausted = False

    def join(self, chars: int) -> bool:
        """Charge for copying a directory in front of one more path."""
        self.joined -= chars
        if self.joined < 0:
            self.exhausted = True
        return self.joined >= 0

    def take(self, chars: int, depth: int) -> bool:
        self.chars -= chars
        if self.chars < 0 or depth > MAX_DEPTH:
            self.exhausted = True
            return False
        return True


@dataclass
class Sub:
    """A nested script: kind is "cmd" $(..), "proc" <(..) or "group" (..) / {..}."""

    kind: str
    pipelines: list[Pipeline]


@dataclass
class Word:
    text: str
    subs: list[Sub] = field(default_factory=list)
    pure: bool = False  # The word is exactly one Sub and nothing else.


@dataclass
class Command:
    words: list[Word] = field(default_factory=list)
    redirects: list[tuple[str, Word]] = field(default_factory=list)
    heredocs: list[str] = field(default_factory=list)
    # The last redirect of standard input, as (operator, target or delimiter).
    stdin: tuple[str, Word] | None = None


@dataclass
class Pipeline:
    commands: list[Command]
    raw: str


def parse(text: str, powershell: bool, budget: Budget, depth: int = 0) -> list[Pipeline]:
    if not budget.take(len(text), depth):
        return []
    return _Parser(text, powershell, budget, depth).parse()


class _Parser:
    def __init__(self, text: str, powershell: bool, budget: Budget, depth: int) -> None:
        self.text = text
        self.ps = powershell
        self.budget = budget
        self.depth = depth
        self.pipelines: list[Pipeline] = []
        self.start = 0
        self.commands: list[Command] = []
        self.command = Command()
        self.pieces: list[str] = []
        self.subs: list[Sub] = []
        self.in_word = False
        self.redirect: str | None = None
        self.redirects_stdin = False
        self.heredocs: list[tuple[Command, str, bool]] = []
        self.last_brace = text.rfind("}")

    # -- building -----------------------------------------------------------

    def add(self, piece: str) -> None:
        self.pieces.append(piece)
        self.in_word = True

    def add_sub(self, kind: str, start: int, inner: str, end: int) -> int:
        self.subs.append(Sub(kind, parse(inner, self.ps, self.budget, self.depth + 1)))
        self.add(self.text[start:end])
        return end

    def end_word(self) -> None:
        if not self.in_word:
            return
        word = Word("".join(self.pieces), self.subs, len(self.subs) == 1 == len(self.pieces))
        self.pieces, self.subs, self.in_word = [], [], False
        if self.redirect is not None and self.redirects_stdin:
            self.command.stdin = (self.redirect, word)
        if self.redirect is None:
            self.command.words.append(word)
        elif self.redirect in ("<<", "<<-"):
            self.heredocs.append((self.command, word.text, self.redirect == "<<-"))
        else:
            self.command.redirects.append((self.redirect, word))
        self.redirect = None

    def end_command(self) -> None:
        self.end_word()
        self.redirect = None
        if self.command.words or self.command.redirects:
            self.commands.append(self.command)
        self.command = Command()

    def end_pipeline(self, at: int, resume: int) -> None:
        self.end_command()
        if self.commands:
            self.pipelines.append(Pipeline(self.commands, self.text[self.start : at].strip()))
        self.commands = []
        self.start = resume

    # -- scanning -----------------------------------------------------------

    def parse(self) -> list[Pipeline]:
        text, size, i = self.text, len(self.text), 0
        while i < size:
            if plain := _PLAIN.match(text, i):
                self.add(plain[0])
                i = plain.end()
            else:
                i = self.special(i, text[i])
        self.end_pipeline(size, size)
        return self.pipelines

    def special(self, i: int, c: str) -> int:
        text = self.text
        following = text[i + 1 : i + 2]
        if c == "\n":
            return self.newline(i)
        if c.isspace():
            self.end_word()
            return i + 1
        if c == "\\" or c == "`":
            return self.escape_or_backtick(i, c, following)
        if c == "'":
            return self.single_quoted(i)
        if c == '"':
            return self.double_quoted(i)
        if c == "$":
            if following == "(":
                end, close = _match(text, i + 2, ")", self.ps)
                return self.add_sub("cmd", i, text[i + 2 : end], close)
            if following in ("'", '"') and not self.ps:
                return i + 1  # $'..' and $".." quote like plain strings here.
            if following == "{" and i < self.last_brace:
                end = text.index("}", i)
                self.add(text[i : end + 1])
                return end + 1
            self.add(c)
            return i + 1
        if c == "#":
            if self.in_word:
                self.add(c)
                return i + 1
            end = text.find("\n", i)
            return len(text) if end < 0 else end
        if c in "<>" and following == "(" and not self.ps:
            end, close = _match(text, i + 2, ")", self.ps)
            return self.add_sub("proc", i, text[i + 2 : end], close)
        if c in "<>" or (c == "&" and following == ">"):
            return self.redirection(i)
        if c in "|&;)":
            return self.operator(i, c, following)
        if c == "(" or (c == "{" and (self.ps or (not self.in_word and following.isspace()))):
            end, close = _match(text, i + 1, ")" if c == "(" else "}", self.ps)
            return self.add_sub("group", i, text[i + 1 : end], close)
        self.add(c)
        return i + 1

    def newline(self, i: int) -> int:
        self.end_word()
        # After "a |" the pipeline continues on the next line.
        if not (self.commands and not self.command.words and not self.command.redirects):
            self.end_pipeline(i, i + 1)
        i += 1
        for command, delimiter, dash in self.heredocs:
            body = i
            body_end, i = _heredoc_end(self.text, i, delimiter, dash)
            command.heredocs.append(self.text[body:body_end])
            if not self.commands:
                self.start = i
        self.heredocs = []
        return i

    def escape_or_backtick(self, i: int, c: str, following: str) -> int:
        if c == ("`" if self.ps else "\\"):
            if following == "\r" and self.text[i + 2 : i + 3] == "\n":
                return i + 3
            if following == "\n":
                return i + 2
            self.add(following)
            return i + 2
        if self.ps:
            self.add(c)
            return i + 1
        end = _backtick_end(self.text, i + 1)
        return self.add_sub("cmd", i, self.text[i + 1 : end], end + 1)

    def single_quoted(self, i: int) -> int:
        text = self.text
        closer = "'"
        if self.ps and self.pieces == ["@"] and text[i + 1 : i + 2] in ("\n", "\r"):
            closer = "\n'@"  # Literal here-string.
            self.pieces = []
        end = text.find(closer, i + 1)
        end = len(text) if end < 0 else end
        self.add(text[i + 1 : end])
        return end + len(closer)

    def double_quoted(self, i: int) -> int:
        text, size = self.text, len(self.text)
        escape = "`" if self.ps else "\\"
        self.in_word = True
        i += 1
        while i < size:
            if plain := _QUOTED_PLAIN.match(text, i):
                self.add(plain[0])
                i = plain.end()
                continue
            c = text[i]
            if c == '"':
                return i + 1
            if c == escape and i + 1 < size:
                following = text[i + 1]
                if following != "\n":
                    self.add(following if self.ps or following in '"\\$`' else c + following)
                i += 2
            elif c == "$" and text[i + 1 : i + 2] == "(":
                end, close = _match(text, i + 2, ")", self.ps)
                i = self.add_sub("cmd", i, text[i + 2 : end], close)
            elif c == "`" and not self.ps:
                end = _backtick_end(text, i + 1)
                i = self.add_sub("cmd", i, text[i + 1 : end], end + 1)
            else:
                self.add(c)
                i += 1
        return i

    def redirection(self, i: int) -> int:
        match = _REDIRECT.match(self.text, i)
        assert match is not None
        operator, end = match[0], match.end()
        stream_name = ""
        # "2>" and PowerShell's "*>" prefix the operator with a stream name.
        if self.in_word and not self.subs and re.fullmatch(r"\d|\*", "".join(self.pieces)):
            stream_name = "".join(self.pieces)
            self.pieces, self.in_word = [], False
        self.end_word()
        self.redirects_stdin = operator[0] == "<" and stream_name in ("", "0")
        if operator in (">&", "<&") and (stream := re.compile(r"\d+-?|-").match(self.text, end)):
            if self.redirects_stdin:
                self.command.stdin = None  # Unknown: it may restore the original.
            return stream.end()
        self.redirect = ">" if operator == ">&" else operator
        return end

    def operator(self, i: int, c: str, following: str) -> int:
        if c == "|" and following != "|":
            self.end_command()
            return i + (2 if following == "&" else 1)
        if c == "&" and self.ps and following != "&" and not (self.in_word or self.command.words):
            return i + 1  # PowerShell call operator.
        width = 2 if c in "|&" and following == c else 1
        self.end_pipeline(i, i + width)
        return i + width


def _backtick_end(text: str, i: int) -> int:
    while (i := text.find("`", i)) > 0 and text[i - 1] == "\\":
        i += 1
    return len(text) if i < 0 else i


def _heredoc_end(text: str, i: int, delimiter: str, dash: bool) -> tuple[int, int]:
    """Return (end of body, start of the text after the delimiter line)."""
    while i < len(text):
        end = text.find("\n", i)
        end = len(text) if end < 0 else end
        # Bounded slice: a body line can only equal the delimiter if it is short.
        if end - i <= len(delimiter) + 64:
            line = text[i:end].rstrip("\r")
            if (line.lstrip("\t") if dash else line) == delimiter:
                return i, min(end + 1, len(text))
        i = end + 1
    return len(text), len(text)


def _match(text: str, i: int, closer: str, ps: bool) -> tuple[int, int]:
    """Find the closer for a bracket opened just before i, in one linear pass.

    Returns (index of closer, index after it); unterminated input runs to the end.
    """
    size = len(text)
    escape = "`" if ps else "\\"
    stack = [closer]
    heredocs: list[tuple[str, bool]] = []
    interesting = re.compile(r"""[\\`"'$(){}<#\n]""")
    while found := interesting.search(text, i):
        i = found.start()
        c = text[i]
        top = stack[-1]
        i += 1
        if c == escape:
            i += 1
        elif top == '"':
            if c == '"':
                stack.pop()
            elif c == "$" and text[i : i + 1] == "(":
                stack.append(")")
                i += 1
        elif c == '"':
            stack.append('"')
        elif c == "'":
            end = text.find("'", i)
            i = size if end < 0 else end + 1
        elif c == "(" or (c == "{" and top == "}"):
            stack.append(")" if c == "(" else "}")
        elif c == top:
            stack.pop()
            if not stack:
                return i - 1, i
        elif c == "#" and text[i - 2].isspace():
            end = text.find("\n", i)
            i = size if end < 0 else end
        elif c == "<" and not ps:
            if text.startswith("<<", i):
                i += 2
            elif heredoc := _HEREDOC.match(text, i - 1):
                heredocs.append((heredoc[2] or heredoc[3] or heredoc[4], bool(heredoc[1])))
                i = heredoc.end()
        elif c == "\n":
            for delimiter, dash in heredocs:
                _, i = _heredoc_end(text, i, delimiter, dash)
            heredocs = []
    return size, size
