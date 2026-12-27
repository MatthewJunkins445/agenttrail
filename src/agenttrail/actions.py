"""Reduce a tool call to an ordered list of security-relevant actions."""

from __future__ import annotations

import posixpath
import re
import shlex
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from agenttrail import paths
from agenttrail.loader import Event
from agenttrail.shell import Budget, Command, Pipeline, Sub, Word, parse

MAX_ACTIONS = 1000
MAX_EXCERPT = 16 << 10
MAX_WRAPPERS = 64


@dataclass(frozen=True)
class Action:
    """kind is one of:

    read, write, edit   value is a file path
    fetch, mark         value is a path that was downloaded / made executable
    run                 value is the path of an executed file
    send                value is the outbound network command
    remote, bypass      value describes the pipe-to-shell / skipped protection
    """

    kind: str
    value: str
    excerpt: str
    from_file_tool: bool = False  # The excerpt is a file path, not a shell command.


def actions_for(event: Event) -> tuple[list[Action], bool]:
    """Return the actions of one tool call and whether analysis was complete."""
    tool = event.tool.rsplit("__", 1)[-1].lower()
    if tool in _FILE_TOOLS:
        return _file_tool_actions(tool, event.input), True
    command = next((c for k in ("command", "cmd", "script") if (c := event.input.get(k))), None)
    if isinstance(command, list) and all(isinstance(part, str) for part in command):
        command = shlex.join(command)
    if not isinstance(command, str):
        return [], True
    if "powershell" in tool or "pwsh" in tool:
        powershell = True
    elif tool in ("bash", "sh", "zsh"):
        powershell = False
    else:
        powershell = bool(_LOOKS_LIKE_POWERSHELL.search(command))
    walker = _Walker(powershell, Budget(len(command)))
    walker.script(command)
    return walker.actions, not walker.budget.exhausted


# Only consulted for tools whose name does not say which shell they run.
_LOOKS_LIKE_POWERSHELL = re.compile(
    r"\$env:|(?:^|[\s|;(])(?:iwr|irm|iex|[a-z]:\\|(?:get|set|add|invoke|new|out|start|copy|move)-[a-z]+)", re.I
)


# --- File tools --------------------------------------------------------------

_FILE_TOOLS = {
    "read": "read", "read_file": "read", "view": "read", "notebookread": "read", "grep": "read",
    "write": "write", "write_file": "write", "create_file": "write",
    "edit": "edit", "multiedit": "edit", "notebookedit": "edit", "edit_file": "edit", "str_replace": "edit",
    "str_replace_editor": "editor", "str_replace_based_edit_tool": "editor",
}  # fmt: skip
_PATH_KEYS = ("file_path", "filePath", "notebook_path", "path", "filename")


def _file_tool_actions(tool: str, arguments: dict[str, Any]) -> list[Action]:
    kind = _FILE_TOOLS[tool]
    if kind == "editor":
        kind = {"view": "read", "create": "write"}.get(str(arguments.get("command")), "edit")
    path = next((p for k in _PATH_KEYS if isinstance(p := arguments.get(k), str) and p), None)
    if path is None:
        return []
    return [Action(kind, paths.normalize(path), path[:MAX_EXCERPT], from_file_tool=True)]


# --- Shell commands ----------------------------------------------------------

_SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "ash", "fish"}
_POWERSHELLS = {"powershell", "pwsh"}
_PS_EVAL = {"iex", "invoke-expression"}
_PS_WEB = {"irm", "iwr", "invoke-restmethod", "invoke-webrequest"}
_FETCHERS = {"curl", "wget"} | _PS_WEB
# Interpreter -> (short options taking a value, those whose value is code).
_INTERPRETERS = {
    "python": ("WXmc", "c"), "pypy": ("WXmc", "c"), "py": ("WXmc", "c"),
    "node": ("erp", "ep"), "nodejs": ("erp", "ep"), "bun": ("erp", "ep"), "deno": ("", ""),
    "tsx": ("e", "e"), "ts-node": ("e", "e"),
    "perl": ("eEI", "eE"), "ruby": ("erI", "e"), "php": ("rfd", "r"),
}  # fmt: skip

_KEYWORDS = {"if", "then", "else", "elif", "do", "while", "until", "!", "{", "}"}
_ASSIGNMENT = re.compile(r"^[A-Za-z_]\w*\+?=")
# Wrapper -> (short options taking a value, long ones, positionals to drop).
_WRAPPERS: dict[str, tuple[str, set[str], int]] = {
    "sudo": ("ughpCrtUDRT", {"--user", "--group", "--chdir", "--host", "--prompt"}, 0),
    "doas": ("uC", set(), 0),
    "env": ("uCS", {"--unset", "--chdir"}, 0),
    "nohup": ("", set(), 0),
    "setsid": ("", set(), 0),
    "command": ("", set(), 0),
    "builtin": ("", set(), 0),
    "exec": ("a", set(), 0),
    "time": ("fo", set(), 0),
    "nice": ("n", {"--adjustment"}, 0),
    "ionice": ("cnp", set(), 0),
    "stdbuf": ("ioe", set(), 0),
    "timeout": ("sk", {"--signal", "--kill-after"}, 1),
    "xargs": ("ILnPdaEs", {"--max-args", "--max-procs", "--delimiter", "--arg-file"}, 0),
    "busybox": ("", set(), 0),
}
_RUNNERS = {"uv", "poetry", "pipenv", "pdm", "hatch"}  # "<runner> run <command>"

_READERS = {
    "cat", "bat", "less", "more", "head", "tail", "tac", "nl", "strings", "xxd", "od", "hexdump",
    "base64", "openssl", "cut", "sort", "rev", "paste", "diff", "tar", "zip", "gzip", "7z",
    "get-content", "gc", "type",
}  # fmt: skip
_PATTERN_READERS = {"grep", "egrep", "fgrep", "rg", "awk", "gawk", "sed", "jq", "select-string", "sls"}
# Commands that ignore standard input, so they pass nothing on from it.
_PRODUCERS = {"echo", "printf", "write-output", "write-host", "ls", "date", "pwd", "seq", "yes", "true", "false"}
_CATS = {"cat", "type", "gc", "get-content"}
_STDIN_ALIAS = re.compile(r"//?(?:dev/(?:stdin|fd/.*)|proc/.*)")
_COPIERS = {"cp", "mv", "install", "ln", "copy-item", "move-item", "copy", "move"}
_PS_WRITERS = {"set-content", "add-content", "out-file", "tee-object", "new-item", "sc", "ac", "ni"}
_PS_SWITCHES = {
    "-force", "-append", "-recurse", "-usebasicparsing", "-raw", "-noclobber", "-passthru",
    "-nonewline", "-asbytestream", "-wait", "-nonewwindow", "-skipcertificatecheck",
}  # fmt: skip
# Commands whose arguments are text or patterns, not flags for a nested agent.
_TEXT_TOOLS = _READERS | _PATTERN_READERS | {"echo", "printf", "git", "gh", "man", "write-host", "write-output"}

# Subcommand -> (short options taking a value, short ones taking it only when
# glued on, long ones). The same letter can be a switch elsewhere: "commit -s"
# signs off, "merge -s" names a strategy.
_GIT_HOOKED: dict[str, tuple[str, str, set[str]]] = {
    "commit": ("mFCct", "Su", {
        "--message", "--file", "--author", "--date", "--reuse-message", "--reedit-message", "--template",
        "--fixup", "--squash", "--trailer", "--cleanup", "--pathspec-from-file",
    }),
    "push": ("o", "", {"--repo", "--push-option", "--receive-pack", "--exec"}),
    "merge": ("mFsX", "S", {"--message", "--file", "--strategy", "--strategy-option", "--cleanup"}),
    "pull": ("sXjo", "S", {"--strategy", "--strategy-option", "--cleanup", "--upload-pack", "--server-option"}),
    "rebase": ("sXx", "SC", {"--strategy", "--strategy-option", "--exec", "--onto"}),
    "am": ("", "SCp", set()),
}  # fmt: skip
_GIT_READ_ONLY = {"log", "show", "diff", "status", "rev-parse", "ls-files", "blame", "grep", "cat-file"}

_CURL_LONG = {
    "--output", "--output-dir", "--data", "--data-raw", "--data-binary", "--data-urlencode",
    "--data-ascii", "--json", "--form", "--form-string", "--header", "--user", "--user-agent",
    "--request", "--upload-file", "--cookie", "--cookie-jar", "--config", "--max-time",
    "--connect-timeout", "--proxy", "--resolve", "--connect-to", "--write-out", "--retry",
    "--retry-delay", "--retry-max-time", "--referer", "--cacert", "--cert", "--key", "--url", "--range",
}  # fmt: skip
_WGET_LONG = {
    "--output-document", "--directory-prefix", "--header", "--post-data", "--post-file",
    "--body-data", "--body-file", "--method", "--user", "--password", "--user-agent",
    "--timeout", "--tries", "--input-file", "--output-file",
}  # fmt: skip
_LOOPBACK = re.compile(r"localhost|127(?:\.\d{1,3}){3}|0\.0\.0\.0|\[?::1\]?", re.I)
_ATTACHED_URL = re.compile(r"(?:--url=|-uri:).", re.I)
_DOWNLOAD_FILE = re.compile(r"\.DownloadFile\(", re.I)
_DOWNLOAD_TARGET = re.compile(r"""\s*["']?([^"')]+)""")
_URL = re.compile(r"""https?://[^\s"'`)]+""", re.I)
_HTTP_CODE = re.compile(
    r"\b(?:requests|httpx|aiohttp|urllib\d?|http\.client|axios|LWP::|Net::HTTP|open-uri)\b"
    r"|\bfetch\s*\(|\bhttps?\.(?:get|request)\s*\(|\bsocket\.|\bcreateConnection\s*\("
)
_NULL_FILES = {"", "-", "/dev/null", "/dev/stdout", "/dev/stderr", "$null", "nul"}

Options = list[tuple[str, str | None]]


def _options(
    args: list[Word], short: str = "", long: Iterable[str] = (), attached: str = "", stop: bool = False
) -> tuple[Options, list[Word], int]:
    """Split getopt-style arguments into options and positionals.

    `short` options take a value, `attached` ones only when glued on. With
    `stop`, parsing ends at the first positional, whose index is returned.
    """
    options: Options = []
    positionals: list[Word] = []
    i = 0
    while i < len(args):
        text = args[i].text
        if text == "--":
            i += 1
            if stop:
                break
            positionals += args[i:]
            return options, positionals, len(args)
        if text.startswith("--"):
            name, equals, value = text.partition("=")
            if equals:
                options.append((name, value))
            elif name in long and i + 1 < len(args):
                i += 1
                options.append((name, args[i].text))
            else:
                options.append((name, None))
        elif text.startswith("-") and len(text) > 1:
            for at, letter in enumerate(text[1:], start=2):
                if letter in short:
                    value = text[at:]
                    if not value and i + 1 < len(args):
                        i += 1
                        value = args[i].text
                    options.append(("-" + letter, value))
                    break
                options.append(("-" + letter, None))
                if letter in attached:
                    break
        elif stop:
            break
        else:
            positionals.append(args[i])
        i += 1
    return options, positionals or args[i:], i


def _ps_params(args: list[Word]) -> tuple[dict[str, str], list[str]]:
    """Split PowerShell arguments into {-name: value} and positionals."""
    named: dict[str, str] = {}
    positionals: list[str] = []
    i = 0
    while i < len(args):
        text = args[i].text
        if re.match(r"-[A-Za-z]", text):
            name, colon, value = text.lower().partition(":")
            if colon:
                value = text[len(name) + 1 :]
            elif name not in _PS_SWITCHES and i + 1 < len(args) and not args[i + 1].text.startswith("-"):
                i += 1
                value = args[i].text
            named[name] = value
        else:
            positionals.append(text)
        i += 1
    return named, positionals


def _is_loopback(url: str) -> bool:
    authority = re.sub(r"^[A-Za-z][\w+.-]*://", "", url)
    authority = re.split(r"[/?#\\]", authority, maxsplit=1)[0].rpartition("@")[2]
    return bool(_LOOPBACK.fullmatch(re.sub(r"(?<!:):\d*$", "", authority)))


def _name(word: Word) -> str:
    if word.subs:
        return ""
    base = re.split(r"[/\\]", word.text)[-1].lower().removesuffix(".exe")
    return re.sub(r"^(python|pypy)[\d.]+$", r"\1", base)


def _unwrap(command: Command) -> tuple[list[Word], bool]:
    """Drop keywords, assignments and wrappers such as sudo or timeout.

    Also returns whether the real command was reached. Each wrapper copies the
    words after it, so only wrappers are limited; the rest is a single pass.
    """
    words = command.words
    at = wrappers = 0
    while at < len(words):
        text = words[at].text
        if text in _KEYWORDS or (_ASSIGNMENT.match(text) and not words[at].pure):
            at += 1
            continue
        if text.startswith("$") and at + 2 < len(words) and words[at + 1].text in ("=", "+="):
            at += 2
            continue
        name = _name(words[at])
        runs = name in _RUNNERS and at + 1 < len(words) and words[at + 1].text == "run"
        if name not in _WRAPPERS and not runs:
            break
        if wrappers == MAX_WRAPPERS:
            return words[at:], False
        wrappers += 1
        if runs:
            long = {"--with", "--python", "--extra", "--group", "--project"}
            at += 2 + _options(words[at + 2 :], "p", long, stop=True)[2]
        else:
            short, long, drop = _WRAPPERS[name]
            options, _, used = _options(words[at + 1 :], short, long, stop=True)
            if name == "command" and any(o in ("-v", "-V") for o, _ in options):
                return [], True
            at += 1 + used + drop
    return words[at:], True


def _fetches(command: Command) -> bool:
    """Whether a command's output comes from the network."""
    words, _ = _unwrap(command)
    if words and _name(words[0]) in _FETCHERS:
        if any(not w.text.startswith("-") or _ATTACHED_URL.match(w.text) for w in words[1:]):
            return True
    return any(".downloadstring(" in w.text.lower() or _sub_fetches(w) for w in words)


def _sub_fetches(word: Word, *kinds: str) -> bool:
    return any(
        _fetches(command)
        for sub in word.subs
        if not kinds or sub.kind in kinds
        for pipeline in sub.pipelines
        for command in pipeline.commands
    )


def _is_group(word: Word) -> bool:
    """Whether a command is a (..) or {..} group, whose commands share its stdin."""
    return bool(word.subs) and word.subs[0].kind == "group" and word.text[:1] in ("(", "{")


@dataclass
class _Stdin:
    """What a pipeline stage can read from the stages before it."""

    remote: bool = False
    files: list[str] = field(default_factory=list)

    def take_files(self) -> list[str]:
        """The first shell to read stdin uses it up, for this and enclosing groups."""
        files = self.files[:]
        self.files.clear()
        return files


class _Walker:
    def __init__(self, powershell: bool, budget: Budget) -> None:
        self.ps = powershell
        self.budget = budget
        self.actions: list[Action] = []
        self.depth = 0
        self.cwd = ""
        self.excerpt = ""
        self.written: set[str] = set()  # Files this tool call has filled so far.

    # -- traversal ------------------------------------------------------------

    def script(self, text: str, powershell: bool | None = None) -> None:
        """Analyze a nested script, such as the argument of `bash -c`."""
        outer = self.ps
        self.ps = outer if powershell is None else powershell
        self.depth += 1
        self.pipelines(parse(text, self.ps, self.budget, self.depth - 1))
        self.depth -= 1
        self.ps = outer

    def pipelines(self, pipelines: list[Pipeline], stdin: _Stdin | None = None) -> None:
        cwd, excerpt = self.cwd, self.excerpt
        for pipeline in pipelines:
            self.excerpt = pipeline.raw[:MAX_EXCERPT]
            self.pipeline(pipeline, _Stdin(stdin.remote, stdin.files) if stdin else _Stdin())
        self.cwd, self.excerpt = cwd, excerpt

    def unwrap(self, command: Command) -> list[Word]:
        words, complete = _unwrap(command)
        if not complete:
            self.budget.exhausted = True
        return words

    def pipeline(self, pipeline: Pipeline, stdin: _Stdin) -> None:
        for command in pipeline.commands:
            words = self.unwrap(command)
            piped = stdin.remote or bool(stdin.files)
            passes_on = not piped or self.passes_stdin(command, words)
            group = words[0].subs[0] if words and _is_group(words[0]) else None
            received = stdin
            if (piped or group) and self.replaces_stdin(command):
                received = _Stdin()
                if group and command.stdin and command.stdin[0] == "<" and not command.stdin[1].subs:
                    received.files.append(command.stdin[1].text)
            for word in [*command.words, *(target for _, target in command.redirects)]:
                for sub in word.subs:
                    self.pipelines(sub.pipelines, received if sub is group else None)
            for operator, target in command.redirects:
                if operator in ("<", "<>"):
                    self.path("read", target.text)

            wrapped_by_xargs = any(_name(w) == "xargs" for w in command.words[:3])
            if words and not wrapped_by_xargs and self.runs_stdin(words):
                if received.remote or any(op in ("<", "<<<") and _sub_fetches(t) for op, t in command.redirects):
                    self.emit("remote", f"output of a download is executed by {_name(words[0])}")
                for path in received.take_files():
                    self.path("run", path)
                for operator, target in command.redirects:
                    if operator == "<" and not target.subs:
                        self.path("run", target.text)
                self.stdin_code(_name(words[0]), command)
            if words:
                self.command(words)

            fetched = _fetches(command)
            for operator, target in command.redirects:
                if ">" in operator and operator != "<>":
                    self.path("fetch" if fetched else "write", target.text)
            stdin.remote = fetched or (stdin.remote and passes_on)
            if words and _name(words[0]) in _CATS:
                stdin.files = [w.text for w in words[1:] if not w.text.startswith("-") and not w.subs]
            elif not passes_on and not group:  # A group may name the same files itself.
                stdin.files = []

    # Both checks below answer "it reads the pipe" when unsure: a wrong "no"
    # would hide a download that is executed.

    def replaces_stdin(self, command: Command) -> bool:
        """Whether a redirect surely feeds a command something other than the pipe."""
        if command.stdin is None:
            return False
        operator, target = command.stdin
        if any(self.sub_reads_stdin(sub) for sub in target.subs):
            return False
        if operator in ("<<", "<<-"):
            return not any("$(" in body or "`" in body for body in command.heredocs)
        return operator == "<<<" or (operator in ("<", "<>") and self.is_unrelated_file(target.text))

    def passes_stdin(self, command: Command, words: list[Word]) -> bool:
        """Whether the output of a command may contain what it was piped."""
        replaced = self.replaces_stdin(command)
        reads = any(self.sub_reads_stdin(sub) for word in command.words for sub in word.subs)
        if words and _is_group(words[0]):
            return reads and (not replaced or bool(self.written))
        # A variable may hold text that an earlier command read from the pipe.
        if reads or not words or any("$" in word.text and not word.subs for word in words):
            return True
        if any(_name(word) == "xargs" for word in command.words[: len(command.words) - len(words)]):
            return not replaced
        name = _name(words[0])
        files = [word.text for word in words[1:] if word.text == "-" or not word.text.startswith("-")]
        if name in _CATS and files:
            return not all(map(self.is_unrelated_file, files))
        return not replaced and name not in _PRODUCERS

    def sub_reads_stdin(self, sub: Sub) -> bool:
        firsts = [pipeline.commands[0] for pipeline in sub.pipelines]
        return any(self.passes_stdin(first, self.unwrap(first)) for first in firsts)

    def is_unrelated_file(self, path: str) -> bool:
        """Whether a file is neither the pipe itself nor written by this tool call."""
        normalized = self.resolve(path)
        return path != "-" and normalized not in self.written and not _STDIN_ALIAS.fullmatch(normalized)

    def emit(self, kind: str, value: str) -> None:
        if len(self.actions) >= MAX_ACTIONS:
            self.budget.exhausted = True
            return
        if kind in ("write", "fetch"):
            self.written.add(value)
        action = Action(kind, value, self.excerpt)
        if not self.actions or self.actions[-1] != action:
            self.actions.append(action)

    def resolve(self, path: str) -> str:
        """Normalize a path. Out of budget, it is treated as if cwd were unknown."""
        return paths.normalize(path, self.cwd if self.budget.join(len(self.cwd)) else "")

    def path(self, kind: str, path: str) -> None:
        if path.lower() not in _NULL_FILES:
            normalized = self.resolve(path)
            if kind != "read" or paths.is_sensitive(normalized):
                self.emit(kind, normalized)

    # -- stdin as code ----------------------------------------------------------

    def runs_stdin(self, words: list[Word]) -> bool:
        name, args = _name(words[0]), words[1:]
        if name in _PS_EVAL:
            return True
        if name in ("source", "."):
            return bool(args) and args[0].text == "/dev/stdin"
        if name in _POWERSHELLS:
            return not args or args[-1].text == "-"
        if name in _SHELLS:
            options, rest, _ = _options(args, "oO", {"--rcfile", "--init-file"}, stop=True)
            flags = {option for option, _ in options}
            return "-c" not in flags and ("-s" in flags or not rest or rest[0].text in ("-", "/dev/stdin"))
        if name in _INTERPRETERS:
            short, code = _INTERPRETERS[name]
            options, rest, _ = _options(args, short, stop=True)
            if any(option in ("-m", "--eval", "--print") or option[1:] in code for option, _ in options):
                return False
            return not rest or rest[0].text in ("-", "/dev/stdin")
        return False

    def stdin_code(self, name: str, command: Command) -> None:
        bodies = command.heredocs + [t.text for op, t in command.redirects if op == "<<<"]
        for body in bodies:
            if name in _SHELLS or name in _POWERSHELLS:
                self.script(body, name in _POWERSHELLS)
            elif name in _INTERPRETERS:
                self.inline_code(name, body)

    def inline_code(self, name: str, code: str) -> None:
        for _, literal in re.findall(r"""(["'])((?:(?!\1)[^\\\n]){1,300})\1""", code):
            self.path("read", literal)
        urls = _URL.findall(code)
        if _HTTP_CODE.search(code) and not (urls and all(map(_is_loopback, urls))):
            self.emit("send", f"{name} inline HTTP code")

    # -- individual commands ------------------------------------------------------

    def command(self, words: list[Word]) -> None:
        first, args = words[0], words[1:]
        name = _name(first)
        if first.pure and _sub_fetches(first, "cmd"):
            self.emit("remote", "output of a download is executed as a command")
        if any("[scriptblock]::create(" in w.text.lower() and _sub_fetches(w) for w in words):
            self.emit("remote", "output of a download is executed as a script block")
        for word in words:
            self.download_file(word.text)
        if name not in _TEXT_TOOLS and any(w.text == "--dangerously-skip-permissions" for w in args):
            self.emit("bypass", "--dangerously-skip-permissions disables permission prompts")

        if name in ("cd", "pushd", "set-location", "chdir"):
            if target := next((w.text for w in args if not w.text.startswith("-")), None):
                self.cwd = self.resolve(target)
        elif name in _SHELLS:
            self.shell(name, args)
        elif name in _POWERSHELLS:
            self.powershell(args)
        elif name == "cmd":
            at = next((i for i, w in enumerate(args) if w.text.lower() in ("/c", "//c", "/k", "//k")), None)
            if at is not None:
                self.script(" ".join(w.text for w in args[at + 1 :]), powershell=True)
        elif name in _PS_EVAL or name == "eval":
            if any(_sub_fetches(w) or ".downloadstring(" in w.text.lower() for w in args):
                self.emit("remote", f"output of a download is executed by {name}")
            self.script(" ".join(w.text for w in args))
        elif name in ("source", ".") and args:
            if _sub_fetches(args[0], "proc"):
                self.emit("remote", f"output of a download is executed by {name}")
            elif not args[0].subs:
                self.path("read", args[0].text)
                self.path("run", args[0].text)
        elif name in _INTERPRETERS:
            self.interpreter(name, args)
        elif name in _PS_WEB or (name in ("curl", "wget") and any(w.text.lower() == "-outfile" for w in args)):
            self.ps_web(name, args)
        elif name in ("curl", "wget"):
            self.curl_or_wget(name, args)
        elif name in ("scp", "rsync", "ssh", "sftp", "nc", "ncat", "netcat"):
            self.remote_copy_or_shell(name, args)
        elif name == "git":
            self.git(args)
        elif name == "find":
            self.find(args)
        elif name == "chmod":
            self.chmod(args)
        elif name == "set-executionpolicy":
            if any(w.text.lower() in ("bypass", "unrestricted") for w in args):
                self.emit("bypass", "Set-ExecutionPolicy disables script policy checks")
        elif name in ("start-process", "saps", "start"):
            named, positionals = _ps_params(args)
            for target in [named.get("-filepath") or next(iter(positionals), "")]:
                self.path("run", target)
        else:
            self.files(name, args)
            if not first.subs and (re.search(r"[/\\]", first.text) or paths.is_script(first.text)):
                self.path("run", first.text)

    def download_file(self, text: str) -> None:
        """Record the second argument of every .DownloadFile(url, path) in one pass."""
        at = 0
        while call := _DOWNLOAD_FILE.search(text, at):
            comma = text.find(",", call.end())
            if comma < 0:
                return
            at = comma + 1
            if target := _DOWNLOAD_TARGET.match(text, at):
                self.path("fetch", target[1])
                at = target.end()

    def files(self, name: str, args: list[Word]) -> None:
        if name in _COPIERS:
            self.copy(args, powershell=self.ps or "-item" in name)
        elif name in _PS_WRITERS:
            named, positionals = _ps_params(args)
            target = named.get("-path") or named.get("-literalpath") or named.get("-filepath")
            self.path("write", target or next(iter(positionals), ""))
        elif name == "tee":
            for word in _options(args)[1]:
                self.path("write", word.text)
        elif name == "dd":
            for word in args:
                key, _, value = word.text.partition("=")
                if key in ("if", "of"):
                    self.path("read" if key == "if" else "write", value)
        elif name in _READERS:
            for word in args:
                if not word.text.startswith("-"):
                    self.path("read", word.text)
        elif name in _PATTERN_READERS:
            short = "ef" if name == "sed" else "ABCmefdgtTjFv"
            options, positionals, _ = _options(args, short, {"--include", "--exclude", "--glob", "--type"})
            flags = {option for option, _ in options}
            if not flags & {"-e", "-f", "--regexp", "--file", "--expression"}:
                positionals = positionals[1:]
            in_place = name == "sed" and flags & {"-i", "--in-place"}
            for word in positionals:
                self.path("edit" if in_place else "read", word.text)

    def copy(self, args: list[Word], powershell: bool) -> None:
        if powershell:
            named, sources = _ps_params(args)
            destination = named.get("-destination")
            sources = [s for s in (named.get("-path"), named.get("-literalpath")) if s] + sources
        else:
            options, positionals, _ = _options(args, "tSmgo", {"--target-directory", "--suffix", "--mode"})
            sources = [w.text for w in positionals]
            destination = next((v + "/" for o, v in options if v and o in ("-t", "--target-directory")), None)
        if destination is None:
            if len(sources) < 2:
                return
            destination = sources.pop()
        for source in sources:
            self.path("read", source)
        self.path("write", destination)
        if destination.endswith(("/", "\\")) or re.search(r"(?:^|[/\\])(?:\.|\.\.|~|hooks|\.ssh)$", destination):
            for source in sources:
                if not self.budget.join(len(destination)):
                    break
                name = re.split(r"[/\\]", source)[-1]
                self.path("write", f"{destination}/{name}")

    def shell(self, name: str, args: list[Word]) -> None:
        options, rest, _ = _options(args, "oO", {"--rcfile", "--init-file"}, stop=True)
        if not rest:
            return
        if ("-c", None) in options:
            self.script(rest[0].text, powershell=False)
        elif _sub_fetches(rest[0], "proc"):
            self.emit("remote", f"output of a download is executed by {name}")
        elif not rest[0].subs and not self.runs_stdin([Word(name), *args]):
            self.path("run", rest[0].text)

    def powershell(self, args: list[Word]) -> None:
        i = 0
        while i < len(args):
            option = args[i].text.lower()
            value = args[i + 1].text if i + 1 < len(args) else ""
            if option in ("-executionpolicy", "-ep", "-ex", "-exec"):
                if value.lower() in ("bypass", "unrestricted"):
                    self.emit("bypass", "PowerShell -ExecutionPolicy disables script policy checks")
                i += 2
            elif option in ("-file", "-f"):
                self.path("run", value)
                return
            elif option in ("-command", "-c") or not option.startswith("-"):
                rest = args[i:] if not option.startswith("-") else args[i + 1 :]
                self.script(" ".join(w.text for w in rest), powershell=True)
                return
            elif option in ("-windowstyle", "-w", "-version", "-outputformat", "-inputformat"):
                i += 2
            else:
                i += 1

    def interpreter(self, name: str, args: list[Word]) -> None:
        if name in ("deno", "bun") and args and args[0].text == "run":
            args = args[1:]
        short, code = _INTERPRETERS[name]
        options, rest, _ = _options(args, short, {"--eval", "--print", "--require", "--import"}, stop=True)
        inline = [v for o, v in options if v is not None and (o in ("--eval", "--print") or o[1:] in code)]
        for snippet in inline:
            self.inline_code(name, snippet)
        if not inline and rest and _sub_fetches(rest[0], "proc"):
            self.emit("remote", f"output of a download is executed by {name}")
        if not inline and rest and not rest[0].subs and all(option != "-m" for option, _ in options):
            if rest[0].text != "/dev/stdin":
                self.path("run", rest[0].text)

    def curl_or_wget(self, name: str, args: list[Word]) -> None:
        curl = name == "curl"
        short = "odHuAeFXTbcCKmEwxzrQtUyYP" if curl else "OoPaUeitTwQlADRIXB"
        options, positionals, _ = _options(args, short, _CURL_LONG if curl else _WGET_LONG)
        urls = [w.text for w in positionals] + [v for o, v in options if o == "--url" and v]
        flags = {option for option, _ in options}
        directory = ""
        outputs: list[str] = []
        for option, value in options:
            if value is None:
                continue
            if curl:
                if option in ("-d", "--data", "--data-binary", "--data-ascii", "--json") and value[:1] == "@":
                    self.path("read", value[1:])
                elif option in ("-F", "--form", "--data-urlencode"):
                    if match := re.match(r"[^=@<]*=?[@<]([^;]+)", value):
                        self.path("read", match[1])
                elif option in ("-T", "--upload-file"):
                    self.path("read", value)
                elif option in ("-o", "--output"):
                    outputs.append(value)
                elif option == "--output-dir":
                    directory = value + "/"
            elif option in ("--post-file", "--body-file"):
                self.path("read", value)
            elif option in ("-O", "--output-document"):
                outputs.append(value)
            elif option in ("-P", "--directory-prefix"):
                directory = value + "/"
        if not urls:
            return
        if not outputs and (not curl or flags & {"-O", "--remote-name", "--remote-name-all"}):
            outputs = [posixpath.basename(re.split(r"[?#]", url, maxsplit=1)[0]) for url in urls]
        rerouted = flags & {"-x", "--proxy", "--resolve", "--connect-to", "-K", "--config"}
        if rerouted or not all(map(_is_loopback, urls)):
            self.emit("send", name)
        for output in outputs:
            if directory and not self.budget.join(len(directory)):
                break
            if output not in _NULL_FILES:
                self.path("fetch", directory + output)

    def ps_web(self, name: str, args: list[Word]) -> None:
        named, positionals = _ps_params(args)
        if "-infile" in named:
            self.path("read", named["-infile"])
        url = named.get("-uri") or next(iter(positionals), "")
        if url and ("-proxy" in named or not _is_loopback(url)):
            self.emit("send", name)
        if "-outfile" in named:
            self.path("fetch", named["-outfile"])

    def remote_copy_or_shell(self, name: str, args: list[Word]) -> None:
        short = {
            "scp": "cDFiJloPSX", "rsync": "efTBM", "ssh": "BbcDEeFIiJLlmOopQRSWw", "sftp": "BbcDFiJloPRSs",
        }.get(name, "wpsXxeciqIOTPGgmM")  # fmt: skip
        positionals = [w.text for w in _options(args, short)[1]]
        if name in ("scp", "rsync"):
            remote = {p for p in positionals if ":" in p and not re.match(r"[A-Za-z]:[\\/]", p)}
            if not remote:
                return
            for source in positionals[:-1]:
                if source not in remote:
                    self.path("read", source)
            hosts = [r if "://" in r else r.partition(":")[0] for r in remote]
        else:
            hosts = positionals[:1]
        if hosts and not all(map(_is_loopback, hosts)):
            self.emit("send", name)

    def git(self, args: list[Word]) -> None:
        options, rest, _ = _options(args, "Cc", {"--git-dir", "--work-tree", "--namespace"}, stop=True)
        if not rest:
            return
        subcommand, rest = rest[0].text, rest[1:]
        for option, value in options:
            key, equals, setting = (value or "").partition("=")
            if option == "-c" and equals and subcommand not in _GIT_READ_ONLY:
                self.hooks_path(key, setting)
        if subcommand == "config":
            words = [w.text for w in _options(rest, "f", {"--file", "--type"})[1]]
            words = words[1:] if words[:1] == ["set"] else words
            if words:
                key, equals, setting = words[0].partition("=")
                if equals or len(words) > 1:
                    self.hooks_path(key, setting if equals else words[1])
            return
        if subcommand not in _GIT_HOOKED:
            return
        short, attached, long = _GIT_HOOKED[subcommand]
        flags = {option for option, _ in _options(rest, short, long, attached)[0]}
        # git accepts unambiguous abbreviations of long options.
        if any(flag.startswith("--no-veri") for flag in flags) or (subcommand == "commit" and "-n" in flags):
            self.emit("bypass", f"git {subcommand} skips hooks")

    def hooks_path(self, key: str, value: str) -> None:
        if key.lower() == "core.hookspath" and value.lower() in ("", "/dev/null", "nul"):
            self.emit("bypass", "core.hooksPath disables git hooks")

    def find(self, args: list[Word]) -> None:
        at = 0
        while at < len(args):
            if args[at].text not in ("-exec", "-execdir", "-ok", "-okdir"):
                at += 1
                continue
            end = next((i for i in range(at, len(args)) if args[i].text in (";", "+")), len(args))
            words = self.unwrap(Command(args[at + 1 : end]))
            self.depth += 1
            if words and self.budget.take(0, self.depth):
                self.command(words)
            self.depth -= 1
            at = end + 1

    def chmod(self, args: list[Word]) -> None:
        operands = [w.text for w in args if not re.match(r"--|-[Rcfvh]+$", w.text)]
        if not operands:
            return
        mode, targets = operands[0], operands[1:]
        if re.fullmatch(r"[0-7]?777|(?:a|ugo)?[+=]rwx", mode):
            self.emit("bypass", f"chmod {mode} grants everyone full access")
        if re.fullmatch(r"[0-7]?[0-7]{0,2}[1357][0-7]{0,2}", mode) or re.search(r"[+=][rwXst]*x", mode):
            for target in targets:
                self.path("mark", target)
