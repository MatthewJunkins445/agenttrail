"""Make untrusted log text safe to print by hiding values by default.

Nothing here tries to recognize a secret in a command. `clean` shows only what
it knows to be harmless: command names, common subcommands, option names, website
hosts, file paths and shell operators. Everything else becomes HIDDEN, and so does
any text it cannot place. Known token formats are hidden as a second layer, in case
one stands where a path or host is expected.
"""

from __future__ import annotations

import re

from agenttrail import paths

HIDDEN = "\u2026"

# --- Every string: terminal control and known tokens --------------------------

# Possessive quantifiers keep these linear on hostile input. The string branch
# also matches when the terminator is missing: failing there would rescan the
# same text from every later introducer, which is quadratic.
_ANSI = re.compile(
    r"(?:\x1b\[|\x9b)[0-?]*+[ -/]*+[@-~]"
    r"|(?:\x1b[\]PX^_]|[\x9d\x90\x98\x9e\x9f])(?P<body>[^\x07\x1b\x9c]*+)(?P<end>\x07|\x1b\\|\x9c)?"
    r"|\x1b[ -/]*+[0-~]?"
)
_C1_CSI = re.compile(r"\x9b[0-?]*+[ -/]*+[@-~]")
_CONTROL = re.compile(
    "[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\xad\u061c\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]"
)
_SURROGATE = re.compile("[\ud800-\udfff]")
_TOKEN = re.compile(
    r"(?<![A-Za-z0-9])(?:"
    r"(?:AKIA|ASIA)[0-9A-Z]{12,}"
    r"|gh[a-z]_[A-Za-z0-9]{10,}|github_pat_\w{10,}|glpat-[\w-]{10,}"
    r"|sk-[\w-]{12,}|[sr]k_(?:live|test)_\w{8,}"
    r"|xox[a-z]-[\w-]{5,}|xapp-[\w-]{5,}"
    r"|AIza[\w-]{30,}|npm_[A-Za-z0-9]{20,}"
    # Neither side may be a token character, so each run is scanned once.
    r"|(?<![_-])eyJ[A-Za-z0-9_-]{8,}+\.[A-Za-z0-9_-]++\.[A-Za-z0-9_-]*+"
    r")"
)


def _strip_ansi(match: re.Match[str]) -> str:
    """Drop a sequence, but keep the text after an unterminated string introducer.

    Otherwise a lone introducer could hide what follows it. That text holds no
    ESC and no terminator, so C1 CSI is the only sequence left to strip from it.
    """
    if match["body"] is None or match["end"] is not None:
        return ""
    return _C1_CSI.sub("", match["body"])


def _strip(text: str) -> str:
    """Remove terminal control and known tokens, but keep new lines."""
    text = _CONTROL.sub("", _ANSI.sub(_strip_ansi, text))
    return _TOKEN.sub(HIDDEN, _SURROGATE.sub("\ufffd", text))


def printable(text: str) -> str:
    """Return text as one line. This hides known tokens only, so not for log text."""
    return " ".join(_strip(text).split())


# --- Paths --------------------------------------------------------------------

_MAX_PATH = 4096

_DRIVE = re.compile(r"[A-Za-z]:(?=[\\/])")
_ENV = r"(?:\$(?i:env):)"
_SEGMENT = re.compile(rf"{_ENV}?[\w.~$*{HIDDEN}-]*+")
_NAME_SEGMENT = re.compile(rf"[\w.~$*{HIDDEN} ()\[\]{{}},#@+&'!%-]*+")
# A path that starts with a host name, such as "example.com/a.sh", is a link without
# its scheme. A local directory with such a name looks the same, so it counts as one too.
_BARE_LINK = re.compile(
    r"(?:[\\/]{2,}+)?(?:localhost|\d{1,3}(?:\.\d{1,3}){3}|[^\\/.~][^\\/]*\.[^\W\d_][\w-]++\.?)[\\/](?=.)", re.I
)


def _hide_link_path(path: str) -> str:
    return link[0] + HIDDEN if (link := _BARE_LINK.match(path)) else path


def _clean_segments(path: str, segment: re.Pattern[str]) -> str:
    drive = match[0] if (match := _DRIVE.match(path)) else ""
    parts = re.split(r"([\\/])", path[len(drive) :])
    return drive + "".join(part if part in ("/", "\\") or segment.fullmatch(part) else HIDDEN for part in parts)


def clean_path(path: str, limit: int) -> str:
    """Return a path taken from a tool call, without the parts that may not be a name."""
    if len(path) > _MAX_PATH:
        return HIDDEN
    path = printable(path)
    # Another colon means a link, "user:password" or "host:path", not a local file.
    if ":" in re.sub(rf"\A(?:{_DRIVE.pattern}|{_ENV})", "", path):
        return HIDDEN
    return _truncate(_hide_link_path(_clean_segments(path, _SEGMENT)), limit)


def clean_name(name: str) -> str:
    """Return the name of a scanned file, which may hold spaces and punctuation."""
    return _clean_segments(printable(name), _NAME_SEGMENT)


def _truncate(text: str, limit: int | None) -> str:
    return text if limit is None or len(text) <= limit else text[: limit - 3] + "..."


# --- Commands -----------------------------------------------------------------

# The command that follows one of these is named by a later word.
_WRAPPERS = set(
    "sudo doas env nohup setsid command builtin exec time nice ionice stdbuf timeout xargs busybox"
    " if then else elif do while until !".split()
)
_POWERSHELL = set(
    "powershell pwsh iwr irm iex invoke-webrequest invoke-restmethod invoke-expression set-executionpolicy"
    " set-content add-content get-content out-file new-item copy-item move-item remove-item tee-object"
    " start-process select-string set-location get-childitem write-output write-host".split()
)
_COMMANDS = _WRAPPERS | _POWERSHELL | set(
    "sh bash zsh dash ksh ash fish cmd eval source . cd pushd popd set export unset alias"
    " curl wget nc ncat netcat ssh scp sftp rsync sshpass git gh docker podman kubectl aws gcloud az"
    " python python3 pypy py node nodejs bun deno tsx ts-node perl ruby php npm npx pnpm yarn pip pip3 uv poetry"
    " pipenv pdm hatch cargo go make apt apt-get brew cat bat less more head tail tac nl strings xxd od hexdump"
    " base64 openssl gpg cut sort uniq tr wc rev paste diff tar zip unzip gzip gunzip 7z 7za grep egrep fgrep rg awk"
    " gawk sed jq find ls tree stat file cp mv ln rm mkdir rmdir touch install chmod chown tee dd echo printf pwd"
    " date sleep seq yes true false test which whoami uname ps kill crontab systemctl service"
    " mysql mysqldump mysqladmin mysqlshow mysqlcheck mariadb mariadb-dump psql pg_dump redis-cli sqlite3"
    " gc sls type copy move start saps sc ac ni".split()
)
_SUBCOMMANDS = {
    command: set(names.split())
    for command, names in {
        "git": "add am apply blame branch checkout cherry-pick clean clone commit config diff fetch grep init log merge"
        " mv pull push rebase remote reset restore revert rm show stash status submodule switch tag worktree",
        "gh": "api auth gist issue login pr release repo run secret view",
        "docker": "build compose cp down exec images login logout logs ps pull push rm run stop tag up",
        "kubectl": "apply config create delete describe exec get logs",
        "aws": "configure create-secret get get-secret-value put-secret-value s3 secretsmanager set sts",
        "npm": "ci config exec install login publish run test",
        "pip": "download install uninstall",
        "uv": "add pip run sync tool venv",
        "openssl": "dgst enc genrsa pkcs12 pkey rand req rsa s_client x509",
        "systemctl": "daemon-reload disable enable restart start status stop",
    }.items()
}
_SUBCOMMANDS |= {"podman": _SUBCOMMANDS["docker"], "pip3": _SUBCOMMANDS["pip"]}
_SUBCOMMANDS |= {"pnpm": _SUBCOMMANDS["npm"], "yarn": _SUBCOMMANDS["npm"]}

# Short options that take no value. Any other letter ends a group such as "-sSLo",
# and what is attached to it is a value.
_SWITCHES = {
    "curl": "fsSLkgGiIjlnNOqRvZ", "wget": "qcNSrv", "rm": "rRfiv", "cp": "rRafpv", "mv": "fv", "mkdir": "pv", "ls": "laAhRtr",
    "chmod": "Rvf", "tar": "xzcvjJ", "bash": "exuli", "sh": "exuli", "zsh": "exuli", "git": "aqv", "grep": "inrRElvowqF",
    "sudo": "nEHS", "docker": "itd", "podman": "itd", "ssh": "TtNnfqAC", "sed": "nEr", "tee": "ai", "echo": "ne",
}  # fmt: skip
# PowerShell never attaches a value without a colon, but only known names are shown.
_POWERSHELL_OPTIONS = set(
    "append body command credential destination encodedcommand executionpolicy file filepath force headers infile"
    " itemtype literalpath method noprofile outfile path proxy recurse scope uri usebasicparsing value".split()
)
_PATH_OPTION = re.compile(r"-[A-Za-z]{0,8}[oO]|--output(?:-document|-dir)?|-(?i:outfile|infile|filepath|file|path|literalpath|destination)")

_EXTENSION = (
    r"\.(?:sh|bash|zsh|py|js|mjs|cjs|ts|json|jsonl|ya?ml|toml|ini|cfg|conf|txt|md|log|csv|xml|html|css|ps1|bat|cmd|exe"
    r"|pem|key|crt|cer|zip|tar|gz|tgz|bz2|xz|7z|sql|db|rb|pl|php|go|rs|java|lock)"
)
_FILE_NAME = re.compile(rf"(?:[^\\/]*+[\\/])*+[\w.-]*{_EXTENSION}", re.I)
_ROOTED = re.compile(
    r"(?:~|\.{1,2}|[A-Za-z]:|\$HOME|(?i:\$env:(?:USERPROFILE|HOME|TEMP|APPDATA)))[\\/]"
    r"|/(?:[c-f]/|(?:app|bin|boot|dev|etc|home|lib|media|mnt|opt|private|proc|root|run|sbin|srv|sys|tmp|usr|var"
    r"|workspaces?|Applications|Library|Users|Volumes)(?:/|\Z))"
)

_HOST = r"(?:localhost|\d{1,3}(?:\.\d{1,3}){3}|(?:[A-Za-z0-9-]{1,63}\.)++[A-Za-z]{2,24})"
_URL = re.compile(
    # Another "@" could make any part of the link a password, so then nothing matches.
    rf"(?P<scheme>(?i:https?|ftp|wss?)://)(?P<user>[^/?#@]*+@)?(?P<host>{_HOST})(?P<rest>[:/?#][^@]*+)?"
)

_PIECE = re.compile(
    r"(?P<space>(?:\s|[\\`]\r?\n)++)"
    r"|(?P<redirect>(?:\d|&)?(?:<<<|<<-?|>>|<>|>\||[<>])(?!\()(?:&(?:\d|-)?)?)"
    r"|(?P<operator>\|\||\|&|&&|;;|\$\(|[<>]\(|[|&;()`])"
    # One shell word with its quoted parts. A missing closing quote is accepted,
    # so that no text is scanned twice.
    r"""|(?P<word>(?:[^\s\\"'`|&;<>()]|\\(?!\r?\n).|\\\Z|"(?:[^"\\]|\\.)*+"?|'[^']*+'?)++)""",
    re.S,
)
_CONTINUED = re.compile(r"[\\`]\r?\n")
_OPTION = re.compile(r"(--[a-z]+(?:-[a-z]+)*+)(=.*)?", re.S)
_LETTERS = re.compile(r"-([A-Za-z]+)")
_ASSIGNMENT = re.compile(r"\w+\+?=")


def _is_path(word: str) -> bool:
    """Whether a word is surely a file path, rather than a value with a slash or dot."""
    if len(word) > _MAX_PATH or _clean_segments(word, _SEGMENT) != word:
        return False
    if _ROOTED.match(word) or _FILE_NAME.fullmatch(word):
        return True
    path = paths.normalize(word)
    return paths.is_sensitive(path) or paths.persistence_kind(path) is not None


def _location(word: str) -> str | None:
    """Show a link as its host, and a file path as it is. None if it is neither."""
    if url := _URL.fullmatch(word):
        rest = url["rest"] or ""
        return url["scheme"] + (f"{HIDDEN}@" if url["user"] else "") + url["host"] + rest[:1] + (HIDDEN if rest[1:] else "")
    return _hide_link_path(word) if _is_path(word) else None


class _Command:
    """Reads the words of one command, to know what each may be."""

    def __init__(self) -> None:
        self.name: str | None = None  # None until the command is named.
        self.subcommands: set[str] = set()
        self.switches = ""
        self.value = False  # The next word may be the value of an option.

    def show(self, word: str) -> str:
        """Return the part of a word that is safe to show."""
        after_option, self.value = self.value, False
        if word in ("-", "--"):
            return word
        if word.lstrip("\"'\\").startswith("-"):
            return self.option(word, after_option)
        if after_option:
            return url if "://" in word and (url := _location(word)) else HIDDEN
        if self.name is None:
            return self.command(word)
        if word in self.subcommands:
            return word
        self.subcommands = set()
        return _location(word) or HIDDEN

    def command(self, word: str) -> str:
        name = re.split(r"[\\/]", word)[-1].lower().removesuffix(".exe")
        self.switches = _SWITCHES.get(name, "")
        if name in _WRAPPERS or word.isdigit() or _ASSIGNMENT.match(word):
            return word if word in _WRAPPERS else _location(word) or HIDDEN
        self.name = name
        self.subcommands = _SUBCOMMANDS.get(name, set())
        return word if word.lower().removesuffix(".exe") in _COMMANDS else _location(word) or HIDDEN

    def option(self, word: str, after_option: bool) -> str:
        """Show the name of an option. Its value is attached, or may be the next word."""
        self.value = True
        if long := _OPTION.fullmatch(word):
            self.value = not long[2]
            return long[1] + (f"={HIDDEN}" if long[2] else "")
        letters = _LETTERS.match(word)
        if letters is None:
            return HIDDEN
        if self.name in _POWERSHELL and letters[1].lower() in _POWERSHELL_OPTIONS:
            attached = word[letters.end() :]
            if attached[:1] in ("", ":"):
                return letters[0] + (f":{HIDDEN}" if attached else "")
        shown = next((i for i, letter in enumerate(letters[1], 1) if letter not in self.switches), len(letters[1]))
        self.value = letters[1][shown - 1] not in self.switches
        if word == word[: shown + 1]:
            return word
        # After another option, this may just as well be a value that starts with "-".
        return HIDDEN if after_option else word[: shown + 1] + HIDDEN


def clean(text: str, limit: int | None = None) -> str:
    """Return a shell command as one printable line that shows only harmless parts."""
    if limit is not None and len(text) > limit * 80:
        # Bounds work on huge input. The last word may be cut, so it is dropped.
        text = "".join(text[: limit * 80].rpartition(" ")[:2]) or HIDDEN
    text = _strip(text)
    out: list[str] = []
    command = _Command()
    file_next = False  # The next word names a file.
    hidden = False  # Hidden words in a row are shown as one.
    for piece in _PIECE.finditer(text):
        kind, raw = piece.lastgroup, piece[0]
        if kind == "word":
            shown = (_location(raw) or HIDDEN) if file_next else command.show(raw)
            file_next = command.value and _PATH_OPTION.fullmatch(shown) is not None
            if file_next:
                command.value = False
            if shown != HIDDEN or not hidden:
                out.append(shown)
            hidden = shown == HIDDEN
        elif kind == "redirect":
            out.append(raw)
            hidden, file_next = False, re.search(r"&[\d-]\Z", raw) is None
        elif kind == "operator":
            out.append(raw)
            command, hidden, file_next = _Command(), False, False
        else:
            if "\n" in _CONTINUED.sub("", raw):
                command, file_next = _Command(), False
            if out[-1:] != [" "]:
                out.append(" ")
    return _truncate("".join(out).strip(), limit)
