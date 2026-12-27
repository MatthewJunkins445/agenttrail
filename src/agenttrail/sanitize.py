"""Make untrusted log text safe to print: no terminal control, no known secrets."""

from __future__ import annotations

import re

REDACTED = "[REDACTED]"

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

_VALUE = r"""(?:"(?:[^"\\]|\\.)*+"?|'[^']*+'?|[^\s"'&;|)}])++"""

# Whitespace between an option and its value, including a continued line.
_GAP = r"(?:\s|[\\`](?=\s))"

# What follows a quoted name in a subscript assignment, such as h["name"] = "...".
_SUBSCRIPT = r"(?:\]\s*+)?+"

# An Authorization header in any spelling: a plain header, JSON (also escaped),
# a dict or hashtable entry, or a ("Authorization", "...") argument pair. A known
# scheme name stays readable. After any other text the whole value is dropped,
# because its first word may itself be the secret.
_AUTH_NEXT = rf"""(?!authorization[\\`]*+(?:["']?\s*+{_SUBSCRIPT}[:=]|["']\s*+,))"""  # Never swallow another header's label.
_AUTH_PARAM = rf"""[\w-]+=(?:[\\`]*"[^"\\`]*+[\\`]*"|(?:{_AUTH_NEXT}[^\s,"'\\`])*+)"""
_AUTH_WORD = rf"""(?:{_AUTH_NEXT}[^\s"'\\`])"""
_AUTH_REST = r"""(?:[^"'\\`\r\n]|[\\`](?=[ \t]))++"""
_AUTH_SPACE = r"(?:[ \t]|[\\`](?=[ \t]))++"
_AUTH_LIST = rf"(?:(?<=,){_AUTH_SPACE}{_AUTH_WORD}++)*+"  # The rest of "a=b, c=d".
# "Authorization:one two" outside quotes: "two" is either the credential of an
# unknown scheme or the next argument. It is dropped unless it is clearly not a
# credential: an option, a URL, an operator or a very short word.
_AUTH_BARE = (
    rf"{_AUTH_WORD}++(?:{_AUTH_SPACE}(?!-|[\w+.-]{{1,20}}://|[|&;<>()]|\[REDACTED){_AUTH_WORD}{{4,}}+)?+{_AUTH_LIST}"
)
_AUTHORIZATION = (
    # The group "open" marks a header inside quotes, which runs to the closing one.
    r"""(?i)((?:(?P<open>["'][\w-]{0,40}?)authorization\s*+[:=]>?"""
    rf"""|authorization(?:[\\`]*["']?\s*+{_SUBSCRIPT}[:=]>?|[\\`]*["']\s*+,))[\s\\`]*+["']?)"""
    rf"(?:((?:digest|oauth|hawk|signature|aws4-[\w-]+){_GAP}++)"
    rf"{_AUTH_PARAM}(?:[,\s]++{_AUTH_PARAM})*+"
    rf"|((?:basic|bearer|token|api-?key|key|jwt|negotiate|ntlm){_GAP}++){_AUTH_WORD}++{_AUTH_LIST}"
    rf"|(?(open){_AUTH_REST}|(?:(?<=[\s\"']){_AUTH_REST}|{_AUTH_BARE})))"
)

# A Cookie or Set-Cookie header, or a "Cookie": "..." entry. Quoted values run to
# the closing quote; bare ones cover "a=b; c=d". A missing quote is accepted, so
# that no text is scanned twice.
# Like _GAP, but a plain new line starts the next command or header.
_SPACE = r"(?:[^\S\r\n]|[\\`](?:\r?\n|(?=[ \t])))"
_COOKIE_LABEL = r"(?:set-)?cookie"
_COOKIE_COLON = r":(?!:)[ \t]*+"
# A whole value in quotes, as in a="b c". Inside a quoted header, a quote of the
# same kind must be closed, or it is the end of the header.
_COOKIE_QUOTED = (
    r"""(?<==)(?:'\\''[^'\r\n]*+(?:'\\'')?|"(?:[^"\\\r\n]|\\.)*+"?|'[^'\r\n]*+'?"""
    r"""|\\"(?:[^"\\\r\n]|\\[^"\r\n])*+(?:\\")?|\\'(?:[^'\\\r\n]|\\[^'\r\n])*+(?:\\')?)"""
)
_COOKIE_HEADER = (
    r"(?i)("
    rf"""(?:\\["']{_COOKIE_LABEL}{_COOKIE_COLON}|(?<![\w-]){_COOKIE_LABEL}[\\`]*+["']?\s*+{_SUBSCRIPT}(?:=>?|:(?!:)|,)\s*+\\["'])"""
    r"""(?=(?P<escaped>[^"'\\\r\n]))"""
    rf"""|(?:"{_COOKIE_LABEL}{_COOKIE_COLON}|(?<![\w-]){_COOKIE_LABEL}["']?\s*+{_SUBSCRIPT}(?:=>?|:(?!:)|,)\s*+")(?=(?P<double>[^"\r\n]))"""
    rf"""|(?:'{_COOKIE_LABEL}{_COOKIE_COLON}|(?<![\w-]){_COOKIE_LABEL}["']?\s*+{_SUBSCRIPT}(?:=>?|:(?!:)|,)\s*+')(?=(?P<single>[^'\r\n]))"""
    rf"""|(?<![\w-]){_COOKIE_LABEL}:(?!:){_SPACE}*+)"""
    r"""(?(escaped)(?:[^"'\\\r\n]|\\(?!["']))++"""
    r"""|(?(double)(?:[^"\\\r\n]|\\.|(?<==)"[\w.~%+/=-]++")++"""
    r"""|(?(single)(?:[^'\r\n]|'\\''|(?<==)'[\w.~%+/=-]++')++"""
    rf"""|(?:{_COOKIE_QUOTED}|[^\s"'\\|&])++"""
    rf"""(?:(?<=;)[ \t]++[^\s"'\\|&;=]++=(?:{_COOKIE_QUOTED}|[^\s"'\\|&])*+)*+)))"""
)

_SLASH = r"(?:\\?/|%2F){1,4}+"

# A user name, then a password that may hold "/" and "@". It ends at an "@" that a
# host seems to follow, or else at the last one. A number and "/" is a port. The
# password cannot hold "://", so no text is scanned from two links.
_URL_CHARACTER = r"""(?:[^\s@:"']|:(?!(?:\\?/){2})|["'](?![,:;)\]}>&|]))"""
_URL_PASSWORD = (
    r"[^\s/:@]*+:(?!\d{1,5}+\\?/)"
    rf"{_URL_CHARACTER}++(?:@(?!(?:[\w-]++\.|localhost\b|\[)){_URL_CHARACTER}*+(?=@))*+@"
)

# "password" in a .netrc file, after "machine" or "login" and their values. Prose
# has these words too, so "machine" needs a login or a host name with a dot, and
# "login" alone must start a line or string. New lines may be escaped.
_NET_GAP = r"(?:\s|\\[nrt])++"
_NET_WORD = r"(?:[^\s\\]|\\(?![nrt]))++"
_NET_LOGIN = rf"(?:{_NET_GAP}(?:login|account){_NET_GAP}{_NET_WORD})"
_NETRC = (
    rf"((?:(?<![\w-])(?:(?:machine{_NET_GAP}{_NET_WORD}|default){_NET_LOGIN}++|machine{_NET_GAP}(?=[^\s.]*+\.){_NET_WORD})"
    rf"""|(?:\A|[\n"'`]|\\n)[ \t]*+login{_NET_GAP}{_NET_WORD}(?:{_NET_GAP}account{_NET_GAP}{_NET_WORD})?+)"""
    rf"{_NET_GAP}password{_NET_GAP})"
    r"""(?:"(?:[^"\\]|\\.)++"|(?:[^\s"'\\]|\\(?![nrt"'])|\\?["'](?=[\w$%+/=.!@#-]))++)"""
)

_SECRETS: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY.*?(?:-----END [^-]{0,60}-----|\Z)", re.S),
        REDACTED,
    ),
    (
        re.compile(
            r"(?<![A-Za-z0-9])(?:"
            r"(?:AKIA|ASIA)[0-9A-Z]{12,}"
            r"|gh[a-z]_[A-Za-z0-9]{10,}|github_pat_\w{10,}|glpat-[\w-]{10,}"
            r"|sk-[\w-]{12,}|[sr]k_(?:live|test)_\w{8,}"
            r"|xox[a-z]-[\w-]{5,}|xapp-[\w-]{5,}"
            r"|AIza[\w-]{30,}|npm_[A-Za-z0-9]{20,}"
            # Neither side may be a token character, so each run is scanned once.
            r"|(?<![_-])eyJ[A-Za-z0-9_-]{8,}+\.[A-Za-z0-9_-]++\.[A-Za-z0-9_-]*+"
            r")"
        ),
        REDACTED,
    ),
    (re.compile(r"(?i)\b(bearer\s+|authorization:\s*basic\s+)[\w.~+/=-]+"), rf"\1{REDACTED}"),
    (re.compile(rf"(:(?:\\?/){{2}}){_URL_PASSWORD}"), rf"\1{REDACTED}@"),
    # Quotes are legal or tolerated in a password, so only "/" and space end it.
    (re.compile(r"(:(?:\\?/){2})[^\s/]+@"), rf"\1{REDACTED}@"),
    (re.compile(_NETRC), rf"\1{REDACTED}"),
    (
        re.compile(
            rf"(?<!\S)(-u{_GAP}*+|-[A-Za-z]{{0,8}}[uU]{_GAP}++|--(?:proxy-)?user(?:=|{_GAP}){_GAP}*+)"
            rf"""(?=[^\s:]*:|"[^":]*:|'[^':]*:){_VALUE}"""
        ),
        rf"\1{REDACTED}",
    ),
    (
        re.compile(
            r"(?i)((?:password|passwd|passphrase|pwd|token|secret"
            r"|(?:api|access|private|functions?|subscription|master|client|signing|encryption|auth)[_-]?key)[\w-]{0,40}+"
            r"|sshpass|_pass|(?<![\w.])_auth)"
            rf"""(\\?["']?\s*+{_SUBSCRIPT}[=:]{{1,3}}+>?\s*){_VALUE}"""
        ),
        rf"\1\2{REDACTED}",
    ),
    (
        re.compile(rf"(?i)(--?(?:password|passwd|token|api-?key|secret|access-?key){_GAP}++)(?!-){_VALUE}"),
        rf"\1{REDACTED}",
    ),
    # Last, so that it cannot consume the label another pattern relies on.
    (re.compile(_AUTHORIZATION), rf"\1\3\4{REDACTED}"),
    # The patterns below run after the ones above, so they only ever hide more.
    (re.compile(_COOKIE_HEADER), rf"\1{REDACTED}"),
    (
        re.compile(
            rf"(?i)(\b(?:hooks\.slack\.com(?::\d{{1,5}})?{_SLASH}services"
            rf"|discord(?:app)?\.com(?::\d{{1,5}})?{_SLASH}api{_SLASH}(?:v\d{{1,3}}{_SLASH})?webhooks){_SLASH})"
            r"(?:[\w.~%+=:@-]|\\?/)++"
        ),
        rf"\1{REDACTED}",
    ),
    (
        re.compile(
            r"(?i)((?:[?&]|&amp;|\\u0026)(?:sig|signature|x-(?:amz|goog)-signature)\\?=)"
            r"""(?:[^\s"'\\&#<>|;()]|\\[=+/%])++"""
        ),
        rf"\1{REDACTED}",
    ),
]


def _strip_ansi(match: re.Match[str]) -> str:
    """Drop a sequence, but keep the text after an unterminated string introducer.

    Otherwise a lone introducer could hide what follows it. That text holds no
    ESC and no terminator, so C1 CSI is the only sequence left to strip from it.
    """
    if match["body"] is None or match["end"] is not None:
        return ""
    return _C1_CSI.sub("", match["body"])


# Options such as -p and -b hold a secret only for certain commands, so a small
# scan tracks which commands the current pipeline segment names.
_ARGUMENT = r"""(?:"[^"]*+"|'[^']*+'|[^\s"'\\`;&|])++"""
_SHELL_TOKEN = re.compile(
    r"""(?P<skip>[,\[]\s*+"""  # A new line inside a list does not end it.
    r"""|\\(?:\r\n|[^\w])|`\r?\n|[<>]&|&>|(?<=[a-z])'(?=(?:t|s|re|ll|ve|d|m)\b))"""  # Escapes, "2>&1", "don't".
    r"""|(?P<quote>["'])"""
    r"""|(?P<end>[;&|\n])"""
    r"""|(?<![^\s"'])(?P<secret>--?(?i:password|passwd|passphrase|pass|passin|passout|token|api-?key|access-?key"""
    r"""|secret(?:-?(?:string|binary|value|key))?)(?=[\s=\\`"'])|--(?:proxy-pass|(?:proxy-)?tlspassword)(?=[\s=\\`"']))"""
    # Not a name given to an option, as in "docker run --name mysql -p 80:80".
    r"""|(?<![\w.-])(?<!-[ugoU][ ])(?<!--(?:user|name)[ =])(?<!--group[ =])"""
    r"""(?P<word>curl|docker|podman|login|mysql(?:dump|admin|show|check)?|mariadb(?:-dump)?|redis-cli|7z[az]?|(?:un)?zip|sshpass|ssh|scp|sftp|rsync|mkdir|aws|configure)(?:\.exe)?(?=["']?[\s\\`,])"""
    r"""|(?<![^\s"'])(?P<password>-p)"""
    r"""|(?<![^\s"'])(?P<user>-[aBfgGiIjJklLnNOqRsSvZ0-46#]{0,8}[uU]|--(?:proxy-)?user(?=[\s=\\`"']))"""
    r"""|(?<![^\s"'])(?P<cert>-[aBfgGiIjJklLnNOqRsSvZ0-46#]{0,8}E|--(?:proxy-)?cert(?=[\s=\\`"']))"""
    r"""|(?<![^\s"'])(?P<redis>-a)(?=[\s=\\`"'])"""
    r"""|(?<![^\s"'])(?P<zip>-[A-OQ-Za-z]{0,8}P)"""
    r"""|(?<![^\s"'])(?P<cookie>-[afgGijklLnNOqRsSv0-46#]{0,8}b|--cookie(?=[\s=\\`"']))"""
    r"""|(?<![\w-])(?P<aws>aws_(?:secret_access_key|session_token)(?![\w-])["']?"""
    # Options may stand between the name and the value. Flags take no argument.
    rf"""(?:{_SPACE}++--(?:(?:debug|no-[\w-]++)(?![\w-])|[\w-]++(?:=|{_SPACE}++){_ARGUMENT}))*+)(?={_SPACE})""",
    re.S,
)
# A shell word, by the quote that surrounds it. Quotes of the other kind, or the
# escaped same kind, group text inside it. Closing quotes are optional: see _ANSI.
_BARE = r"""|"(?=[\w$%/+])[^"]*+"?|'(?=[\w$%/+])[^']*+'?|[^\s"'\\;&|()<>]|\\\Z)++"""
_WORDS = {
    "": re.compile(r"""(?:"(?:[^"\\]|\\.)*+"?|'[^']*+'?|\\.""" + _BARE, re.S),
    '"': re.compile(r"""(?:\\"(?:[^"\\]|\\[^"])*+(?:\\")?+|\\.|'[^'"]*+'?""" + _BARE, re.S),
    "'": re.compile(r"""(?:'\\''[^']*+(?:'\\'')?+|"(?:[^"\\']|\\[^'])*+"?|\\[^']""" + _BARE, re.S),
}
_WORDS['\\"'] = _WORDS['"']
_QUOTED = {
    '"': re.compile(r'(?:[^"\\]|\\.)++', re.S),
    '\\"': re.compile(r'(?:\\{3}"|[^"\\]|\\[^"])++'),
    "\\'": re.compile(r"(?:\\{3}'|[^'\\]|\\[^'])++"),
    # In code, \' does not end the string. In a shell it does, but the word goes on.
    "'": re.compile(r"(?:[^']|(?<=\\)'(?=[^\s,;)\]]))++"),
}
_QUOTE = r"""(?:'\\''|\\?["'])"""
_OPENED = re.compile(rf"{_QUOTE}\Z")
_CLOSED = re.compile(_QUOTE)
# The next string of a list such as ["-p", "value"], after the first closing quote.
_ITEM = re.compile(
    r"""\s*+,(?:\s|\\[nrt])*+[A-Za-z]{0,2}+(?:'\\''(?P<shell>[^']++)|"(?P<double>(?:[^"\\]|\\.)++)|'(?P<single>(?:[^'\\]|\\.)++)"""
    r"""|\\"(?P<escaped>(?:\\{3}"|[^"\\]|\\[^"])++)|\\'(?P<escaped_single>(?:\\{3}'|[^'\\]|\\[^'])++)|`(?P<template>[^`]++))""",
    re.S,
)
_LIST = re.compile(r"\s*+,")
_GLUED = re.compile(r"(?!\\'')\S")
_SEPARATOR = re.compile(rf"{_SPACE}*+=?+")
_PORTS = re.compile(r"""["']?(?:[\d.]++:)?(?:[\d-]++:)?[\d-]++(?:/\w++)?["']?""")
_SAME_COMMAND = {
    "podman": "docker", "mysqldump": "mysql", "mysqladmin": "mysql", "mysqlshow": "mysql", "mysqlcheck": "mysql",
    "mariadb": "mysql", "mariadb-dump": "mysql", "7za": "7z", "7zz": "7z", "unzip": "zip",
}  # fmt: skip
# Not a password: the next option, or for some options the place to read it from.
_NEXT_OPTION = re.compile("-")
_OPENSSL_SOURCE = re.compile(r"""-|["'\\]{0,4}(?:(?:file|env|fd):|stdin\b)""")
_AWS_FILE = re.compile(r"""-|["'\\]{0,4}fileb?://""")
# The colon after a drive letter does not start a certificate password.
_CERTIFICATE = re.compile(r"""["'\\]*+(?:[A-Za-z]:[\\/])?+[^:]*+""")


def _not_a_secret(option: str) -> re.Pattern[str]:
    """What a value of this option looks like when it is not the secret itself."""
    if option.lower() in ("-pass", "-passin", "-passout"):
        return _OPENSSL_SOURCE
    return _AWS_FILE if option.startswith("--secret-") else _NEXT_OPTION


def _redact_options(text: str) -> str:
    """Redact cookies and passwords given as command options, in one pass."""
    out: list[str] = []
    copied = position = 0
    names: set[str] = set()  # Commands named since the last separator.
    # Open quotes (', " or \", each at most once) with the names set before them.
    quotes: dict[str, set[str]] = {}
    last_equals = text.rfind("=")
    no_colon = 0  # Up to here, no value of a user or certificate option holds a password.
    while token := _SHELL_TOKEN.search(text, position):
        kind, position = token.lastgroup, token.end()
        quote, mark = next(reversed(quotes), ""), token[0]
        if quote == "'" and mark == "\\'":  # No escapes in single quotes.
            kind, mark = "quote", "'"
        opened = None
        whole = False  # Whether quotes surround just this word or option.
        if kind not in ("skip", "quote", "end", "aws"):
            opened = _OPENED.search(text, max(token.start() - 4, 0), token.start())
            if opened and text.startswith(opened[0], position):
                whole, position = True, position + len(opened[0])
                if quote == opened[0]:  # Its quotes change nothing, so treat it as unquoted.
                    names = quotes.popitem()[1]
                    quote = next(reversed(quotes), "")
        if kind == "quote" or (mark == '\\"' and '"' in quotes):
            if mark not in quotes:
                quotes[mark] = set(names)
                continue
            while mark in quotes:  # Closing a quote also closes those inside it.
                names |= quotes.popitem()[1]
        elif kind == "end":
            # A separator inside a quoted argument does not end the outer command.
            names = set(quotes[quote]) if quote else set()
        elif kind == "word":
            word = _SAME_COMMAND.get(token["word"], token["word"])
            if word in ("login", "configure"):
                parent = "docker" if word == "login" else "aws"
                if parent in names:
                    names.add(word)
            else:
                names.add(word)
                if word in ("ssh", "scp", "sftp", "rsync"):
                    names.discard("sshpass")
                elif word == "mkdir":
                    names = {word}
        elif kind != "skip":
            if kind == "password":
                wanted = not names.isdisjoint(("login", "mysql", "sshpass", "7z"))
            elif kind == "secret":
                wanted = True
            elif kind == "redis":
                wanted = "redis-cli" in names
            elif kind == "zip":
                wanted = "zip" in names
            elif kind == "cert":
                wanted = ("curl" in names or mark.startswith("--")) and position >= no_colon
            elif kind == "cookie":
                # A value without "=" is a file name.
                wanted = ("curl" in names or token[0] == "--cookie") and position <= last_equals
            elif kind == "user":
                wanted = ("curl" in names or token[0] == "--proxy-user") and position >= no_colon
            else:
                wanted = "configure" in names
            if not wanted:
                continue
            if whole and _LIST.match(text, position):
                item = _ITEM.match(text, position)
                if item is None:  # Not a string, such as a variable.
                    continue
                start, end = item.span(item.lastgroup)
                if kind == "secret" and _not_a_secret(mark).match(text, start):
                    continue
                closed = _CLOSED.match(text, end)
                resume = closed.end() if closed else end
            else:
                start = _SEPARATOR.match(text, position).end()
                if kind == "secret" and _not_a_secret(mark).match(text, start):
                    continue
                pattern = _WORDS[quote]
                if quote and not whole and text.endswith(quote, 0, token.start()):  # As in "-pvalue".
                    pattern = _QUOTED[quote]
                elif kind not in ("password", "cookie") and opened and not whole:  # The same, where an escape or apostrophe hid the open quote.
                    pattern = _QUOTED.get(opened[0], _QUOTED["'"])
                elif quote and text.startswith(quote, start) and _GLUED.match(text, start + len(quote)):
                    pattern = _WORDS[""]  # Not a closing quote: an earlier one was unbalanced.
                value = pattern.match(text, start)
                if value is None:
                    continue
                end = resume = value.end()
            value = text[start:end]
            if kind == "cookie":
                keep = "=" not in value and (token[0] == "--cookie" or text[start - 1] != "=")
            elif kind == "user":
                keep = ":" not in value  # Just a name.
                if keep:
                    no_colon = end
            elif kind == "cert":
                keep = _CERTIFICATE.fullmatch(value) is not None
                if keep:
                    no_colon = end
            elif kind == "password" and names.isdisjoint(("login", "sshpass")):
                # "mysql -p -e x" has no value; "ssh mysql -p 22" is a port.
                spaced = start > position
                remote = not names.isdisjoint(("docker", "ssh"))
                keep = (spaced and value.startswith("-")) or (
                    remote and (spaced or ":" in value) and _PORTS.fullmatch(value) is not None
                )
            else:
                keep = False
            if not keep:
                out += (text[copied:start], REDACTED)
                copied = end
                if kind == "password":
                    names.discard("sshpass")
            if not keep or kind == "cookie":
                position = resume  # Never scan a value twice.
    return "".join(out) + text[copied:]


def clean(text: str, limit: int | None = None) -> str:
    """Return text as one printable line, redacted first and truncated last."""
    if limit is not None:
        # Bounds work on huge input, far enough past the limit not to expose a
        # half-cut secret in the visible part.
        text = text[: limit * 80]
    text = _CONTROL.sub("", _ANSI.sub(_strip_ansi, text))
    text = _SURROGATE.sub("\ufffd", text)
    for pattern, replacement in _SECRETS:
        text = pattern.sub(replacement, text)
    text = _redact_options(text)
    text = " ".join(text.split())
    if limit is not None and len(text) > limit:
        text = text[: limit - 3] + "..."
    return text
