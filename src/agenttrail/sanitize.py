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

# An Authorization header in any spelling: a plain header, JSON (also escaped),
# a dict or hashtable entry, or a ("Authorization", "...") argument pair. A known
# scheme name stays readable. After any other text the whole value is dropped,
# because its first word may itself be the secret.
_AUTH_PARAM = r"""[\w-]+=(?:[\\`]*"[^"\\`]*+[\\`]*"|[^\s,"'\\`]*+)"""
_AUTHORIZATION = (
    r"""(?i)(authorization(?:[\\`]*["']?\s*+[:=]>?|[\\`]*["']\s*+,)\s*+[\\`]*["']?)"""
    r"(?:((?:digest|oauth|hawk|signature|aws4-[\w-]+)\s++)"
    rf"{_AUTH_PARAM}(?:[,\s]++{_AUTH_PARAM})*+"
    r"|((?:basic|bearer|token|api-?key|key|jwt|negotiate|ntlm)\s++)[^\s\"'\\`]++"
    r"""|(?<=[\s"'])[^"'\\`\r\n]++|[^\s"'\\`]++)"""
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
    # Quotes are legal or tolerated in a password, so only "/" and space end it.
    (re.compile(r"(:(?:\\?/){2})[^\s/]+@"), rf"\1{REDACTED}@"),
    (
        re.compile(
            rf"(?<!\S)(-u{_GAP}*+|-[A-Za-z]{{0,8}}[uU]{_GAP}++|--(?:proxy-)?user(?:=|{_GAP}){_GAP}*+)"
            rf"""(?=[^\s:]*:|"[^":]*:|'[^':]*:){_VALUE}"""
        ),
        rf"\1{REDACTED}",
    ),
    (
        re.compile(
            r"(?i)((?:password|passwd|passphrase|pwd|token|api[_-]?key|access[_-]?key|private[_-]?key|secret)"
            r"[\w-]{0,40}+)"
            rf"""(\\?["']?\s*[=:]\s*){_VALUE}"""
        ),
        rf"\1\2{REDACTED}",
    ),
    (
        re.compile(rf"(?i)(--?(?:password|passwd|token|api-?key|secret|access-?key){_GAP}++)(?!-){_VALUE}"),
        rf"\1{REDACTED}",
    ),
    # Last, so that it cannot consume the label another pattern relies on.
    (re.compile(_AUTHORIZATION), rf"\1\2\3{REDACTED}"),
]


def _strip_ansi(match: re.Match[str]) -> str:
    """Drop a sequence, but keep the text after an unterminated string introducer.

    Otherwise a lone introducer could hide what follows it. That text holds no
    ESC and no terminator, so C1 CSI is the only sequence left to strip from it.
    """
    if match["body"] is None or match["end"] is not None:
        return ""
    return _C1_CSI.sub("", match["body"])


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
    text = " ".join(text.split())
    if limit is not None and len(text) > limit:
        text = text[: limit - 3] + "..."
    return text
