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
            r"|(?<![_-])eyJ[\w-]{8,}\.[\w-]+\.[\w-]*"
            r")"
        ),
        REDACTED,
    ),
    (re.compile(r"(?i)\b(bearer\s+|authorization:\s*basic\s+)[\w.~+/=-]+"), rf"\1{REDACTED}"),
    (re.compile(r"""(://)[^\s/"'<>]+@"""), rf"\1{REDACTED}@"),
    (re.compile(rf"(?<!\S)(-u\s*|--(?:proxy-)?user[= ]\s*)(?=[^\s:]+:){_VALUE}"), rf"\1{REDACTED}"),
    (
        re.compile(
            r"(?i)((?:password|passwd|passphrase|pwd|token|api[_-]?key|access[_-]?key|private[_-]?key|secret)"
            r"[\w-]{0,40}+)"
            rf"""(\\?["']?\s*[=:]\s*){_VALUE}"""
        ),
        rf"\1\2{REDACTED}",
    ),
    (
        re.compile(rf"(?i)(--?(?:password|passwd|token|api-?key|secret|access-?key)\s+)(?!-){_VALUE}"),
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
