"""Pure string classification of paths seen in logs. Nothing here touches disk."""

from __future__ import annotations

import posixpath
import re

_HOME = re.compile(r"^(?:\$HOME|\$\{HOME\}|\$env:USERPROFILE|\$env:HOME|%USERPROFILE%)(?=/|$)", re.I)
_DRIVE = re.compile(r"^([A-Za-z]):(?=/)")
_HOME_DIR = re.compile(r"^(?:|~[\w.-]*|\$\w+|/root|/var/root|(?:.*/)?(?:home|users)/[^/]+)$", re.I)

_STARTUP_FILES = {".bashrc", ".bash_profile", ".profile", ".zshrc", ".zprofile", ".zshenv"}
_SECRET_NAMES = {
    ".env", ".npmrc", ".pypirc", ".netrc", "_netrc", ".git-credentials",
    "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519",
}  # fmt: skip
_SECRET_DATA_FILE = re.compile(
    r"^\.?(?:credentials|secrets"
    r"|(?:credentials?|secrets?|client_secrets?|service[-_]account)[\w-]*"
    r"\.(?:json|ya?ml|toml|ini|txt|env|cfg|conf|xml|csv))$"
)
_ENV_TEMPLATES = {".env.example", ".env.sample", ".env.template"}
_SCRIPT = re.compile(r"\.(?:sh|bash|py|ps1|bat|cmd|exe|js)$", re.I)


def normalize(path: str, cwd: str = "") -> str:
    """Canonical forward-slash form; relative paths are joined to cwd if known."""
    path = path.strip().strip("\"'").replace("\\", "/")
    path = _DRIVE.sub(lambda m: "/" + m[1].lower(), _HOME.sub("~", path))
    if cwd and not path.startswith(("/", "~", "$")):
        path = f"{cwd}/{path}"
    return posixpath.normpath(path) if path else ""


def persistence_kind(path: str) -> str | None:
    """Name the auto-run or login location a normalized path belongs to."""
    lower = path.lower()
    directory, name = posixpath.split(lower)
    if re.search(r"(?:^|/)\.git/hooks/[^/]", lower) and not name.endswith(".sample"):
        return "git hook"
    if name in _STARTUP_FILES and _HOME_DIR.match(directory):
        return "shell startup file"
    if (
        lower.startswith("$profile")
        or name.endswith("powershell_profile.ps1")
        or re.search(r"(?:^|/)(?:windows)?powershell/profile\.ps1$", lower)
    ):
        return "PowerShell profile"
    if name in ("authorized_keys", "authorized_keys2"):
        return "SSH authorized_keys"
    return None


def is_sensitive(path: str) -> bool:
    """Whether reading a normalized path is likely to expose credentials."""
    lower = path.lower().rstrip("*")
    name = posixpath.basename(lower)
    if name in _ENV_TEMPLATES:
        return False
    return (
        name in _SECRET_NAMES
        or name.startswith(".env.")
        or bool(re.search(r"(?:^|/)\.ssh(?:/|$)", lower))
        or bool(re.search(r"(?:^|/)\.aws(?:/(?:credentials|config))?/?$", lower))
        or bool(_SECRET_DATA_FILE.match(name))
    )


def is_script(path: str) -> bool:
    return bool(_SCRIPT.search(path))


def same_file(a: str, b: str) -> bool:
    """Whether two normalized paths plausibly name one file.

    Logs mix absolute and relative spellings, so a relative path matches an
    absolute one that ends with it. Two different relative paths never match.
    """
    a, b = a.lower(), b.lower()
    return a == b or _ends_with(a, b) or _ends_with(b, a)


def _ends_with(full: str, relative: str) -> bool:
    relative = re.sub(r"^(?:~/|(?:\.\./)+)", "", relative)
    return full.startswith(("/", "~")) and not relative.startswith("/") and full.endswith("/" + relative)
