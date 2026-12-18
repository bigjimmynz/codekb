"""Turn a git URL into a stable ``host/path`` key for permission matching.

Both the space's URL and the provider's repo listing must produce the same key.
Don't change the normalization without updating both sides. The path is
percent-decoded, so ``My%20Project`` and ``My Project`` give one key: Azure DevOps
writes encoded names in its listing, and a user may paste either form.
"""

from __future__ import annotations

from typing import Optional
from urllib.parse import unquote, urlparse


def parse_repo(git_url: Optional[str]) -> Optional[tuple[str, str]]:
    """``(host, path)`` for an https/ssh URL, else ``None``.

    Host is lowercased; path drops userinfo, port, surrounding slashes and ``.git``.
    """
    raw = (git_url or "").strip()
    if not raw:
        return None

    # scp-style SSH: git@host:owner/repo(.git)
    if "://" not in raw and "@" in raw and ":" in raw.split("@", 1)[1]:
        after = raw.split("@", 1)[1]
        host, _, path = after.partition(":")
    else:
        parsed = urlparse(raw)
        if parsed.scheme.lower() not in ("https", "http", "ssh"):
            return None
        host = parsed.hostname or ""
        path = parsed.path

    host = host.strip().lower()
    path = path.strip("/")
    if path.endswith(".git"):
        path = path[: -len(".git")]
    path = path.strip("/")
    if not host or not path:
        return None
    return host, path


def repo_key(git_url: Optional[str]) -> Optional[str]:
    """Stable ``host/path`` key, lowercased, or ``None`` if unparseable."""
    parsed = parse_repo(git_url)
    if parsed is None:
        return None
    host, path = parsed
    return f"{host}/{unquote(path).lower()}"


def canonical_repo_key(key: Optional[str]) -> Optional[str]:
    """A stored ``repo_key`` in today's form. Keys saved before the path was
    decoded may still hold percent-encoding; decoding is a no-op otherwise."""
    return unquote(key).lower() if key else key
