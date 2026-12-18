"""Git-provider adapters behind one neutral interface.

Each provider class holds only its own facts — cloud host, self-hosted config
key, git auth-header scheme. Cloud API bases are module constants; identity and
visibility endpoints are built in ``validate_token`` / ``get_visibility``.

A provider is resolved by id (gitcreds API) or by git host (clone path).
``get_provider`` / ``get_visibility`` answer public-vs-private: the four cloud
hosts are always recognized, plus one optional self-hosted host per provider
read from its config key (none for Azure DevOps). ``internal`` counts as
``public`` (same-org audience).
"""

from __future__ import annotations

import base64
import re
from typing import Any, NamedTuple, Optional, Protocol, runtime_checkable
from urllib.parse import quote, unquote, urljoin, urlparse

import httpx

from ..authz.repo_key import repo_key
from ..core.config import env_var_for, get_config
from ..core.logging_utils import ConfigurationError, get_logger

logger = get_logger(__name__)

# The env var that selects providers, named in every configuration error so the
# operator knows what to edit.
_CONFIG_VAR = "CODEKB_GIT_CREDENTIALS_PROVIDERS"

# Value that turns credentials off: public repositories only.
_NO_PROVIDERS = "none"

# Supported cloud provider ids.
GITHUB, GITLAB, BITBUCKET = "github", "gitlab", "bitbucket"
AZURE_DEVOPS = "azure_devops"
# ``azure_devops:{org}`` is the provider id a user's token for one Azure DevOps
# organization is saved, encrypted and cached under, so a user can hold one token
# per organization. Enabling ``azure_devops`` admits every organization, or those
# in ``CODEKB_AZURE_DEVOPS_ORGANIZATIONS`` when it is set.
AZURE_DEVOPS_ORG_PREFIX = f"{AZURE_DEVOPS}:"
_ORGS_CONFIG_VAR = "CODEKB_AZURE_DEVOPS_ORGANIZATIONS"

# Cloud API bases per provider (the self-hosted base comes from config instead).
GITHUB_API = "https://api.github.com"
GITLAB_API = "https://gitlab.com"
BITBUCKET_API = "https://api.bitbucket.org/2.0"

# Azure DevOps Services. Every organization shares one host, so the
# organization (first path segment) is what scopes a token.
AZURE_DEVOPS_HOST = "dev.azure.com"
_ADO_API_VERSION = "7.1"
# Organization names are letters, digits and hyphens.
_ADO_ORG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]*$")
# The anonymous identity Azure DevOps reports for a missing or invalid token.
_ADO_ANONYMOUS_DESCRIPTOR = "System:PublicAccess"
# Git Repositories security namespace, and the write-level permissions CodeKB
# maps to levels. Read needs no check: being listed proves it.
_ADO_GIT_NAMESPACE = "2e9eb7ed-3c0a-47d4-87c1-0ffdd275fd87"
_ADO_PERMISSIONS = {
    "edit_policies": "EditPolicies",
    "manage_permissions": "ManagePermissions",
}
# Evaluations per Has Permissions Batch request (2 per repo). Results are matched
# by token and bit, so a repo's evaluations may span two requests.
_ADO_EVALUATIONS_PER_BATCH = 200

# Visibility levels recorded as "public"; everything else is "private".
_PUBLIC_LEVELS = frozenset({"public", "internal"})

# Page size for listing accessible repos. 100 is the max for all three providers
# (GitHub/GitLab per_page, Bitbucket pagelen), so one constant covers them all.
_REPOS_PER_PAGE = 100
# Max pages fetched per authz check. Pages are fetched one by one, so this caps the
# API calls per check: 50 pages × 100 = 5000 repos — more than anyone really has, so
# the full list is fetched in practice.
_MAX_PROVIDER_REPO_PAGES = 50


class _SelfHosted(NamedTuple):
    """A self-hosted instance: ``host`` matches repo URLs, ``base_url`` reaches its API."""

    host: str
    base_url: str


def _parse_self_hosted(raw: Optional[str], env_var: str) -> Optional[_SelfHosted]:
    """Parse a self-hosted URL (``None`` if unset); bad scheme/host/port raises ``ConfigurationError``."""
    raw = (raw or "").strip()
    if not raw:
        return None
    parsed = urlparse(raw)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise ConfigurationError(
            f"{env_var} must be a full URL starting with http:// or https:// "
            f"(e.g. https://github.example.com or https://github.example.com:8443); got {raw!r}."
        )
    try:
        port = parsed.port
    except ValueError as e:
        raise ConfigurationError(
            f"{env_var} has an invalid port in {raw!r}: {e}. A port must be between 1 and 65535."
        ) from e
    host = (parsed.hostname or "").lower()
    if not host:
        raise ConfigurationError(
            f"{env_var} is missing a host in {raw!r}. "
            f"Use http(s)://host[:port], e.g. https://github.example.com:8443."
        )
    base_url = f"{scheme}://{host}" + (f":{port}" if port is not None else "")
    return _SelfHosted(host=host, base_url=base_url)


def _self_hosted_of(provider: "GitProvider") -> Optional[_SelfHosted]:
    """Parsed self-hosted instance for a provider, or ``None`` when unconfigured
    or when the provider has no self-hosted option (``_SELF_HOSTED_KEY`` None)."""
    key = getattr(provider, "_SELF_HOSTED_KEY", None)
    if not key:
        return None
    return _parse_self_hosted(get_config(key, ""), env_var_for(key) or key)


def _bare_host(value: Optional[str]) -> str:
    """Hostname from a bare host or a full URL, lowercased (``""`` if empty)."""
    v = (value or "").strip().lower()
    if not v:
        return ""
    return urlparse(v if "://" in v else "//" + v).hostname or v


def _same_origin(base: str, target: str) -> bool:
    """True if ``target`` (possibly relative to ``base``) is the same scheme, host
    and port as ``base`` — used to follow a redirect without ever sending the
    token to a different origin."""
    a, b = urlparse(base), urlparse(urljoin(base, target))
    return (a.scheme, a.hostname, a.port) == (b.scheme, b.hostname, b.port)


def _instance_root_for(provider: "GitProvider", host: Optional[str]) -> Optional[str]:
    """The base URL to call for this ``host`` when saving a token.

    Returns ``None`` for the cloud host (the caller then uses the cloud API
    constant), or the configured self-hosted base URL. Any other host raises
    ``ProviderError`` so a token is never sent somewhere unexpected.
    """
    h = (host or "").strip().lower()
    if not h or h == provider._HOST:  # type: ignore[attr-defined]
        return None
    sh = _self_hosted_of(provider)
    if sh and sh.host == h:
        return sh.base_url
    key = getattr(provider, "_SELF_HOSTED_KEY", None)
    if not key:
        raise ProviderError(f"{h} is not supported for {provider.id}.")
    raise ProviderError(f"{h} is not configured for {provider.id}; set {env_var_for(key) or key}.")


class ProviderError(Exception):
    """A provider-side failure (network, unexpected status, unsupported provider)."""


class TokenInvalid(ProviderError):
    """The supplied token was rejected by the provider (401/403)."""


class VisibilityError(ProviderError):
    """Visibility can't be checked for a client-fixable reason — an unsupported
    host, a non-repo URL, or a rejected saved token. The create path maps it to
    HTTP 400. (A provider non-answer raises plain ``ProviderError`` -> 503.)
    """


class ProviderListingUnsupported(ProviderError):
    """This host can't list permissions (e.g. Bitbucket Server/DC). Permanent,
    so the authz gate denies rather than 503s."""


def _http_timeout() -> float:
    """Seconds per provider call, read per call so later config applies."""
    return float(get_config("gitcreds.http_timeout", 10.0))


def _basic_auth_value(username: str, token: str) -> str:
    """The value of an HTTP Basic ``Authorization`` header (``Basic <b64>``)."""
    raw = f"{username}:{token}".encode()
    return "Basic " + base64.b64encode(raw).decode()


def _basic_auth_header(username: str, token: str) -> str:
    """Build an HTTP Basic ``Authorization`` header line for git's extraHeader.

    Git-over-HTTPS auth for every supported provider is Basic with a
    provider-specific pseudo-user and the token as the password.
    """
    return "Authorization: " + _basic_auth_value(username, token)


def _identity(body: Any, provider: str, *fields: str) -> str:
    """Read the username from ``body``, trying each name in ``fields`` in order.

    Raises ``ProviderError`` if none are found, listing only the keys (not values,
    which are user data).
    """
    if not isinstance(body, dict):
        raise ProviderError(
            f"{provider} returned {type(body).__name__} where an object was expected"
        )
    for field in fields:
        value = body.get(field)
        if isinstance(value, str) and value.strip():
            return value.strip()
    wanted = " or ".join(repr(f) for f in fields)
    raise ProviderError(f"{provider} response carries no {wanted}; keys received: {sorted(body)}")


def _list_get(url: str, headers: dict, params: dict, label: str) -> httpx.Response:
    """One GET on the permission-listing path. 401 and a non-rate-limit 403 are
    TokenInvalid (reconnect); a rate-limit 403, 429, 5xx or network error is a
    transient ProviderError."""
    try:
        r = httpx.get(url, headers=headers, params=params, timeout=_http_timeout())
    except httpx.HTTPError as e:
        raise ProviderError(f"Could not reach {label}: {e}") from e
    if r.status_code == 401:
        raise TokenInvalid("Invalid or expired token")
    if r.status_code == 429:
        raise ProviderError(f"{label} rate limit exceeded; please retry later")
    if r.status_code == 403:
        # GitHub returns 403 for primary rate limits (ratelimit headers set) — that's
        # transient. Any other 403 is a permanent rejection (SSO/SAML not authorized,
        # token missing a scope), so surface it as a reconnect, not a stuck 503.
        if r.headers.get("x-ratelimit-remaining") == "0" or "retry-after" in r.headers:
            raise ProviderError(f"{label} rate limit exceeded; please retry later")
        raise TokenInvalid(f"{label} rejected the token (HTTP 403)")
    if r.status_code >= 400:
        raise ProviderError(f"{label} returned {r.status_code}")
    return r


@runtime_checkable
class GitProvider(Protocol):
    """The neutral contract every provider adapter implements."""

    id: str

    def match(self, host: str) -> bool:
        """True if this provider owns ``host`` (e.g. github.com)."""
        ...

    def validate_token(self, token: str, host: Optional[str] = None) -> dict:
        """Check the token is valid and return ``{"username": ...}``.

        Raises ``TokenInvalid`` if the provider rejects the token,
        ``ProviderError`` for any other failure.
        """
        ...

    def git_auth_header(self, token: str) -> str:
        """The ``http.extraHeader`` value injected into git clone/fetch."""
        ...

    def visibility_request(
        self, segments: list[str], is_cloud: bool, base: str, token: Optional[str]
    ) -> Optional[tuple[str, dict]]:
        """Build the ``(url, headers)`` to look up a repo, or ``None`` if
        ``segments`` isn't a valid repo path. ``base`` is the self-hosted URL,
        used only when not ``is_cloud``."""
        ...

    def reads_public(self, body: dict, is_cloud: bool) -> bool:
        """Return ``True`` if a 200 response body means the repo is public."""
        ...

    def list_accessible_repos(self, token: str, host: Optional[str] = None) -> dict:
        """``repo_key`` → native permission for every repo the token can reach.
        Only 401 is ``TokenInvalid``; other failures are ``ProviderError``."""
        ...


class GitHubProvider:
    """github.com. Fully supported."""

    id = GITHUB
    _HOST = "github.com"
    _SELF_HOSTED_KEY = "gitcreds.github_custom_host"

    def match(self, host: str) -> bool:
        host = host.strip().lower()
        if host == self._HOST:
            return True
        configured = _self_hosted_of(self)
        return configured is not None and host == configured.host

    def validate_token(self, token: str, host: Optional[str] = None) -> dict:
        root = _instance_root_for(self, host)
        api = f"{root}/api/v3" if root else GITHUB_API  # Enterprise REST lives at /api/v3
        try:
            r = httpx.get(
                f"{api}/user",
                headers={
                    "Authorization": f"Bearer {token}",
                    "Accept": "application/vnd.github+json",
                    "X-GitHub-Api-Version": "2022-11-28",
                },
                timeout=_http_timeout(),
            )
        except httpx.HTTPError as e:
            raise ProviderError(f"Could not reach GitHub: {e}") from e
        if r.status_code in (401, 403):
            if self._is_rate_limited(r.status_code, r.headers):
                raise ProviderError("GitHub rate limit exceeded; please retry later")
            raise TokenInvalid("Invalid or expired token")
        if r.status_code >= 400:
            raise ProviderError(f"GitHub returned {r.status_code}")
        try:
            body = r.json()
        except ValueError as e:
            raise ProviderError("GitHub returned a non-JSON response") from e
        return {"username": _identity(body, "GitHub", "login")}

    def git_auth_header(self, token: str) -> str:
        # GitHub accepts the token as the password with any non-empty username;
        # x-access-token is the documented convention for token auth.
        return _basic_auth_header("x-access-token", token)

    def visibility_request(self, segments, is_cloud, base, token):
        if len(segments) != 2:  # owner/repo
            return None
        api = GITHUB_API if is_cloud else f"{base}/api/v3"  # Enterprise REST at /api/v3
        url = f"{api}/repos/{quote(segments[0], safe='')}/{quote(segments[1], safe='')}"
        headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        return url, headers

    def reads_public(self, body, is_cloud):
        value = body.get("visibility")  # str, or legacy bool `private`
        if isinstance(value, str):
            return value.strip().lower() in _PUBLIC_LEVELS
        return body.get("private") is False

    def _is_rate_limited(self, status, headers) -> bool:
        # GitHub reuses 403 for rate limits; the headers tell it apart from a bad token.
        return status == 403 and (
            headers.get("x-ratelimit-remaining") == "0" or "retry-after" in headers
        )

    def list_accessible_repos(self, token: str, host: Optional[str] = None) -> dict[str, Any]:
        root = _instance_root_for(self, host)
        api_base = f"{root}/api/v3" if root else GITHUB_API  # Enterprise REST at /api/v3
        key_host = (host or self._HOST).lower()
        headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        repos: dict[str, Any] = {}
        page = 1
        for _ in range(_MAX_PROVIDER_REPO_PAGES):
            r = _list_get(
                f"{api_base}/user/repos",
                headers,
                {
                    "per_page": _REPOS_PER_PAGE,
                    "affiliation": "owner,collaborator,organization_member",
                    "page": page,
                },
                "GitHub",
            )
            items = r.json()
            if not isinstance(items, list) or not items:
                break
            for repo in items:
                full = (repo or {}).get("full_name")
                if full:
                    repos[f"{key_host}/{full}".lower()] = (repo or {}).get("permissions")
            if len(items) < _REPOS_PER_PAGE:
                break
            page += 1
        return repos


class GitLabProvider:
    """gitlab.com and self-hosted GitLab.

    Enabled via ``gitcreds.providers`` once verified in the target
    environment; not on by default.
    """

    id = GITLAB
    _HOST = "gitlab.com"
    _SELF_HOSTED_KEY = "gitcreds.gitlab_custom_host"
    # Reporter: lowest level that can read code. The listing filters on this, so
    # every returned project is readable at least at this tier.
    _MIN_ACCESS_LEVEL = 15

    def match(self, host: str) -> bool:
        host = host.strip().lower()
        if host == self._HOST:
            return True
        configured = _self_hosted_of(self)
        return configured is not None and host == configured.host

    def validate_token(self, token: str, host: Optional[str] = None) -> dict:
        base = _instance_root_for(self, host) or GITLAB_API
        try:
            r = httpx.get(
                f"{base}/api/v4/user",
                headers={"PRIVATE-TOKEN": token},
                timeout=_http_timeout(),
            )
        except httpx.HTTPError as e:
            raise ProviderError(f"Could not reach GitLab: {e}") from e
        if r.status_code in (401, 403):
            raise TokenInvalid("Invalid or expired token")
        if r.status_code >= 400:
            raise ProviderError(f"GitLab returned {r.status_code}")
        try:
            body = r.json()
        except ValueError as e:
            raise ProviderError("GitLab returned a non-JSON response") from e
        return {"username": _identity(body, "GitLab", "username")}

    def git_auth_header(self, token: str) -> str:
        return _basic_auth_header("oauth2", token)

    def visibility_request(self, segments, is_cloud, base, token):
        if len(segments) < 2:  # group[/subgroup...]/project
            return None
        api = GITLAB_API if is_cloud else base
        url = f"{api}/api/v4/projects/{quote('/'.join(segments), safe='')}"
        return url, ({"PRIVATE-TOKEN": token} if token else {})

    def reads_public(self, body, is_cloud):
        return str(body.get("visibility")).strip().lower() in _PUBLIC_LEVELS

    def list_accessible_repos(self, token: str, host: Optional[str] = None) -> dict[str, Any]:
        api_base = _instance_root_for(self, host) or GITLAB_API
        key_host = (host or self._HOST).lower()
        headers = {"PRIVATE-TOKEN": token}
        repos: dict[str, Any] = {}
        page = 1
        for _ in range(_MAX_PROVIDER_REPO_PAGES):
            r = _list_get(
                f"{api_base}/api/v4/projects",
                headers,
                {
                    "membership": "true",
                    "min_access_level": self._MIN_ACCESS_LEVEL,
                    "per_page": _REPOS_PER_PAGE,
                    "page": page,
                },
                "GitLab",
            )
            items = r.json()
            if not isinstance(items, list) or not items:
                break
            for proj in items:
                path = (proj or {}).get("path_with_namespace")
                if not path:
                    continue
                perms = (proj or {}).get("permissions") or {}
                project_access = (perms.get("project_access") or {}).get("access_level") or 0
                group_access = (perms.get("group_access") or {}).get("access_level") or 0
                level = max(int(project_access), int(group_access))
                # Both fields are null when access is inherited (ancestor group or
                # project sharing); the membership filter still guarantees the floor,
                # so use it rather than reading 0.
                repos[f"{key_host}/{path}".lower()] = level or self._MIN_ACCESS_LEVEL
            if len(items) < _REPOS_PER_PAGE:
                break
            page += 1
        return repos


class BitbucketProvider:
    """Bitbucket Cloud and self-hosted Server/Data Center.

    Targets access tokens over HTTPS (``x-token-auth`` pseudo-user). Cloud
    identity comes from ``/2.0/user``; Server/DC has none, so the user is read
    from the ``X-AUSERNAME`` header. Enabled via ``gitcreds.providers``; off by
    default.
    """

    id = BITBUCKET
    _HOST = "bitbucket.org"
    _SELF_HOSTED_KEY = "gitcreds.bitbucket_custom_host"

    def match(self, host: str) -> bool:
        host = host.strip().lower()
        if host == self._HOST:
            return True
        configured = _self_hosted_of(self)
        return configured is not None and host == configured.host

    def validate_token(self, token: str, host: Optional[str] = None) -> dict:
        root = _instance_root_for(self, host)
        if root:
            return self._validate_server(token, root)
        try:
            r = httpx.get(
                f"{BITBUCKET_API}/user",
                headers={"Authorization": f"Bearer {token}"},
                timeout=_http_timeout(),
            )
        except httpx.HTTPError as e:
            raise ProviderError(f"Could not reach Bitbucket: {e}") from e
        if r.status_code in (401, 403):
            raise TokenInvalid("Invalid or expired token")
        if r.status_code >= 400:
            raise ProviderError(f"Bitbucket returned {r.status_code}")
        try:
            body = r.json()
        except ValueError as e:
            raise ProviderError("Bitbucket returned a non-JSON response") from e
        # Bitbucket's identity field varies by account; prefer username, fall
        # back to nickname.
        return {"username": _identity(body, "Bitbucket", "username", "nickname")}

    def _validate_server(self, token: str, root: str) -> dict:
        """Validate against Bitbucket Server/DC.

        No official current-user endpoint, so the token is checked via the
        caller's inbox count (auth-only, 401 on a bad token); the username comes
        from the non-official ``X-AUSERNAME`` header if present, else blank for the
        save route to fill.
        """
        try:
            r = httpx.get(
                f"{root}/rest/api/1.0/inbox/pull-requests/count",
                headers={"Authorization": f"Bearer {token}"},
                timeout=_http_timeout(),
            )
        except httpx.HTTPError as e:
            raise ProviderError(f"Could not reach Bitbucket: {e}") from e
        if r.status_code in (401, 403):
            raise TokenInvalid("Invalid or expired token")
        if r.status_code >= 400:
            raise ProviderError(f"Bitbucket returned {r.status_code}")
        username = (r.headers.get("X-AUSERNAME") or "").strip()
        if username.lower() == "anonymous":
            username = ""
        return {"username": username}

    def git_auth_header(self, token: str) -> str:
        return _basic_auth_header("x-token-auth", token)

    def visibility_request(self, segments, is_cloud, base, token):
        # Server/DC clone paths carry an "/scm" context prefix (/scm/PROJECT/repo
        # or /scm/~user/repo); drop it to get project/repo.
        if not is_cloud and segments and segments[0] == "scm":
            segments = segments[1:]
        if len(segments) != 2:
            return None
        if is_cloud:
            url = f"{BITBUCKET_API}/repositories/{quote(segments[0], safe='')}/{quote(segments[1], safe='')}"
        else:  # Server / Data Center: projectKey/repoSlug under REST 1.0
            url = (
                f"{base}/rest/api/1.0/projects/"
                f"{quote(segments[0], safe='')}/repos/{quote(segments[1], safe='')}"
            )
        return url, ({"Authorization": f"Bearer {token}"} if token else {})

    def reads_public(self, body, is_cloud):
        if is_cloud:
            return body.get("is_private") is False
        return body.get("public") is True  # Server/DC: anonymous read allowed

    def list_accessible_repos(self, token: str, host: Optional[str] = None) -> dict[str, Any]:
        if _instance_root_for(self, host):  # Server/DC listing not supported
            raise ProviderListingUnsupported(
                "Bitbucket Server/Data Center permission listing is not supported."
            )
        key_host = (host or self._HOST).lower()
        headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
        repos: dict[str, Any] = {}
        url: Optional[str] = f"{BITBUCKET_API}/user/permissions/repositories"
        params: dict = {"pagelen": _REPOS_PER_PAGE}
        for _ in range(_MAX_PROVIDER_REPO_PAGES):
            if url is None:
                break
            r = _list_get(url, headers, params, "Bitbucket")
            body = r.json() if callable(getattr(r, "json", None)) else {}
            for value in (body or {}).get("values", []) or []:
                full = ((value or {}).get("repository") or {}).get("full_name")
                if full:
                    repos[f"{key_host}/{full}".lower()] = (value or {}).get("permission")
            url = (body or {}).get("next")  # Cloud paginates with an absolute next URL
            params = {}
        return repos


def _ado_segments(git_url: str) -> list[str]:
    """Path segments of an Azure DevOps URL with ``.git`` dropped. Segments stay
    percent-encoded, as Azure DevOps writes them in ``remoteUrl``."""
    path = urlparse((git_url or "").strip()).path.strip("/")
    if path.endswith(".git"):
        path = path[: -len(".git")].rstrip("/")
    return [s for s in path.split("/") if s]


def _ado_expand_short_path(segments: list[str]) -> list[str]:
    """``[org, project, "_git", repo]`` for the short ``[org, "_git", repo]`` form,
    which names a repo in the project of the same name; other paths unchanged."""
    if len(segments) == 3 and segments[1].lower() == "_git":
        return [segments[0], segments[2], segments[1], segments[2]]
    return segments


# Characters a URL path segment may hold unencoded (RFC 3986 pchar, less the
# unreserved set, which ``quote`` never encodes).
_PATH_SEGMENT_SAFE = "!$&'()*+,;=:@"


def _encode_path_segment(segment: str) -> str:
    """``segment`` percent-encoded once: a space or non-ASCII character pasted
    from a project name is encoded, and an already-encoded one is unchanged."""
    return quote(unquote(segment), safe=_PATH_SEGMENT_SAFE)


def normalize_azure_devops_url(git_url: str) -> str:
    """``git_url`` with its path percent-encoded and a short ``/{org}/_git/{repo}``
    path rewritten to the full ``/{org}/{repo}/_git/{repo}`` form; other hosts and
    already-normal URLs are returned unchanged.

    Applied to both the URL a user enters and the ``remoteUrl`` values in the repo
    listing, so their ``repo_key`` values match whichever form either side uses.
    Encoding matters for git: a raw space in the URL fails ``git ls-remote`` with
    "Malformed input to a URL function". The scheme, user info and host are kept.
    """
    parts = urlparse((git_url or "").strip())
    if (parts.hostname or "").lower() != AZURE_DEVOPS_HOST:
        return git_url
    encoded_path = "/".join(_encode_path_segment(s) for s in parts.path.split("/"))
    if encoded_path != parts.path:
        parts = parts._replace(path=encoded_path)
        git_url = parts.geturl()
    segments = _ado_segments(git_url)
    expanded = _ado_expand_short_path(segments)
    if expanded is segments:
        return git_url
    return parts._replace(path="/" + "/".join(expanded)).geturl()


def azure_devops_url_problem(git_url: str) -> Optional[str]:
    """A message for the user if ``git_url`` is on dev.azure.com but doesn't name
    a repository, else ``None`` (other hosts included).

    Git URLs on Azure DevOps are ``/{org}/{project}/_git/{repo}`` or the short
    ``/{org}/_git/{repo}``. Anything else, most often the project page
    ``/{org}/{project}`` copied from the address bar, fails ``git ls-remote``
    with an auth prompt that says nothing about the URL, so name the problem.
    """
    if (urlparse((git_url or "").strip()).hostname or "").lower() != AZURE_DEVOPS_HOST:
        return None
    segments = _ado_expand_short_path(_ado_segments(git_url))
    if len(segments) == 4 and segments[2].lower() == "_git":
        return None
    return (
        "This Azure DevOps URL doesn't name a repository. Use the HTTPS URL from "
        "the repository's Clone dialog, in the form "
        "https://dev.azure.com/{org}/{project}/_git/{repo}."
    )


class PartialListing(dict):
    """A repo listing whose write-level permissions could not be read, so every
    listed repo is read-only. The access cache keeps it only briefly, so a
    passing failure doesn't block refresh and delete for the full cache age."""


# Git Repositories permission bits per organization base URL. They are
# platform constants, so one lookup per process is enough.
_ado_permission_bits_cache: dict[str, dict[str, int]] = {}


class AzureDevOpsProvider:
    """Azure DevOps Services (dev.azure.com).

    Tokens are organization-scoped personal access tokens, sent as HTTP Basic
    with an empty username. A user saves one token per organization, each under
    its own ``azure_devops:{org}`` id; API calls, the saved-token check and the
    git auth header all stay inside that organization, so a token is never sent
    to another organization on the shared host. Azure DevOps Server (self-hosted)
    is not supported. Enabled via ``gitcreds.providers``; off by default.

    Two Azure DevOps behaviours shape this adapter:

    - An unauthenticated API call gets a 302 to Microsoft sign-in unless the
      request carries ``X-TFS-FedAuthRedirect: Suppress``, which turns it into a
      401. A private project never answers 404 to an anonymous caller, so
      ``classify_status`` maps that 401 to "private".
    - ``connectionData`` can answer an invalid token with HTTP 200 and the
      anonymous identity instead of 401 (seen on an organization that serves
      anonymous callers; others answer 401), so ``validate_token`` checks the
      identity as well as the status.

    Only the repository listing can reject a token. The permission APIs behind
    write levels may need more than the scopes the UI asks for, so any failure
    there, a 401 included, leaves listed repos read-only.
    """

    id = AZURE_DEVOPS
    _HOST = AZURE_DEVOPS_HOST
    _SELF_HOSTED_KEY = None  # Azure DevOps Server is not supported.
    # A token is saved together with the organization it was issued for.
    requires_organization = True
    # Set on an ``azure_devops:{org}`` adapter: the organization is part of the id.
    fixed_organization: Optional[str] = None

    def __init__(self, organization: Optional[str] = None) -> None:
        """``organization`` makes the ``azure_devops:{org}`` adapter, the one a
        user's token for that organization is saved under. Its own id keeps each
        token in a separate store entry, KMS encryption context and
        permission-cache entry. The organization is lowercased because those
        keys match exactly."""
        if organization is not None:  # "" is refused, not a plain adapter
            org = self.normalize_organization(organization).lower()
            self.fixed_organization = org
            self.id = f"{AZURE_DEVOPS_ORG_PREFIX}{org}"

    @staticmethod
    def normalize_organization(value: Optional[str]) -> str:
        """The organization name, trimmed; raises ``ValueError`` if it isn't one.

        Names are letters, digits and hyphens, so a typo can't build a URL that
        escapes the organization path.
        """
        org = (value or "").strip()
        if not _ADO_ORG_RE.match(org):
            raise ValueError(
                "Enter your Azure DevOps organization name, the part after dev.azure.com/ "
                "(letters, digits and hyphens)."
            )
        return org

    def _org_base(self, organization: Optional[str]) -> str:
        """``https://dev.azure.com/{org}``; raises if the organization isn't valid.
        An ``azure_devops:{org}`` adapter always uses its own organization."""
        try:
            org = self.normalize_organization(self.fixed_organization or organization)
        except ValueError as e:
            raise ProviderError(str(e)) from e
        return f"https://{self._HOST}/{quote(org, safe='')}"

    @staticmethod
    def _headers(token: Optional[str]) -> dict:
        headers = {"Accept": "application/json", "X-TFS-FedAuthRedirect": "Suppress"}
        if token:
            headers["Authorization"] = _basic_auth_value("", token)
        return headers

    def owns_repo(self, git_url: str, organization: Optional[str]) -> bool:
        """True if ``git_url`` is a repo in ``organization`` (case-insensitive),
        or in its own organization for an ``azure_devops:{org}`` adapter."""
        org = (self.fixed_organization or organization or "").strip()
        segments = _ado_segments(git_url)
        return bool(org and segments) and unquote(segments[0]).lower() == org.lower()

    def git_auth_scope(self, git_url: str) -> str:
        """URL prefix (without scheme) the git auth header is bound to: the
        repo's organization path, so git never sends the token to another
        organization on dev.azure.com."""
        segments = _ado_segments(git_url)
        return f"{self._HOST}/{segments[0]}" if segments else self._HOST

    def match(self, host: str) -> bool:
        return host.strip().lower() == self._HOST

    def validate_token(
        self, token: str, host: Optional[str] = None, organization: Optional[str] = None
    ) -> dict:
        _instance_root_for(self, host)  # only dev.azure.com is accepted
        url = f"{self._org_base(organization)}/_apis/connectionData"
        try:
            r = httpx.get(url, headers=self._headers(token), timeout=_http_timeout())
        except httpx.HTTPError as e:
            raise ProviderError(f"Could not reach Azure DevOps: {e}") from e
        if r.status_code in (401, 403):
            raise TokenInvalid("Invalid or expired token")
        if r.status_code == 404:
            # A mistyped organization; the user can fix it, so not a 502.
            raise TokenInvalid(
                f"Azure DevOps organization '{(organization or '').strip()}' was not found. "
                f"Check the name after dev.azure.com/."
            )
        if r.status_code >= 400:
            raise ProviderError(f"Azure DevOps returned {r.status_code}")
        try:
            body = r.json()
        except ValueError as e:
            raise ProviderError("Azure DevOps returned a non-JSON response") from e
        user = body.get("authenticatedUser") if isinstance(body, dict) else None
        if not isinstance(user, dict) or str(user.get("descriptor") or "").startswith(
            _ADO_ANONYMOUS_DESCRIPTOR
        ):
            # A bad token is answered as the anonymous user, not with a 401.
            raise TokenInvalid("Invalid or expired token, or a token for another organization")
        # connectionData answers any valid token, whatever its scopes. The repo
        # listing needs Code (Read), so check it here rather than save a token
        # that is marked expired at its first listing.
        try:
            _list_get(
                f"{self._org_base(organization)}/_apis/git/repositories",
                self._headers(token),
                {"api-version": _ADO_API_VERSION},
                "Azure DevOps",
            )
        except TokenInvalid as e:
            raise TokenInvalid(
                "This token can't read repositories in the organization. "
                "Give it the Code (Read) scope."
            ) from e
        return {
            "username": _identity(user, "Azure DevOps", "providerDisplayName", "customDisplayName")
        }

    def git_auth_header(self, token: str) -> str:
        # Azure DevOps takes a PAT as the Basic password with an empty username.
        return _basic_auth_header("", token)

    def visibility_request(self, segments, is_cloud, base, token):
        # https://dev.azure.com/{org}/{project}/_git/{repo}, or the short
        # https://dev.azure.com/{org}/_git/{repo} form.
        segments = _ado_expand_short_path(segments)
        if not is_cloud or len(segments) != 4 or segments[2].lower() != "_git":
            return None
        try:
            org = self.normalize_organization(unquote(segments[0]))
        except ValueError:
            return None
        # Visibility is set on the project, not the repository. The caller only
        # passes a token saved for this organization (saved_token_matches_repo).
        project = quote(unquote(segments[1]), safe="")
        url = (
            f"https://{self._HOST}/{quote(org, safe='')}/_apis/projects/{project}"
            f"?api-version={_ADO_API_VERSION}"
        )
        return url, self._headers(token)

    def reads_public(self, body, is_cloud):
        return str(body.get("visibility") or "").strip().lower() == "public"

    def classify_status(self, status: int, has_token: bool) -> Optional[str]:
        """Visibility verdict for a status ``get_visibility`` can't read generically.

        Azure DevOps answers an anonymous request for a private or missing
        project with 401, never 404, so an anonymous 401 means "not public".
        With a token, 404 already means not visible and 401 a rejected token.
        """
        if status == 401 and not has_token:
            return "private"
        return None

    def list_accessible_repos(
        self, token: str, host: Optional[str] = None, organization: Optional[str] = None
    ) -> dict[str, Any]:
        """Every repo in ``organization`` the token can see, mapped to permission
        flags (``read``, ``edit_policies``, ``manage_permissions``). Contribute
        isn't evaluated: it allows no more than read in CodeKB, and leaving it out
        cuts a listing's permission requests by a third.

        Being listed proves read access. The other flags come from Has
        Permissions Batch; if that check fails for any reason, a 401 included,
        listed repos stay read-only and the result is a ``PartialListing``. Only
        this listing call can reject the token.
        """
        base = self._org_base(organization)
        headers = self._headers(token)
        r = _list_get(
            f"{base}/_apis/git/repositories",
            headers,
            {"api-version": _ADO_API_VERSION},
            "Azure DevOps",
        )
        try:
            body = r.json()
        except ValueError as e:
            raise ProviderError("Azure DevOps returned a non-JSON repository list") from e
        repos: dict[str, Any] = {}
        security_tokens: dict[str, str] = {}
        for repo in (body if isinstance(body, dict) else {}).get("value", []) or []:
            repo = repo or {}
            key = repo_key(normalize_azure_devops_url(repo.get("remoteUrl") or ""))
            if not key:
                continue
            repos[key] = {"read": True}
            repo_id = repo.get("id")
            project_id = (repo.get("project") or {}).get("id")
            if repo_id and project_id:
                security_tokens[key] = f"repoV2/{project_id}/{repo_id}"
        if security_tokens:
            flags = self._permission_flags(base, headers, security_tokens)
            if flags is None:
                return PartialListing(repos)
            repos.update(flags)
        return repos

    def _permission_bits(self, base: str, headers: dict) -> Optional[dict[str, int]]:
        """Bits for the mapped Git Repositories permissions, read from the
        Security Namespaces API. ``None`` (logged) when they can't be read."""
        cached = _ado_permission_bits_cache.get(base)
        if cached is not None:
            return cached
        try:
            r = httpx.get(
                f"{base}/_apis/securitynamespaces/{_ADO_GIT_NAMESPACE}",
                headers=headers,
                params={"api-version": _ADO_API_VERSION},
                timeout=_http_timeout(),
            )
        except httpx.HTTPError as e:
            logger.warning("Azure DevOps security namespace lookup failed: %s", e)
            return None
        if r.status_code >= 400:
            # A 401 too: the token just listed repos, so it isn't expired.
            logger.warning("Azure DevOps security namespace lookup returned HTTP %s", r.status_code)
            return None
        try:
            body = r.json()
        except ValueError:
            logger.warning("Azure DevOps security namespace lookup returned non-JSON")
            return None
        entries = body.get("value", [body]) if isinstance(body, dict) else []
        actions = {
            a.get("name"): a.get("bit")
            for entry in entries or []
            if isinstance(entry, dict)
            for a in entry.get("actions") or []
            if isinstance(a, dict)
        }
        bits = {flag: actions.get(name) for flag, name in _ADO_PERMISSIONS.items()}
        if not all(isinstance(b, int) and b > 0 for b in bits.values()):
            logger.warning("Azure DevOps security namespace is missing expected permissions")
            return None
        _ado_permission_bits_cache[base] = bits  # type: ignore[assignment]
        return bits  # type: ignore[return-value]

    def _permission_flags(
        self, base: str, headers: dict, security_tokens: dict[str, str]
    ) -> Optional[dict[str, dict]]:
        """``repo_key`` → permission flags via Has Permissions Batch, or ``None``
        (logged) when the check can't run or a result is missing. Results are
        matched to requests by the token and bit each one echoes, not by position."""
        bits = self._permission_bits(base, headers)
        if bits is None:
            return None
        asked = [
            (
                key,
                flag,
                {
                    "securityNamespaceId": _ADO_GIT_NAMESPACE,
                    "token": tok,
                    "permissions": bits[flag],
                },
            )
            for key, tok in security_tokens.items()
            for flag in _ADO_PERMISSIONS
        ]
        flags: dict[str, dict] = {key: {"read": True} for key in security_tokens}
        for start in range(0, len(asked), _ADO_EVALUATIONS_PER_BATCH):
            chunk = asked[start : start + _ADO_EVALUATIONS_PER_BATCH]
            try:
                r = httpx.post(
                    f"{base}/_apis/security/permissionevaluationbatch",
                    headers={**headers, "Content-Type": "application/json"},
                    params={"api-version": _ADO_API_VERSION},
                    json={
                        "alwaysAllowAdministrators": False,
                        "evaluations": [e for _, _, e in chunk],
                    },
                    timeout=_http_timeout(),
                )
            except httpx.HTTPError as e:
                logger.warning("Azure DevOps permission check failed: %s", e)
                return None
            if r.status_code >= 400:
                # A 401 too: the token just listed repos, so it isn't expired.
                logger.warning("Azure DevOps permission check returned HTTP %s", r.status_code)
                return None
            try:
                results = (r.json() or {}).get("evaluations") or []
            except (ValueError, AttributeError):
                logger.warning("Azure DevOps permission check returned an unreadable body")
                return None
            # Each result echoes its token and bit; the docs don't promise order.
            answered = {
                (str(res.get("token") or "").lower(), res.get("permissions")): bool(
                    res.get("value")
                )
                for res in results
                if isinstance(res, dict)
            }
            for key, flag, evaluation in chunk:
                value = answered.get((evaluation["token"].lower(), evaluation["permissions"]))
                if value is None:
                    logger.warning("Azure DevOps permission check left a result out")
                    return None
                flags[key][flag] = value
        return flags


# All implemented adapters by id; which are *active* is decided by config
# (``gitcreds.providers``), so a provider can exist in code before it is enabled.
_ALL_GIT_PROVIDERS: dict[str, GitProvider] = {
    p.id: p
    for p in (GitHubProvider(), GitLabProvider(), BitbucketProvider(), AzureDevOpsProvider())
}


def _lookup(provider_id: Optional[str]) -> Optional[GitProvider]:
    """The adapter for ``provider_id``, an ``azure_devops:{org}`` id included, or
    ``None``. Per-organization adapters hold no state beyond the name and cost
    nothing to build, so they are made on demand rather than cached per id."""
    pid = (provider_id or "").strip().lower()
    provider = _ALL_GIT_PROVIDERS.get(pid)
    if provider is not None:
        return provider
    if pid.startswith(AZURE_DEVOPS_ORG_PREFIX):
        try:
            return AzureDevOpsProvider(pid[len(AZURE_DEVOPS_ORG_PREFIX) :])
        except ValueError:  # not an organization name
            return None
    return None


def provider_family(provider_id: Optional[str]) -> str:
    """``azure_devops`` for an ``azure_devops:{org}`` id; any other id unchanged."""
    pid = (provider_id or "").strip().lower()
    return AZURE_DEVOPS if pid.startswith(AZURE_DEVOPS_ORG_PREFIX) else pid


def enabled_provider_ids() -> list[str]:
    """Enabled provider ids in config order, from ``gitcreds.providers``
    (``CODEKB_GIT_CREDENTIALS_PROVIDERS``), comma/space-separated. ``NONE`` yields
    an empty list (public repos only).

    Raises ``ConfigurationError`` on an empty value, ``NONE`` mixed with a
    provider, or an unknown provider; run at startup by ``validate_provider_config``.
    """
    raw = get_config("gitcreds.providers", "github") or ""
    tokens = [t.lower() for t in raw.replace(",", " ").split()]
    supported = ", ".join(sorted(_ALL_GIT_PROVIDERS))
    choices = f"a combination of {supported}, or NONE for public repositories only"

    if not tokens:
        raise ConfigurationError(
            f"{_CONFIG_VAR} is empty. Set it to {choices} "
            f"in the environment (.env / ECS task definition) and restart."
        )
    if _NO_PROVIDERS in tokens:
        if len(tokens) > 1:
            named = ", ".join(repr(t) for t in tokens if t != _NO_PROVIDERS)
            raise ConfigurationError(
                f"{_CONFIG_VAR} combines NONE with {named}. Set it to {choices} "
                f"in the environment (.env / ECS task definition) and restart."
            )
        return []
    unknown = [t for t in tokens if t not in _ALL_GIT_PROVIDERS]
    if unknown:
        hint = ""
        if any(t.startswith(AZURE_DEVOPS_ORG_PREFIX) for t in unknown):
            hint = (
                f" Azure DevOps organizations aren't listed here: enable {AZURE_DEVOPS} and "
                f"users add their organizations on the Git credentials page. To limit "
                f"which, set {_ORGS_CONFIG_VAR}."
            )
        raise ConfigurationError(
            f"{_CONFIG_VAR} names unknown provider(s) {', '.join(repr(u) for u in unknown)}. "
            f"Set it to {choices} in the environment (.env / ECS task definition) and "
            f"restart.{hint}"
        )

    ids: list[str] = []
    for token in tokens:
        if token not in ids:
            ids.append(token)
    return ids


def azure_devops_allowed_organizations() -> Optional[frozenset[str]]:
    """Organizations users may save Azure DevOps tokens for, lowercased, from
    ``gitcreds.azure_devops_organizations`` (``CODEKB_AZURE_DEVOPS_ORGANIZATIONS``),
    comma/space-separated. ``None`` when unset: any organization is allowed.

    All organizations share ``dev.azure.com``, so ``CODEKB_ALLOWED_GIT_HOSTS``
    can't tell them apart; this is the only way to limit them. Raises
    ``ConfigurationError`` on a value that isn't an organization name.
    """
    raw = get_config("gitcreds.azure_devops_organizations", "") or ""
    names = [t.strip().lower() for t in str(raw).replace(",", " ").split()]
    bad = [n for n in names if not _ADO_ORG_RE.match(n)]
    if bad:
        raise ConfigurationError(
            f"{_ORGS_CONFIG_VAR} names {', '.join(repr(b) for b in bad)}, which "
            "aren't Azure DevOps organization names (letters, digits and hyphens). "
            "Fix it in the environment (.env / ECS task definition) and restart."
        )
    return frozenset(names) or None


def azure_devops_organization_allowed(organization: Optional[str]) -> bool:
    """Whether a user may save a token for ``organization`` on this deployment."""
    allowed = azure_devops_allowed_organizations()
    return allowed is None or (organization or "").strip().lower() in allowed


def azure_devops_credential_id(organization: str) -> str:
    """``azure_devops:{org}``: the id a token for ``organization`` is saved under.
    Raises ``ValueError`` if it isn't an organization name."""
    org = AzureDevOpsProvider.normalize_organization(organization).lower()
    return f"{AZURE_DEVOPS_ORG_PREFIX}{org}"


def is_provider_enabled(provider_id: Optional[str]) -> bool:
    """Whether credentials for ``provider_id`` may be saved and used here.

    An ``azure_devops:{org}`` id is enabled when ``azure_devops`` is, and its
    organization passes ``CODEKB_AZURE_DEVOPS_ORGANIZATIONS`` when that is set.
    """
    pid = (provider_id or "").strip().lower()
    if provider_family(pid) not in enabled_provider_ids() or _lookup(pid) is None:
        return False
    if pid.startswith(AZURE_DEVOPS_ORG_PREFIX):
        return azure_devops_organization_allowed(pid[len(AZURE_DEVOPS_ORG_PREFIX) :])
    return True


def validate_provider_config() -> None:
    """Fail startup on an unusable provider list, a malformed self-hosted host URL
    or a malformed Azure DevOps organization list, so a typo stops the service
    instead of surfacing per request.
    """
    ids = enabled_provider_ids()
    for provider in _ALL_GIT_PROVIDERS.values():
        _self_hosted_of(provider)  # raises on a malformed self-hosted host URL
    allowed = azure_devops_allowed_organizations()
    logger.info(
        "Git credential providers enabled: %s",
        ", ".join(ids) if ids else "none (public repositories only)",
    )
    if AZURE_DEVOPS in ids:
        logger.info(
            "Azure DevOps organizations allowed: %s",
            ", ".join(sorted(allowed)) if allowed else "any",
        )


def provider_by_id(provider_id: str) -> GitProvider:
    """Resolve an implemented provider by id, or raise ``ProviderError``."""
    provider = _lookup(provider_id)
    if provider is None:
        raise ProviderError(f"Unknown provider: {provider_id!r}")
    return provider


def provider_for_host(host: str) -> Optional[GitProvider]:
    """Resolve an enabled provider that owns ``host``, or ``None``."""
    for pid in enabled_provider_ids():
        provider = _lookup(pid)
        if provider is not None and provider.match(host):
            return provider
    return None


def configured_self_hosted_host(provider_id: str) -> Optional[str]:
    """The self-hosted host configured for a provider (its ``*_CUSTOM_HOST``), or
    ``None`` for cloud-only. Lets the save path take the host from operator config
    instead of asking the user for it."""
    provider = _lookup(provider_id)
    if provider is None:
        return None
    sh = _self_hosted_of(provider)
    return sh.host if sh else None


def get_provider(git_url: str) -> Optional[str]:
    """Provider id for an https/ssh ``git_url`` (cloud or configured self-hosted
    host), else ``None``. Independent of ``gitcreds.providers`` — that governs
    saved credentials, and visibility works unauthenticated for public repos.
    """
    parsed = urlparse((git_url or "").strip())
    if parsed.scheme.lower() not in ("https", "ssh"):
        return None
    host = (parsed.hostname or "").lower()
    for pid, provider in _ALL_GIT_PROVIDERS.items():
        if provider.match(host):
            return pid
    return None


def saved_token_matches_repo(
    provider_id: str,
    saved_host: Optional[str],
    git_url: str,
    saved_organization: Optional[str] = None,
) -> bool:
    """Whether a saved token should be sent when checking ``git_url``.

    The token belongs to the custom host it was saved under, or the provider's
    cloud host if none was saved. Return ``True`` only when the repo is on that
    same host, so a token is never sent to a host it was not issued for. Both
    sides are reduced to a bare hostname before comparing. For a provider that
    saves an organization with the token (Azure DevOps), the repo must also be
    in that organization.
    """
    if not saved_token_matches_host(provider_id, saved_host, git_url):
        return False
    # Providers that share one host across tenants (Azure DevOps organizations)
    # also check the repo belongs to the tenant the token was issued for.
    owns_repo = getattr(_lookup(provider_id), "owns_repo", None)
    return owns_repo(git_url, saved_organization) if owns_repo is not None else True


def saved_token_matches_host(provider_id: str, saved_host: Optional[str], git_url: str) -> bool:
    """The host half of ``saved_token_matches_repo``: whether ``git_url`` is on the
    host the token was saved for (its custom host, or the provider's cloud host)."""
    provider = _lookup(provider_id)
    if provider is None:
        return False
    repo_host = _bare_host(urlparse((git_url or "").strip()).hostname)
    token_host = _bare_host(saved_host) or provider._HOST  # type: ignore[attr-defined]
    return bool(repo_host and repo_host == token_host)


def requires_organization(provider_id: str) -> bool:
    """True for a provider whose tokens are saved with an organization (Azure DevOps)."""
    return bool(getattr(_lookup(provider_id), "requires_organization", False))


def credential_provider_id(git_url: str) -> Optional[str]:
    """The provider id a caller's token for ``git_url`` is saved under.

    ``get_provider``'s id, except that an Azure DevOps repo maps to
    ``azure_devops:{org}`` for the organization in its URL, so the repo's own
    organization picks the token. ``None`` for an Azure DevOps URL with no valid
    organization. Spaces store ``get_provider``'s id, and this is worked out on
    each check.
    """
    pid = get_provider(git_url)
    if pid != AZURE_DEVOPS:
        return pid
    segments = _ado_segments(git_url)
    try:
        return azure_devops_credential_id(unquote(segments[0])) if segments else None
    except ValueError:
        return None


def get_visibility(git_url: str, token: Optional[str] = None) -> str:
    """Return ``"public"`` or ``"private"`` for a repo (cloud or self-hosted).

    Returns a verdict only when sure: 200 (``internal`` is public) or 404 ->
    ``"private"``. Otherwise it fails instead of guessing: an unsupported host,
    non-repo URL, or rejected token raises ``VisibilityError`` (client can fix);
    a provider non-answer (network error, 5xx, rate limit) raises
    ``ProviderError``. Follows one same-origin redirect (e.g. a renamed repo),
    never cross-origin, so the token is never replayed elsewhere.
    """
    pid = get_provider(git_url)
    if pid is None:
        raise VisibilityError("This repository's host is not supported for analysis.")
    provider = _ALL_GIT_PROVIDERS[pid]

    parsed = urlparse((git_url or "").strip())
    host = (parsed.hostname or "").lower()
    is_cloud = host == provider._HOST  # type: ignore[attr-defined]
    # Self-hosted: use the operator-configured scheme/host/port.
    self_hosted = None if is_cloud else _self_hosted_of(provider)
    sh_base = self_hosted.base_url if self_hosted else f"https://{host}"

    path = parsed.path.strip("/")
    if path.endswith(".git"):
        path = path[: -len(".git")].rstrip("/")
    segments = [s for s in path.split("/") if s]

    request = provider.visibility_request(segments, is_cloud, sh_base, token)
    if request is None:
        raise VisibilityError("This does not look like a repository URL.")
    url, headers = request

    try:
        # follow_redirects=False so a token can't be replayed to another origin.
        r = httpx.get(url, headers=headers, timeout=_http_timeout(), follow_redirects=False)
        # A renamed/transferred repo answers 301/308 to a new location on the same
        # host; follow one same-origin hop (keeps the no-cross-origin-token rule).
        if r.status_code in (301, 302, 307, 308):
            location = r.headers.get("location", "")
            if location and _same_origin(url, location):
                r = httpx.get(
                    urljoin(url, location),
                    headers=headers,
                    timeout=_http_timeout(),
                    follow_redirects=False,
                )
    except httpx.HTTPError as e:
        raise ProviderError(f"Could not reach {pid} to check repo visibility: {e}") from e
    status = r.status_code

    if status == 200:
        try:
            body = r.json()
        except ValueError:
            body = None
        if not isinstance(body, dict):
            raise ProviderError(f"{pid} returned an unreadable visibility response")
        return "public" if provider.reads_public(body, is_cloud) else "private"

    # A provider whose non-200 answers differ from the 404 convention below
    # (Azure DevOps: anonymous 401 for a private project) classifies them itself.
    classify = getattr(provider, "classify_status", None)
    if classify is not None:
        verdict = classify(status, bool(token))
        if verdict is not None:
            return verdict

    # A private repo answers 404 on every provider when the caller can't see it,
    # so 404 is a definite "not publicly visible".
    if status == 404:
        return "private"

    # GitHub reuses 403 for rate limits (ratelimit headers) — that's a non-answer,
    # not a bad token.
    rate_limited = (
        pid == GITHUB
        and status == 403
        and (r.headers.get("x-ratelimit-remaining") == "0" or "retry-after" in r.headers)
    )
    # With a saved token, a non-rate-limit 401/403 means the token was rejected.
    if status in (401, 403) and token and not rate_limited:
        raise VisibilityError(
            f"Your saved {pid} token was rejected. Update it on the Git credentials page."
        )
    # Anything else — anonymous 401/403, a rate limit, 5xx — is no usable answer.
    # Fail the create rather than storing a guessed visibility.
    raise ProviderError(f"{pid} could not confirm repo visibility (HTTP {status})")


def list_accessible_repos(
    provider_id: str,
    token: str,
    host: Optional[str] = None,
    organization: Optional[str] = None,
) -> dict[str, Any]:
    """``repo_key`` → native permission for every repo the token can reach.

    Thin dispatcher to the provider adapter. ``repo_key`` is ``host/full_name``
    lowercased (matches authz.repo_key). 401 → TokenInvalid; transient failure →
    ProviderError; can't-list host (Bitbucket Server/DC) → ProviderListingUnsupported.
    ``organization`` is the one saved with the token, for providers that need it.
    """
    provider = provider_by_id(provider_id)
    if getattr(provider, "requires_organization", False):
        return provider.list_accessible_repos(token, host, organization=organization)
    return provider.list_accessible_repos(token, host)
