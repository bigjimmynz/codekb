"""The gate: decide READ/WRITE on a space from the caller's git permission.

  private git   READ: can see the code    WRITE: maintain/admin
  public git    READ: any signed-in user  WRITE: creator / maintain-admin / admin
  zip           READ: uploader            WRITE: uploader
  unattributable             nobody (fail closed)

WRITE checks READ first, so a failed READ returns the READ error.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Optional

from ..core.config import get_config
from ..core.logging_utils import StorageError, get_logger
from ..gitcreds.providers import (
    AZURE_DEVOPS,
    PartialListing,
    ProviderError,
    ProviderListingUnsupported,
    TokenInvalid,
    credential_provider_id,
    get_provider,
    is_provider_enabled,
    list_accessible_repos,
    provider_family,
    provider_for_host,
    requires_organization,
    saved_token_matches_host,
)
from ..gitcreds.store import GitCredentialStore
from . import ladder
from .cache import MISS, build_key, get_cache
from .classify import effective_visibility, is_zip_space
from .errors import AuthorizationUnavailable, CredentialExpired, ReadDenied, WriteDenied
from .repo_key import canonical_repo_key, parse_repo, repo_key
from .startup import require_authorization

if TYPE_CHECKING:
    from .context import AuthContext

logger = get_logger(__name__)

# How long a PartialListing (write levels unreadable, every repo read-only) is
# cached, instead of the full cache age, so a passing provider failure doesn't
# block refresh and delete for hours.
_PARTIAL_LISTING_MAX_AGE_MS = 5 * 60 * 1000

# A create that a cached listing denies lists again, unless that listing is
# younger than this. Bounds repeated relisting (a large Azure DevOps organization
# takes several seconds to list) while a repo made minutes ago still gets through.
_RECHECK_MIN_AGE_MS = 60 * 1000


def _log_decision(
    gate: str, result: str, space: Optional[str] = None, reason: Optional[str] = None
) -> None:
    """Deny at INFO (audit signal); allow at DEBUG (fires per space on every list)."""
    log = logger.info if result == "deny" else logger.debug
    log(
        "authz.decision gate=%s space=%s result=%s reason=%s",
        gate,
        space or "-",
        result,
        reason or "-",
    )


def _log_level(provider: Optional[str], result: str, cache: str) -> None:
    """DEBUG detail for the git-permission path (diagnostics, not the decision)."""
    logger.debug("authz.repo_level provider=%s result=%s cache=%s", provider or "-", result, cache)


def _space_coords(record: dict[str, Any]) -> tuple[Optional[str], Optional[str], Optional[str]]:
    """``(provider_id, host, repo_key)`` from stored fields or git_url. Any may be None."""
    git_url = record.get("git_url")
    provider_id = record.get("provider") or get_provider(git_url or "")
    # A space stores the provider family. For Azure DevOps, the token to check
    # with is the one saved for the organization in the repo's URL.
    if provider_family(provider_id) == AZURE_DEVOPS and git_url:
        provider_id = credential_provider_id(git_url) or provider_id
    key = canonical_repo_key(record.get("repo_key")) or repo_key(git_url)
    parsed = parse_repo(git_url)
    host = parsed[0] if parsed else None
    return provider_id, host, key


def is_space_owner(ctx: "AuthContext", record: dict[str, Any]) -> bool:
    """Owner by ``created_by_sub``, else legacy ``created_by`` email (case-insensitive)."""
    created_sub = record.get("created_by_sub")
    if created_sub:
        return bool(ctx.sub) and created_sub == ctx.sub
    created_by = record.get("created_by")
    return (
        bool(created_by)
        and bool(ctx.email)
        and str(created_by).strip().lower() == ctx.email.strip().lower()
    )


def _kms_configured() -> bool:
    """True when per-user tokens can be stored/read (KMS key is set)."""
    return bool(str(get_config("gitcreds.kms_key_arn", "") or "").strip())


def _map_level(provider_id: str, native_perm: Any) -> str:
    if provider_id == "github":
        return ladder.github_level(native_perm)
    if provider_id == "gitlab":
        return ladder.gitlab_level(native_perm)
    if provider_id == "bitbucket":
        return ladder.bitbucket_level(native_perm)
    if provider_family(provider_id) == AZURE_DEVOPS:
        return ladder.azure_devops_level(native_perm)
    return ladder.NONE


def repo_level(
    ctx: "AuthContext",
    provider_id: str,
    host: Optional[str],
    key: str,
    git_url: Optional[str],
    *,
    recheck_denied: bool = False,
) -> str:
    """The caller's level for one repo, via the per-user cache.

    Cache hit = no store read, no provider call. On a miss: flagged token →
    expired; no token → none (cached as an empty map); 401 → mark invalid +
    expired; provider error → unavailable. Expired/unavailable are never cached.

    ``recheck_denied`` treats a cache hit that can't READ as a miss, so the
    listing is fetched again once and replaces the cached one. A cached listing
    can predate a repo the caller just created or was just granted.
    """
    # No usable credential system → only public spaces are reachable; a private
    # repo gets no access (not a 503). provider_for_host returns None when the
    # provider is disabled OR the self-hosted host isn't configured — both
    # permanent config states. (A configured host that is merely down 503s later,
    # from the listing call.)
    if not _kms_configured() or provider_for_host(host or "") is None:
        _log_level(provider_id, "no_creds", "skip")
        return ladder.NONE
    # Azure DevOps tokens are only used under azure_devops:{org}. The host check
    # above passes for every organization on dev.azure.com, so also check this
    # organization is allowed, and never use a token saved under plain
    # azure_devops (no organization in the id), as on the clone path.
    if provider_family(provider_id) == AZURE_DEVOPS and (
        provider_id == AZURE_DEVOPS or not is_provider_enabled(provider_id)
    ):
        _log_level(provider_id, "not_enabled", "skip")
        return ladder.NONE

    cache = get_cache()
    cache_key = build_key(ctx.sub or "", provider_id, host or "")
    cached = cache.get(cache_key)
    if cached is not MISS:
        level = _map_level(provider_id, cached.get(key)) if key in cached else ladder.NONE
        if not recheck_denied or ladder.can_read(level):
            _log_level(provider_id, level, "hit")
            return level
        # An empty entry (no token, or nothing listed) is cheap to re-read, so
        # only a real listing is held back by the minimum age.
        age = cache.age_ms(cache_key)
        if cached and age is not None and age < _RECHECK_MIN_AGE_MS:
            _log_level(provider_id, level, "hit-recheck-too-soon")
            return level
        _log_level(provider_id, level, "hit-recheck")  # fall through to a fresh listing

    # Already expired this request: a list would otherwise re-read the store per private space.
    if provider_id in ctx.expired_providers:
        _log_level(provider_id, "expired", "request-memo")
        raise CredentialExpired(provider_id)

    store = GitCredentialStore()
    # One read for invalid flag + host + token + organization (was two), so a
    # tokenless caller doesn't pay two S3 round-trips per private space.
    try:
        invalid, saved_host, token, saved_org = store.get_credential_state(
            ctx.sub or "", provider_id
        )
    except StorageError as e:
        raise AuthorizationUnavailable(provider=provider_id) from e
    if invalid:
        ctx.expired_providers.add(provider_id)
        _log_level(provider_id, "expired", "miss")
        raise CredentialExpired(provider_id)
    # Only use the token if it was saved for this repo's host: never send a cloud
    # token to a self-hosted host or vice versa. An Azure DevOps token saved
    # without an organization can't be used at all.
    if (
        not token
        or not saved_token_matches_host(provider_id, saved_host, git_url or "")
        or (requires_organization(provider_id) and not saved_org)
    ):
        # Negatively cache the empty result so a tokenless caller stops re-reading
        # the store per private space. Cleared on token save/delete (invalidate_user).
        cache.put(cache_key, {})
        _log_level(provider_id, "no_token", "skip")
        return ladder.NONE

    # The cache entry is the listing for the caller's token on this host. For
    # Azure DevOps that is the saved organization's repos, whichever repo asked:
    # the token only goes to its own organization, and a repo in another
    # organization is simply absent from the listing. (Caching an empty result
    # here would hide every repo in the saved organization too.)
    try:
        listed = list_accessible_repos(provider_id, token, host, organization=saved_org)
    except TokenInvalid as e:
        store.mark_invalid(ctx.sub or "", provider_id)
        ctx.expired_providers.add(provider_id)
        _log_level(provider_id, "token_invalid", "miss")
        raise CredentialExpired(provider_id) from e
    except ProviderListingUnsupported:
        # Permanent (this host can't list perms) → deny, don't 503. Negatively
        # cache so we don't re-attempt the unsupported listing per space.
        cache.put(cache_key, {})
        _log_level(provider_id, "listing_unsupported", "miss")
        return ladder.NONE
    except ProviderError as e:
        _log_level(provider_id, "unavailable", "miss")
        raise AuthorizationUnavailable(provider=provider_id) from e
    # A listing whose write levels couldn't be read is kept only briefly.
    partial = isinstance(listed, PartialListing)
    cache.put(cache_key, listed, max_age_ms=_PARTIAL_LISTING_MAX_AGE_MS if partial else None)

    level = _map_level(provider_id, listed.get(key)) if key in listed else ladder.NONE
    _log_level(provider_id, level, "miss")
    return level


def can_read(ctx: "AuthContext", record: dict[str, Any], *, recheck_denied: bool = False) -> None:
    """Raise unless the caller may READ this space. No-op when the switch is off.

    ``recheck_denied`` asks the provider again when the cached permissions deny,
    before denying (see ``repo_level``). The create path sets it; per-space reads
    and listings don't, so they stay cache-only.
    """
    if not require_authorization():
        return
    space = record.get("space_id")
    if record.get("authz_unresolved"):
        # Legacy space with no status.json: provenance unknown, so fail closed
        # rather than let the no-git_url heuristic read it as a zip.
        _log_decision("read", "deny", space, "unresolved")
        raise ReadDenied()
    if is_zip_space(record):
        # An uploaded zip has no repo to check membership against, so it is owner-only:
        if is_space_owner(ctx, record):
            return _log_decision("read", "allow", space, "zip-owner")
        _log_decision("read", "deny", space, "zip-not-owner")
        raise ReadDenied()
    if effective_visibility(record) == "public":
        return _log_decision("read", "allow", space, "public")
    provider_id, host, key = _space_coords(record)
    if not provider_id or not key:
        _log_decision("read", "deny", space, "unattributable")
        raise ReadDenied()
    level = repo_level(
        ctx, provider_id, host, key, record.get("git_url"), recheck_denied=recheck_denied
    )
    if not ladder.can_read(level):
        _log_decision("read", "deny", space, f"level={level}")
        raise ReadDenied()
    _log_decision("read", "allow", space, f"level={level}")


def can_write(ctx: "AuthContext", record: dict[str, Any]) -> None:
    """Raise unless the caller may WRITE. Checks READ first. No-op when off."""
    if not require_authorization():
        return
    can_read(ctx, record)  # a failed READ returns the READ error
    space = record.get("space_id")
    if is_zip_space(record):
        if is_space_owner(ctx, record):
            return _log_decision("write", "allow", space, "owner")
        _log_decision("write", "deny", space, "zip-not-owner")
        raise WriteDenied()
    provider_id, host, key = _space_coords(record)
    if effective_visibility(record) == "public" and is_space_owner(ctx, record):
        return _log_decision("write", "allow", space, "public-creator")  # no provider call
    if not provider_id or not key:
        _log_decision("write", "deny", space, "unattributable")
        raise WriteDenied()
    level = repo_level(ctx, provider_id, host, key, record.get("git_url"))
    if not ladder.can_write(level):
        _log_decision("write", "deny", space, f"level={level}")
        raise WriteDenied()
    _log_decision("write", "allow", space, f"level={level}")


def can_read_bool(ctx: "AuthContext", record: dict[str, Any]) -> bool:
    """Non-raising READ check for list/scope filtering.

    A plain denial is False; an expired token or provider-down propagates so a
    multi-space caller can tell "skip" from "can't serve".
    """
    try:
        can_read(ctx, record)
        return True
    except ReadDenied:
        return False


def can_list(ctx: "AuthContext", record: dict[str, Any]) -> bool:
    """READ check for "all readable" listings: an expired token counts as no token.

    So public spaces stay listed when a token expires. A down provider still
    propagates; explicit picks keep can_read_bool's expired error (reconnect prompt).
    """
    try:
        return can_read_bool(ctx, record)
    except CredentialExpired as e:
        _log_decision("read", "deny", record.get("space_id"), f"expired:{e.provider}")
        return False
