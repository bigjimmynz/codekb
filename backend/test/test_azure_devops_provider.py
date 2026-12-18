"""Azure DevOps provider: token validation, visibility, permission listing,
the per-user organization saved with the token, and the clone-path pieces
(URL clean-up, header scope).

The Azure DevOps behaviours these tests pin down were observed against a real
organization: an anonymous API call for a private project answers 401 (with
``X-TFS-FedAuthRedirect: Suppress``), never 404; ``connectionData`` answers an
invalid token with 200 and the anonymous identity; ``remoteUrl`` carries the
organization as a user name.
"""

import base64
import ipaddress
from contextlib import contextmanager
from unittest.mock import patch

import httpx
import pytest

from src.core.logging_utils import ConfigurationError

from src.authz import ladder
from src.authz.repo_access import _map_level
from src.authz.repo_key import canonical_repo_key, repo_key
from src.gitcreds import providers
from src.gitcreds.providers import (
    AzureDevOpsProvider,
    PartialListing,
    ProviderError,
    TokenInvalid,
    VisibilityError,
    credential_provider_id,
    enabled_provider_ids,
    is_provider_enabled,
    get_provider,
    get_visibility,
    list_accessible_repos,
    provider_by_id,
    normalize_azure_devops_url,
    saved_token_matches_repo,
    validate_provider_config,
)
from src.service.codekb_service import (
    ServiceError,
    _git_env,
    resolve_git_auth,
    validate_git_url,
)

ORG = "contoso"
REPO_URL = f"https://dev.azure.com/{ORG}/mgmt/_git/infra"


class _Resp:
    def __init__(self, status_code, payload=None, headers=None):
        self.status_code = status_code
        self._payload = payload if payload is not None else {}
        self.headers = headers or {}

    def json(self):
        return self._payload


@contextmanager
def _config(**overrides):
    base = {"gitcreds.http_timeout": 10.0}
    base.update(overrides)
    with patch(
        "src.gitcreds.providers.get_config",
        side_effect=lambda key, default=None: base.get(key, default),
    ):
        yield


@pytest.fixture(autouse=True)
def _clear_bits_cache():
    providers._ado_permission_bits_cache.clear()
    yield
    providers._ado_permission_bits_cache.clear()


def _basic(token):
    return "Basic " + base64.b64encode(f":{token}".encode()).decode()


def _call_url(mock):
    return mock.call_args.args[0] if mock.call_args.args else mock.call_args.kwargs["url"]


# ── host and organization ────────────────────────────────────────────────────


def test_matches_dev_azure_com_only():
    p = AzureDevOpsProvider()
    assert p.match("dev.azure.com")
    assert p.match("DEV.AZURE.COM")
    assert not p.match("contoso.visualstudio.com")
    assert get_provider(REPO_URL) == "azure_devops"


def test_owns_repo_compares_organization_case_insensitively():
    p = AzureDevOpsProvider()
    assert p.owns_repo("https://dev.azure.com/Contoso/mgmt/_git/infra", ORG)
    assert not p.owns_repo("https://dev.azure.com/fabrikam/mgmt/_git/infra", ORG)
    assert not p.owns_repo(REPO_URL, None)  # saved without an organization


def test_saved_token_only_matches_repos_in_the_saved_organization():
    assert saved_token_matches_repo("azure_devops", None, REPO_URL, ORG)
    assert not saved_token_matches_repo(
        "azure_devops", None, "https://dev.azure.com/fabrikam/mgmt/_git/infra", ORG
    )
    assert not saved_token_matches_repo("azure_devops", None, REPO_URL, None)
    # Other providers keep the host-only rule.
    assert saved_token_matches_repo("github", None, "https://github.com/o/r.git")


@pytest.mark.parametrize("value", ["contoso", "  Contoso-2  "])
def test_normalize_organization_accepts_a_name(value):
    assert AzureDevOpsProvider.normalize_organization(value) == value.strip()


@pytest.mark.parametrize(
    "value", [None, "", "a/b", "https://dev.azure.com/contoso", "-lead", "a b", "org?x=1"]
)
def test_normalize_organization_rejects_anything_else(value):
    with pytest.raises(ValueError, match="organization name"):
        AzureDevOpsProvider.normalize_organization(value)


def test_enabling_azure_devops_needs_no_deployment_setting():
    with _config(**{"gitcreds.providers": "github,azure_devops"}):
        validate_provider_config()


# ── token validation ─────────────────────────────────────────────────────────


def test_validate_token_returns_display_name_and_sends_org_scoped_basic_auth():
    body = {
        "authenticatedUser": {
            "descriptor": "Microsoft.IdentityModel.Claims.ClaimsIdentity;abc",
            "providerDisplayName": "Jimmy Morgan",
        }
    }
    with _config():
        with patch("httpx.get", return_value=_Resp(200, body)) as get:
            identity = AzureDevOpsProvider().validate_token("tok", organization=ORG)
            assert identity == {"username": "Jimmy Morgan"}
    identity_call, repos_call = get.call_args_list
    assert identity_call.args[0] == f"https://dev.azure.com/{ORG}/_apis/connectionData"
    # The second call checks the token can read code (Code (Read)).
    assert repos_call.args[0] == f"https://dev.azure.com/{ORG}/_apis/git/repositories"
    for call in (identity_call, repos_call):
        assert call.kwargs["headers"]["Authorization"] == _basic("tok")
        assert call.kwargs["headers"]["X-TFS-FedAuthRedirect"] == "Suppress"


@pytest.mark.parametrize("status", [401, 403])
def test_validate_token_without_code_read_is_refused_naming_the_scope(status):
    # A valid PAT without Code (Read) passes connectionData but can't list repos.
    identity = {
        "authenticatedUser": {"descriptor": "Microsoft.IdentityModel.Claims.ClaimsIdentity;a"}
    }
    with _config(), patch("httpx.get", side_effect=[_Resp(200, identity), _Resp(status)]):
        with pytest.raises(TokenInvalid, match=r"Code \(Read\)"):
            AzureDevOpsProvider().validate_token("tok", organization=ORG)


def test_validate_token_repo_check_outage_is_a_provider_error():
    identity = {
        "authenticatedUser": {"descriptor": "Microsoft.IdentityModel.Claims.ClaimsIdentity;a"}
    }
    with _config(), patch("httpx.get", side_effect=[_Resp(200, identity), _Resp(503)]):
        with pytest.raises(ProviderError) as e:
            AzureDevOpsProvider().validate_token("tok", organization=ORG)
    assert not isinstance(e.value, TokenInvalid)


def test_validate_token_rejects_the_anonymous_identity():
    # An invalid PAT gets HTTP 200 as the anonymous user, not a 401.
    body = {
        "authenticatedUser": {
            "descriptor": "System:PublicAccess;aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
            "providerDisplayName": "Anonymous",
        }
    }
    with _config():
        with patch("httpx.get", return_value=_Resp(200, body)):
            with pytest.raises(TokenInvalid):
                AzureDevOpsProvider().validate_token("bad", organization=ORG)


@pytest.mark.parametrize("status", [401, 403])
def test_validate_token_auth_failure_is_token_invalid(status):
    with _config():
        with patch("httpx.get", return_value=_Resp(status)):
            with pytest.raises(TokenInvalid):
                AzureDevOpsProvider().validate_token("tok", organization=ORG)


def test_validate_token_server_error_is_provider_error():
    with _config():
        with patch("httpx.get", return_value=_Resp(503)):
            with pytest.raises(ProviderError) as ei:
                AzureDevOpsProvider().validate_token("tok", organization=ORG)
    assert not isinstance(ei.value, TokenInvalid)


def test_validate_token_unknown_organization_names_it():
    # A mistyped organization answers 404: something the user can fix, not a 502.
    with _config():
        with patch("httpx.get", return_value=_Resp(404)):
            with pytest.raises(TokenInvalid, match="organization 'contso' was not found"):
                AzureDevOpsProvider().validate_token("tok", organization="contso")


@pytest.mark.parametrize("organization", [None, "", "a/b"])
def test_validate_token_without_a_valid_organization_makes_no_call(organization):
    with _config():
        with patch("httpx.get") as get:
            with pytest.raises(ProviderError, match="organization name"):
                AzureDevOpsProvider().validate_token("tok", organization=organization)
        get.assert_not_called()


def test_validate_token_rejects_a_custom_host():
    with _config():
        with pytest.raises(ProviderError):
            AzureDevOpsProvider().validate_token("tok", host="tfs.example.com", organization=ORG)


def test_git_auth_header_is_basic_with_empty_user():
    header = AzureDevOpsProvider().git_auth_header("tok")
    assert header == "Authorization: " + _basic("tok")


# ── visibility ───────────────────────────────────────────────────────────────


def test_private_project_is_private_and_checked_on_the_project_api():
    with _config():
        with patch("httpx.get", return_value=_Resp(200, {"visibility": "private"})) as get:
            assert get_visibility(REPO_URL, "tok") == "private"
    assert _call_url(get) == f"https://dev.azure.com/{ORG}/_apis/projects/mgmt?api-version=7.1"
    assert get.call_args.kwargs["headers"]["X-TFS-FedAuthRedirect"] == "Suppress"


def test_public_project_is_public():
    with _config():
        with patch("httpx.get", return_value=_Resp(200, {"visibility": "public"})):
            assert get_visibility(REPO_URL + ".git") == "public"


def test_anonymous_401_reads_as_private():
    # Azure DevOps never answers 404 to an anonymous caller for a private project.
    with _config():
        with patch("httpx.get", return_value=_Resp(401)):
            assert get_visibility(REPO_URL) == "private"


def test_401_with_token_is_a_rejected_token():
    with _config():
        with patch("httpx.get", return_value=_Resp(401)):
            with pytest.raises(VisibilityError, match="token was rejected"):
                get_visibility(REPO_URL, "tok")


def test_404_with_token_reads_as_private():
    with _config():
        with patch("httpx.get", return_value=_Resp(404)):
            assert get_visibility(REPO_URL, "tok") == "private"


def test_percent_encoded_project_name_is_kept_encoded():
    url = f"https://dev.azure.com/{ORG}/My%20Project/_git/infra"
    with _config():
        with patch("httpx.get", return_value=_Resp(200, {"visibility": "private"})) as get:
            get_visibility(url, "tok")
    assert _call_url(get).endswith("/_apis/projects/My%20Project?api-version=7.1")


def test_visibility_is_read_from_the_repos_own_organization():
    with _config():
        with patch("httpx.get", return_value=_Resp(200, {"visibility": "private"})) as get:
            get_visibility("https://dev.azure.com/fabrikam/mgmt/_git/infra")
    assert _call_url(get) == "https://dev.azure.com/fabrikam/_apis/projects/mgmt?api-version=7.1"


@pytest.mark.parametrize(
    "url",
    [
        f"https://dev.azure.com/{ORG}/mgmt",
        f"https://dev.azure.com/{ORG}/mgmt/_build/infra",
        f"https://dev.azure.com/{ORG}/mgmt/_git/infra/extra",
        "https://dev.azure.com/con%2Ftoso/mgmt/_git/infra",  # not an organization name
    ],
)
def test_non_repo_urls_fail_without_a_call(url):
    with _config():
        with patch("httpx.get") as get:
            with pytest.raises(VisibilityError):
                get_visibility(url, "tok")
        get.assert_not_called()


# ── permission listing ───────────────────────────────────────────────────────

_BITS = {"GenericRead": 2, "GenericContribute": 4, "EditPolicies": 2048, "ManagePermissions": 8192}

_REPOS = {
    "value": [
        {
            "id": "r1",
            "remoteUrl": f"https://{ORG}@dev.azure.com/{ORG}/mgmt/_git/Infra",
            "project": {"id": "p1"},
        },
        {
            "id": "r2",
            "remoteUrl": f"https://{ORG}@dev.azure.com/{ORG}/mgmt/_git/docs",
            "project": {"id": "p1"},
        },
    ]
}


def _fake_get(namespace_status=200, namespace_body=None, repos_status=200, repos_body=None):
    def get(url, headers=None, params=None, timeout=None):
        if url.endswith("/_apis/git/repositories"):
            return _Resp(repos_status, repos_body or _REPOS)
        if "/_apis/securitynamespaces/" in url:
            body = namespace_body or {
                "value": [{"actions": [{"name": n, "bit": b} for n, b in _BITS.items()]}]
            }
            return _Resp(namespace_status, body)
        raise AssertionError(f"unexpected GET {url}")

    return get


def _fake_post(granted, status=200, reverse=False, upper=False, drop=0):
    """Answer each evaluation True when its bit is in ``granted[token]``. Results
    echo the token and bit; ``reverse``, ``upper`` and ``drop`` change their order,
    the token's case, and how many come back."""

    def post(url, headers=None, params=None, json=None, timeout=None):
        assert url.endswith("/_apis/security/permissionevaluationbatch")
        assert json["alwaysAllowAdministrators"] is False
        results = [
            {
                **e,
                "token": e["token"].upper() if upper else e["token"],
                "value": e["permissions"] in granted.get(e["token"], set()),
            }
            for e in json["evaluations"]
        ]
        if reverse:
            results.reverse()
        return _Resp(status, {"evaluations": results[drop:]})

    return post


def test_lists_repos_with_keys_from_remote_url_and_maps_levels():
    granted = {
        "repoV2/p1/r1": {2, 4, 2048},  # read, contribute, edit policies
        "repoV2/p1/r2": {2},  # read only
    }
    with _config():
        with (
            patch("httpx.get", side_effect=_fake_get()),
            patch("httpx.post", side_effect=_fake_post(granted)),
        ):
            repos = list_accessible_repos("azure_devops", "tok", organization=ORG)
    infra = f"dev.azure.com/{ORG}/mgmt/_git/infra"
    docs = f"dev.azure.com/{ORG}/mgmt/_git/docs"
    assert set(repos) == {infra, docs}  # userinfo dropped, lowercased
    assert _map_level("azure_devops", repos[infra]) == ladder.MAINTAIN
    assert _map_level("azure_devops", repos[docs]) == ladder.READ


def test_permission_check_failure_falls_back_to_read_only():
    with _config():
        with (
            patch("httpx.get", side_effect=_fake_get()),
            patch("httpx.post", side_effect=_fake_post({}, status=403)),
        ):
            repos = list_accessible_repos("azure_devops", "tok", organization=ORG)
    assert all(_map_level("azure_devops", v) == ladder.READ for v in repos.values())


def test_missing_namespace_bits_fall_back_to_read_only_without_a_post():
    with _config():
        with (
            patch("httpx.get", side_effect=_fake_get(namespace_body={"value": [{"actions": []}]})),
            patch("httpx.post") as post,
        ):
            repos = list_accessible_repos("azure_devops", "tok", organization=ORG)
        post.assert_not_called()
    assert all(_map_level("azure_devops", v) == ladder.READ for v in repos.values())


def test_permission_check_401_falls_back_to_read_only_and_keeps_the_token():
    # The token just listed repos; a 401 from the optional permission API may be
    # a missing scope, so it must not be read as an expired token.
    with _config():
        with (
            patch("httpx.get", side_effect=_fake_get()),
            patch("httpx.post", side_effect=_fake_post({}, status=401)),
        ):
            repos = list_accessible_repos("azure_devops", "tok", organization=ORG)
    assert isinstance(repos, PartialListing)
    assert all(_map_level("azure_devops", v) == ladder.READ for v in repos.values())


def test_security_namespace_401_falls_back_to_read_only_without_a_post():
    with _config():
        with (
            patch("httpx.get", side_effect=_fake_get(namespace_status=401)),
            patch("httpx.post") as post,
        ):
            repos = list_accessible_repos("azure_devops", "tok", organization=ORG)
        post.assert_not_called()
    assert isinstance(repos, PartialListing)


def test_full_permission_check_is_not_a_partial_listing():
    with _config():
        with (
            patch("httpx.get", side_effect=_fake_get()),
            patch("httpx.post", side_effect=_fake_post({})),
        ):
            repos = list_accessible_repos("azure_devops", "tok", organization=ORG)
    assert not isinstance(repos, PartialListing)


def test_batch_results_are_matched_by_token_not_position():
    granted = {"repoV2/p1/r1": {2048}}  # edit policies on infra only
    with _config():
        with (
            patch("httpx.get", side_effect=_fake_get()),
            patch("httpx.post", side_effect=_fake_post(granted, reverse=True, upper=True)),
        ):
            repos = list_accessible_repos("azure_devops", "tok", organization=ORG)
    assert (
        _map_level("azure_devops", repos[f"dev.azure.com/{ORG}/mgmt/_git/infra"]) == ladder.MAINTAIN
    )
    assert _map_level("azure_devops", repos[f"dev.azure.com/{ORG}/mgmt/_git/docs"]) == ladder.READ


def test_a_missing_batch_result_falls_back_to_read_only():
    granted = {"repoV2/p1/r1": {2048}}
    with _config():
        with (
            patch("httpx.get", side_effect=_fake_get()),
            patch("httpx.post", side_effect=_fake_post(granted, drop=1)),
        ):
            repos = list_accessible_repos("azure_devops", "tok", organization=ORG)
    assert isinstance(repos, PartialListing)
    assert all(_map_level("azure_devops", v) == ladder.READ for v in repos.values())


def test_only_the_bits_that_allow_writes_are_evaluated():
    # Being listed proves read access, and Contribute allows no more than read
    # in CodeKB, so only Edit policies and Manage permissions are asked.
    with _config():
        with (
            patch("httpx.get", side_effect=_fake_get()),
            patch("httpx.post", side_effect=_fake_post({})) as post,
        ):
            list_accessible_repos("azure_devops", "tok", organization=ORG)
    asked = [e["permissions"] for e in post.call_args.kwargs["json"]["evaluations"]]
    assert sorted(set(asked)) == [2048, 8192]
    assert len(asked) == 2 * len(_REPOS["value"])


# ── percent-encoded names (a project name with a space) ──────────────────────


@pytest.mark.parametrize(
    "typed",
    [
        f"https://dev.azure.com/{ORG}/My Project/_git/infra",
        f"https://dev.azure.com/{ORG}/My%20Project/_git/infra",
        f"https://{ORG}@dev.azure.com/{ORG}/My%20Project/_git/infra",
    ],
)
def test_a_project_name_with_a_space_is_stored_encoded(_allow_dev_azure, typed):
    # git rejects a raw space ("Malformed input to a URL function"), so the
    # stored URL, which is also the one cloned, is encoded either way.
    assert validate_git_url(typed) == f"https://dev.azure.com/{ORG}/My%20Project/_git/infra"


def test_a_non_ascii_name_is_encoded_once(_allow_dev_azure):
    typed = f"https://dev.azure.com/{ORG}/Équipe/_git/données"
    stored = validate_git_url(typed)
    assert stored == f"https://dev.azure.com/{ORG}/%C3%89quipe/_git/donn%C3%A9es"
    assert validate_git_url(stored) == stored


def test_a_decoded_url_matches_the_encoded_listing_key(_allow_dev_azure):
    # Review repro: the listing's remoteUrl is encoded; the user pasted the
    # decoded name. Both must give one repo_key, or the space is refused.
    page = {
        "value": [
            {
                "remoteUrl": f"https://{ORG}@dev.azure.com/{ORG}/My%20Project/_git/infra",
                "id": "r1",
                "project": {"id": "p1"},
            }
        ]
    }
    with _config(), patch("httpx.get", return_value=_Resp(200, page)):
        with patch.object(AzureDevOpsProvider, "_permission_bits", return_value=None):
            listed = list_accessible_repos("azure_devops", "tok", organization=ORG)  # nosec B106
    stored = validate_git_url(f"https://dev.azure.com/{ORG}/My Project/_git/infra")
    assert repo_key(stored) in listed
    # A key stored by an earlier build, still encoded, is read in today's form.
    old_key = f"dev.azure.com/{ORG}/my%20project/_git/infra"
    assert canonical_repo_key(old_key) in listed


def test_non_json_repository_list_is_a_provider_error_not_a_bad_token():
    class _NotJson(_Resp):
        def json(self):
            raise ValueError("not json")

    with _config():
        with patch("httpx.get", return_value=_NotJson(200)):
            with pytest.raises(ProviderError) as ei:
                list_accessible_repos("azure_devops", "tok", organization=ORG)
    assert not isinstance(ei.value, TokenInvalid)


def test_short_remote_url_is_keyed_as_the_full_form():
    body = {
        "value": [
            {
                "id": "r9",
                "remoteUrl": f"https://{ORG}@dev.azure.com/{ORG}/_git/Tools",
                "project": {"id": "p9"},
            }
        ]
    }
    with _config():
        with (
            patch("httpx.get", side_effect=_fake_get(repos_body=body)),
            patch("httpx.post", side_effect=_fake_post({})),
        ):
            repos = list_accessible_repos("azure_devops", "tok", organization=ORG)
    assert set(repos) == {f"dev.azure.com/{ORG}/tools/_git/tools"}


def test_repo_listing_401_is_token_invalid():
    with _config():
        with patch("httpx.get", side_effect=_fake_get(repos_status=401)):
            with pytest.raises(TokenInvalid):
                list_accessible_repos("azure_devops", "tok", organization=ORG)


def test_permission_network_error_falls_back_to_read_only():
    with _config():
        with (
            patch("httpx.get", side_effect=_fake_get()),
            patch("httpx.post", side_effect=httpx.HTTPError("boom")),
        ):
            repos = list_accessible_repos("azure_devops", "tok", organization=ORG)
    assert all(_map_level("azure_devops", v) == ladder.READ for v in repos.values())


@pytest.mark.parametrize(
    "flags, level",
    [
        ({"read": True, "manage_permissions": True}, ladder.ADMIN),
        ({"read": True, "edit_policies": True}, ladder.MAINTAIN),
        ({"read": True, "contribute": True}, ladder.WRITE),
        ({"read": True}, ladder.READ),
        ({}, ladder.NONE),
        (None, ladder.NONE),
    ],
)
def test_azure_devops_level(flags, level):
    assert ladder.azure_devops_level(flags) == level


# ── clone path: URL clean-up and header scope ────────────────────────────────


@pytest.fixture
def _allow_dev_azure(monkeypatch):
    monkeypatch.setenv("CODEKB_ALLOWED_GIT_HOSTS", "dev.azure.com github.com")
    monkeypatch.setattr(
        "src.service.codekb_service._resolve_host_addresses",
        lambda hostname: [ipaddress.ip_address("93.184.216.34")],
    )
    monkeypatch.setattr("src.service.codekb_service.git_url_credentials_allowed", lambda: False)


def test_clone_dialog_url_has_the_org_user_name_removed(_allow_dev_azure):
    url = f"https://{ORG}@dev.azure.com/{ORG}/mgmt/_git/infra"
    assert validate_git_url(url) == REPO_URL


@pytest.mark.parametrize(
    "url",
    [
        f"https://dev.azure.com/{ORG}/_git/tools",
        f"https://{ORG}@dev.azure.com/{ORG}/_git/tools",
        f"https://dev.azure.com/{ORG}/_git/tools.git",
    ],
)
def test_short_url_is_stored_in_the_full_form(_allow_dev_azure, url):
    # /{org}/_git/{repo} names the repo in the project of the same name. The full
    # form matches the repo key the provider's listing uses.
    assert validate_git_url(url) == f"https://dev.azure.com/{ORG}/tools/_git/tools"


@pytest.mark.parametrize(
    "url",
    [
        f"https://dev.azure.com/{ORG}/mgmt",  # the project page, the usual mistake
        f"https://{ORG}@dev.azure.com/{ORG}/mgmt",
        f"https://dev.azure.com/{ORG}",
        f"https://dev.azure.com/{ORG}/mgmt/_git",
        f"https://dev.azure.com/{ORG}/mgmt/_git/infra/pullrequest/7",
    ],
)
def test_url_that_names_no_repo_is_refused_with_the_clone_url_form(_allow_dev_azure, url):
    # Without this, git ls-remote fails on an auth prompt that says nothing
    # about the URL.
    with pytest.raises(ServiceError, match="doesn't name a repository") as e:
        validate_git_url(url)
    assert "/_git/{repo}" in str(e.value)


def test_a_token_in_a_non_repo_url_is_reported_first(_allow_dev_azure):
    with pytest.raises(ServiceError, match="Remove the username or token"):
        validate_git_url(f"https://user:secret@dev.azure.com/{ORG}/mgmt")


def test_repo_check_leaves_other_hosts_alone(_allow_dev_azure):
    assert validate_git_url("https://github.com/contoso/mgmt") == "https://github.com/contoso/mgmt"


@pytest.mark.parametrize(
    "url",
    [
        REPO_URL,
        "https://github.com/contoso/_git/tools",
        f"https://dev.azure.com/{ORG}/mgmt/_git/infra/extra",
    ],
)
def test_normalize_leaves_other_urls_alone(url):
    assert normalize_azure_devops_url(url) == url


def test_short_url_visibility_uses_the_project_of_the_same_name():
    with _config():
        with patch("httpx.get", return_value=_Resp(200, {"visibility": "private"})) as get:
            assert get_visibility(f"https://dev.azure.com/{ORG}/_git/tools", "tok") == "private"
    assert _call_url(get) == f"https://dev.azure.com/{ORG}/_apis/projects/tools?api-version=7.1"


@pytest.mark.parametrize(
    "url",
    [
        f"https://someone@dev.azure.com/{ORG}/mgmt/_git/infra",  # not the org
        f"https://{ORG}:secret@dev.azure.com/{ORG}/mgmt/_git/infra",  # password
        "https://contoso@github.com/contoso/repo.git",  # other host
    ],
)
def test_other_user_info_is_still_rejected(_allow_dev_azure, url):
    with pytest.raises(ServiceError, match="Remove the username or token"):
        validate_git_url(url)


def test_git_header_is_scoped_to_the_organization_path():
    with _config():
        with patch(
            "src.service.codekb_service.resolve_repo_credential",
            return_value=(AzureDevOpsProvider(), "tok"),
        ):
            scope, header = resolve_git_auth(REPO_URL, "user-sub")
    assert scope == f"dev.azure.com/{ORG}"
    env = _git_env(scope, header)
    assert env["GIT_CONFIG_KEY_1"] == f"http.https://dev.azure.com/{ORG}/.extraheader"
    assert env["GIT_CONFIG_VALUE_1"] == "Authorization: " + _basic("tok")


# ── one token per organization: azure_devops:{org} ──────────────────────────

_IDENTITY = {
    "authenticatedUser": {
        "descriptor": "Microsoft.IdentityModel.Claims.ClaimsIdentity;abc",
        "providerDisplayName": "Jimmy Morgan",
    }
}


@pytest.mark.parametrize("value", ["azure_devops:contoso", "github azure_devops:contoso"])
def test_organizations_are_not_listed_in_the_provider_config(value):
    with _config(**{"gitcreds.providers": value}):
        with pytest.raises(ConfigurationError, match="CODEKB_AZURE_DEVOPS_ORGANIZATIONS"):
            enabled_provider_ids()


@pytest.mark.parametrize(
    "allowlist, organization, allowed",
    [
        ("", "anything", True),  # unset: any organization
        ("Contoso, fabrikam", "contoso", True),  # case-insensitive, comma or space
        ("contoso fabrikam", "FABRIKAM", True),
        ("contoso", "fabrikam", False),
    ],
)
def test_allowlist_limits_which_organizations_can_be_used(allowlist, organization, allowed):
    with _config(
        **{"gitcreds.providers": "azure_devops", "gitcreds.azure_devops_organizations": allowlist}
    ):
        assert is_provider_enabled(f"azure_devops:{organization.lower()}") is allowed
        assert is_provider_enabled("azure_devops")


def test_organization_ids_need_azure_devops_enabled():
    with _config(**{"gitcreds.providers": "github"}):
        assert not is_provider_enabled("azure_devops:contoso")


@pytest.mark.parametrize("value", ["a/b", "-x", "contoso,https://dev.azure.com/x"])
def test_allowlist_with_a_bad_name_stops_startup(value):
    with _config(
        **{"gitcreds.providers": "azure_devops", "gitcreds.azure_devops_organizations": value}
    ):
        with pytest.raises(ConfigurationError, match="CODEKB_AZURE_DEVOPS_ORGANIZATIONS"):
            validate_provider_config()


@pytest.mark.parametrize("value", ["azure_devops:", "azure_devops:a/b", "azure_devops:-x"])
def test_an_id_that_names_no_organization_is_not_a_provider(value):
    with _config(**{"gitcreds.providers": "azure_devops"}):
        assert not is_provider_enabled(value)
        with pytest.raises(ProviderError):
            provider_by_id(value)


def test_an_organization_id_is_fixed_to_its_organization():
    provider = provider_by_id("azure_devops:Contoso")
    assert provider.id == "azure_devops:contoso"
    assert provider.fixed_organization == "contoso"
    assert provider.requires_organization
    # It never takes another organization from the caller.
    with _config(), patch("httpx.get", return_value=_Resp(200, _IDENTITY)) as get:
        provider.validate_token("pat", organization="fabrikam")  # nosec B106
    assert {c.args[0].split("/_apis/")[0] for c in get.call_args_list} == {
        "https://dev.azure.com/contoso"
    }
    assert provider.owns_repo(REPO_URL, "fabrikam")
    assert not provider.owns_repo("https://dev.azure.com/fabrikam/mgmt/_git/infra", "fabrikam")


def test_an_organization_id_token_only_matches_its_own_organizations_repos():
    pid = "azure_devops:contoso"
    assert saved_token_matches_repo(pid, None, REPO_URL, "contoso")
    assert not saved_token_matches_repo(
        pid, None, "https://dev.azure.com/fabrikam/mgmt/_git/infra", "contoso"
    )
    assert not saved_token_matches_repo(pid, None, "https://github.com/contoso/infra", "contoso")


@pytest.mark.parametrize(
    "url, expected",
    [
        # The organization in the repo URL picks the token, lowercased.
        (REPO_URL, "azure_devops:contoso"),
        (f"https://{ORG}@dev.azure.com/Contoso/_git/infra", "azure_devops:contoso"),
        ("https://dev.azure.com/fabrikam/p/_git/r", "azure_devops:fabrikam"),
        # Other hosts are unaffected.
        ("https://github.com/contoso/infra", "github"),
        # No organization: no token.
        ("https://dev.azure.com/", None),
    ],
)
def test_credential_provider_id_follows_the_repos_organization(url, expected):
    assert credential_provider_id(url) == expected


def test_an_organization_id_lists_its_own_organization():
    page = {"value": [{"remoteUrl": REPO_URL, "id": "r1", "project": {"id": "p1"}}]}
    with _config(), patch("httpx.get", return_value=_Resp(200, page)) as get:
        with patch.object(AzureDevOpsProvider, "_permission_bits", return_value=None):
            listed = list_accessible_repos("azure_devops:contoso", "pat", organization=None)  # nosec B106
    assert _call_url(get).startswith("https://dev.azure.com/contoso/_apis/git/repositories")
    assert f"dev.azure.com/{ORG}/mgmt/_git/infra" in listed


def test_an_organization_id_maps_permissions_like_azure_devops():
    assert (
        _map_level("azure_devops:contoso", {"read": True, "edit_policies": True}) == ladder.MAINTAIN
    )
