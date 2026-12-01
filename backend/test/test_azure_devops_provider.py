"""Azure DevOps provider: token validation, visibility, permission listing,
organization pinning, and the clone-path pieces (URL clean-up, header scope).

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

from src.authz import ladder
from src.authz.repo_access import _map_level
from src.core.logging_utils import ConfigurationError
from src.gitcreds import providers
from src.gitcreds.providers import (
    AzureDevOpsProvider,
    ProviderError,
    TokenInvalid,
    VisibilityError,
    get_provider,
    get_visibility,
    list_accessible_repos,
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
    base = {"gitcreds.http_timeout": 10.0, "gitcreds.azure_devops_organization": ORG}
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
    with _config():
        p = AzureDevOpsProvider()
        assert p.owns_repo("https://dev.azure.com/Contoso/mgmt/_git/infra")
        assert not p.owns_repo("https://dev.azure.com/fabrikam/mgmt/_git/infra")
    with _config(**{"gitcreds.azure_devops_organization": ""}):
        assert not AzureDevOpsProvider().owns_repo(REPO_URL)


def test_saved_token_only_matches_repos_in_the_organization():
    with _config():
        assert saved_token_matches_repo("azure_devops", None, REPO_URL)
        assert not saved_token_matches_repo(
            "azure_devops", None, "https://dev.azure.com/fabrikam/mgmt/_git/infra"
        )
        # Other providers keep the host-only rule.
        assert saved_token_matches_repo("github", None, "https://github.com/o/r.git")


def test_validate_provider_config_requires_an_organization():
    with _config(**{"gitcreds.providers": "github azure_devops", "gitcreds.azure_devops_organization": ""}):
        with pytest.raises(ConfigurationError, match="CODEKB_AZURE_DEVOPS_ORGANIZATION"):
            validate_provider_config()


def test_validate_provider_config_rejects_a_malformed_organization():
    with _config(**{"gitcreds.providers": "azure_devops", "gitcreds.azure_devops_organization": "a/b"}):
        with pytest.raises(ConfigurationError, match="organization name"):
            validate_provider_config()


def test_validate_provider_config_accepts_a_configured_organization():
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
            assert AzureDevOpsProvider().validate_token("tok") == {"username": "Jimmy Morgan"}
    assert _call_url(get) == f"https://dev.azure.com/{ORG}/_apis/connectionData"
    headers = get.call_args.kwargs["headers"]
    assert headers["Authorization"] == _basic("tok")
    assert headers["X-TFS-FedAuthRedirect"] == "Suppress"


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
                AzureDevOpsProvider().validate_token("bad")


@pytest.mark.parametrize("status", [401, 403])
def test_validate_token_auth_failure_is_token_invalid(status):
    with _config():
        with patch("httpx.get", return_value=_Resp(status)):
            with pytest.raises(TokenInvalid):
                AzureDevOpsProvider().validate_token("tok")


def test_validate_token_server_error_is_provider_error():
    with _config():
        with patch("httpx.get", return_value=_Resp(503)):
            with pytest.raises(ProviderError) as ei:
                AzureDevOpsProvider().validate_token("tok")
    assert not isinstance(ei.value, TokenInvalid)


def test_validate_token_without_organization_makes_no_call():
    with _config(**{"gitcreds.azure_devops_organization": ""}):
        with patch("httpx.get") as get:
            with pytest.raises(ProviderError, match="CODEKB_AZURE_DEVOPS_ORGANIZATION"):
                AzureDevOpsProvider().validate_token("tok")
        get.assert_not_called()


def test_validate_token_rejects_a_custom_host():
    with _config():
        with pytest.raises(ProviderError):
            AzureDevOpsProvider().validate_token("tok", host="tfs.example.com")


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


def test_repo_in_another_organization_fails_without_a_call():
    with _config():
        with patch("httpx.get") as get:
            with pytest.raises(VisibilityError, match="organization 'contoso'"):
                get_visibility("https://dev.azure.com/fabrikam/mgmt/_git/infra", "tok")
        get.assert_not_called()


@pytest.mark.parametrize(
    "url",
    [
        f"https://dev.azure.com/{ORG}/mgmt",
        f"https://dev.azure.com/{ORG}/mgmt/_build/infra",
        f"https://dev.azure.com/{ORG}/mgmt/_git/infra/extra",
    ],
)
def test_non_repo_urls_fail_without_a_call(url):
    with _config():
        with patch("httpx.get") as get:
            with pytest.raises(VisibilityError):
                get_visibility(url, "tok")
        get.assert_not_called()


def test_unconfigured_organization_names_the_setting():
    with _config(**{"gitcreds.azure_devops_organization": ""}):
        with pytest.raises(VisibilityError, match="CODEKB_AZURE_DEVOPS_ORGANIZATION"):
            get_visibility(REPO_URL)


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


def _fake_get(namespace_status=200, namespace_body=None, repos_status=200):
    def get(url, headers=None, params=None, timeout=None):
        if url.endswith("/_apis/git/repositories"):
            return _Resp(repos_status, _REPOS)
        if "/_apis/securitynamespaces/" in url:
            body = namespace_body or {
                "value": [{"actions": [{"name": n, "bit": b} for n, b in _BITS.items()]}]
            }
            return _Resp(namespace_status, body)
        raise AssertionError(f"unexpected GET {url}")

    return get


def _fake_post(granted, status=200):
    """Answer each evaluation True when its bit is in ``granted[token]``."""

    def post(url, headers=None, params=None, json=None, timeout=None):
        assert url.endswith("/_apis/security/permissionevaluationbatch")
        assert json["alwaysAllowAdministrators"] is False
        results = [
            {**e, "value": e["permissions"] in granted.get(e["token"], set())}
            for e in json["evaluations"]
        ]
        return _Resp(status, {"evaluations": results})

    return post


def test_lists_repos_with_keys_from_remote_url_and_maps_levels():
    granted = {
        "repoV2/p1/r1": {2, 4, 2048},  # read, contribute, edit policies
        "repoV2/p1/r2": {2},  # read only
    }
    with _config():
        with patch("httpx.get", side_effect=_fake_get()), patch(
            "httpx.post", side_effect=_fake_post(granted)
        ):
            repos = list_accessible_repos("azure_devops", "tok")
    infra = f"dev.azure.com/{ORG}/mgmt/_git/infra"
    docs = f"dev.azure.com/{ORG}/mgmt/_git/docs"
    assert set(repos) == {infra, docs}  # userinfo dropped, lowercased
    assert _map_level("azure_devops", repos[infra]) == ladder.MAINTAIN
    assert _map_level("azure_devops", repos[docs]) == ladder.READ


def test_permission_check_failure_falls_back_to_read_only():
    with _config():
        with patch("httpx.get", side_effect=_fake_get()), patch(
            "httpx.post", side_effect=_fake_post({}, status=403)
        ):
            repos = list_accessible_repos("azure_devops", "tok")
    assert all(_map_level("azure_devops", v) == ladder.READ for v in repos.values())


def test_missing_namespace_bits_fall_back_to_read_only_without_a_post():
    with _config():
        with patch("httpx.get", side_effect=_fake_get(namespace_body={"value": [{"actions": []}]})), patch(
            "httpx.post"
        ) as post:
            repos = list_accessible_repos("azure_devops", "tok")
        post.assert_not_called()
    assert all(_map_level("azure_devops", v) == ladder.READ for v in repos.values())


def test_permission_check_401_is_token_invalid():
    with _config():
        with patch("httpx.get", side_effect=_fake_get()), patch(
            "httpx.post", side_effect=_fake_post({}, status=401)
        ):
            with pytest.raises(TokenInvalid):
                list_accessible_repos("azure_devops", "tok")


def test_repo_listing_401_is_token_invalid():
    with _config():
        with patch("httpx.get", side_effect=_fake_get(repos_status=401)):
            with pytest.raises(TokenInvalid):
                list_accessible_repos("azure_devops", "tok")


def test_permission_network_error_falls_back_to_read_only():
    with _config():
        with patch("httpx.get", side_effect=_fake_get()), patch(
            "httpx.post", side_effect=httpx.HTTPError("boom")
        ):
            repos = list_accessible_repos("azure_devops", "tok")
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
