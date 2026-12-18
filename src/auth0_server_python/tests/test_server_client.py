import base64
import inspect
import json
import ssl
import time
import unicodedata
import warnings
from unittest.mock import ANY, AsyncMock, MagicMock, patch
from urllib.parse import parse_qs, urlparse

import httpx
import jwt
import pytest
from authlib.integrations.httpx_client import AsyncOAuth2Client
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, rsa
from jwcrypto import jwk
from pydantic import ValidationError

from auth0_server_python.auth_schemes.dpop_auth import DPoPAuth
from auth0_server_python.auth_server.anonymous import ANON_IDENTIFIER, AnonymousClient
from auth0_server_python.auth_server.mfa_client import MfaClient
from auth0_server_python.auth_server.my_account_client import MyAccountClient
from auth0_server_python.auth_server.server_client import (
    _EC_ALLOWED_METHODS,
    INTERNAL_AUTHORIZE_PARAMS,
    ServerClient,
    is_federated_domain,
)
from auth0_server_python.auth_types import (
    AnonymousSessionContext,
    AnonymousTokenSetEntry,
    CompleteConnectAccountRequest,
    ConnectAccountOptions,
    ConnectAccountRequest,
    ConnectAccountResponse,
    ConnectedAccount,
    ConnectedAccountConnection,
    ConnectParams,
    CustomTokenExchangeOptions,
    DomainResolverContext,
    ListConnectedAccountConnectionsResponse,
    ListConnectedAccountsResponse,
    LoginWithCustomTokenExchangeOptions,
    LogoutOptions,
    MfaRequirements,
    PasskeyAuthResponse,
    PasskeyLoginChallengeResponse,
    PasskeyLoginResult,
    PasskeySignupChallengeResponse,
    PasskeyTokenResponse,
    PasskeyUserProfile,
    SessionTransferTokenResult,
    StartEnterpriseLoginOptions,
    StartInteractiveLoginOptions,
    StateData,
    TransactionData,
    UserClaims,
)
from auth0_server_python.error import (
    AccessTokenError,
    AccessTokenErrorCode,
    AccessTokenForConnectionError,
    AccessTokenForConnectionErrorCode,
    ApiError,
    BackchannelLogoutError,
    ConfigurationError,
    CustomTokenExchangeError,
    CustomTokenExchangeErrorCode,
    DomainResolverError,
    EnterpriseConnectError,
    EnterpriseConnectErrorCode,
    InvalidArgumentError,
    IssuerValidationError,
    MfaRequiredError,
    MissingRequiredArgumentError,
    MissingTransactionError,
    OrganizationTokenValidationError,
    PasskeyError,
    PasskeyErrorCode,
    PollingApiError,
    SessionExpiredError,
    StartLinkUserError,
)
from auth0_server_python.tests.store_fakes import OneSlotStore
from auth0_server_python.utils import PKCE, State


@pytest.mark.asyncio
async def test_init_no_secret_raises():
    """
    If 'secret' is not provided, ServerClient should raise MissingRequiredArgumentError.
    """
    with pytest.raises(MissingRequiredArgumentError) as exc:
        _ = ServerClient(
            domain="example.auth0.com",
            client_id="client_id",
            client_secret="client_secret",
        )
    assert "secret" in str(exc.value)


@pytest.mark.asyncio
async def test_mfa_token_ttl_propagates_to_mfa_client():
    """A custom mfa_token_ttl reaches the internal MfaClient, overriding the default."""
    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        secret="some-secret",
        mfa_token_ttl=900,
    )
    assert client._mfa_client._mfa_token_ttl == 900


@pytest.mark.asyncio
async def test_mfa_token_ttl_non_positive_rejected():
    with pytest.raises(ConfigurationError):
        ServerClient(
            domain="auth0.local",
            client_id="<client_id>",
            client_secret="<client_secret>",
            secret="some-secret",
            mfa_token_ttl=-1,
        )


@pytest.mark.asyncio
async def test_start_interactive_login_no_redirect_uri(mocker):
    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        secret="some-secret"
    )

    # Mock OIDC metadata fetch
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"issuer": "https://auth0.local/", "authorization_endpoint": "https://auth0.local/authorize"}
    )

    with pytest.raises(MissingRequiredArgumentError) as exc:
        await client.start_interactive_login()
    # Check the error message
    assert "redirect_uri" in str(exc.value)

@pytest.mark.asyncio
async def test_start_interactive_login_builds_auth_url(mocker):
    # Setup
    mock_transaction_store = AsyncMock()
    mock_state_store = AsyncMock()
    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        state_store=mock_state_store,
        transaction_store=mock_transaction_store,
        secret="some-secret",
        authorization_params={"redirect_uri": "/test_redirect_uri"}
    )

    # Mock out HTTP calls or the internal methods that create the auth URL
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"authorization_endpoint": "https://auth0.local/authorize"}
    )
    mock_oauth = mocker.patch.object(
        client._oauth,
        "create_authorization_url",
        return_value=("https://auth0.local/authorize?client_id=<client_id>&redirect_uri=/test_redirect_uri", "some_state")
    )

    # Act
    url = await client.start_interactive_login()

    # Assert
    assert url == "https://auth0.local/authorize?client_id=<client_id>&redirect_uri=/test_redirect_uri"
    mock_transaction_store.set.assert_awaited()
    mock_oauth.assert_called_once()


@pytest.mark.asyncio
async def test_start_interactive_login_forwards_experiment_center_params(mocker):
    """Experiment Center override params passed per call reach the /authorize request."""
    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        secret="some-secret",
        authorization_params={"redirect_uri": "/test_redirect_uri"},
    )
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"authorization_endpoint": "https://auth0.local/authorize"},
    )
    mock_oauth = mocker.patch.object(
        client._oauth,
        "create_authorization_url",
        return_value=("https://auth0.local/authorize", "some_state"),
    )

    await client.start_interactive_login(
        StartInteractiveLoginOptions(
            authorization_params={
                "experiment_id": "exp_123",
                "variation_id": "var_456",
                "segment_id": "seg_789",
            }
        )
    )

    # EC params are not in INTERNAL_AUTHORIZE_PARAMS, so they flow through to /authorize.
    forwarded = mock_oauth.call_args.kwargs
    assert forwarded["experiment_id"] == "exp_123"
    assert forwarded["variation_id"] == "var_456"
    assert forwarded["segment_id"] == "seg_789"


@pytest.mark.asyncio
async def test_start_interactive_login_omits_unset_experiment_center_params(mocker):
    """An Experiment Center param that is not passed never reaches the /authorize request."""
    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        secret="some-secret",
        authorization_params={"redirect_uri": "/test_redirect_uri"},
    )
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"authorization_endpoint": "https://auth0.local/authorize"},
    )
    mock_oauth = mocker.patch.object(
        client._oauth,
        "create_authorization_url",
        return_value=("https://auth0.local/authorize", "some_state"),
    )

    await client.start_interactive_login(
        StartInteractiveLoginOptions(
            authorization_params={
                "experiment_id": "exp_123",
                "variation_id": "var_456",
            }
        )
    )

    # segment_id was not passed, so it must not be forwarded to /authorize.
    forwarded = mock_oauth.call_args.kwargs
    assert forwarded["experiment_id"] == "exp_123"
    assert forwarded["variation_id"] == "var_456"
    assert "segment_id" not in forwarded


@pytest.mark.asyncio
async def test_start_interactive_login_forwards_experiment_center_params_via_par(mocker):
    """On the PAR branch, Experiment Center override params are posted in the PAR request body."""
    client = ServerClient(
        domain="auth0.local",
        client_id="my_client",
        client_secret="my_secret",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        secret="some-secret",
        pushed_authorization_requests=True,
        authorization_params={"redirect_uri": "/test_redirect_uri"},
    )
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={
            "issuer": "https://auth0.local/",
            "authorization_endpoint": "https://auth0.local/authorize",
            "pushed_authorization_request_endpoint": "https://auth0.local/oauth/par",
        },
    )
    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)
    par_response = AsyncMock()
    par_response.status_code = 201
    par_response.json = MagicMock(return_value={"request_uri": "urn:req:abc", "expires_in": 60})
    mock_post.return_value = par_response

    await client.start_interactive_login(
        StartInteractiveLoginOptions(
            authorization_params={
                "experiment_id": "exp_123",
                "variation_id": "var_456",
                "segment_id": "seg_789",
            }
        )
    )

    # EC params are not in INTERNAL_AUTHORIZE_PARAMS, so they flow through to the PAR body.
    posted = mock_post.call_args[1]["data"]
    assert posted["experiment_id"] == "exp_123"
    assert posted["variation_id"] == "var_456"
    assert posted["segment_id"] == "seg_789"


@pytest.mark.asyncio
async def test_start_interactive_login_experiment_center_params_appear_in_url(mocker):
    """The EC override params show up in the query string of the built authorization URL."""
    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        secret="some-secret",
        authorization_params={"redirect_uri": "/test_redirect_uri"},
    )
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"authorization_endpoint": "https://auth0.local/authorize"},
    )
    # No builder mock here, so authlib builds the real URL and we can check the query string.

    url = await client.start_interactive_login(
        StartInteractiveLoginOptions(
            authorization_params={
                "experiment_id": "exp_123",
                "variation_id": "var_456",
                "segment_id": "seg_789",
            }
        )
    )

    query = parse_qs(urlparse(url).query)
    assert query["experiment_id"] == ["exp_123"]
    assert query["variation_id"] == ["var_456"]
    assert query["segment_id"] == ["seg_789"]


@pytest.mark.asyncio
async def test_par_request_uses_private_key_jwt_assertion(mocker):
    """The pushed authorization request posts a client assertion when a signing key is set."""
    client = ServerClient(
        domain="auth0.local",
        client_id="my_client",
        client_assertion_signing_key=_generate_rsa_private_key_pem(),
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        secret="some-secret",
        pushed_authorization_requests=True,
        authorization_params={"redirect_uri": "/test_redirect_uri"},
    )
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={
            "issuer": "https://auth0.local/",
            "authorization_endpoint": "https://auth0.local/authorize",
            "pushed_authorization_request_endpoint": "https://auth0.local/oauth/par",
        },
    )
    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)
    par_response = AsyncMock()
    par_response.status_code = 201
    par_response.json = MagicMock(return_value={"request_uri": "urn:req:abc", "expires_in": 60})
    mock_post.return_value = par_response

    await client.start_interactive_login()

    _, kwargs = mock_post.call_args
    assert kwargs["auth"] is None
    assert kwargs["data"]["client_assertion_type"] == "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
    assert len(kwargs["data"]["client_assertion"].split(".")) == 3


@pytest.mark.asyncio
async def test_par_request_includes_response_type(mocker):
    """The SDK supplies response_type=code on the PAR post; callers do not pass it."""
    client = ServerClient(
        domain="auth0.local",
        client_id="my_client",
        client_secret="my_secret",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        secret="some-secret",
        pushed_authorization_requests=True,
        authorization_params={"redirect_uri": "/test_redirect_uri"},
    )
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={
            "issuer": "https://auth0.local/",
            "authorization_endpoint": "https://auth0.local/authorize",
            "pushed_authorization_request_endpoint": "https://auth0.local/oauth/par",
        },
    )
    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)
    par_response = AsyncMock()
    par_response.status_code = 201
    par_response.json = MagicMock(return_value={"request_uri": "urn:req:abc", "expires_in": 60})
    mock_post.return_value = par_response

    final_url = await client.start_interactive_login()

    _, kwargs = mock_post.call_args
    assert kwargs["data"]["response_type"] == "code"
    assert "response_type=code" in final_url


@pytest.mark.asyncio
async def test_par_request_caller_cannot_inject_client_assertion(mocker):
    """A caller-supplied client_assertion in authorization_params never reaches the PAR body."""
    client = ServerClient(
        domain="auth0.local",
        client_id="my_client",
        client_secret="my_secret",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        secret="some-secret",
        pushed_authorization_requests=True,
        authorization_params={"redirect_uri": "/test_redirect_uri", "response_type": "code"},
    )
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={
            "issuer": "https://auth0.local/",
            "authorization_endpoint": "https://auth0.local/authorize",
            "pushed_authorization_request_endpoint": "https://auth0.local/oauth/par",
        },
    )
    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)
    par_response = AsyncMock()
    par_response.status_code = 201
    par_response.json = MagicMock(return_value={"request_uri": "urn:req:abc", "expires_in": 60})
    mock_post.return_value = par_response

    await client.start_interactive_login(
        options=StartInteractiveLoginOptions(
            authorization_params={"client_assertion": "attacker", "client_assertion_type": "attacker-type"}
        )
    )

    posted = mock_post.call_args[1]["data"]
    assert "client_assertion" not in posted
    assert "client_assertion_type" not in posted


@pytest.mark.asyncio
async def test_par_request_uses_mtls_alias_endpoint(mocker):
    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        use_mtls=True,
        ssl_context=ssl.create_default_context(),
        secret="<secret>",
        pushed_authorization_requests=True,
        authorization_params={"redirect_uri": "https://app/cb"},
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
    )
    mtls_metadata = {
        "issuer": "https://auth0.local/",
        "authorization_endpoint": "https://auth0.local/authorize",
        "pushed_authorization_request_endpoint": "https://auth0.local/oauth/par",
        "mtls_endpoint_aliases": {
            "pushed_authorization_request_endpoint": "https://mtls.auth0.local/oauth/par",
        },
    }
    mocker.patch.object(client, "_get_oidc_metadata_cached", AsyncMock(return_value=mtls_metadata))
    mocker.patch.object(client._oauth, "metadata", mtls_metadata)

    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)
    par_response = AsyncMock()
    par_response.status_code = 201
    par_response.json = MagicMock(return_value={"request_uri": "urn:req:abc", "expires_in": 60})
    mock_post.return_value = par_response

    await client.start_interactive_login()

    called_url = mock_post.call_args[0][0]
    assert called_url == "https://mtls.auth0.local/oauth/par"
    assert "client_secret" not in mock_post.call_args.kwargs["data"]


@pytest.mark.asyncio
async def test_complete_interactive_login_no_transaction():
    mock_transaction_store = AsyncMock()
    mock_transaction_store.get.return_value = None  # no transaction

    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        state_store=AsyncMock(),
        transaction_store=mock_transaction_store,
        secret="some-secret"
    )

    callback_url = "https://auth0.local/callback?code=123&state=abc"

    with pytest.raises(MissingTransactionError) as exc:
        await client.complete_interactive_login(callback_url)

    assert "transaction" in str(exc.value)

@pytest.mark.asyncio
async def test_complete_interactive_login_returns_app_state(mocker):
    mock_tx_store = AsyncMock()
    # The stored transaction includes an appState with domain
    mock_tx_store.get.return_value = TransactionData(
        code_verifier="123",
        app_state={"foo": "bar"},
        domain="auth0.local",
    )

    mock_state_store = AsyncMock()

    client = ServerClient(
        domain="auth0.local",
        client_id="client_id",
        client_secret="client_secret",
        transaction_store=mock_tx_store,
        state_store=mock_state_store,
        secret="some-secret",
    )

    # Mock OIDC metadata fetch
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"issuer": "https://auth0.local/", "token_endpoint": "https://auth0.local/token"}
    )

    # Patch token exchange
    mocker.patch.object(client._oauth, "metadata", {"token_endpoint": "https://auth0.local/token"})

    async_fetch_token = AsyncMock()
    async_fetch_token.return_value = {
        "access_token": "token123",
        "expires_in": 3600,
        "userinfo": {"sub": "user123"},
    }
    mocker.patch.object(client._oauth, "fetch_token", async_fetch_token)


    result = await client.complete_interactive_login("https://myapp.com/callback?code=abc&state=xyz")

    assert result["app_state"] == {"foo": "bar"}
    mock_state_store.set.assert_awaited_once()
    mock_tx_store.delete.assert_awaited_once()

@pytest.mark.asyncio
async def test_start_link_user_no_id_token():
    mock_transaction_store = AsyncMock()
    mock_state_store = AsyncMock()

    server_client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        transaction_store=mock_transaction_store,
        state_store=mock_state_store,
        secret="some-secret"
    )

    # No 'idToken' in the store
    mock_state_store.get.return_value = None

    with pytest.raises(StartLinkUserError) as exc:
        await server_client.start_link_user({
            "connection": "<connection>"
        })
    assert "Unable to start the user linking process without a logged in user" in str(exc.value)

@pytest.mark.asyncio
async def test_start_link_user_no_session():
    mock_state_store = AsyncMock()
    mock_state_store.get.return_value = None  # No session => no idToken

    client = ServerClient(
        domain="auth0.local",
        client_id="client_id",
        client_secret="client_secret",
        transaction_store=AsyncMock(),
        state_store=mock_state_store,
        secret="some-secret",
    )

    with pytest.raises(StartLinkUserError) as exc:
        await client.start_link_user({"connection": "some_connection"})
    assert "Unable to start the user linking process without a logged in user" in str(exc.value)

@pytest.mark.asyncio
async def test_complete_link_user_returns_app_state(mocker):
    mock_tx_store = AsyncMock()
    mock_tx_store.get.return_value = TransactionData(code_verifier="abc", app_state={"foo": "bar"})

    mock_state_store = AsyncMock()
    client = ServerClient(
        domain="auth0.local",
        client_id="client_id",
        client_secret="client_secret",
        transaction_store=mock_tx_store,
        state_store=mock_state_store,
        secret="some-secret",
    )

    # Patch token exchange
    mocker.patch.object(client, "_get_oidc_metadata_cached", return_value={"token_endpoint": "https://auth0.local/token"})
    async_fetch_token = AsyncMock()
    async_fetch_token.return_value = {
        "access_token": "token123",
    }
    mocker.patch.object(client._oauth, "fetch_token", async_fetch_token)

    result = await client.complete_link_user("https://myapp.com/callback?code=123&state=xyz")
    assert result["app_state"] == {"foo": "bar"}
    mock_tx_store.delete.assert_awaited_once()


@pytest.mark.asyncio
async def test_start_link_user_stores_domain_in_mcd(mocker):
    """Test that start_link_user stores domain in transaction in MCD mode."""
    async def domain_resolver(context):
        return "tenant1.auth0.com"

    mock_state_store = AsyncMock()
    mock_state_store.get.return_value = {
        "id_token": "existing_id_token",
        "user": {"sub": "user123"},
        "domain": "tenant1.auth0.com"
    }

    captured_transaction = None
    async def capture_tx(identifier, transaction_data, options=None):
        nonlocal captured_transaction
        captured_transaction = transaction_data

    mock_tx_store = AsyncMock()
    mock_tx_store.set = AsyncMock(side_effect=capture_tx)

    client = ServerClient(
        domain=domain_resolver,
        client_id="test_client",
        client_secret="test_secret",
        transaction_store=mock_tx_store,
        state_store=mock_state_store,
        secret="test_secret_key_32_chars_long!!",
    )

    mocker.patch.object(client, "_get_oidc_metadata_cached", return_value={
        "issuer": "https://tenant1.auth0.com/",
        "authorization_endpoint": "https://tenant1.auth0.com/authorize",
        "token_endpoint": "https://tenant1.auth0.com/oauth/token"
    })
    mocker.patch.object(client, "_build_link_user_url", return_value="https://tenant1.auth0.com/authorize?...")

    await client.start_link_user(
        options={"connection": "google-oauth2"},
        store_options={"request": {}}
    )

    assert captured_transaction is not None
    assert captured_transaction.domain == "tenant1.auth0.com"


@pytest.mark.asyncio
async def test_start_unlink_user_stores_domain_in_mcd(mocker):
    """Test that start_unlink_user stores domain in transaction in MCD mode."""
    async def domain_resolver(context):
        return "tenant1.auth0.com"

    mock_state_store = AsyncMock()
    mock_state_store.get.return_value = {
        "id_token": "existing_id_token",
        "user": {"sub": "user123"},
        "domain": "tenant1.auth0.com"
    }

    captured_transaction = None
    async def capture_tx(identifier, transaction_data, options=None):
        nonlocal captured_transaction
        captured_transaction = transaction_data

    mock_tx_store = AsyncMock()
    mock_tx_store.set = AsyncMock(side_effect=capture_tx)

    client = ServerClient(
        domain=domain_resolver,
        client_id="test_client",
        client_secret="test_secret",
        transaction_store=mock_tx_store,
        state_store=mock_state_store,
        secret="test_secret_key_32_chars_long!!",
    )

    mocker.patch.object(client, "_get_oidc_metadata_cached", return_value={
        "issuer": "https://tenant1.auth0.com/",
        "authorization_endpoint": "https://tenant1.auth0.com/authorize",
        "token_endpoint": "https://tenant1.auth0.com/oauth/token"
    })
    mocker.patch.object(client, "_build_unlink_user_url", return_value="https://tenant1.auth0.com/authorize?...")

    await client.start_unlink_user(
        options={"connection": "google-oauth2"},
        store_options={"request": {}}
    )

    assert captured_transaction is not None
    assert captured_transaction.domain == "tenant1.auth0.com"


@pytest.mark.asyncio
async def test_login_backchannel_stores_access_token(mocker):
    mock_transaction_store = AsyncMock()
    mock_state_store = AsyncMock()

    mock_state_store.get.return_value = {
        "token_sets": []  # or any pre-existing tokens you want
    }

    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        transaction_store=mock_transaction_store,
        state_store=mock_state_store,
        secret="some-secret"
    )

    # --- Patch the entire method used by login_backchannel. ---
    mocker.patch.object(
        client,
        "backchannel_authentication",
        return_value={
            "access_token": "access_token_value",
            "expires_in": 3600,
            # any other fields your code expects
        }
    )

    # Act: call login_backchannel, which under the hood normally calls
    # backchannel_authentication, but now we’ve mocked that method.
    await client.login_backchannel({
        # your test options here
    })

    # Assert that the new token was stored
    mock_state_store.set.assert_awaited()

    # Check what was stored
    call_args = mock_state_store.set.call_args
    args, kwargs = call_args
    stored_key = args[0]
    stored_value = args[1]

    assert stored_key == client._state_identifier
    # The structure might vary, but typically you have a list/dict representing the new token
    assert "token_sets" in stored_value
    assert stored_value["token_sets"][0]["access_token"] == "access_token_value"


@pytest.mark.asyncio
async def test_get_user_in_store():
    mock_state_store = AsyncMock()
    mock_state_store.get.return_value = {"user": {"sub": "user123"}}

    client = ServerClient(
        domain="auth0.local",
        client_id="client_id",
        client_secret="client_secret",
        transaction_store=AsyncMock(),
        state_store=mock_state_store,
        secret="some-secret"
    )

    user = await client.get_user()
    assert user == {"sub": "user123"}


@pytest.mark.asyncio
async def test_get_user_none():
    mock_state_store = AsyncMock()
    mock_state_store.get.return_value = None

    client = ServerClient(
        domain="auth0.local",
        client_id="client_id",
        client_secret="client_secret",
        transaction_store=AsyncMock(),
        state_store=mock_state_store,
        secret="some-secret"
    )

    user = await client.get_user()
    assert user is None

@pytest.mark.asyncio
async def test_get_session_ok():
    mock_state_store = AsyncMock()
    mock_state_store.get.return_value = {
        "user": {"sub": "user123"},
        "id_token": "token123",
        "internal": {"sid": "some_sid"},
    }

    client = ServerClient(
        domain="auth0.local",
        client_id="client_id",
        client_secret="client_secret",
        transaction_store=AsyncMock(),
        state_store=mock_state_store,
        secret="some-secret"
    )

    session_data = await client.get_session()
    assert session_data["user"] == {"sub": "user123"}
    assert session_data["id_token"] == "token123"
    assert "internal" not in session_data  # if your code filters that out

@pytest.mark.asyncio
async def test_get_session_none():
    mock_state_store = AsyncMock()
    mock_state_store.get.return_value = None

    client = ServerClient(
        domain="auth0.local",
        client_id="client_id",
        client_secret="client_secret",
        transaction_store=AsyncMock(),
        state_store=mock_state_store,
        secret="some-secret"
    )

    session_data = await client.get_session()
    assert session_data is None


@pytest.mark.asyncio
async def test_get_session_domain_mismatch_returns_none():
    """Test that get_session returns None on domain mismatch in MCD mode."""
    session_data = StateData(
        user={"sub": "user123"},
        domain="tenant1.auth0.com",
        token_sets=[],
        internal={"sid": "123", "created_at": int(time.time())}
    )

    mock_state_store = AsyncMock()
    mock_state_store.get.return_value = session_data

    async def domain_resolver(context):
        return "tenant2.auth0.com"

    client = ServerClient(
        domain=domain_resolver,
        client_id="test_client",
        client_secret="test_secret",
        transaction_store=AsyncMock(),
        state_store=mock_state_store,
        secret="test_secret_key_32_chars_long!!",
    )

    session = await client.get_session(store_options={"request": {}})
    assert session is None


@pytest.mark.asyncio
async def test_get_session_domain_mismatch_with_dict_state():
    """Test domain mismatch works when state store returns plain dict (stateless cookie store)."""
    session_data = {
        "user": {"sub": "user123"},
        "domain": "tenant1.auth0.com",
        "token_sets": [],
        "internal": {"sid": "123", "created_at": int(time.time())}
    }

    mock_state_store = AsyncMock()
    mock_state_store.get.return_value = session_data

    async def domain_resolver(context):
        return "tenant2.auth0.com"

    client = ServerClient(
        domain=domain_resolver,
        client_id="test_client",
        client_secret="test_secret",
        transaction_store=AsyncMock(),
        state_store=mock_state_store,
        secret="test_secret_key_32_chars_long!!",
    )

    session = await client.get_session(store_options={"request": {}})
    assert session is None


@pytest.mark.asyncio
async def test_get_user_domain_mismatch_with_dict_state():
    """Test domain mismatch works when state store returns plain dict (stateless cookie store)."""
    session_data = {
        "user": {"sub": "user123", "name": "Test User"},
        "domain": "tenant1.auth0.com",
        "token_sets": [],
        "internal": {"sid": "123", "created_at": int(time.time())}
    }

    mock_state_store = AsyncMock()
    mock_state_store.get.return_value = session_data

    async def domain_resolver(context):
        return "tenant2.auth0.com"

    client = ServerClient(
        domain=domain_resolver,
        client_id="test_client",
        client_secret="test_secret",
        transaction_store=AsyncMock(),
        state_store=mock_state_store,
        secret="test_secret_key_32_chars_long!!",
    )

    user = await client.get_user(store_options={"request": {}})
    assert user is None


@pytest.mark.asyncio
async def test_get_user_legacy_session_rejected_in_resolver_mode():
    """Test that sessions without domain field are rejected in resolver mode."""
    session_data = {
        "user": {"sub": "user123", "name": "Test User"},
        # No "domain" field — legacy session created before MCD was enabled
    }

    mock_state_store = AsyncMock()
    mock_state_store.get.return_value = session_data

    async def domain_resolver(context):
        return "tenant1.auth0.com"

    client = ServerClient(
        domain=domain_resolver,
        client_id="test_client",
        client_secret="test_secret",
        transaction_store=AsyncMock(),
        state_store=mock_state_store,
        secret="test_secret_key_32_chars_long!!",
    )

    user = await client.get_user(store_options={"request": {}})
    assert user is None


@pytest.mark.asyncio
async def test_get_session_legacy_session_rejected_in_resolver_mode():
    """Test that sessions without domain field are rejected in resolver mode."""
    session_data = {
        "user": {"sub": "user123"},
        "token_sets": [],
        "internal": {"sid": "123", "created_at": int(time.time())}
        # No "domain" field — legacy session
    }

    mock_state_store = AsyncMock()
    mock_state_store.get.return_value = session_data

    async def domain_resolver(context):
        return "tenant1.auth0.com"

    client = ServerClient(
        domain=domain_resolver,
        client_id="test_client",
        client_secret="test_secret",
        transaction_store=AsyncMock(),
        state_store=mock_state_store,
        secret="test_secret_key_32_chars_long!!",
    )

    session = await client.get_session(store_options={"request": {}})
    assert session is None


@pytest.mark.asyncio
async def test_get_user_domain_normalization():
    """Test that domain comparison is case-insensitive and normalizes schemes."""
    session_data = {
        "user": {"sub": "user123", "name": "Test User"},
        "domain": "Tenant1.Auth0.Com"  # Mixed case
    }

    mock_state_store = AsyncMock()
    mock_state_store.get.return_value = session_data

    async def domain_resolver(context):
        return "tenant1.auth0.com"  # Lowercase

    client = ServerClient(
        domain=domain_resolver,
        client_id="test_client",
        client_secret="test_secret",
        transaction_store=AsyncMock(),
        state_store=mock_state_store,
        secret="test_secret_key_32_chars_long!!",
    )

    user = await client.get_user(store_options={"request": {}})
    assert user is not None
    assert user["sub"] == "user123"


@pytest.mark.asyncio
async def test_get_access_token_from_store():
    mock_state_store = AsyncMock()
    mock_state_store.get.return_value = {
        "refresh_token": None,
        "token_sets": [
            {
                "audience": "default",
                "access_token": "token_from_store",
                "expires_at": int(time.time()) + 500
            }
        ]
    }

    client = ServerClient(
        domain="auth0.local",
        client_id="client_id",
        client_secret="client_secret",
        transaction_store=AsyncMock(),
        state_store=mock_state_store,
        secret="some-secret"
    )

    token = await client.get_access_token()
    assert token == "token_from_store"

@pytest.mark.asyncio
async def test_get_access_token_refresh_expired(mocker):
    mock_state_store = AsyncMock()
    # expired token
    mock_state_store.get.return_value = {
        "refresh_token": "refresh_xyz",
        "token_sets": [
            {
                "audience": "default",
                "access_token": "expired_token",
                "expires_at": int(time.time()) - 500
            }
        ]
    }

    client = ServerClient(
        domain="auth0.local",
        client_id="client_id",
        client_secret="client_secret",
        transaction_store=AsyncMock(),
        state_store=mock_state_store,
        secret="some-secret"
    )

    get_refresh_token_mock = mocker.patch.object(client, "get_token_by_refresh_token", return_value={
        "access_token": "new_token",
        "expires_in": 3600
    })

    token = await client.get_access_token()
    assert token == "new_token"
    mock_state_store.set.assert_awaited_once()
    get_refresh_token_mock.assert_awaited_with({
        "refresh_token": "refresh_xyz",
        "domain": "auth0.local"
    })

@pytest.mark.asyncio
async def test_get_access_token_refresh_merging_default_scope(mocker):
    mock_state_store = AsyncMock()
    # expired token
    mock_state_store.get.return_value = {
        "refresh_token": "refresh_xyz",
        "token_sets": [
            {
                "audience": "default",
                "access_token": "expired_token",
                "expires_at": int(time.time()) - 500
            }
        ]
    }

    client = ServerClient(
        domain="auth0.local",
        client_id="client_id",
        client_secret="client_secret",
        transaction_store=AsyncMock(),
        state_store=mock_state_store,
        secret="some-secret",
        authorization_params= {
            "audience": "default",
            "scope": "openid profile email"
        }
    )

    get_refresh_token_mock = mocker.patch.object(client, "get_token_by_refresh_token", return_value={
        "access_token": "new_token",
        "expires_in": 3600
    })

    token = await client.get_access_token(scope="foo:bar")
    assert token == "new_token"
    mock_state_store.set.assert_awaited_once()
    get_refresh_token_mock.assert_awaited_with({
        "refresh_token": "refresh_xyz",
        "domain": "auth0.local",
        "audience": "default",
        "scope": "openid profile email foo:bar"
    })

@pytest.mark.asyncio
async def test_get_access_token_refresh_with_auth_params_scope(mocker):
    mock_state_store = AsyncMock()
    # expired token
    mock_state_store.get.return_value = {
        "refresh_token": "refresh_xyz",
        "token_sets": [
            {
                "audience": "default",
                "access_token": "expired_token",
                "expires_at": int(time.time()) - 500
            }
        ]
    }

    client = ServerClient(
        domain="auth0.local",
        client_id="client_id",
        client_secret="client_secret",
        transaction_store=AsyncMock(),
        state_store=mock_state_store,
        secret="some-secret",
        authorization_params= {
            "scope": "openid profile email"
        }
    )

    get_refresh_token_mock = mocker.patch.object(client, "get_token_by_refresh_token", return_value={
        "access_token": "new_token",
        "expires_in": 3600
    })

    token = await client.get_access_token()
    assert token == "new_token"
    mock_state_store.set.assert_awaited_once()
    get_refresh_token_mock.assert_awaited_with({
        "refresh_token": "refresh_xyz",
        "domain": "auth0.local",
        "scope": "openid profile email"
    })

@pytest.mark.asyncio
async def test_get_access_token_refresh_with_auth_params_audience(mocker):
    mock_state_store = AsyncMock()
    # expired token
    mock_state_store.get.return_value = {
        "refresh_token": "refresh_xyz",
        "token_sets": [
            {
                "audience": "my_audience",
                "access_token": "expired_token",
                "expires_at": int(time.time()) - 500
            }
        ]
    }

    client = ServerClient(
        domain="auth0.local",
        client_id="client_id",
        client_secret="client_secret",
        transaction_store=AsyncMock(),
        state_store=mock_state_store,
        secret="some-secret",
        authorization_params= {
            "audience": "my_audience"
        }
    )

    get_refresh_token_mock = mocker.patch.object(client, "get_token_by_refresh_token", return_value={
        "access_token": "new_token",
        "expires_in": 3600
    })

    token = await client.get_access_token()
    assert token == "new_token"
    mock_state_store.set.assert_awaited_once()
    get_refresh_token_mock.assert_awaited_with({
        "refresh_token": "refresh_xyz",
        "domain": "auth0.local",
        "audience": "my_audience"
    })

@pytest.mark.asyncio
async def test_get_access_token_mrrt(mocker):
    mock_state_store = AsyncMock()
    # expired token
    mock_state_store.get.return_value = {
        "refresh_token": "refresh_xyz",
        "token_sets": [
            {
                "audience": "default",
                "access_token": "valid_token_for_other_audience",
                "expires_at": int(time.time()) + 500
            }
        ]
    }

    client = ServerClient(
        domain="auth0.local",
        client_id="client_id",
        client_secret="client_secret",
        transaction_store=AsyncMock(),
        state_store=mock_state_store,
        secret="some-secret"
    )

    # Patch method that does the refresh call
    get_refresh_token_mock = mocker.patch.object(client, "get_token_by_refresh_token", return_value={
        "access_token": "new_token",
        "expires_in": 3600
    })

    token = await client.get_access_token(
        audience="some_audience",
        scope="foo:bar"
    )

    assert token == "new_token"
    mock_state_store.set.assert_awaited_once()
    args, kwargs = mock_state_store.set.call_args
    stored_state = args[1]
    assert "token_sets" in stored_state
    assert len(stored_state["token_sets"]) == 2
    get_refresh_token_mock.assert_awaited_with({
        "refresh_token": "refresh_xyz",
        "domain": "auth0.local",
        "audience": "some_audience",
        "scope": "foo:bar",
    })

@pytest.mark.asyncio
async def test_get_access_token_mrrt_with_auth_params_scope(mocker):
    mock_state_store = AsyncMock()
    # expired token
    mock_state_store.get.return_value = {
        "refresh_token": "refresh_xyz",
        "token_sets": [
            {
                "audience": "default",
                "access_token": "valid_token_for_other_audience",
                "expires_at": int(time.time()) + 500
            }
        ]
    }

    client = ServerClient(
        domain="auth0.local",
        client_id="client_id",
        client_secret="client_secret",
        transaction_store=AsyncMock(),
        state_store=mock_state_store,
        secret="some-secret",
        authorization_params= {
            "audience": "default",
            "scope": {
                "default": "openid profile email foo:bar",
                "some_audience": "foo:bar"
            }
        }
    )

    # Patch method that does the refresh call
    get_refresh_token_mock = mocker.patch.object(client, "get_token_by_refresh_token", return_value={
        "access_token": "new_token",
        "expires_in": 3600
    })

    token = await client.get_access_token(
        audience="some_audience"
    )

    assert token == "new_token"
    mock_state_store.set.assert_awaited_once()
    args, kwargs = mock_state_store.set.call_args
    stored_state = args[1]
    assert "token_sets" in stored_state
    assert len(stored_state["token_sets"]) == 2
    get_refresh_token_mock.assert_awaited_with({
        "refresh_token": "refresh_xyz",
        "domain": "auth0.local",
        "audience": "some_audience",
        "scope": "foo:bar",
    })

@pytest.mark.asyncio
async def test_get_access_token_from_store_with_multiple_audiences(mocker):
    mock_state_store = AsyncMock()
    mock_state_store.get.return_value = {
        "refresh_token": None,
        "token_sets": [
            {
                "audience": "default",
                "access_token": "token_from_store",
                "expires_at": int(time.time()) + 500
            },
            {
                "audience": "some_audience",
                "access_token": "other_token_from_store",
                "scope": "foo:bar",
                "expires_at": int(time.time()) + 500
            }
        ]
    }

    client = ServerClient(
        domain="auth0.local",
        client_id="client_id",
        client_secret="client_secret",
        transaction_store=AsyncMock(),
        state_store=mock_state_store,
        secret="some-secret"
    )

    get_refresh_token_mock = mocker.patch.object(client, "get_token_by_refresh_token")

    token = await client.get_access_token(
        audience="some_audience",
        scope="foo:bar"
    )

    assert token == "other_token_from_store"
    get_refresh_token_mock.assert_not_awaited()

@pytest.mark.asyncio
async def test_get_access_token_from_store_with_a_superset_of_requested_scopes(mocker):
    mock_state_store = AsyncMock()
    mock_state_store.get.return_value = {
        "refresh_token": None,
        "token_sets": [
            {
                "audience": "default",
                "access_token": "token_from_store",
                "expires_at": int(time.time()) + 500
            },
            {
                "audience": "some_audience",
                "access_token": "other_token_from_store",
                "scope": "read:foo write:foo read:bar write:bar",
                "expires_at": int(time.time()) + 500
            }
        ]
    }

    client = ServerClient(
        domain="auth0.local",
        client_id="client_id",
        client_secret="client_secret",
        transaction_store=AsyncMock(),
        state_store=mock_state_store,
        secret="some-secret"
    )

    get_refresh_token_mock = mocker.patch.object(client, "get_token_by_refresh_token")

    token = await client.get_access_token(
        audience="some_audience",
        scope="read:foo read:bar"
    )

    assert token == "other_token_from_store"
    get_refresh_token_mock.assert_not_awaited()


@pytest.mark.asyncio
async def test_get_access_token_from_store_returns_minimum_matching_scopes(mocker):
    mock_state_store = AsyncMock()
    mock_state_store.get.return_value = {
        "refresh_token": None,
        "token_sets": [
            {
                "audience": "some_audience",
                "access_token": "maximum_scope_token",
                "scope": "read:foo write:foo read:bar write:bar admin:all",
                "expires_at": int(time.time()) + 500
            },
            {
                "audience": "some_audience",
                "access_token": "minimum_scope_token",
                "scope": "read:foo write:foo read:bar write:bar",
                "expires_at": int(time.time()) + 500
            }
        ]
    }

    client = ServerClient(
        domain="auth0.local",
        client_id="client_id",
        client_secret="client_secret",
        transaction_store=AsyncMock(),
        state_store=mock_state_store,
        secret="some-secret"
    )

    get_refresh_token_mock = mocker.patch.object(client, "get_token_by_refresh_token")

    token = await client.get_access_token(
        audience="some_audience",
        scope="read:foo read:bar"
    )

    assert token == "minimum_scope_token"
    get_refresh_token_mock.assert_not_awaited()


@pytest.mark.asyncio
async def test_get_access_token_domain_mismatch_raises_error():
    """Test that get_access_token raises AccessTokenError on domain mismatch."""
    session_data = StateData(
        user={"sub": "user123"},
        domain="tenant1.auth0.com",
        token_sets=[{
            "audience": "default",
            "access_token": "token123",
            "expires_at": int(time.time()) + 500
        }],
        internal={"sid": "123", "created_at": int(time.time())}
    )

    mock_state_store = AsyncMock()
    mock_state_store.get.return_value = session_data

    async def domain_resolver(context):
        return "tenant2.auth0.com"

    client = ServerClient(
        domain=domain_resolver,
        client_id="test_client",
        client_secret="test_secret",
        transaction_store=AsyncMock(),
        state_store=mock_state_store,
        secret="test_secret_key_32_chars_long!!",
    )

    with pytest.raises(AccessTokenError) as exc:
        await client.get_access_token(store_options={"request": {}})
    assert exc.value.code == AccessTokenErrorCode.DOMAIN_MISMATCH


@pytest.mark.asyncio
async def test_get_access_token_domain_mismatch_with_dict_state():
    """Test domain mismatch works when state store returns plain dict (stateless cookie store)."""
    session_data = {
        "user": {"sub": "user123"},
        "domain": "tenant1.auth0.com",
        "token_sets": [{
            "audience": "default",
            "access_token": "token123",
            "expires_at": int(time.time()) + 500
        }],
        "internal": {"sid": "123", "created_at": int(time.time())}
    }

    mock_state_store = AsyncMock()
    mock_state_store.get.return_value = session_data

    async def domain_resolver(context):
        return "tenant2.auth0.com"

    client = ServerClient(
        domain=domain_resolver,
        client_id="test_client",
        client_secret="test_secret",
        transaction_store=AsyncMock(),
        state_store=mock_state_store,
        secret="test_secret_key_32_chars_long!!",
    )

    with pytest.raises(AccessTokenError) as exc:
        await client.get_access_token(store_options={"request": {}})
    assert exc.value.code == AccessTokenErrorCode.DOMAIN_MISMATCH


@pytest.mark.asyncio
async def test_get_access_token_for_connection_cached():
    mock_state_store = AsyncMock()
    mock_state_store.get.return_value = {
        "refresh_token": None,
        "connection_token_sets": [
            {
                "connection": "my_connection",
                "access_token": "cached_conn_token",
                "expires_at": int(time.time()) + 500
            }
        ]
    }

    client = ServerClient(
        domain="auth0.local",
        client_id="client_id",
        client_secret="client_secret",
        state_store=mock_state_store,
        secret="some-secret"
    )
    token = await client.get_access_token_for_connection({"connection": "my_connection"})
    assert token == "cached_conn_token"

@pytest.mark.asyncio
async def test_get_access_token_for_connection_no_refresh():
    mock_state_store = AsyncMock()
    mock_state_store.get.return_value = {
        "refresh_token": "",
        "connection_token_sets": []
    }

    client = ServerClient(
        domain="auth0.local",
        client_id="client_id",
        client_secret="client_secret",
        state_store=mock_state_store,
        secret="some-secret"
    )
    with pytest.raises(AccessTokenForConnectionError) as exc:
        await client.get_access_token_for_connection({"connection": "my_connection"})
    assert "A refresh token was not found" in str(exc.value)


@pytest.mark.asyncio
async def test_get_access_token_for_connection_saves_onto_the_session_read_after_the_exchange(mocker):
    """The save is built from the session read after the token exchange, not the one read before it."""
    now = int(time.time())
    mock_state_store = AsyncMock()
    mock_state_store.get.side_effect = [
        {
            "user": {"sub": "user123"},
            "refresh_token": "RT0",
            "token_sets": [],
            "connection_token_sets": [],
            "internal": {"sid": "123", "created_at": now},
        },
        # Another call saved a rotated refresh token and a token set while the exchange ran
        {
            "user": {"sub": "user123"},
            "refresh_token": "RT1",
            "token_sets": [
                {"audience": "default", "access_token": "at1", "scope": "openid", "expires_at": now + 500}
            ],
            "connection_token_sets": [],
            "internal": {"sid": "123", "created_at": now},
        },
    ]

    client = ServerClient(
        domain="auth0.local",
        client_id="client_id",
        client_secret="client_secret",
        transaction_store=AsyncMock(),
        state_store=mock_state_store,
        secret="some-secret"
    )
    exchange = mocker.patch.object(
        client, "get_token_for_connection", new_callable=AsyncMock,
        return_value={"access_token": "conn_token", "expires_at": now + 3600, "scope": "read:calendar"},
    )
    store_options = {"request": {}}

    token = await client.get_access_token_for_connection(
        {"connection": "google-oauth2"}, store_options=store_options)

    assert token == "conn_token"
    # The exchange used the refresh token that was current when it started
    assert exchange.await_args.args[0]["refresh_token"] == "RT0"
    mock_state_store.set.assert_awaited_once()
    set_call = mock_state_store.set.await_args
    identifier, saved_state = set_call.args
    assert identifier == "_a0_session"
    # `options=`, not the third positional slot: that slot is `remove_if_expires` in the abstract store.
    assert set_call.kwargs == {"options": store_options}
    assert saved_state["refresh_token"] == "RT1"
    assert saved_state["token_sets"] == [
        {"audience": "default", "access_token": "at1", "scope": "openid", "expires_at": now + 500}
    ]
    assert len(saved_state["connection_token_sets"]) == 1
    saved_connection_token_set = saved_state["connection_token_sets"][0]
    assert saved_connection_token_set["connection"] == "google-oauth2"
    assert saved_connection_token_set["access_token"] == "conn_token"
    assert saved_connection_token_set["scope"] == "read:calendar"
    assert mock_state_store.get.await_count == 2
    # Both reads pass the store options: a real store needs the request in them.
    for read in mock_state_store.get.await_args_list:
        assert read.args == ("_a0_session", store_options)


@pytest.mark.asyncio
async def test_get_access_token_for_connection_saves_onto_a_model_session_read_after_the_exchange(mocker):
    """A state store that returns StateData models is handled the same way on the second read."""
    now = int(time.time())
    mock_state_store = AsyncMock()
    mock_state_store.get.side_effect = [
        StateData(
            user={"sub": "user123"},
            refresh_token="RT0",
            token_sets=[],
            connection_token_sets=[],
            internal={"sid": "123", "created_at": now},
        ),
        StateData(
            user={"sub": "user123"},
            refresh_token="RT1",
            token_sets=[],
            connection_token_sets=[],
            internal={"sid": "123", "created_at": now},
        ),
    ]

    client = ServerClient(
        domain="auth0.local",
        client_id="client_id",
        client_secret="client_secret",
        transaction_store=AsyncMock(),
        state_store=mock_state_store,
        secret="some-secret"
    )
    mocker.patch.object(
        client, "get_token_for_connection", new_callable=AsyncMock,
        return_value={"access_token": "conn_token", "expires_at": now + 3600, "scope": "read:calendar"},
    )

    token = await client.get_access_token_for_connection({"connection": "google-oauth2"})

    assert token == "conn_token"
    mock_state_store.set.assert_awaited_once()
    saved_state = mock_state_store.set.await_args.args[1]
    assert saved_state["refresh_token"] == "RT1"
    assert saved_state["connection_token_sets"][0]["access_token"] == "conn_token"


@pytest.mark.asyncio
async def test_get_access_token_for_connection_does_not_save_onto_a_session_of_another_login(mocker):
    """A login that lands during the exchange must not receive the previous user's connection token.

    The token is still returned to the caller; nothing is saved.
    """
    now = int(time.time())
    mock_state_store = AsyncMock()
    mock_state_store.get.side_effect = [
        {
            "user": {"sub": "user123"},
            "refresh_token": "RT0",
            "token_sets": [],
            "connection_token_sets": [],
            "internal": {"sid": "sid_of_first_user", "created_at": now},
        },
        # A new login replaced the session while the exchange ran
        {
            "user": {"sub": "user456"},
            "refresh_token": "RT_other",
            "token_sets": [],
            "connection_token_sets": [],
            "internal": {"sid": "sid_of_second_user", "created_at": now},
        },
    ]

    client = ServerClient(
        domain="auth0.local",
        client_id="client_id",
        client_secret="client_secret",
        transaction_store=AsyncMock(),
        state_store=mock_state_store,
        secret="some-secret"
    )
    mocker.patch.object(
        client, "get_token_for_connection", new_callable=AsyncMock,
        return_value={"access_token": "conn_token", "expires_at": now + 3600, "scope": "read:calendar"},
    )

    token = await client.get_access_token_for_connection({"connection": "google-oauth2"})

    assert token == "conn_token"
    mock_state_store.set.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("gone", [None, "", {}])
async def test_get_access_token_for_connection_does_not_save_when_session_is_gone(mocker, gone):
    """A logout during the exchange must not be undone: no save, the token is still returned.

    Stores differ in what "no session" is: None, an empty string (the auth0-fastapi stateless store
    returns "" when it finds no cookies) or an empty dict.
    """
    now = int(time.time())
    mock_state_store = AsyncMock()
    mock_state_store.get.side_effect = [
        {
            "user": {"sub": "user123"},
            "refresh_token": "RT0",
            "token_sets": [],
            "connection_token_sets": [],
            "internal": {"sid": "123", "created_at": now},
        },
        gone,
    ]

    client = ServerClient(
        domain="auth0.local",
        client_id="client_id",
        client_secret="client_secret",
        transaction_store=AsyncMock(),
        state_store=mock_state_store,
        secret="some-secret"
    )
    mocker.patch.object(
        client, "get_token_for_connection", new_callable=AsyncMock,
        return_value={"access_token": "conn_token", "expires_at": now + 3600, "scope": "read:calendar"},
    )

    token = await client.get_access_token_for_connection({"connection": "google-oauth2"})

    assert token == "conn_token"
    mock_state_store.set.assert_not_awaited()
    assert mock_state_store.get.await_count == 2


@pytest.mark.asyncio
async def test_get_token_for_connection_uses_private_key_jwt_assertion(mocker):
    """The connection token request posts a client assertion when a signing key is set."""
    private_key = _generate_rsa_private_key_pem()
    client = ServerClient(
        domain="auth0.local",
        client_id="my_client",
        client_assertion_signing_key=private_key,
        secret="some-secret",
    )
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"token_endpoint": "https://auth0.local/token", "issuer": "https://auth0.local/"},
    )
    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)
    resp = AsyncMock()
    resp.status_code = 200
    resp.headers.get.return_value = "application/json"
    resp.json = MagicMock(return_value={"access_token": "conn_at", "expires_in": 3600, "scope": "read"})
    mock_post.return_value = resp

    await client.get_token_for_connection({"connection": "google-oauth2", "refresh_token": "rt_abc"})

    _, kwargs = mock_post.call_args
    assert kwargs["auth"] is None
    assert kwargs["data"]["client_assertion_type"] == "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
    assert len(kwargs["data"]["client_assertion"].split(".")) == 3


@pytest.mark.asyncio
async def test_get_access_token_for_connection_domain_mismatch():
    """Test that get_access_token_for_connection raises error on domain mismatch."""
    session_data = StateData(
        user={"sub": "user123"},
        domain="tenant1.auth0.com",
        token_sets=[],
        connection_token_sets=[{
            "connection": "my_connection",
            "audience": "default",
            "access_token": "conn_token",
            "login_hint": "hint",
            "expires_at": int(time.time()) + 500
        }],
        internal={"sid": "123", "created_at": int(time.time())}
    )

    mock_state_store = AsyncMock()
    mock_state_store.get.return_value = session_data

    async def domain_resolver(context):
        return "tenant2.auth0.com"

    client = ServerClient(
        domain=domain_resolver,
        client_id="test_client",
        client_secret="test_secret",
        transaction_store=AsyncMock(),
        state_store=mock_state_store,
        secret="test_secret_key_32_chars_long!!",
    )

    with pytest.raises(AccessTokenForConnectionError) as exc:
        await client.get_access_token_for_connection(
            {"connection": "my_connection"},
            store_options={"request": {}}
        )
    assert exc.value.code == AccessTokenForConnectionErrorCode.DOMAIN_MISMATCH


@pytest.mark.asyncio
async def test_get_access_token_legacy_session_rejected_in_resolver_mode():
    """Test that sessions without domain field raise MISSING_SESSION_DOMAIN in resolver mode."""
    session_data = {
        "user": {"sub": "user123"},
        "token_sets": [{
            "audience": "default",
            "access_token": "token123",
            "expires_at": int(time.time()) + 500
        }],
        "internal": {"sid": "123", "created_at": int(time.time())}
        # No "domain" field — legacy session
    }

    mock_state_store = AsyncMock()
    mock_state_store.get.return_value = session_data

    async def domain_resolver(context):
        return "tenant1.auth0.com"

    client = ServerClient(
        domain=domain_resolver,
        client_id="test_client",
        client_secret="test_secret",
        transaction_store=AsyncMock(),
        state_store=mock_state_store,
        secret="test_secret_key_32_chars_long!!",
    )

    with pytest.raises(AccessTokenError) as exc:
        await client.get_access_token(store_options={"request": {}})
    assert exc.value.code == AccessTokenErrorCode.MISSING_SESSION_DOMAIN


@pytest.mark.asyncio
async def test_get_access_token_for_connection_legacy_session_rejected():
    """Test that sessions without domain field raise MISSING_SESSION_DOMAIN in resolver mode."""
    session_data = {
        "user": {"sub": "user123"},
        "connection_token_sets": [{
            "connection": "my_connection",
            "access_token": "conn_token",
            "expires_at": int(time.time()) + 500
        }],
        "internal": {"sid": "123", "created_at": int(time.time())}
        # No "domain" field — legacy session
    }

    mock_state_store = AsyncMock()
    mock_state_store.get.return_value = session_data

    async def domain_resolver(context):
        return "tenant1.auth0.com"

    client = ServerClient(
        domain=domain_resolver,
        client_id="test_client",
        client_secret="test_secret",
        transaction_store=AsyncMock(),
        state_store=mock_state_store,
        secret="test_secret_key_32_chars_long!!",
    )

    with pytest.raises(AccessTokenForConnectionError) as exc:
        await client.get_access_token_for_connection(
            {"connection": "my_connection"},
            store_options={"request": {}}
        )
    assert exc.value.code == AccessTokenForConnectionErrorCode.MISSING_SESSION_DOMAIN


@pytest.mark.asyncio
async def test_get_access_token_for_connection_domain_mismatch_with_dict_state():
    """Test domain mismatch works when state store returns plain dict (stateless cookie store)."""
    session_data = {
        "user": {"sub": "user123"},
        "domain": "tenant1.auth0.com",
        "connection_token_sets": [{
            "connection": "my_connection",
            "access_token": "conn_token",
            "expires_at": int(time.time()) + 500
        }],
        "internal": {"sid": "123", "created_at": int(time.time())}
    }

    mock_state_store = AsyncMock()
    mock_state_store.get.return_value = session_data

    async def domain_resolver(context):
        return "tenant2.auth0.com"

    client = ServerClient(
        domain=domain_resolver,
        client_id="test_client",
        client_secret="test_secret",
        transaction_store=AsyncMock(),
        state_store=mock_state_store,
        secret="test_secret_key_32_chars_long!!",
    )

    with pytest.raises(AccessTokenForConnectionError) as exc:
        await client.get_access_token_for_connection(
            {"connection": "my_connection"},
            store_options={"request": {}}
        )
    assert exc.value.code == AccessTokenForConnectionErrorCode.DOMAIN_MISMATCH


@pytest.mark.asyncio
async def test_start_link_user_rejects_legacy_session_in_resolver_mode(mocker):
    """Test that start_link_user rejects sessions without domain in resolver mode."""
    async def domain_resolver(context):
        return "tenant1.auth0.com"

    mock_state_store = AsyncMock()
    mock_state_store.get.return_value = {
        "id_token": "existing_id_token",
        "user": {"sub": "user123"}
        # No "domain" field — legacy session
    }

    client = ServerClient(
        domain=domain_resolver,
        client_id="test_client",
        client_secret="test_secret",
        transaction_store=AsyncMock(),
        state_store=mock_state_store,
        secret="test_secret_key_32_chars_long!!",
    )

    with pytest.raises(StartLinkUserError):
        await client.start_link_user(
            options={"connection": "google-oauth2"},
            store_options={"request": {}}
        )


@pytest.mark.asyncio
async def test_start_unlink_user_rejects_legacy_session_in_resolver_mode(mocker):
    """Test that start_unlink_user rejects sessions without domain in resolver mode."""
    async def domain_resolver(context):
        return "tenant1.auth0.com"

    mock_state_store = AsyncMock()
    mock_state_store.get.return_value = {
        "id_token": "existing_id_token",
        "user": {"sub": "user123"}
        # No "domain" field — legacy session
    }

    client = ServerClient(
        domain=domain_resolver,
        client_id="test_client",
        client_secret="test_secret",
        transaction_store=AsyncMock(),
        state_store=mock_state_store,
        secret="test_secret_key_32_chars_long!!",
    )

    with pytest.raises(StartLinkUserError):
        await client.start_unlink_user(
            options={"connection": "google-oauth2"},
            store_options={"request": {}}
        )


@pytest.mark.asyncio
async def test_logout():
    mock_state_store = AsyncMock()

    client = ServerClient(
        domain="auth0.local",
        client_id="client_id",
        client_secret="client_secret",
        state_store=mock_state_store,
        secret="some-secret"
    )
    url = await client.logout(LogoutOptions(return_to="/after_logout"))

    mock_state_store.delete.assert_awaited_once()
    # Check returned URL
    assert "auth0.local/v2/logout" in url
    assert "client_id=" in url
    assert "returnTo=%2Fafter_logout" in url

@pytest.mark.asyncio
async def test_logout_no_session():
    mock_state_store = AsyncMock()

    client = ServerClient(
        domain="auth0.local",
        client_id="client_id",
        client_secret="client_secret",
        state_store=mock_state_store,
        secret="some-secret"
    )
    mock_state_store.delete.side_effect = None  # Even if it's empty

    url = await client.logout(LogoutOptions(return_to= "/bye"))

    mock_state_store.delete.assert_awaited_once()  # No error if already empty
    assert "logout" in url

@pytest.mark.asyncio
async def test_handle_backchannel_logout_no_token():
    client = ServerClient(
        domain="auth0.local",
        client_id="client_id",
        client_secret="client_secret",
        secret="some-secret"
    )

    with pytest.raises(BackchannelLogoutError) as exc:
        await client.handle_backchannel_logout("")
    assert "Missing logout token" in str(exc.value)

@pytest.mark.asyncio
async def test_handle_backchannel_logout_ok(mocker):
    mock_state_store = AsyncMock()
    client = ServerClient(
        domain="auth0.local",
        client_id="client_id",
        client_secret="client_secret",
        state_store=mock_state_store,
        secret="some-secret"
    )

    # Mock JWKS fetch to prevent network call
    mocker.patch.object(
        client,
        "_get_jwks_cached",
        return_value={"keys": [{"kty": "RSA", "kid": "test-key"}]}
    )

    # Mock JWT verification
    mocker.patch("jwt.get_unverified_header", return_value={"kid": "test-key"})
    mock_signing_key = mocker.MagicMock()
    mock_signing_key.key = "mock_pem_key"
    mocker.patch("jwt.PyJWK.from_dict", return_value=mock_signing_key)
    mock_jwt_decode = mocker.patch("jwt.decode", return_value={
        "events": {"http://schemas.openid.net/event/backchannel-logout": {}},
        "iss": "https://auth0.local",
        "sub": "user_sub",
        "sid": "session_id_123"
    })

    await client.handle_backchannel_logout("some_logout_token")

    # Verify audience is passed to jwt.decode
    call_kwargs = mock_jwt_decode.call_args[1]
    assert call_kwargs["audience"] == "client_id"

    # iss is always included in claims for issuer-scoped deletion
    mock_state_store.delete_by_logout_token.assert_awaited_once_with(
        {"sub": "user_sub", "sid": "session_id_123", "iss": "https://auth0.local"},
        None
    )


@pytest.mark.asyncio
async def test_backchannel_logout_mcd_known_domain(mocker):
    """Test that backchannel logout works in MCD mode when domain is in cache."""
    async def domain_resolver(context):
        return "tenant1.auth0.com"

    mock_state_store = AsyncMock()

    client = ServerClient(
        domain=domain_resolver,
        client_id="test_client",
        client_secret="test_secret",
        state_store=mock_state_store,
        secret="test_secret_key_32_chars_long!!",
    )

    # Pre-populate the discovery cache (simulates a prior login)
    client._discovery_cache["tenant1.auth0.com"] = {
        "metadata": {
            "issuer": "https://tenant1.auth0.com/",
            "jwks_uri": "https://tenant1.auth0.com/.well-known/jwks.json"
        },
        "jwks": {"keys": [{"kty": "RSA", "kid": "test-key"}]},
        "expires_at": time.time() + 600
    }

    # Mock the unverified decode to extract issuer
    mocker.patch("jwt.decode", return_value={
        "iss": "https://tenant1.auth0.com/",
        "events": {"http://schemas.openid.net/event/backchannel-logout": {}},
        "sub": "user123",
        "sid": "session123"
    })

    mocker.patch.object(
        client, "_get_jwks_cached",
        return_value={"keys": [{"kty": "RSA", "kid": "test-key"}]}
    )

    mock_verify = mocker.patch.object(client, "_verify_and_decode_jwt", return_value={
        "iss": "https://tenant1.auth0.com/",
        "events": {"http://schemas.openid.net/event/backchannel-logout": {}},
        "sub": "user123",
        "sid": "session123"
    })

    await client.handle_backchannel_logout("some_logout_token")

    # Verify audience is passed to JWT verification
    mock_verify.assert_awaited_once()
    call_kwargs = mock_verify.call_args[1]
    assert call_kwargs["audience"] == "test_client"

    # In resolver mode, iss should be included for issuer-scoped deletion
    mock_state_store.delete_by_logout_token.assert_awaited_once_with(
        {"sub": "user123", "sid": "session123", "iss": "https://tenant1.auth0.com/"},
        None
    )


@pytest.mark.asyncio
async def test_backchannel_logout_mcd_iss_mismatch(mocker):
    """Test that backchannel logout rejects token when iss does not match resolved domain."""
    async def domain_resolver(context):
        return "tenant1.auth0.com"

    mock_state_store = AsyncMock()

    client = ServerClient(
        domain=domain_resolver,
        client_id="test_client",
        client_secret="test_secret",
        state_store=mock_state_store,
        secret="test_secret_key_32_chars_long!!",
    )

    # Mock jwt.decode to return a token with a DIFFERENT issuer
    mocker.patch("jwt.decode", return_value={
        "iss": "https://attacker.evil.com/",
        "events": {"http://schemas.openid.net/event/backchannel-logout": {}},
        "sub": "user123",
        "sid": "session123"
    })

    # _verify_and_decode_jwt should NOT be called — rejection happens before signature check
    mock_verify = mocker.patch.object(client, "_verify_and_decode_jwt")

    with pytest.raises(BackchannelLogoutError, match="Logout token issuer does not match the resolved domain"):
        await client.handle_backchannel_logout("malicious_logout_token")

    # Signature verification must not have been reached
    mock_verify.assert_not_awaited()

    # State store must not have been touched
    mock_state_store.delete_by_logout_token.assert_not_awaited()


# Test For AuthLib Helpers

@pytest.mark.asyncio
async def test_build_link_user_url_success(mocker):
    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        secret="some-secret"
    )

    # Patch _fetch_oidc_metadata to return an authorization_endpoint
    mock_fetch = mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"authorization_endpoint": "https://auth0.local/authorize"}
    )

    # Example inputs
    connection = "<connection>"
    id_token = "<id_token>"
    code_verifier = "my_code_verifier"
    state = "xyz_state"
    connection_scope = "<scope>"
    authorization_params = {"redirect_uri": "/test_redirect_uri"}

    # Act: call the function
    result_url = await client._build_link_user_url(
        connection=connection,
        id_token=id_token,
        code_verifier=code_verifier,
        state=state,
        connection_scope=connection_scope,
        authorization_params=authorization_params
    )

    # Assert the URL is correct
    parsed = urlparse(result_url)
    queries = parse_qs(parsed.query)

    assert parsed.scheme == "https"
    assert parsed.netloc == "auth0.local"
    assert parsed.path == "/authorize"

    # Check query parameters
    assert queries["client_id"] == ["<client_id>"]
    assert queries["redirect_uri"] == ["/test_redirect_uri"]  # from authorization_params
    assert queries["response_type"] == ["code"]
    assert "code_challenge" in queries
    assert queries["code_challenge_method"] == ["S256"]
    assert queries["id_token_hint"] == ["<id_token>"]
    assert queries["requested_connection"] == ["<connection>"]
    assert queries["requested_connection_scope"] == ["<scope>"]
    assert queries["scope"] == ["openid link_account"]
    assert queries["state"] == ["xyz_state"]


    # Confirm we fetched the metadata if not set
    mock_fetch.assert_awaited_once()

@pytest.mark.asyncio
async def test_build_link_user_url_fallback_authorize(mocker):
    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        secret="some-secret"
    )

    # Patch _fetch_oidc_metadata to NOT have an authorization_endpoint
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={}  # empty dict, triggers fallback
    )

    result_url = await client._build_link_user_url(
        connection="<connection>",
        id_token="<id_token>",
        code_verifier="my_code_verifier",
        state="xyz_state",
        connection_scope="<scope>",
        authorization_params={"redirect_uri": "/test_redirect_uri"}
    )

    parsed = urlparse(result_url)
    assert parsed.scheme == "https"
    assert parsed.netloc == "auth0.local"
    assert parsed.path == "/authorize"

    queries = parse_qs(parsed.query)
    # Confirm the same query param logic
    # Just a quick check for e.g. "client_id" or "scope"
    assert queries["client_id"] == ["<client_id>"]
    assert queries["requested_connection_scope"] == ["<scope>"]
    assert queries["scope"] == ["openid link_account"]

@pytest.mark.asyncio
async def test_build_unlink_user_url_success(mocker):
    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        secret="some-secret"
    )

    # Patch out metadata
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"authorization_endpoint": "https://auth0.local/authorize"}
    )

    result_url = await client._build_link_user_url(
        connection="<connection>",
        id_token="<id_token>",
        code_verifier="some_verifier",
        state="xyz_unlink",
        authorization_params={"redirect_uri": "/test_redirect_uri"}
    )

    parsed = urlparse(result_url)
    queries = parse_qs(parsed.query)

    assert parsed.path == "/authorize"
    assert queries["client_id"] == ["<client_id>"]
    assert queries["redirect_uri"] == ["/test_redirect_uri"]
    assert queries["scope"] == ["openid link_account"]
    assert queries["code_challenge_method"] == ["S256"]
    assert queries["id_token_hint"] == ["<id_token>"]
    assert queries["requested_connection"] == ["<connection>"]

@pytest.mark.asyncio
async def test_build_unlink_user_url_fallback_authorize(mocker):
    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        secret="some-secret"
    )

    # No 'authorization_endpoint'
    mocker.patch.object(client, "_get_oidc_metadata_cached", return_value={})

    result_url = await client._build_unlink_user_url(
        connection="<connection>",
        id_token="<id_token>",
        code_verifier="verifier123",
        state="unlink_state",
        authorization_params={"redirect_uri": "/test_redirect_uri"}
    )

    parsed = urlparse(result_url)
    assert parsed.netloc == "auth0.local"
    assert parsed.path == "/authorize"

    queries = parse_qs(parsed.query)
    assert queries["scope"] == ["openid unlink_account"]


@pytest.mark.asyncio
async def test_build_unlink_user_url_with_metadata(mocker):
    # Create a client with the relevant fields
    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        secret="some-secret"
    )

    # Patch the metadata fetch to include a valid authorization endpoint
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"authorization_endpoint": "https://auth0.local/authorize"}
    )

    # Inputs to _build_unlink_user_url
    connection = "<connection>"
    id_token = "<id_token>"
    code_verifier = "verifier_123"
    state = "xyz_unlink"
    authorization_params = {"redirect_uri": "/test_redirect_uri"}

    # Call the method
    result_url = await client._build_unlink_user_url(
        connection=connection,
        id_token=id_token,
        code_verifier=code_verifier,
        state=state,
        authorization_params=authorization_params
    )

    # Parse and verify the URL
    parsed = urlparse(result_url)
    queries = parse_qs(parsed.query)

    # Check domain & path
    assert parsed.scheme == "https"
    assert parsed.netloc == "auth0.local"
    assert parsed.path == "/authorize"

    # Check the main query parameters
    assert queries["client_id"] == ["<client_id>"]
    assert queries["redirect_uri"] == ["/test_redirect_uri"]
    assert queries["scope"] == ["openid unlink_account"]
    assert queries["response_type"] == ["code"]
    assert "code_challenge" in queries
    assert queries["code_challenge_method"] == ["S256"]
    assert queries["id_token_hint"] == ["<id_token>"]
    assert queries["requested_connection"] == ["<connection>"]
    assert queries["state"] == ["xyz_unlink"]

@pytest.mark.asyncio
async def test_build_unlink_user_url_no_authorization_endpoint(mocker):
    # Same client setup
    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        secret="some-secret"
    )

    # Patch _fetch_oidc_metadata to return no authorization_endpoint
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={}
    )
    result_url = await client._build_unlink_user_url(
        connection="<connection>",
        id_token="<id_token>",
        code_verifier="verifier123",
        state="unlink_state",
        authorization_params={"redirect_uri": "/test_redirect_uri"}
    )

    parsed = urlparse(result_url)
    assert parsed.netloc == "auth0.local"
    assert parsed.path == "/authorize"

    queries = parse_qs(parsed.query)
    assert queries["scope"] == ["openid unlink_account"]


@pytest.mark.asyncio
async def test_backchannel_auth_with_audience_and_binding_message(mocker):
    client = ServerClient(
            domain="auth0.local",
            client_id="<client_id>",
            client_secret="<client_secret>",
            secret="some-secret",
            authorization_params={"audience": "<audience>"}
        )

    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={
            "issuer": "https://auth0.local/",
            "backchannel_authentication_endpoint": "https://auth0.local/custom-authorize",
            "token_endpoint": "https://auth0.local/custom/token"
        }
    )

    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)

    first_response = AsyncMock()
    first_response.status_code = 200

    first_response.json = MagicMock(return_value={
        "auth_req_id": "auth_req_789",
        "interval": 0.5,
        "expires_in": 60
    })

    second_response = AsyncMock()
    second_response.status_code = 200
    second_response.json = MagicMock(return_value={
        "access_token": "accessTokenWithAudienceAndBindingMessage",
        "expires_in": 60
    })

    mock_post.side_effect = [first_response, second_response]

    options = {
        "binding_message": "<binding_message>",
        "login_hint": {"sub": "<sub>"}
    }
    result = await client.backchannel_authentication(options)

    assert result["access_token"] == "accessTokenWithAudienceAndBindingMessage"
    assert mock_post.await_count == 2

@pytest.mark.asyncio
async def test_backchannel_auth_rar(mocker):
    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        secret="some-secret",
        authorization_params={"audience": "<audience>"}
    )

    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={
            "issuer": "https://auth0.local/",
            "backchannel_authentication_endpoint": "https://auth0.local/custom-authorize",
            "token_endpoint": "https://auth0.local/custom/token"
        }
    )

    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)

    first_response = AsyncMock()
    first_response.status_code = 200
    first_response.json = MagicMock(return_value={
        "auth_req_id": "auth_req_with_authorization_details",
        "interval": 0.5,
        "expires_in": 60
    })

    second_response = AsyncMock()
    second_response.status_code = 200
    second_response.json = MagicMock(return_value={
        "access_token": "token_with_rar",
         "authorization_details": [{"type": "accepted"}]
    })

    mock_post.side_effect = [first_response, second_response]

    options = {
        "binding_message": "<binding_message>",
        "login_hint": {"sub": "<sub>"},
        "authorization_params": {
            "authorization_details": '[{"type":"accepted"}]'
        }
    }
    result = await client.backchannel_authentication(options)

    assert result["authorization_details"][0]["type"] == "accepted"
    assert mock_post.await_count == 2


@pytest.mark.asyncio
async def test_backchannel_auth_uses_private_key_jwt_assertion(mocker):
    """Both CIBA requests (bc-authorize and the token grant) post a client assertion."""
    private_key = _generate_rsa_private_key_pem()
    client = ServerClient(
        domain="auth0.local",
        client_id="my_client",
        client_assertion_signing_key=private_key,
        secret="some-secret",
    )
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={
            "issuer": "https://auth0.local/",
            "backchannel_authentication_endpoint": "https://auth0.local/bc-authorize",
            "token_endpoint": "https://auth0.local/token",
        },
    )
    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)
    init_response = AsyncMock()
    init_response.status_code = 200
    init_response.json = MagicMock(return_value={"auth_req_id": "req_123", "interval": 0.1, "expires_in": 60})
    grant_response = AsyncMock()
    grant_response.status_code = 200
    grant_response.json = MagicMock(return_value={"access_token": "ciba_at", "expires_in": 60})
    mock_post.side_effect = [init_response, grant_response]

    await client.backchannel_authentication({"login_hint": {"sub": "<sub>"}})

    assert mock_post.await_count == 2
    for call in mock_post.call_args_list:
        data = call.kwargs["data"]
        assert call.kwargs["auth"] is None
        assert data["client_assertion_type"] == "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
        assert len(data["client_assertion"].split(".")) == 3


@pytest.mark.asyncio
async def test_backchannel_auth_caller_cannot_inject_client_assertion(mocker):
    """A caller-supplied client_assertion in authorization_params never reaches the bc-authorize body."""
    client = ServerClient(
        domain="auth0.local",
        client_id="my_client",
        client_secret="my_secret",
        secret="some-secret",
    )
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={
            "issuer": "https://auth0.local/",
            "backchannel_authentication_endpoint": "https://auth0.local/bc-authorize",
            "token_endpoint": "https://auth0.local/token",
        },
    )
    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)
    init_response = AsyncMock()
    init_response.status_code = 200
    init_response.json = MagicMock(return_value={"auth_req_id": "req_123", "interval": 0.1, "expires_in": 60})
    grant_response = AsyncMock()
    grant_response.status_code = 200
    grant_response.json = MagicMock(return_value={"access_token": "ciba_at", "expires_in": 60})
    mock_post.side_effect = [init_response, grant_response]

    await client.backchannel_authentication({
        "login_hint": {"sub": "<sub>"},
        "authorization_params": {"client_assertion": "attacker", "client_assertion_type": "attacker-type"},
    })

    bc_authorize_body = mock_post.call_args_list[0].kwargs["data"]
    assert "client_assertion" not in bc_authorize_body
    assert "client_assertion_type" not in bc_authorize_body


@pytest.mark.asyncio
async def test_backchannel_auth_token_exchange_failed(mocker):
    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        secret="some-secret",
        authorization_params={"should_fail_token_exchange": True}
    )

    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={
            "issuer": "https://auth0.local/",
            "backchannel_authentication_endpoint": "https://auth0.local/custom-authorize",
            "token_endpoint": "https://auth0.local/custom/token"
        }
    )

    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)

    first_response = AsyncMock()
    first_response.status_code = 200
    first_response.json = MagicMock(return_value={
        "auth_req_id": "should_fail_token_exchange",
        "interval": 0.5,
        "expires_in": 60
    })

    second_response = AsyncMock()
    second_response.status_code = 400
    second_response.headers = {}
    second_response.json = MagicMock(return_value={
        "error": "<error_code>",
        "error_description": "<error_description>"
    })

    mock_post.side_effect = [first_response, second_response]

    with pytest.raises(ApiError) as exc:
        await client.backchannel_authentication({
            "login_hint": {"sub": "<sub>"},
            "binding_message": "<binding_message>"
        })

    assert "Backchannel authentication failed: <error_description>" in str(exc.value)

    assert mock_post.await_count == 2

@pytest.mark.asyncio
async def test_initiate_backchannel_authentication_success(mocker):
    client = ServerClient(
        domain="auth0.local",
        client_id="client_id",
        client_secret="client_secret",
        secret="some-secret"
    )

    # Mock OIDC metadata
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={
            "issuer": "https://auth0.local/",
            "backchannel_authentication_endpoint": "https://auth0.local/backchannel"
        }
    )

    # Mock httpx.AsyncClient.post
    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)
    mock_response = AsyncMock()
    mock_response.status_code = 200
    mock_response.json = MagicMock(return_value={
        "auth_req_id": "auth_req_123",
        "expires_in": 60,
        "interval": 2
    })
    mock_post.return_value = mock_response

    options = {
        "login_hint": {"sub": "user123"},
        "binding_message": "Test message"
    }
    result = await client.initiate_backchannel_authentication(options)
    assert result["auth_req_id"] == "auth_req_123"
    assert result["expires_in"] == 60
    assert result["interval"] == 2

@pytest.mark.asyncio
async def test_initiate_backchannel_authentication_missing_sub():
    client = ServerClient(
        domain="auth0.local",
        client_id="client_id",
        client_secret="client_secret",
        secret="some-secret"
    )
    with pytest.raises(MissingRequiredArgumentError):
        await client.initiate_backchannel_authentication({"login_hint": {}})

@pytest.mark.asyncio
async def test_initiate_backchannel_authentication_error_response(mocker):
    client = ServerClient(
        domain="auth0.local",
        client_id="client_id",
        client_secret="client_secret",
        secret="some-secret"
    )
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={
            "issuer": "https://auth0.local/",
            "backchannel_authentication_endpoint": "https://auth0.local/backchannel"
        }
    )
    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)
    mock_response = AsyncMock()
    mock_response.status_code = 400
    mock_response.json = MagicMock(return_value={
        "error": "invalid_request",
        "error_description": "Bad request"
    })
    mock_post.return_value = mock_response

    with pytest.raises(ApiError) as exc:
        await client.initiate_backchannel_authentication({"login_hint": {"sub": "user123"}})
    assert "Bad request" in str(exc.value)

@pytest.mark.asyncio
async def test_authorization_params_not_dict_raises():
    client = ServerClient("domain", "client_id", "client_secret", secret="s")
    with pytest.raises(ApiError) as exc:
        await client.initiate_backchannel_authentication({
            "login_hint": {"sub": "user_id"},
            "authorization_params": "not_a_dict"
        })
    assert "authorization_params must be a dict" in str(exc.value)

@pytest.mark.asyncio
async def test_requested_expiry_not_positive_int_raises():
    client = ServerClient("domain", "client_id", "client_secret", secret="s")
    with pytest.raises(ApiError) as exc:
        await client.initiate_backchannel_authentication({
            "login_hint": {"sub": "user_id"},
            "authorization_params": {"requested_expiry": -10}
        })
    assert "requested_expiry must be a positive integer" in str(exc.value)

@pytest.mark.asyncio
async def test_backchannel_authentication_grant_success(mocker):
    client = ServerClient(
        domain="auth0.local",
        client_id="client_id",
        client_secret="client_secret",
        secret="some-secret"
    )
    # Mock OIDC metadata
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"token_endpoint": "https://auth0.local/token"}
    )

    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)
    mock_response = AsyncMock()
    mock_response.status_code = 200
    mock_response.json = MagicMock(return_value={
        "access_token": "token_abc",
        "expires_in": 3600
    })
    mock_post.return_value = mock_response

    result = await client.backchannel_authentication_grant("auth_req_123")
    assert result["access_token"] == "token_abc"
    assert result["expires_in"] == 3600

@pytest.mark.asyncio
async def test_backchannel_authentication_grant_missing_auth_req_id():
    client = ServerClient(
        domain="auth0.local",
        client_id="client_id",
        client_secret="client_secret",
        secret="some-secret"
    )
    with pytest.raises(MissingRequiredArgumentError):
        await client.backchannel_authentication_grant("")

@pytest.mark.asyncio
async def test_backchannel_authentication_grant_error_response(mocker):
    client = ServerClient(
        domain="auth0.local",
        client_id="client_id",
        client_secret="client_secret",
        secret="some-secret"
    )
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"token_endpoint": "https://auth0.local/token"}
    )

    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)
    mock_response = AsyncMock()
    mock_response.status_code = 400
    mock_response.json = MagicMock(return_value={
        "error": "invalid_grant",
        "error_description": "Invalid auth_req_id",
        "interval": 2
    })
    mock_response.headers = {"Retry-After": "2"}
    mock_post.return_value = mock_response

    with pytest.raises(PollingApiError) as exc:
        await client.backchannel_authentication_grant("bad_auth_req_id")
    assert "Invalid auth_req_id" in str(exc.value)
    assert 2 == exc.value.interval
    assert "invalid_grant" in str(exc.value.code)

@pytest.mark.asyncio
async def test_backchannel_authentication_grant_json_decode_error(mocker):
    client = ServerClient(
        domain="auth0.local",
        client_id="client_id",
        client_secret="client_secret",
        secret="some-secret"
    )
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"token_endpoint": "https://auth0.local/token"}
    )

    # Mock httpx.AsyncClient.post to return a response whose .json() raises JSONDecodeError
    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)
    mock_response = AsyncMock()
    mock_response.status_code = 200
    mock_response.json = MagicMock(side_effect=json.JSONDecodeError("Expecting value", "not json", 0))
    mock_post.return_value = mock_response

    with pytest.raises(ApiError) as exc:
        await client.backchannel_authentication_grant("auth_req_123")

    assert exc.value.code == "invalid_response"
    assert "Failed to parse token response as JSON" in str(exc.value)

@pytest.mark.asyncio
async def test_backchannel_authentication_grant_uses_mtls_token_endpoint(mocker):
    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        use_mtls=True,
        ssl_context=ssl.create_default_context(),
        secret="some-secret",
    )
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={
            "token_endpoint": "https://auth0.local/oauth/token",
            "mtls_endpoint_aliases": {"token_endpoint": "https://mtls.auth0.local/oauth/token"},
        },
    )
    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)
    mock_response = AsyncMock()
    mock_response.status_code = 200
    mock_response.json = MagicMock(return_value={"access_token": "at", "expires_in": 3600})
    mock_post.return_value = mock_response

    await client.backchannel_authentication_grant("auth_req_123")

    assert mock_post.call_args[0][0] == "https://mtls.auth0.local/oauth/token"
    assert "client_secret" not in mock_post.call_args.kwargs["data"]

@pytest.mark.asyncio
async def test_get_token_for_connection_success(mocker):
    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        secret="some-secret"
    )

    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"token_endpoint": "https://auth0.local/token"}
    )

    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)

    success_response = AsyncMock()
    success_response.status_code = 200
    success_response.json = MagicMock(return_value={
        "access_token": "federated_access_token_value",
        "expires_in": 3600,
        "scope": "openid profile"
    })
    success_response.headers = {}
    mock_post.return_value = success_response


    result = await client.get_token_for_connection({
        "connection": "<connection>",
        "refresh_token": "<refresh_token>",
        "login_hint": "<sub>"
    })


    assert result is not None
    assert result["access_token"] == "federated_access_token_value"
    assert "expires_at" in result
    assert result["scope"] == "openid profile"

    mock_post.assert_awaited_once()
    args, kwargs = mock_post.call_args
    assert kwargs["data"]["connection"] == "<connection>"
    assert kwargs["data"]["subject_token"] == "<refresh_token>"
    assert kwargs["data"]["login_hint"] == "<sub>"

@pytest.mark.asyncio
async def test_get_token_for_connection_exchange_failed(mocker):

    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        secret="some-secret"
    )

    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"token_endpoint": "https://auth0.local/token"}
    )

    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)


    fail_response = AsyncMock()
    fail_response.status_code = 400
    fail_response.json = MagicMock(return_value={
        "error": "token_for_connection_error",
        "error_description": "<error_description>"
    })
    mock_post.return_value = fail_response


    with pytest.raises(AccessTokenForConnectionError) as exc:
        await client.get_token_for_connection({
            "connection": "<connection>",
            "refresh_token": "<refresh_token_should_fail>"
        })


    assert "Failed to get token for connection: 400" in str(exc.value)

    mock_post.assert_awaited_once()

@pytest.mark.asyncio
async def test_get_token_for_connection_uses_mtls_token_endpoint(mocker):
    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        use_mtls=True,
        ssl_context=ssl.create_default_context(),
        secret="some-secret",
    )
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={
            "token_endpoint": "https://auth0.local/oauth/token",
            "mtls_endpoint_aliases": {"token_endpoint": "https://mtls.auth0.local/oauth/token"},
        },
    )
    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)
    success_response = AsyncMock()
    success_response.status_code = 200
    success_response.json = MagicMock(return_value={"access_token": "at", "expires_in": 3600})
    success_response.headers = {}
    mock_post.return_value = success_response

    await client.get_token_for_connection({"connection": "github", "refresh_token": "rt"})

    assert mock_post.call_args[0][0] == "https://mtls.auth0.local/oauth/token"
    assert "client_secret" not in mock_post.call_args.kwargs["data"]

@pytest.mark.asyncio
async def test_get_token_by_refresh_token_success(mocker):
    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        secret="some-secret"
    )

    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"token_endpoint": "https://auth0.local/token"}
    )

    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)

    success_response = AsyncMock()
    success_response.status_code = 200
    success_response.json = MagicMock(return_value={
        "access_token": "my_new_access_token",
        "expires_in": 3600
    })
    mock_post.return_value = success_response

    token_data = await client.get_token_by_refresh_token({"refresh_token": "abc"})


    assert token_data is not None
    assert token_data["access_token"] == "my_new_access_token"

    assert "expires_at" in token_data

    now = int(time.time())
    assert now <= token_data["expires_at"] <= now + 3700


    mock_post.assert_awaited_once()
    args, kwargs = mock_post.call_args

    assert kwargs["data"]["refresh_token"] == "abc"
    assert kwargs["data"]["grant_type"] == "refresh_token"

@pytest.mark.asyncio
async def test_get_token_by_refresh_token_exchange_failed(mocker):
    # Create the client
    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        secret="some-secret"
    )

    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"token_endpoint": "https://auth0.local/token"}
    )

    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)

    fail_response = AsyncMock()
    fail_response.status_code = 400
    fail_response.json = MagicMock(return_value={
        "error": "<error_code>",
        "error_description": "<error_description>"
    })
    mock_post.return_value = fail_response

    with pytest.raises(ApiError) as exc:
        await client.get_token_by_refresh_token({"refresh_token": "<refresh_token_should_fail>"})


    assert "<error_description>" in str(exc.value)

    mock_post.assert_awaited_once()

    args, kwargs = mock_post.call_args
    assert kwargs["data"]["refresh_token"] == "<refresh_token_should_fail>"


@pytest.mark.asyncio
async def test_get_token_by_refresh_token_mfa_required_raises_api_error_with_raw_token(mocker):
    """get_token_by_refresh_token raises ApiError carrying the raw mfa_token/mfa_requirements
    for get_access_token to encrypt and re-raise as MfaRequiredError."""
    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        secret="a-test-secret-with-enough-length",
    )
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"token_endpoint": "https://auth0.local/token"}
    )

    fail_response = AsyncMock()
    fail_response.status_code = 403
    fail_response.json = MagicMock(return_value={
        "error": "mfa_required",
        "error_description": "MFA required",
        "mfa_token": "raw_server_mfa_token",
    })
    mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock, return_value=fail_response)

    with pytest.raises(ApiError) as exc:
        await client.get_token_by_refresh_token({"refresh_token": "rt_abc"})

    assert exc.value.code == "mfa_required"
    assert exc.value.mfa_token == "raw_server_mfa_token"
    assert exc.value.mfa_requirements is None

@pytest.mark.asyncio
async def test_get_token_by_refresh_token_uses_mtls_token_endpoint(mocker):
    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        use_mtls=True,
        ssl_context=ssl.create_default_context(),
        secret="some-secret",
    )
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={
            "token_endpoint": "https://auth0.local/oauth/token",
            "mtls_endpoint_aliases": {"token_endpoint": "https://mtls.auth0.local/oauth/token"},
        },
    )
    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)
    success_response = AsyncMock()
    success_response.status_code = 200
    success_response.json = MagicMock(return_value={"access_token": "at", "expires_in": 3600})
    mock_post.return_value = success_response

    await client.get_token_by_refresh_token({"refresh_token": "abc"})

    assert mock_post.call_args[0][0] == "https://mtls.auth0.local/oauth/token"
    assert "client_secret" not in mock_post.call_args.kwargs["data"]


@pytest.mark.asyncio
async def test_get_token_by_refresh_token_warns_when_token_not_cert_bound(mocker):
    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        use_mtls=True,
        ssl_context=ssl.create_default_context(),
        secret="<secret>",
    )
    mocker.patch.object(
        client, "_get_oidc_metadata_cached",
        return_value={
            "token_endpoint": "https://auth0.local/oauth/token",
            "mtls_endpoint_aliases": {"token_endpoint": "https://mtls.auth0.local/oauth/token"},
        },
    )
    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)
    response = AsyncMock()
    response.status_code = 200
    response.json = MagicMock(
        return_value={
            "access_token": jwt.encode({"sub": "user123"}, "s", algorithm="HS256"),
            "expires_in": 3600,
        }
    )
    mock_post.return_value = response
    mock_logger = mocker.patch("auth0_server_python.auth_server.server_client.logger")

    await client.get_token_by_refresh_token({"refresh_token": "abc"})

    mock_logger.warning.assert_called_once()


# =============================================================================
# Private Key JWT (client assertion) Client Authentication
# =============================================================================

def _generate_rsa_private_key_pem() -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")


def _public_key_pem(private_key_pem: str) -> str:
    private_key = serialization.load_pem_private_key(
        private_key_pem.encode("ascii"), password=None
    )
    return private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")


@pytest.mark.asyncio
async def test_refresh_token_uses_client_secret_basic_auth(mocker):
    """With client_secret configured, the refresh request authenticates via HTTP basic auth."""
    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        secret="some-secret"
    )
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"token_endpoint": "https://auth0.local/token", "issuer": "https://auth0.local/"}
    )
    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)
    success_response = AsyncMock()
    success_response.status_code = 200
    success_response.json = MagicMock(return_value={"access_token": "at", "expires_in": 3600})
    mock_post.return_value = success_response

    await client.get_token_by_refresh_token({"refresh_token": "abc"})

    _, kwargs = mock_post.call_args
    assert kwargs["auth"] == ("<client_id>", "<client_secret>")
    assert "client_assertion" not in kwargs["data"]


@pytest.mark.asyncio
async def test_refresh_token_uses_private_key_jwt_assertion(mocker):
    """With a signing key configured, the refresh request posts a valid client assertion."""
    private_key = _generate_rsa_private_key_pem()
    client = ServerClient(
        domain="auth0.local",
        client_id="my_client",
        client_assertion_signing_key=private_key,
        secret="some-secret"
    )
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"token_endpoint": "https://auth0.local/token", "issuer": "https://auth0.local/"}
    )
    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)
    success_response = AsyncMock()
    success_response.status_code = 200
    success_response.json = MagicMock(return_value={"access_token": "at", "expires_in": 3600})
    mock_post.return_value = success_response

    await client.get_token_by_refresh_token({"refresh_token": "abc"})

    _, kwargs = mock_post.call_args
    assert kwargs["auth"] is None
    assert kwargs["data"]["client_assertion_type"] == "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

    assertion = kwargs["data"]["client_assertion"]
    assert len(assertion.split(".")) == 3

    claims = jwt.decode(
        assertion,
        _public_key_pem(private_key),
        algorithms=["RS256"],
        audience="https://auth0.local/",
    )
    assert claims["iss"] == "my_client"
    assert claims["sub"] == "my_client"
    assert claims["aud"] == "https://auth0.local/"
    assert "iat" in claims
    assert "nbf" in claims
    assert "exp" in claims
    assert "jti" in claims
    assert claims["exp"] - claims["iat"] == 60


@pytest.mark.asyncio
async def test_client_assertion_signing_alg_override(mocker):
    """The configured signing algorithm is used to mint the assertion."""
    private_key = _generate_rsa_private_key_pem()
    client = ServerClient(
        domain="auth0.local",
        client_id="my_client",
        client_assertion_signing_key=private_key,
        client_assertion_signing_alg="RS384",
        secret="some-secret"
    )
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"token_endpoint": "https://auth0.local/token", "issuer": "https://auth0.local/"}
    )
    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)
    success_response = AsyncMock()
    success_response.status_code = 200
    success_response.json = MagicMock(return_value={"access_token": "at", "expires_in": 3600})
    mock_post.return_value = success_response

    await client.get_token_by_refresh_token({"refresh_token": "abc"})

    assertion = mock_post.call_args[1]["data"]["client_assertion"]
    header = jwt.get_unverified_header(assertion)
    assert header["alg"] == "RS384"


@pytest.mark.asyncio
async def test_refresh_token_no_client_auth_raises_configuration_error(mocker):
    """With neither client_secret nor a signing key, a token request raises ConfigurationError."""
    client = ServerClient(
        domain="auth0.local",
        client_id="my_client",
        secret="some-secret"
    )
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"token_endpoint": "https://auth0.local/token", "issuer": "https://auth0.local/"}
    )
    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)

    with pytest.raises(ConfigurationError):
        await client.get_token_by_refresh_token({"refresh_token": "abc"})

    mock_post.assert_not_awaited()


def test_malformed_signing_key_raises_at_construction():
    """A malformed PEM fails at construction, not on the first token request."""
    with pytest.raises(ConfigurationError):
        ServerClient(
            domain="auth0.local",
            client_id="my_client",
            client_assertion_signing_key="-----BEGIN PRIVATE KEY-----\nnope\n-----END PRIVATE KEY-----",
            secret="some-secret",
        )


def test_signing_key_algorithm_mismatch_raises_at_construction():
    """A key that does not match the configured algorithm fails at construction."""
    ec_key = ec.generate_private_key(ec.SECP256R1())
    ec_pem = ec_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")

    with pytest.raises(ConfigurationError):
        ServerClient(
            domain="auth0.local",
            client_id="my_client",
            client_assertion_signing_key=ec_pem,
            client_assertion_signing_alg="RS256",
            secret="some-secret",
        )


def test_unknown_signing_algorithm_raises_at_construction():
    """An unsupported algorithm fails at construction."""
    with pytest.raises(ConfigurationError):
        ServerClient(
            domain="auth0.local",
            client_id="my_client",
            client_assertion_signing_key=_generate_rsa_private_key_pem(),
            client_assertion_signing_alg="NOPE999",
            secret="some-secret",
        )


@pytest.mark.asyncio
async def test_login_with_both_secret_and_key_sends_only_assertion(mocker):
    """complete_interactive_login sends the assertion and no basic-auth header when both a secret and a signing key are set."""
    private_key = _generate_rsa_private_key_pem()
    mock_tx_store = AsyncMock()
    mock_tx_store.get.return_value = TransactionData(
        code_verifier="v",
        redirect_uri="https://app/cb",
        domain="auth0.local",
    )
    client = ServerClient(
        domain="auth0.local",
        client_id="my_client",
        client_secret="<client_secret>",
        client_assertion_signing_key=private_key,
        state_store=AsyncMock(),
        transaction_store=mock_tx_store,
        secret="some-secret",
    )

    # The signing key must win, so the OAuth client holds no secret to add a basic-auth header.
    assert client._oauth.client_secret is None

    captured = {}

    def handler(request):
        captured["authorization"] = request.headers.get("authorization")
        captured["body"] = request.content.decode()
        return httpx.Response(200, json={
            "access_token": "at", "token_type": "Bearer", "expires_in": 3600,
            "userinfo": {"sub": "user123"},
        })

    # Back the real OAuth client with a mock transport, mirroring its auth config, to inspect the wire.
    client._oauth = AsyncOAuth2Client(
        client_id=client._oauth.client_id,
        client_secret=client._oauth.client_secret,
        transport=httpx.MockTransport(handler),
    )
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"issuer": "https://auth0.local/", "token_endpoint": "https://auth0.local/oauth/token"},
    )

    await client.complete_interactive_login("https://app/cb?code=abc&state=xyz")

    assert captured["authorization"] is None
    assert "client_assertion=" in captured["body"]
    assert "client_secret=" not in captured["body"]


# =============================================================================
# Connected Accounts Tests (My Account Client)
# =============================================================================


@pytest.mark.asyncio
async def test_start_connect_account_calls_connect_and_builds_url(mocker):
    # Setup
    mock_transaction_store = AsyncMock()
    mock_state_store = AsyncMock()

    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        state_store=mock_state_store,
        transaction_store=mock_transaction_store,
        secret="some-secret"
    )

    mocker.patch.object(client, "get_access_token", AsyncMock(return_value="<access_token>"))
    mock_my_account_client = AsyncMock(MyAccountClient)
    mocker.patch.object(client, "_my_account_client", mock_my_account_client)
    mock_my_account_client.connect_account.return_value = ConnectAccountResponse(
        auth_session="<auth_session>",
        connect_uri="http://auth0.local/connected_accounts/connect",
        connect_params=ConnectParams(
            ticket="ticket123"
        ),
        expires_in=300
    )

    mocker.patch.object(PKCE, "generate_random_string", return_value="<state>")
    mocker.patch.object(PKCE, "generate_code_verifier", return_value="<code_verifier>")
    mocker.patch.object(PKCE, "generate_code_challenge", return_value="<code_challenge>")

    # Act
    url = await client.start_connect_account(
        options=ConnectAccountOptions(
            connection="<connection>",
            app_state="<app_state>",
            redirect_uri="/test_redirect_uri"
        )
    )

    # Assert
    assert url == "http://auth0.local/connected_accounts/connect?ticket=ticket123"
    mock_my_account_client.connect_account.assert_awaited_with(
        access_token="<access_token>",
        request=ConnectAccountRequest(
            connection="<connection>",
            redirect_uri="/test_redirect_uri",
            code_challenge_method="S256",
            code_challenge="<code_challenge>",
            state= "<state>"
        )
    )
    mock_transaction_store.set.assert_awaited_with(
        "_a0_tx:<state>",
        TransactionData(
            code_verifier="<code_verifier>",
            app_state="<app_state>",
            auth_session="<auth_session>",
            redirect_uri="/test_redirect_uri"
        ),
        options=ANY
    )

@pytest.mark.asyncio
async def test_start_connect_account_with_scopes(mocker):
    # Setup
    mock_transaction_store = AsyncMock()
    mock_state_store = AsyncMock()

    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        state_store=mock_state_store,
        transaction_store=mock_transaction_store,
        secret="some-secret"
    )

    mocker.patch.object(client, "get_access_token", AsyncMock(return_value="<access_token>"))
    mock_my_account_client = AsyncMock(MyAccountClient)
    mocker.patch.object(client, "_my_account_client", mock_my_account_client)
    mock_my_account_client.connect_account.return_value = ConnectAccountResponse(
        auth_session="<auth_session>",
        connect_uri="http://auth0.local/connected_accounts/connect",
        connect_params=ConnectParams(
            ticket="ticket123"
        ),
        expires_in=300
    )

    # Act
    await client.start_connect_account(
        options=ConnectAccountOptions(
            connection="<connection>",
            scopes=["scope1", "scope2", "scope3"],
            redirect_uri="/test_redirect_uri"
        )
    )

    # Assert
    mock_my_account_client.connect_account.assert_awaited()
    request = mock_my_account_client.connect_account.mock_calls[0].kwargs["request"]
    assert request.scopes == ["scope1", "scope2", "scope3"]

@pytest.mark.asyncio
async def test_start_connect_account_default_redirect_uri(mocker):
    # Setup
    mock_transaction_store = AsyncMock()
    mock_state_store = AsyncMock()

    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        state_store=mock_state_store,
        transaction_store=mock_transaction_store,
        secret="some-secret",
        redirect_uri="/default_redirect_uri"
    )

    mocker.patch.object(client, "get_access_token", AsyncMock(return_value="<access_token>"))
    mock_my_account_client = AsyncMock(MyAccountClient)
    mocker.patch.object(client, "_my_account_client", mock_my_account_client)
    mock_my_account_client.connect_account.return_value = ConnectAccountResponse(
        auth_session="<auth_session>",
        connect_uri="http://auth0.local/connected_accounts/connect",
        connect_params=ConnectParams(
            ticket="ticket123",
        ),
        expires_in=300
    )

    mocker.patch.object(PKCE, "generate_random_string", return_value="<state>")
    mocker.patch.object(PKCE, "generate_code_verifier", return_value="<code_verifier>")
    mocker.patch.object(PKCE, "generate_code_challenge", return_value="<code_challenge>")

    # Act
    url = await client.start_connect_account(
        options=ConnectAccountOptions(
            connection="<connection>",
            app_state="<app_state>"
        )
    )

    # Assert
    assert url == "http://auth0.local/connected_accounts/connect?ticket=ticket123"
    mock_my_account_client.connect_account.assert_awaited_with(
        access_token="<access_token>",
        request=ConnectAccountRequest(
            connection="<connection>",
            redirect_uri="/default_redirect_uri",
            code_challenge_method="S256",
            code_challenge="<code_challenge>",
            state= "<state>"
        )
    )
    mock_transaction_store.set.assert_awaited_with(
        "_a0_tx:<state>",
        TransactionData(
            code_verifier="<code_verifier>",
            app_state="<app_state>",
            auth_session="<auth_session>",
            redirect_uri="/default_redirect_uri"
        ),
        options=ANY
    )

@pytest.mark.asyncio
async def test_start_connect_account_no_redirect_uri(mocker):
    # Setup
    mock_transaction_store = AsyncMock()
    mock_state_store = AsyncMock()

    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        state_store=mock_state_store,
        transaction_store=mock_transaction_store,
        secret="some-secret"
    )

    # Act
    with pytest.raises(MissingRequiredArgumentError) as exc:
        await client.start_connect_account(
            options=ConnectAccountOptions(
                connection="<connection>"
            )
        )

    # Assert
    assert "redirect_uri" in str(exc.value)

@pytest.mark.asyncio
async def test_complete_connect_account_calls_complete(mocker):
    # Setup
    mock_transaction_store = AsyncMock()
    mock_state_store = AsyncMock()

    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        state_store=mock_state_store,
        transaction_store=mock_transaction_store,
        secret="some-secret",
        redirect_uri="/test_redirect_uri"
    )

    mocker.patch.object(client, "get_access_token", AsyncMock(return_value="<access_token>"))
    mock_my_account_client = AsyncMock(MyAccountClient)
    mocker.patch.object(client, "_my_account_client", mock_my_account_client)

    mock_transaction_store.get.return_value = TransactionData(
        code_verifier="<code_verifier>",
        app_state="<state>",
        auth_session="<auth_session>",
        redirect_uri="/test_redirect_uri"
    )

    # Act
    await client.complete_connect_account(
        url="/test_redirect_uri?connect_code=<connect_code>&state=<state>"
    )

    # Assert
    mock_my_account_client.complete_connect_account.assert_awaited_with(
        access_token="<access_token>",
        request=CompleteConnectAccountRequest(
            auth_session="<auth_session>",
            connect_code="<connect_code>",
            redirect_uri="/test_redirect_uri",
            code_verifier="<code_verifier>"
        )
    )

@pytest.mark.asyncio
async def test_complete_connect_account_no_connect_code(mocker):
    # Setup
    mock_transaction_store = AsyncMock()
    mock_state_store = AsyncMock()

    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        state_store=mock_state_store,
        transaction_store=mock_transaction_store,
        secret="some-secret",
        redirect_uri="/test_redirect_uri"
    )

    mock_my_account_client = AsyncMock(MyAccountClient)
    mocker.patch.object(client, "_my_account_client", mock_my_account_client)

    mock_transaction_store.get.return_value = None  # no transaction

    # Act
    with pytest.raises(MissingRequiredArgumentError) as exc:
        await client.complete_connect_account(
            url="/test_redirect_uri?state=<state>"
        )

    # Assert
    assert "connect_code" in str(exc.value)
    mock_my_account_client.complete_connect_account.assert_not_awaited()

@pytest.mark.asyncio
async def test_complete_connect_account_no_state(mocker):
    # Setup
    mock_transaction_store = AsyncMock()
    mock_state_store = AsyncMock()

    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        state_store=mock_state_store,
        transaction_store=mock_transaction_store,
        secret="some-secret",
        redirect_uri="/test_redirect_uri"
    )

    mock_my_account_client = AsyncMock(MyAccountClient)
    mocker.patch.object(client, "_my_account_client", mock_my_account_client)

    mock_transaction_store.get.return_value = None  # no transaction

    # Act
    with pytest.raises(MissingRequiredArgumentError) as exc:
        await client.complete_connect_account(
            url="/test_redirect_uri?connect_code=<connect_code>"
        )

    # Assert
    assert "state" in str(exc.value)
    mock_my_account_client.complete_connect_account.assert_not_awaited()

@pytest.mark.asyncio
async def test_complete_connect_account_no_transactions(mocker):
    # Setup
    mock_transaction_store = AsyncMock()
    mock_state_store = AsyncMock()

    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        state_store=mock_state_store,
        transaction_store=mock_transaction_store,
        secret="some-secret",
        redirect_uri="/test_redirect_uri"
    )

    mock_my_account_client = AsyncMock(MyAccountClient)
    mocker.patch.object(client, "_my_account_client", mock_my_account_client)

    mock_transaction_store.get.return_value = None  # no transaction

    # Act
    with pytest.raises(MissingTransactionError) as exc:
        await client.complete_connect_account(
            url="/test_redirect_uri?connect_code=<connect_code>&state=<state>"
        )

    # Assert
    assert "transaction" in str(exc.value)
    mock_my_account_client.complete_connect_account.assert_not_awaited()

@pytest.mark.asyncio
@pytest.mark.parametrize("take", ["not_an_integer", 21.3, -5, 0])
async def test_list_connected_accounts__with_invalid_take_param(mocker, take):
    # Setup
    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        secret="some-secret"
    )
    mock_my_account_client = AsyncMock(MyAccountClient)
    mocker.patch.object(client, "_my_account_client", mock_my_account_client)

    # Act
    with pytest.raises(InvalidArgumentError) as exc:
        await client.list_connected_accounts(
            connection="<connection>",
            from_param="<from_param>",
            take=take
        )

    # Assert
    assert "The 'take' parameter must be a positive integer." in str(exc.value)
    mock_my_account_client.list_connected_accounts.assert_not_awaited()

@pytest.mark.asyncio
async def test_list_connected_accounts_gets_access_token_and_calls_my_account(mocker):
    # Setup
    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        secret="some-secret"
    )
    mock_get_access_token = AsyncMock(return_value="<access_token>")
    mocker.patch.object(client, "get_access_token", mock_get_access_token)
    mock_my_account_client = AsyncMock(MyAccountClient)
    mocker.patch.object(client, "_my_account_client", mock_my_account_client)
    mocker.patch.object(mock_my_account_client, "audience", "https://auth0.local/me/")
    expected_response= ListConnectedAccountsResponse(
        accounts=[ ConnectedAccount(
            id="<id_1>",
            connection="<connection>",
            access_type="offline",
            scopes=["openid", "profile", "email", "offline_access"],
            created_at="<created_at>",
            expires_at="<expires_at>"
        ), ConnectedAccount(
            id="<id_2>",
            connection="<connection>",
            access_type="offline",
            scopes=["user:email", "foo", "bar"],
            created_at="<created_at>",
            expires_at="<expires_at>"
        ) ],
        next="<next_token>"
    )

    mock_my_account_client.list_connected_accounts.return_value = expected_response

    # Act
    response = await client.list_connected_accounts(
        connection="<connection>",
        from_param="<from_param>",
        take=2
    )

    # Assert
    assert response == expected_response
    mock_get_access_token.assert_awaited_with(
        audience="https://auth0.local/me/",
        scope="read:me:connected_accounts",
        store_options=ANY
    )
    mock_my_account_client.list_connected_accounts.assert_awaited_with(
        access_token="<access_token>",
        connection="<connection>",
        from_param="<from_param>",
        take=2
    )

@pytest.mark.asyncio
async def test_delete_connected_account_gets_access_token_and_calls_my_account(mocker):
    # Setup
    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        secret="some-secret"
    )
    mock_get_access_token = AsyncMock(return_value="<access_token>")
    mocker.patch.object(client, "get_access_token", mock_get_access_token)
    mock_my_account_client = AsyncMock(MyAccountClient)
    mocker.patch.object(client, "_my_account_client", mock_my_account_client)
    mocker.patch.object(mock_my_account_client, "audience", "https://auth0.local/me/")

    # Act
    await client.delete_connected_account(connected_account_id="<id>")

    # Assert
    mock_get_access_token.assert_awaited_with(
        audience="https://auth0.local/me/",
        scope="delete:me:connected_accounts",
        store_options=ANY
    )
    mock_my_account_client.delete_connected_account.assert_awaited_with(
        access_token="<access_token>",
        connected_account_id="<id>"
    )

@pytest.mark.asyncio
async def test_delete_connected_account_with_empty_connected_account_id(mocker):
    # Setup
    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        secret="some-secret"
    )
    mock_my_account_client = AsyncMock(MyAccountClient)
    mocker.patch.object(client, "_my_account_client", mock_my_account_client)

    # Act
    with pytest.raises(MissingRequiredArgumentError) as exc:
        await client.delete_connected_account(connected_account_id=None)

    # Assert
    assert "connected_account_id" in str(exc.value)
    mock_my_account_client.delete_connected_account.assert_not_awaited()

@pytest.mark.asyncio
async def test_list_connected_account_connections_gets_access_token_and_calls_my_account(mocker):
    # Setup
    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        secret="some-secret"
    )
    mock_get_access_token = AsyncMock(return_value="<access_token>")
    mocker.patch.object(client, "get_access_token", mock_get_access_token)
    mock_my_account_client = AsyncMock(MyAccountClient)
    mocker.patch.object(client, "_my_account_client", mock_my_account_client)
    mocker.patch.object(mock_my_account_client, "audience", "https://auth0.local/me/")
    expected_response= ListConnectedAccountConnectionsResponse(
        connections=[ ConnectedAccountConnection(
            name="github",
            strategy="github",
            scopes=["user:email"]
        ), ConnectedAccountConnection(
            name="google-oauth2",
            strategy="google-oauth2",
            scopes=["email", "profile"]
        ) ],
        next="<next_token>"
    )

    mock_my_account_client.list_connected_account_connections.return_value = expected_response

    # Act
    response = await client.list_connected_account_connections(
        from_param="<from_param>",
        take=2
    )

    # Assert
    assert response == expected_response
    mock_get_access_token.assert_awaited_with(
        audience="https://auth0.local/me/",
        scope="read:me:connected_accounts",
        store_options=ANY
    )
    mock_my_account_client.list_connected_account_connections.assert_awaited_with(
        access_token="<access_token>",
        from_param="<from_param>",
        take=2
    )

@pytest.mark.asyncio
@pytest.mark.parametrize("take", ["not_an_integer", 21.3, -5, 0])
async def test_list_connected_account_connections_with_invalid_take_param(mocker, take):
    # Setup
    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        secret="some-secret"
    )
    mock_my_account_client = AsyncMock(MyAccountClient)
    mocker.patch.object(client, "_my_account_client", mock_my_account_client)

    # Act
    with pytest.raises(InvalidArgumentError) as exc:
        await client.list_connected_account_connections(
            from_param="<from_param>",
            take=take
        )

    # Assert
    assert "The 'take' parameter must be a positive integer." in str(exc.value)
    mock_my_account_client.list_connected_account_connections.assert_not_awaited()

# =============================================================================
# Custom Token Exchange Tests
# =============================================================================

@pytest.mark.asyncio
async def test_custom_token_exchange_success(mocker):
    """Test successful token exchange with basic parameters."""
    # Setup
    mock_transaction_store = AsyncMock()
    mock_state_store = AsyncMock()

    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        state_store=mock_state_store,
        transaction_store=mock_transaction_store,
        secret="some-secret"
    )

    # Mock OIDC metadata
    mocker.patch.object(
        client,
        "_fetch_oidc_metadata",
        return_value={"token_endpoint": "https://auth0.local/oauth/token"}
    )
    # Mock httpx response
    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.json.return_value = {
        "access_token": "exchanged_access_token",
        "token_type": "Bearer",
        "expires_in": 3600,
        "scope": "read:data",
        "issued_token_type": "urn:ietf:params:oauth:token-type:access_token"
    }
    mock_response.headers.get.return_value = "application/json"

    mock_httpx_client = AsyncMock()
    mock_httpx_client.__aenter__.return_value = mock_httpx_client
    mock_httpx_client.__aexit__.return_value = None
    mock_httpx_client.post.return_value = mock_response

    mocker.patch("httpx.AsyncClient", return_value=mock_httpx_client)

    # Act
    options = CustomTokenExchangeOptions(
        subject_token="custom-token-123",
        subject_token_type="urn:acme:mcp-token",
        audience="https://api.example.com",
        scope="read:data"
    )
    result = await client.custom_token_exchange(options)

    # Assert
    assert result.access_token == "exchanged_access_token"
    assert result.token_type == "Bearer"
    assert result.expires_in == 3600
    assert result.scope == "read:data"
    assert result.issued_token_type == "urn:ietf:params:oauth:token-type:access_token"

    # Verify the request was made correctly
    mock_httpx_client.post.assert_called_once()
    call_args = mock_httpx_client.post.call_args
    assert call_args[0][0] == "https://auth0.local/oauth/token"
    assert call_args[1]["data"]["grant_type"] == "urn:ietf:params:oauth:grant-type:token-exchange"
    assert call_args[1]["data"]["subject_token"] == "custom-token-123"
    assert call_args[1]["data"]["subject_token_type"] == "urn:acme:mcp-token"
    assert call_args[1]["data"]["audience"] == "https://api.example.com"
    assert call_args[1]["data"]["scope"] == "read:data"


@pytest.mark.asyncio
async def test_custom_token_exchange_with_actor_token(mocker):
    """Test token exchange with actor token (delegation scenario)."""
    # Setup
    mock_transaction_store = AsyncMock()
    mock_state_store = AsyncMock()

    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        state_store=mock_state_store,
        transaction_store=mock_transaction_store,
        secret="some-secret"
    )

    mocker.patch.object(
        client,
        "_fetch_oidc_metadata",
        return_value={"token_endpoint": "https://auth0.local/oauth/token"}
    )

    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.json.return_value = {
        "access_token": "delegated_token",
        "token_type": "Bearer",
        "expires_in": 1800
    }
    mock_response.headers.get.return_value = "application/json"

    mock_httpx_client = AsyncMock()
    mock_httpx_client.__aenter__.return_value = mock_httpx_client
    mock_httpx_client.__aexit__.return_value = None
    mock_httpx_client.post.return_value = mock_response

    mocker.patch("httpx.AsyncClient", return_value=mock_httpx_client)

    # Act
    options = CustomTokenExchangeOptions(
        subject_token="user-token",
        subject_token_type="urn:ietf:params:oauth:token-type:access_token",
        actor_token="service-token",
        actor_token_type="urn:ietf:params:oauth:token-type:access_token"
    )
    result = await client.custom_token_exchange(options)

    # Assert
    assert result.access_token == "delegated_token"

    # Verify actor params were sent
    call_args = mock_httpx_client.post.call_args
    assert call_args[1]["data"]["actor_token"] == "service-token"
    assert call_args[1]["data"]["actor_token_type"] == "urn:ietf:params:oauth:token-type:access_token"


@pytest.mark.asyncio
async def test_custom_token_exchange_with_organization(mocker):
    """Test token exchange with organization parameter."""
    # Setup
    mock_transaction_store = AsyncMock()
    mock_state_store = AsyncMock()

    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        state_store=mock_state_store,
        transaction_store=mock_transaction_store,
        secret="some-secret"
    )

    mocker.patch.object(
        client,
        "_fetch_oidc_metadata",
        return_value={"token_endpoint": "https://auth0.local/oauth/token"}
    )

    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.json.return_value = {
        "access_token": "org_scoped_token",
        "token_type": "Bearer",
        "expires_in": 3600
    }
    mock_response.headers.get.return_value = "application/json"

    mock_httpx_client = AsyncMock()
    mock_httpx_client.__aenter__.return_value = mock_httpx_client
    mock_httpx_client.__aexit__.return_value = None
    mock_httpx_client.post.return_value = mock_response

    mocker.patch("httpx.AsyncClient", return_value=mock_httpx_client)

    # Act
    options = CustomTokenExchangeOptions(
        subject_token="custom-token",
        subject_token_type="urn:acme:mcp-token",
        organization="org_abc1234"
    )
    result = await client.custom_token_exchange(options)

    # Assert
    assert result.access_token == "org_scoped_token"

    # Verify organization param was sent
    call_args = mock_httpx_client.post.call_args
    assert call_args[1]["data"]["organization"] == "org_abc1234"


@pytest.mark.asyncio
async def test_custom_token_exchange_empty_token():
    """Test that empty/whitespace tokens are rejected."""
    # Setup
    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        secret="some-secret"
    )

    # Act & Assert - empty token
    with pytest.raises(CustomTokenExchangeError) as exc:
        await client.custom_token_exchange(
            CustomTokenExchangeOptions(
                subject_token="   ",
                subject_token_type="urn:acme:mcp-token"
            )
        )
    assert exc.value.code == CustomTokenExchangeErrorCode.INVALID_TOKEN_FORMAT
    assert "empty or whitespace" in str(exc.value).lower()


@pytest.mark.asyncio
async def test_custom_token_exchange_bearer_prefix():
    """Test that tokens with 'Bearer ' prefix are rejected."""
    # Setup
    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        secret="some-secret"
    )

    # Act & Assert
    with pytest.raises(CustomTokenExchangeError) as exc:
        await client.custom_token_exchange(
            CustomTokenExchangeOptions(
                subject_token="Bearer abc123",
                subject_token_type="urn:ietf:params:oauth:token-type:access_token"
            )
        )
    assert exc.value.code == CustomTokenExchangeErrorCode.INVALID_TOKEN_FORMAT
    assert "Bearer" in str(exc.value)


@pytest.mark.asyncio
async def test_custom_token_exchange_missing_actor_token_type():
    """Test that actor_token_type is required when actor_token is provided."""
    # Setup
    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        secret="some-secret"
    )

    # Act & Assert
    with pytest.raises(CustomTokenExchangeError) as exc:
        await client.custom_token_exchange(
            CustomTokenExchangeOptions(
                subject_token="token",
                subject_token_type="urn:acme:token",
                actor_token="actor-token",
                actor_token_type=None
            )
        )
    assert exc.value.code == CustomTokenExchangeErrorCode.MISSING_ACTOR_TOKEN_TYPE
    assert "actor_token_type" in str(exc.value).lower()


@pytest.mark.asyncio
async def test_custom_token_exchange_missing_actor_token():
    """Test that actor_token is required when actor_token_type is provided."""
    # Setup
    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        secret="some-secret"
    )

    # Act & Assert
    with pytest.raises(CustomTokenExchangeError) as exc:
        await client.custom_token_exchange(
            CustomTokenExchangeOptions(
                subject_token="token",
                subject_token_type="urn:acme:token",
                actor_token=None,
                actor_token_type="urn:ietf:params:oauth:token-type:id_token"
            )
        )
    assert exc.value.code == CustomTokenExchangeErrorCode.MISSING_ACTOR_TOKEN
    assert "actor_token" in str(exc.value).lower()


@pytest.mark.asyncio
async def test_custom_token_exchange_empty_subject_token_type():
    """Test that empty/whitespace subject_token_type is rejected locally."""
    # Setup
    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        secret="some-secret"
    )

    # Act & Assert
    with pytest.raises(CustomTokenExchangeError) as exc:
        await client.custom_token_exchange(
            CustomTokenExchangeOptions(
                subject_token="token",
                subject_token_type="   "
            )
        )
    assert exc.value.code == CustomTokenExchangeErrorCode.INVALID_TOKEN_FORMAT
    assert "subject_token_type" in str(exc.value).lower()


@pytest.mark.asyncio
async def test_custom_token_exchange_whitespace_actor_token():
    """Test that a whitespace-only actor_token is rejected locally."""
    # Setup
    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        secret="some-secret"
    )

    # Act & Assert
    with pytest.raises(CustomTokenExchangeError) as exc:
        await client.custom_token_exchange(
            CustomTokenExchangeOptions(
                subject_token="token",
                subject_token_type="urn:acme:token",
                actor_token="   ",
                actor_token_type="urn:ietf:params:oauth:token-type:access_token"
            )
        )
    assert exc.value.code == CustomTokenExchangeErrorCode.INVALID_TOKEN_FORMAT
    assert "actor_token" in str(exc.value).lower()


@pytest.mark.asyncio
async def test_custom_token_exchange_api_error_400(mocker):
    """Test handling of 400 error from Auth0."""
    # Setup
    mock_transaction_store = AsyncMock()
    mock_state_store = AsyncMock()

    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        state_store=mock_state_store,
        transaction_store=mock_transaction_store,
        secret="some-secret"
    )

    mocker.patch.object(
        client,
        "_fetch_oidc_metadata",
        return_value={"token_endpoint": "https://auth0.local/oauth/token"}
    )

    # Mock 400 error response
    mock_response = MagicMock()
    mock_response.status_code = 400
    mock_response.json.return_value = {
        "error": "invalid_grant",
        "error_description": "Subject token is invalid"
    }
    mock_response.headers.get.return_value = "application/json"

    mock_httpx_client = AsyncMock()
    mock_httpx_client.__aenter__.return_value = mock_httpx_client
    mock_httpx_client.__aexit__.return_value = None
    mock_httpx_client.post.return_value = mock_response

    mocker.patch("httpx.AsyncClient", return_value=mock_httpx_client)

    # Act & Assert
    with pytest.raises(CustomTokenExchangeError) as exc:
        await client.custom_token_exchange(
            CustomTokenExchangeOptions(
                subject_token="invalid-token",
                subject_token_type="urn:acme:mcp-token"
            )
        )
    assert exc.value.code == "invalid_grant"
    assert "Subject token is invalid" in str(exc.value)


@pytest.mark.asyncio
async def test_custom_token_exchange_invalid_json_response(mocker):
    """Test handling of non-JSON response from token endpoint."""
    # Setup
    mock_transaction_store = AsyncMock()
    mock_state_store = AsyncMock()

    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        state_store=mock_state_store,
        transaction_store=mock_transaction_store,
        secret="some-secret"
    )

    mocker.patch.object(
        client,
        "_fetch_oidc_metadata",
        return_value={"token_endpoint": "https://auth0.local/oauth/token"}
    )

    # Mock response with invalid JSON
    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.json.side_effect = json.JSONDecodeError("msg", "doc", 0)
    mock_response.headers.get.return_value = "application/json"

    mock_httpx_client = AsyncMock()
    mock_httpx_client.__aenter__.return_value = mock_httpx_client
    mock_httpx_client.__aexit__.return_value = None
    mock_httpx_client.post.return_value = mock_response

    mocker.patch("httpx.AsyncClient", return_value=mock_httpx_client)

    # Act & Assert
    with pytest.raises(CustomTokenExchangeError) as exc:
        await client.custom_token_exchange(
            CustomTokenExchangeOptions(
                subject_token="token",
                subject_token_type="urn:acme:mcp-token"
            )
        )
    assert exc.value.code == CustomTokenExchangeErrorCode.INVALID_RESPONSE
    assert "parse" in str(exc.value).lower()


@pytest.mark.asyncio
async def test_custom_token_exchange_missing_token_endpoint(mocker):
    """Test error when token endpoint is missing from OIDC metadata."""
    # Setup
    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        secret="some-secret"
    )

    # Mock metadata without token_endpoint
    mocker.patch.object(
        client,
        "_fetch_oidc_metadata",
        return_value={"authorization_endpoint": "https://auth0.local/authorize"}
    )

    # Act & Assert
    with pytest.raises(ApiError) as exc:
        await client.custom_token_exchange(
            CustomTokenExchangeOptions(
                subject_token="token",
                subject_token_type="urn:acme:mcp-token"
            )
        )
    assert exc.value.code == "configuration_error"
    assert "token endpoint" in str(exc.value).lower()


@pytest.mark.asyncio
async def test_custom_token_exchange_with_authorization_params(mocker):
    """Test that additional authorization_params are passed through."""
    # Setup
    mock_transaction_store = AsyncMock()
    mock_state_store = AsyncMock()

    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        state_store=mock_state_store,
        transaction_store=mock_transaction_store,
        secret="some-secret"
    )

    mocker.patch.object(
        client,
        "_fetch_oidc_metadata",
        return_value={"token_endpoint": "https://auth0.local/oauth/token"}
    )

    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.json.return_value = {
        "access_token": "token",
        "token_type": "Bearer",
        "expires_in": 3600
    }
    mock_response.headers.get.return_value = "application/json"

    mock_httpx_client = AsyncMock()
    mock_httpx_client.__aenter__.return_value = mock_httpx_client
    mock_httpx_client.__aexit__.return_value = None
    mock_httpx_client.post.return_value = mock_response

    mocker.patch("httpx.AsyncClient", return_value=mock_httpx_client)

    # Act
    await client.custom_token_exchange(
        CustomTokenExchangeOptions(
            subject_token="token",
            subject_token_type="urn:acme:mcp-token",
            authorization_params={"custom_param": "custom_value"}
        )
    )

    # Assert
    call_args = mock_httpx_client.post.call_args
    assert call_args[1]["data"]["custom_param"] == "custom_value"


@pytest.mark.asyncio
async def test_custom_token_exchange_forbidden_params_filtered(mocker):
    """Test that forbidden params cannot be overridden."""
    # Setup
    mock_transaction_store = AsyncMock()
    mock_state_store = AsyncMock()

    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        state_store=mock_state_store,
        transaction_store=mock_transaction_store,
        secret="some-secret"
    )

    mocker.patch.object(
        client,
        "_fetch_oidc_metadata",
        return_value={"token_endpoint": "https://auth0.local/oauth/token"}
    )

    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.json.return_value = {
        "access_token": "token",
        "token_type": "Bearer",
        "expires_in": 3600
    }
    mock_response.headers.get.return_value = "application/json"

    mock_httpx_client = AsyncMock()
    mock_httpx_client.__aenter__.return_value = mock_httpx_client
    mock_httpx_client.__aexit__.return_value = None
    mock_httpx_client.post.return_value = mock_response

    mocker.patch("httpx.AsyncClient", return_value=mock_httpx_client)

    # Act
    await client.custom_token_exchange(
        CustomTokenExchangeOptions(
            subject_token="token",
            subject_token_type="urn:acme:mcp-token",
            authorization_params={
                "grant_type": "malicious_grant",  # Should be filtered
                "client_id": "malicious_client",  # Should be filtered
                "allowed_param": "value"  # Should be allowed
            }
        )
    )

    # Assert
    call_args = mock_httpx_client.post.call_args
    assert call_args[1]["data"]["grant_type"] == "urn:ietf:params:oauth:grant-type:token-exchange"
    assert call_args[1]["data"]["client_id"] == "<client_id>"
    assert call_args[1]["data"]["allowed_param"] == "value"


@pytest.mark.asyncio
async def test_custom_token_exchange_uses_private_key_jwt_assertion(mocker):
    """Custom token exchange authenticates with a client assertion when a signing key is set."""
    private_key = _generate_rsa_private_key_pem()
    client = ServerClient(
        domain="auth0.local",
        client_id="my_client",
        client_assertion_signing_key=private_key,
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        secret="some-secret"
    )
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"token_endpoint": "https://auth0.local/oauth/token", "issuer": "https://auth0.local/"}
    )
    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.json.return_value = {
        "access_token": "at",
        "token_type": "Bearer",
        "expires_in": 3600,
        "issued_token_type": "urn:ietf:params:oauth:token-type:access_token"
    }
    mock_response.headers.get.return_value = "application/json"
    mock_httpx_client = AsyncMock()
    mock_httpx_client.__aenter__.return_value = mock_httpx_client
    mock_httpx_client.__aexit__.return_value = None
    mock_httpx_client.post.return_value = mock_response
    mocker.patch("httpx.AsyncClient", return_value=mock_httpx_client)

    options = CustomTokenExchangeOptions(
        subject_token="custom-token-123",
        subject_token_type="urn:acme:mcp-token",
        audience="https://api.example.com",
    )
    await client.custom_token_exchange(options)

    call_args = mock_httpx_client.post.call_args
    assert call_args[1]["auth"] is None
    assert call_args[1]["data"]["client_assertion_type"] == "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
    assert len(call_args[1]["data"]["client_assertion"].split(".")) == 3


@pytest.mark.asyncio
async def test_custom_token_exchange_caller_cannot_inject_client_assertion(mocker):
    """The denylist drops caller-supplied client_assertion params so they never reach the token endpoint."""
    client = ServerClient(
        domain="auth0.local",
        client_id="my_client",
        client_secret="<client_secret>",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        secret="some-secret"
    )
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"token_endpoint": "https://auth0.local/oauth/token", "issuer": "https://auth0.local/"}
    )
    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.json.return_value = {
        "access_token": "at",
        "token_type": "Bearer",
        "expires_in": 3600,
        "issued_token_type": "urn:ietf:params:oauth:token-type:access_token"
    }
    mock_response.headers.get.return_value = "application/json"
    mock_httpx_client = AsyncMock()
    mock_httpx_client.__aenter__.return_value = mock_httpx_client
    mock_httpx_client.__aexit__.return_value = None
    mock_httpx_client.post.return_value = mock_response
    mocker.patch("httpx.AsyncClient", return_value=mock_httpx_client)

    options = CustomTokenExchangeOptions(
        subject_token="custom-token-123",
        subject_token_type="urn:acme:mcp-token",
        audience="https://api.example.com",
        authorization_params={
            "client_assertion": "attacker-supplied",
            "client_assertion_type": "attacker-type",
        },
    )
    await client.custom_token_exchange(options)

    posted = mock_httpx_client.post.call_args[1]["data"]
    assert "client_assertion" not in posted
    assert "client_assertion_type" not in posted


# Delegation Support


@pytest.mark.asyncio
async def test_custom_token_exchange_surfaces_act_claim(mocker):
    """Actor claim from the ID token is exposed on the response, nesting preserved."""
    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        secret="some-secret"
    )

    mocker.patch.object(
        client, "_fetch_oidc_metadata",
        return_value={
            "token_endpoint": "https://auth0.local/oauth/token",
            "issuer": "https://auth0.local/",
        }
    )
    mocker.patch.object(client, "_get_jwks_cached", return_value={"keys": []})
    mocker.patch.object(client, "_verify_and_decode_jwt", return_value={
        "sub": "user123",
        "iss": "https://auth0.local/",
        "act": {"sub": "agent|abc", "act": {"sub": "svc|xyz"}},
    })

    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.json.return_value = {
        "access_token": "delegated_token",
        "token_type": "Bearer",
        "expires_in": 1800,
        "id_token": "header.payload.sig",
    }
    mock_response.headers.get.return_value = "application/json"

    mock_httpx_client = AsyncMock()
    mock_httpx_client.__aenter__.return_value = mock_httpx_client
    mock_httpx_client.__aexit__.return_value = None
    mock_httpx_client.post.return_value = mock_response
    mocker.patch("httpx.AsyncClient", return_value=mock_httpx_client)

    result = await client.custom_token_exchange(CustomTokenExchangeOptions(
        subject_token="user-token",
        subject_token_type="urn:ietf:params:oauth:token-type:access_token",
        actor_token="service-token",
        actor_token_type="urn:ietf:params:oauth:token-type:access_token",
    ))

    assert result.act == {"sub": "agent|abc", "act": {"sub": "svc|xyz"}}
    assert result.act["act"]["sub"] == "svc|xyz"


@pytest.mark.asyncio
async def test_custom_token_exchange_act_none_when_no_id_token(mocker):
    """A response without an id_token leaves act as None (decode path skipped)."""
    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        secret="some-secret"
    )

    mocker.patch.object(
        client, "_fetch_oidc_metadata",
        return_value={"token_endpoint": "https://auth0.local/oauth/token"}
    )

    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.json.return_value = {
        "access_token": "opaque_token",
        "token_type": "Bearer",
        "expires_in": 1800,
    }
    mock_response.headers.get.return_value = "application/json"

    mock_httpx_client = AsyncMock()
    mock_httpx_client.__aenter__.return_value = mock_httpx_client
    mock_httpx_client.__aexit__.return_value = None
    mock_httpx_client.post.return_value = mock_response
    mocker.patch("httpx.AsyncClient", return_value=mock_httpx_client)

    result = await client.custom_token_exchange(CustomTokenExchangeOptions(
        subject_token="user-token",
        subject_token_type="urn:ietf:params:oauth:token-type:access_token",
        actor_token="service-token",
        actor_token_type="urn:ietf:params:oauth:token-type:access_token",
    ))

    assert result.act is None


@pytest.mark.asyncio
async def test_custom_token_exchange_act_none_when_id_token_undecodable(mocker):
    """A present-but-undecodable id_token leaves act None without failing the exchange."""
    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        secret="some-secret"
    )

    mocker.patch.object(
        client, "_fetch_oidc_metadata",
        return_value={
            "token_endpoint": "https://auth0.local/oauth/token",
            "issuer": "https://auth0.local/",
        }
    )
    mocker.patch.object(client, "_get_jwks_cached", return_value={"keys": []})
    # No matching JWKS key -> _verify_and_decode_jwt raises; must not bubble up.
    mocker.patch.object(
        client, "_verify_and_decode_jwt",
        side_effect=ValueError("No matching key found in JWKS for kid: abc")
    )

    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.json.return_value = {
        "access_token": "delegated_token",
        "token_type": "Bearer",
        "expires_in": 1800,
        "id_token": "header.payload.sig",
    }
    mock_response.headers.get.return_value = "application/json"

    mock_httpx_client = AsyncMock()
    mock_httpx_client.__aenter__.return_value = mock_httpx_client
    mock_httpx_client.__aexit__.return_value = None
    mock_httpx_client.post.return_value = mock_response
    mocker.patch("httpx.AsyncClient", return_value=mock_httpx_client)

    result = await client.custom_token_exchange(CustomTokenExchangeOptions(
        subject_token="user-token",
        subject_token_type="urn:ietf:params:oauth:token-type:access_token",
        actor_token="service-token",
        actor_token_type="urn:ietf:params:oauth:token-type:access_token",
    ))

    # Exchange still succeeds; only the act enrichment is skipped.
    assert result.access_token == "delegated_token"
    assert result.act is None


@pytest.mark.asyncio
async def test_custom_token_exchange_act_dropped_on_issuer_mismatch(mocker):
    """An id_token from an unexpected issuer does not surface its act claim."""
    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        secret="some-secret"
    )

    mocker.patch.object(
        client, "_fetch_oidc_metadata",
        return_value={
            "token_endpoint": "https://auth0.local/oauth/token",
            "issuer": "https://auth0.local/",
        }
    )
    mocker.patch.object(client, "_get_jwks_cached", return_value={"keys": []})
    mocker.patch.object(client, "_verify_and_decode_jwt", return_value={
        "sub": "user123",
        "iss": "https://evil.example.com/",
        "act": {"sub": "agent|abc"},
    })

    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.json.return_value = {
        "access_token": "delegated_token",
        "token_type": "Bearer",
        "expires_in": 1800,
        "id_token": "header.payload.sig",
    }
    mock_response.headers.get.return_value = "application/json"

    mock_httpx_client = AsyncMock()
    mock_httpx_client.__aenter__.return_value = mock_httpx_client
    mock_httpx_client.__aexit__.return_value = None
    mock_httpx_client.post.return_value = mock_response
    mocker.patch("httpx.AsyncClient", return_value=mock_httpx_client)

    result = await client.custom_token_exchange(CustomTokenExchangeOptions(
        subject_token="user-token",
        subject_token_type="urn:ietf:params:oauth:token-type:access_token",
        actor_token="service-token",
        actor_token_type="urn:ietf:params:oauth:token-type:access_token",
    ))

    assert result.act is None

@pytest.mark.asyncio
async def test_custom_token_exchange_uses_mtls_token_endpoint(mocker):
    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        use_mtls=True,
        ssl_context=ssl.create_default_context(),
        secret="some-secret",
    )
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={
            "token_endpoint": "https://auth0.local/oauth/token",
            "mtls_endpoint_aliases": {"token_endpoint": "https://mtls.auth0.local/oauth/token"},
        },
    )
    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.json.return_value = {
        "access_token": "at",
        "token_type": "Bearer",
        "expires_in": 3600,
        "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
    }
    mock_response.headers.get.return_value = "application/json"
    mock_httpx_client = AsyncMock()
    mock_httpx_client.__aenter__.return_value = mock_httpx_client
    mock_httpx_client.__aexit__.return_value = None
    mock_httpx_client.post.return_value = mock_response
    mocker.patch("httpx.AsyncClient", return_value=mock_httpx_client)

    await client.custom_token_exchange(CustomTokenExchangeOptions(
        subject_token="custom-token",
        subject_token_type="urn:acme:token",
        audience="https://api.example.com",
    ))

    assert mock_httpx_client.post.call_args[0][0] == "https://mtls.auth0.local/oauth/token"
    assert "client_secret" not in mock_httpx_client.post.call_args.kwargs["data"]


# =============================================================================
# Login with Custom Token Exchange Tests
# =============================================================================

@pytest.mark.asyncio
async def test_login_with_custom_token_exchange_success(mocker):
    """Test successful login with custom token exchange."""
    # Setup
    mock_transaction_store = AsyncMock()
    mock_state_store = AsyncMock()

    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        state_store=mock_state_store,
        transaction_store=mock_transaction_store,
        secret="some-secret"
    )

    mocker.patch.object(
        client,
        "_fetch_oidc_metadata",
        return_value={
            "token_endpoint": "https://auth0.local/oauth/token",
            "issuer": "https://auth0.local/",
        }
    )

    # Mock JWKS fetch
    mocker.patch.object(
        client,
        "_get_jwks_cached",
        return_value={"keys": []}
    )

    # Mock token exchange response with ID token
    id_token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyMTIzIiwibmFtZSI6IkpvaG4gRG9lIiwic2lkIjoic2Vzc2lvbjEyMyJ9.fake"
    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.json.return_value = {
        "access_token": "exchanged_token",
        "token_type": "Bearer",
        "expires_in": 3600,
        "id_token": id_token,
        "refresh_token": "refresh_token_123"
    }
    mock_response.headers.get.return_value = "application/json"

    mock_httpx_client = AsyncMock()
    mock_httpx_client.__aenter__.return_value = mock_httpx_client
    mock_httpx_client.__aexit__.return_value = None
    mock_httpx_client.post.return_value = mock_response

    mocker.patch("httpx.AsyncClient", return_value=mock_httpx_client)

    # Mock ID token verification (signature + decode)
    mocker.patch.object(client, "_verify_and_decode_jwt", return_value={
        "sub": "user123",
        "name": "John Doe",
        "sid": "session123",
        "iss": "https://auth0.local/"
    })

    # Act
    result = await client.login_with_custom_token_exchange(
        LoginWithCustomTokenExchangeOptions(
            subject_token="custom-token",
            subject_token_type="urn:acme:mcp-token",
            audience="https://api.example.com"
        )
    )

    # Assert
    assert result.state_data is not None
    assert result.state_data["user"]["sub"] == "user123"
    assert result.state_data["user"]["name"] == "John Doe"
    assert result.state_data["id_token"] == id_token
    assert result.state_data["refresh_token"] == "refresh_token_123"
    assert len(result.state_data["token_sets"]) == 1
    assert result.state_data["token_sets"][0]["access_token"] == "exchanged_token"
    assert result.state_data["internal"]["sid"] == "session123"

    # Verify state was stored
    mock_state_store.set.assert_awaited_once()


@pytest.mark.asyncio
async def test_login_with_custom_token_exchange_no_id_token(mocker):
    """Test login when no ID token is returned."""
    # Setup
    mock_transaction_store = AsyncMock()
    mock_state_store = AsyncMock()

    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        state_store=mock_state_store,
        transaction_store=mock_transaction_store,
        secret="some-secret"
    )

    mocker.patch.object(
        client,
        "_fetch_oidc_metadata",
        return_value={"token_endpoint": "https://auth0.local/oauth/token"}
    )

    # Mock token exchange response without ID token
    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.json.return_value = {
        "access_token": "exchanged_token",
        "token_type": "Bearer",
        "expires_in": 3600
    }
    mock_response.headers.get.return_value = "application/json"

    mock_httpx_client = AsyncMock()
    mock_httpx_client.__aenter__.return_value = mock_httpx_client
    mock_httpx_client.__aexit__.return_value = None
    mock_httpx_client.post.return_value = mock_response

    mocker.patch("httpx.AsyncClient", return_value=mock_httpx_client)

    # Act
    result = await client.login_with_custom_token_exchange(
        LoginWithCustomTokenExchangeOptions(
            subject_token="custom-token",
            subject_token_type="urn:acme:mcp-token"
        )
    )

    # Assert - user should be None, but session should be created
    assert result.state_data["user"] is None
    assert result.state_data["id_token"] is None
    assert len(result.state_data["token_sets"]) == 1
    assert "sid" in result.state_data["internal"]

    # Verify state was stored
    mock_state_store.set.assert_awaited_once()


@pytest.mark.asyncio
async def test_login_with_custom_token_exchange_failure_propagates(mocker):
    """Test that token exchange failures are propagated."""
    # Setup
    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        secret="some-secret"
    )

    mocker.patch.object(
        client,
        "_fetch_oidc_metadata",
        return_value={"token_endpoint": "https://auth0.local/oauth/token"}
    )

    # Mock 401 error
    mock_response = MagicMock()
    mock_response.status_code = 401
    mock_response.json.return_value = {
        "error": "unauthorized",
        "error_description": "Invalid credentials"
    }
    mock_response.headers.get.return_value = "application/json"

    mock_httpx_client = AsyncMock()
    mock_httpx_client.__aenter__.return_value = mock_httpx_client
    mock_httpx_client.__aexit__.return_value = None
    mock_httpx_client.post.return_value = mock_response

    mocker.patch("httpx.AsyncClient", return_value=mock_httpx_client)

    # Act & Assert
    with pytest.raises(CustomTokenExchangeError) as exc:
        await client.login_with_custom_token_exchange(
            LoginWithCustomTokenExchangeOptions(
                subject_token="invalid-token",
                subject_token_type="urn:acme:mcp-token"
            )
        )
    assert exc.value.code == "unauthorized"


@pytest.mark.asyncio
async def test_login_with_custom_token_exchange_persists_act_on_user(mocker):
    """The act claim from the ID token is persisted on the session user."""
    mock_state_store = AsyncMock()
    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        state_store=mock_state_store,
        transaction_store=AsyncMock(),
        secret="some-secret"
    )

    mocker.patch.object(
        client, "_fetch_oidc_metadata",
        return_value={
            "token_endpoint": "https://auth0.local/oauth/token",
            "issuer": "https://auth0.local/",
        }
    )
    mocker.patch.object(client, "_get_jwks_cached", return_value={"keys": []})
    mocker.patch.object(client, "_verify_and_decode_jwt", return_value={
        "sub": "user123",
        "iss": "https://auth0.local/",
        "act": {"sub": "agent|abc", "act": {"sub": "svc|xyz"}},
    })

    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.json.return_value = {
        "access_token": "exchanged_token",
        "token_type": "Bearer",
        "expires_in": 3600,
        "id_token": "header.payload.sig",
    }
    mock_response.headers.get.return_value = "application/json"

    mock_httpx_client = AsyncMock()
    mock_httpx_client.__aenter__.return_value = mock_httpx_client
    mock_httpx_client.__aexit__.return_value = None
    mock_httpx_client.post.return_value = mock_response
    mocker.patch("httpx.AsyncClient", return_value=mock_httpx_client)

    result = await client.login_with_custom_token_exchange(
        LoginWithCustomTokenExchangeOptions(
            subject_token="custom-token",
            subject_token_type="urn:acme:mcp-token",
            actor_token="service-token",
            actor_token_type="urn:ietf:params:oauth:token-type:access_token",
        )
    )

    assert result.state_data["user"]["act"] == {"sub": "agent|abc", "act": {"sub": "svc|xyz"}}


def test_state_merge_preserves_user_act_claim():
    """The state merge used on refresh must not drop the user's act claim."""
    state_data = {
        "user": {"sub": "user123", "act": {"sub": "agent|abc"}},
        "id_token": "old.jwt",
        "refresh_token": "rt",
        "token_sets": [{"audience": "aud1", "access_token": "at", "scope": "openid", "expires_at": 0}],
        "internal": {"sid": "s", "created_at": 0},
    }
    # Refresh-token grants do not re-emit the act claim.
    refresh_response = {
        "access_token": "new_at",
        "id_token": "new.jwt",
        "scope": "openid",
        "expires_in": 3600,
    }

    updated = State.update_state_data("aud1", state_data, refresh_response)

    assert updated["user"]["act"] == {"sub": "agent|abc"}


# =============================================================================
# Session Transfer Token (STT) Tests
# =============================================================================

# Fixed wire-protocol URNs, pinned as literals so a bad edit to the SDK constants is caught.
STT_URN = "urn:auth0:params:oauth:token-type:session_transfer_token"
ID_TOKEN_URN = "urn:ietf:params:oauth:token-type:id_token"


def _stt_base_client():
    """A bare ServerClient for STT tests (no network/session mocking)."""
    return ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        secret="some-secret",
    )


def _stt_client(mocker, *, exchange_response=None):
    """A ServerClient with the token endpoint mocked, returning (client, post_mock)."""
    client = _stt_base_client()
    mocker.patch.object(
        client, "_fetch_oidc_metadata",
        return_value={"token_endpoint": "https://auth0.local/oauth/token"},
    )
    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.json.return_value = exchange_response or {
        "access_token": "the-stt",
        "token_type": "N_A",
        "expires_in": 60,
        "scope": "openid profile",
        "issued_token_type": STT_URN,
    }
    mock_response.headers.get.return_value = "application/json"

    post_mock = AsyncMock()
    post_mock.__aenter__.return_value = post_mock
    post_mock.__aexit__.return_value = None
    post_mock.post.return_value = mock_response
    mocker.patch("httpx.AsyncClient", return_value=post_mock)
    return client, post_mock


@pytest.mark.asyncio
async def test_request_session_transfer_token_success(mocker):
    """Returns a SessionTransferTokenResult with the STT and session_transfer audience."""
    client, post_mock = _stt_client(mocker)

    result = await client.request_session_transfer_token(
        subject_token="subj",
        subject_token_type="urn:acme:customer-subject",
        actor_token="agent-id-token",
    )

    assert isinstance(result, SessionTransferTokenResult)
    assert result.session_transfer_token == "the-stt"
    assert result.issued_token_type == STT_URN
    assert result.expires_in == 60

    data = post_mock.post.call_args[1]["data"]
    assert data["audience"] == "urn:auth0.local:session_transfer"
    assert data["grant_type"] == "urn:ietf:params:oauth:grant-type:token-exchange"


@pytest.mark.asyncio
async def test_request_session_transfer_token_sources_actor_from_session(mocker):
    """When actor_token is omitted, the agent session's ID token is used as the actor."""
    client, post_mock = _stt_client(mocker)
    client._state_store.get.return_value = {"id_token": "session-id-token"}
    mocker.patch.object(client, "_is_id_token_usable", return_value=True)

    await client.request_session_transfer_token(
        subject_token="subj",
        subject_token_type="urn:acme:customer-subject",
    )

    data = post_mock.post.call_args[1]["data"]
    assert data["actor_token"] == "session-id-token"
    assert data["actor_token_type"] == ID_TOKEN_URN


@pytest.mark.asyncio
async def test_request_session_transfer_token_explicit_actor_overrides_session(mocker):
    """An explicit actor_token wins and the session is never read."""
    client, post_mock = _stt_client(mocker)

    await client.request_session_transfer_token(
        subject_token="subj",
        subject_token_type="urn:acme:customer-subject",
        actor_token="explicit-actor",
    )

    client._state_store.get.assert_not_called()
    assert post_mock.post.call_args[1]["data"]["actor_token"] == "explicit-actor"


@pytest.mark.asyncio
async def test_request_session_transfer_token_refreshes_expired_session_token(mocker):
    """A stale session ID token is refreshed and the fresh token is used as the actor."""
    client, post_mock = _stt_client(mocker)
    client._state_store.get.return_value = {"id_token": "stale", "refresh_token": "rt"}
    # First check (stale) fails, second (refreshed) passes.
    mocker.patch.object(client, "_is_id_token_usable", side_effect=[False, True])
    mocker.patch.object(
        client, "get_token_by_refresh_token",
        return_value={"id_token": "fresh-id-token", "access_token": "a", "expires_in": 3600},
    )

    await client.request_session_transfer_token(
        subject_token="subj",
        subject_token_type="urn:acme:customer-subject",
    )

    assert post_mock.post.call_args[1]["data"]["actor_token"] == "fresh-id-token"


@pytest.mark.asyncio
async def test_request_session_transfer_token_never_persists_stt(mocker):
    """The mint is stateless: the one-shot STT must never be written to the session store."""
    client, _ = _stt_client(mocker)

    await client.request_session_transfer_token(
        subject_token="subj",
        subject_token_type="urn:acme:customer-subject",
        actor_token="explicit-actor",
    )

    client._state_store.set.assert_not_called()


@pytest.mark.asyncio
async def test_request_session_transfer_token_blank_actor_rejected(mocker):
    """A passed-but-blank actor_token is a bug, not a fallback signal."""
    client, _ = _stt_client(mocker)

    with pytest.raises(CustomTokenExchangeError) as exc:
        await client.request_session_transfer_token(
            subject_token="subj",
            subject_token_type="urn:acme:customer-subject",
            actor_token="   ",
        )
    assert exc.value.code == CustomTokenExchangeErrorCode.INVALID_TOKEN_FORMAT


@pytest.mark.asyncio
async def test_request_session_transfer_token_no_actor_raises_before_network(mocker):
    """No explicit actor and no usable session token fails client-side with ACTOR_UNAVAILABLE."""
    client, post_mock = _stt_client(mocker)
    client._state_store.get.return_value = None

    with pytest.raises(CustomTokenExchangeError) as exc:
        await client.request_session_transfer_token(
            subject_token="subj",
            subject_token_type="urn:acme:customer-subject",
        )
    assert exc.value.code == CustomTokenExchangeErrorCode.ACTOR_UNAVAILABLE
    post_mock.post.assert_not_called()


def test_build_session_transfer_redirect_encodes_and_includes_organization():
    """The redirect URL carries a URL-encoded STT and the organization when present."""
    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        secret="some-secret",
    )
    result = SessionTransferTokenResult(
        session_transfer_token="a b/c+d",
        issued_token_type=STT_URN,
        expires_in=60,
    )

    url = client.build_session_transfer_redirect(
        "https://app.example.com/auth/login", result, organization="org_globex"
    )

    query = parse_qs(urlparse(url).query)
    assert query["session_transfer_token"] == ["a b/c+d"]  # parse_qs decodes; encoding happened on the wire
    assert query["organization"] == ["org_globex"]
    assert "a+b" in url or "a%20b" in url  # the raw URL is encoded


def test_build_session_transfer_redirect_omits_organization_when_absent():
    """No organization is passed → the parameter is absent, not empty."""
    result = SessionTransferTokenResult(
        session_transfer_token="stt", issued_token_type=STT_URN, expires_in=60
    )

    url = _stt_base_client().build_session_transfer_redirect(
        "https://app.example.com/auth/login", result
    )

    query = parse_qs(urlparse(url).query)
    assert query["session_transfer_token"] == ["stt"]
    assert "organization" not in query


def test_build_session_transfer_redirect_appends_to_existing_query():
    """A target login URL that already has a query string gets the STT appended with '&'."""
    result = SessionTransferTokenResult(
        session_transfer_token="stt", issued_token_type=STT_URN, expires_in=60
    )

    url = _stt_base_client().build_session_transfer_redirect(
        "https://app.example.com/auth/login?returnTo=/home", result
    )

    assert url.count("?") == 1
    query = parse_qs(urlparse(url).query)
    assert query["returnTo"] == ["/home"]
    assert query["session_transfer_token"] == ["stt"]


def _stt_result():
    return SessionTransferTokenResult(
        session_transfer_token="stt", issued_token_type=STT_URN, expires_in=60
    )


def test_build_session_transfer_redirect_allows_http_for_localhost():
    """http is allowed for localhost (local dev)."""
    url = _stt_base_client().build_session_transfer_redirect(
        "http://localhost:3000/auth/login", _stt_result())
    assert "session_transfer_token=stt" in url


def test_build_session_transfer_redirect_allows_http_for_127_0_0_1():
    """http is allowed for the 127.0.0.1 loopback address."""
    url = _stt_base_client().build_session_transfer_redirect(
        "http://127.0.0.1:3000/auth/login", _stt_result())
    assert "session_transfer_token=stt" in url


def test_build_session_transfer_redirect_rejects_non_https():
    """A non-loopback http target is rejected - the STT must not ride an insecure URL."""
    with pytest.raises(InvalidArgumentError):
        _stt_base_client().build_session_transfer_redirect(
            "http://app.example.com/auth/login", _stt_result())


def test_build_session_transfer_redirect_rejects_non_absolute():
    """A non-absolute target URL is rejected."""
    with pytest.raises(InvalidArgumentError):
        _stt_base_client().build_session_transfer_redirect("app.example.com/auth/login", _stt_result())


def test_build_session_transfer_redirect_rejects_blank_target():
    """A blank target URL is rejected."""
    with pytest.raises(MissingRequiredArgumentError):
        _stt_base_client().build_session_transfer_redirect("   ", _stt_result())


def test_build_session_transfer_redirect_rejects_fragment():
    """A fragment is rejected - it would swallow the STT query param, dropping the token."""
    with pytest.raises(InvalidArgumentError):
        _stt_base_client().build_session_transfer_redirect(
            "https://app.example.com/auth/login#section", _stt_result())


def test_build_session_transfer_redirect_rejects_blank_organization():
    """A blank organization fails fast rather than being forwarded as an empty param."""
    with pytest.raises(InvalidArgumentError):
        _stt_base_client().build_session_transfer_redirect(
            "https://app.example.com/auth/login", _stt_result(), organization="  ")


@pytest.mark.asyncio
async def test_request_session_transfer_token_forwards_organization_on_mint(mocker):
    """A provided organization is forwarded onto the mint request."""
    client, post_mock = _stt_client(mocker)

    await client.request_session_transfer_token(
        subject_token="subj", subject_token_type="urn:acme:sub", actor_token="a",
        organization="org_abc123",
    )

    assert post_mock.post.call_args[1]["data"]["organization"] == "org_abc123"


@pytest.mark.asyncio
async def test_request_session_transfer_token_omits_organization_when_absent(mocker):
    """No organization passed → the parameter is absent from the mint request, not empty."""
    client, post_mock = _stt_client(mocker)

    await client.request_session_transfer_token(
        subject_token="subj", subject_token_type="urn:acme:sub", actor_token="a",
    )

    assert "organization" not in post_mock.post.call_args[1]["data"]


@pytest.mark.asyncio
async def test_request_session_transfer_token_rejects_blank_organization_before_refresh(mocker):
    """A blank organization is rejected before the expired session is refreshed or persisted."""
    client, post_mock = _stt_client(mocker)
    client._state_store.get.return_value = {"id_token": "stale", "refresh_token": "rt"}
    usable = mocker.patch.object(client, "_is_id_token_usable")
    refresh = mocker.patch.object(client, "get_token_by_refresh_token")

    with pytest.raises(InvalidArgumentError):
        await client.request_session_transfer_token(
            subject_token="subj", subject_token_type="urn:acme:sub",
            organization="   ",
        )

    refresh.assert_not_called()
    usable.assert_not_called()
    client._state_store.set.assert_not_called()
    post_mock.post.assert_not_called()


@pytest.mark.asyncio
async def test_request_session_transfer_token_surfaces_server_issued_token_type(mocker):
    """A non-STT issued_token_type is surfaced verbatim, never fabricated as the STT URN."""
    client, _ = _stt_client(mocker, exchange_response={
        "access_token": "tok", "token_type": "Bearer", "expires_in": 300,
        "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
    })

    result = await client.request_session_transfer_token(
        subject_token="subj", subject_token_type="urn:acme:sub", actor_token="a",
    )

    assert result.issued_token_type == "urn:ietf:params:oauth:token-type:access_token"


@pytest.mark.asyncio
async def test_request_session_transfer_token_empty_issued_token_type_when_absent(mocker):
    """When the server omits issued_token_type, the result carries an empty string, not the URN."""
    client, _ = _stt_client(mocker, exchange_response={
        "access_token": "tok", "token_type": "N_A", "expires_in": 60,
    })

    result = await client.request_session_transfer_token(
        subject_token="subj", subject_token_type="urn:acme:sub", actor_token="a",
    )

    assert result.issued_token_type == ""


@pytest.mark.asyncio
async def test_request_session_transfer_token_blank_subject_token_rejected_before_network(mocker):
    """A blank subject_token fails with INVALID_TOKEN_FORMAT before any network call."""
    client, post_mock = _stt_client(mocker)
    with pytest.raises(CustomTokenExchangeError) as exc:
        await client.request_session_transfer_token(
            subject_token="   ", subject_token_type="urn:acme:sub", actor_token="a")
    assert exc.value.code == CustomTokenExchangeErrorCode.INVALID_TOKEN_FORMAT
    post_mock.post.assert_not_called()


@pytest.mark.asyncio
async def test_request_session_transfer_token_blank_subject_token_type_rejected(mocker):
    """A blank subject_token_type fails with INVALID_TOKEN_FORMAT before any network call."""
    client, post_mock = _stt_client(mocker)
    with pytest.raises(CustomTokenExchangeError) as exc:
        await client.request_session_transfer_token(
            subject_token="subj", subject_token_type="   ", actor_token="a")
    assert exc.value.code == CustomTokenExchangeErrorCode.INVALID_TOKEN_FORMAT
    post_mock.post.assert_not_called()


@pytest.mark.asyncio
async def test_request_session_transfer_token_refresh_without_id_token_is_unavailable(mocker):
    """A refresh that returns no ID token leaves no usable actor -> ACTOR_UNAVAILABLE."""
    client, _ = _stt_client(mocker)
    client._state_store.get.return_value = {"id_token": "stale", "refresh_token": "rt"}
    mocker.patch.object(client, "_is_id_token_usable", return_value=False)
    mocker.patch.object(client, "get_token_by_refresh_token",
                        return_value={"access_token": "a", "expires_in": 3600})  # no id_token

    with pytest.raises(CustomTokenExchangeError) as exc:
        await client.request_session_transfer_token(
            subject_token="subj", subject_token_type="urn:acme:sub",
        )
    assert exc.value.code == CustomTokenExchangeErrorCode.ACTOR_UNAVAILABLE


@pytest.mark.asyncio
async def test_request_session_transfer_token_surfaces_server_error(mocker):
    """A server 400 surfaces as CustomTokenExchangeError carrying the server's error/description."""
    client, post_mock = _stt_client(mocker)
    post_mock.post.return_value.status_code = 400
    post_mock.post.return_value.json.return_value = {
        "error": "invalid_request",
        "error_description": "setActor is required when requesting a session transfer token via token exchange.",
    }

    with pytest.raises(CustomTokenExchangeError) as exc:
        await client.request_session_transfer_token(
            subject_token="subj", subject_token_type="urn:acme:sub", actor_token="a",
        )
    assert exc.value.code == "invalid_request"
    assert "setActor is required" in str(exc.value)


@pytest.mark.asyncio
async def test_request_session_transfer_token_rejects_cross_domain_session_in_resolver_mode(mocker):
    """In resolver mode, an actor is not sourced from a session on a different domain."""
    async def resolver(context):
        return "tenant-a.auth0.com"

    client = ServerClient(
        domain=resolver, client_id="<client_id>", client_secret="<client_secret>",
        state_store=AsyncMock(), transaction_store=AsyncMock(), secret="some-secret",
    )
    client._state_store.get.return_value = {"id_token": "t", "domain": "tenant-b.auth0.com"}

    with pytest.raises(CustomTokenExchangeError) as exc:
        await client.request_session_transfer_token(
            subject_token="subj", subject_token_type="urn:acme:sub",
            store_options={"request": None, "response": None},
        )
    assert exc.value.code == CustomTokenExchangeErrorCode.ACTOR_UNAVAILABLE


# =============================================================================
# OIDC Metadata and JWKS Fetching Tests
# =============================================================================


@pytest.mark.asyncio
async def test_fetch_jwks_success():
    """Test successful JWKS fetch from URI."""
    client = ServerClient(
        domain="tenant.auth0.com",
        client_id="test_client",
        client_secret="test_secret",
        secret="test_secret_key_32_chars_long!!",
        transaction_store=AsyncMock(),
        state_store=AsyncMock()
    )

    mock_jwks = {
        "keys": [
            {
                "kty": "RSA",
                "use": "sig",
                "kid": "test-key-id",
                "n": "test-modulus",
                "e": "AQAB"
            }
        ]
    }

    # Mock httpx client
    mock_response = MagicMock()
    mock_response.json.return_value = mock_jwks
    mock_response.raise_for_status = MagicMock()

    mock_client = AsyncMock()
    mock_client.__aenter__.return_value = mock_client
    mock_client.__aexit__.return_value = None
    mock_client.get.return_value = mock_response

    with patch('httpx.AsyncClient', return_value=mock_client):
        jwks = await client._fetch_jwks("https://tenant.auth0.com/.well-known/jwks.json")

    assert jwks == mock_jwks
    assert "keys" in jwks
    mock_client.get.assert_awaited_once_with("https://tenant.auth0.com/.well-known/jwks.json")


@pytest.mark.asyncio
async def test_fetch_jwks_failure():
    """Test JWKS fetch failure raises ApiError."""
    client = ServerClient(
        domain="tenant.auth0.com",
        client_id="test_client",
        client_secret="test_secret",
        secret="test_secret_key_32_chars_long!!",
        transaction_store=AsyncMock(),
        state_store=AsyncMock()
    )

    # Mock httpx client to raise exception
    mock_client = AsyncMock()
    mock_client.__aenter__.return_value = mock_client
    mock_client.__aexit__.return_value = None
    mock_client.get.side_effect = Exception("Network error")

    with patch('httpx.AsyncClient', return_value=mock_client):
        with pytest.raises(ApiError, match="Failed to fetch JWKS"):
            await client._fetch_jwks("https://tenant.auth0.com/.well-known/jwks.json")


@pytest.mark.asyncio
async def test_oidc_metadata_caching():
    """Test OIDC metadata is cached and reused."""
    client = ServerClient(
        domain="tenant.auth0.com",
        client_id="test_client",
        client_secret="test_secret",
        secret="test_secret_key_32_chars_long!!",
        transaction_store=AsyncMock(),
        state_store=AsyncMock()
    )

    mock_metadata = {
        "issuer": "https://tenant.auth0.com/",
        "authorization_endpoint": "https://tenant.auth0.com/authorize",
        "token_endpoint": "https://tenant.auth0.com/oauth/token",
        "jwks_uri": "https://tenant.auth0.com/.well-known/jwks.json"
    }

    # Mock _fetch_oidc_metadata to track calls
    fetch_count = 0
    async def mock_fetch(domain):
        nonlocal fetch_count
        fetch_count += 1
        return mock_metadata

    client._fetch_oidc_metadata = mock_fetch

    # First call - should fetch
    result1 = await client._get_oidc_metadata_cached("tenant.auth0.com")
    assert result1 == mock_metadata
    assert fetch_count == 1
    first_fetch_count = fetch_count

    # Second call - should use cache
    result2 = await client._get_oidc_metadata_cached("tenant.auth0.com")
    assert result2 == mock_metadata
    assert fetch_count == first_fetch_count  # Should NOT increment

    # Verify cache contains data
    assert "tenant.auth0.com" in client._discovery_cache
    assert client._discovery_cache["tenant.auth0.com"]["metadata"] == mock_metadata


@pytest.mark.asyncio
async def test_oidc_metadata_cache_expiration():
    """Test OIDC metadata cache expires after TTL."""
    client = ServerClient(
        domain="tenant.auth0.com",
        client_id="test_client",
        client_secret="test_secret",
        secret="test_secret_key_32_chars_long!!",
        transaction_store=AsyncMock(),
        state_store=AsyncMock()
    )

    # Set short TTL for testing
    client._cache_ttl = 1  # 1 second

    mock_metadata = {
        "issuer": "https://tenant.auth0.com/",
        "jwks_uri": "https://tenant.auth0.com/.well-known/jwks.json"
    }

    fetch_count = 0
    async def mock_fetch(domain):
        nonlocal fetch_count
        fetch_count += 1
        return mock_metadata

    client._fetch_oidc_metadata = mock_fetch

    # First call
    await client._get_oidc_metadata_cached("tenant.auth0.com")
    assert fetch_count == 1

    # Wait for cache to expire
    time.sleep(1.1)

    # Second call after expiration - should fetch again
    await client._get_oidc_metadata_cached("tenant.auth0.com")
    assert fetch_count == 2


@pytest.mark.asyncio
async def test_jwks_caching():
    """Test JWKS is cached and reused."""
    client = ServerClient(
        domain="tenant.auth0.com",
        client_id="test_client",
        client_secret="test_secret",
        secret="test_secret_key_32_chars_long!!",
        transaction_store=AsyncMock(),
        state_store=AsyncMock()
    )

    mock_metadata = {
        "issuer": "https://tenant.auth0.com/",
        "jwks_uri": "https://tenant.auth0.com/.well-known/jwks.json"
    }

    mock_jwks = {
        "keys": [{"kty": "RSA", "kid": "key1"}]
    }

    # Mock the fetch methods
    client._get_oidc_metadata_cached = AsyncMock(return_value=mock_metadata)

    fetch_count = 0
    async def mock_fetch_jwks(uri):
        nonlocal fetch_count
        fetch_count += 1
        return mock_jwks

    client._fetch_jwks = mock_fetch_jwks

    # First call - should fetch
    result1 = await client._get_jwks_cached("tenant.auth0.com", mock_metadata)
    assert result1 == mock_jwks
    assert fetch_count == 1
    first_fetch_count = fetch_count

    # Second call - should use cache
    result2 = await client._get_jwks_cached("tenant.auth0.com", mock_metadata)
    assert result2 == mock_jwks
    assert fetch_count == first_fetch_count  # Should NOT increment


@pytest.mark.asyncio
async def test_jwks_cache_size_limit():
    """Test JWKS cache enforces max size limit with LRU eviction."""
    client = ServerClient(
        domain="tenant.auth0.com",
        client_id="test_client",
        client_secret="test_secret",
        secret="test_secret_key_32_chars_long!!",
        transaction_store=AsyncMock(),
        state_store=AsyncMock()
    )

    # Set small cache size for testing
    client._cache_max_entries = 3

    mock_jwks = {"keys": [{"kty": "RSA"}]}

    # Mock methods
    async def mock_fetch_metadata(domain):
        return {"jwks_uri": f"https://{domain}/.well-known/jwks.json"}

    async def mock_fetch_jwks(uri):
        return mock_jwks

    client._fetch_oidc_metadata = mock_fetch_metadata
    client._fetch_jwks = mock_fetch_jwks

    # Fill cache to limit
    await client._get_jwks_cached("domain1.auth0.com")
    await client._get_jwks_cached("domain2.auth0.com")
    await client._get_jwks_cached("domain3.auth0.com")

    assert len(client._discovery_cache) == 3
    assert "domain1.auth0.com" in client._discovery_cache

    # Add one more - should evict oldest (domain1)
    await client._get_jwks_cached("domain4.auth0.com")

    assert len(client._discovery_cache) == 3
    assert "domain1.auth0.com" not in client._discovery_cache  # Evicted
    assert "domain4.auth0.com" in client._discovery_cache


@pytest.mark.asyncio
async def test_jwks_missing_uri_raises_error():
    """Test that missing jwks_uri in metadata raises ApiError."""
    client = ServerClient(
        domain="tenant.auth0.com",
        client_id="test_client",
        client_secret="test_secret",
        secret="test_secret_key_32_chars_long!!",
        transaction_store=AsyncMock(),
        state_store=AsyncMock()
    )

    # Metadata WITHOUT jwks_uri
    mock_metadata_no_jwks_uri = {
        "issuer": "https://tenant.auth0.com/",
        "authorization_endpoint": "https://tenant.auth0.com/authorize"
        # No jwks_uri
    }

    client._get_oidc_metadata_cached = AsyncMock(return_value=mock_metadata_no_jwks_uri)

    # Should raise ApiError when jwks_uri is missing
    with pytest.raises(ApiError) as exc_info:
        await client._get_jwks_cached("tenant.auth0.com")

    assert exc_info.value.code == "missing_jwks_uri"
    assert "non-RFC-compliant" in str(exc_info.value)


@pytest.mark.asyncio
async def test_metadata_cache_size_limit():
    """Test OIDC metadata cache enforces max size limit."""
    client = ServerClient(
        domain="tenant.auth0.com",
        client_id="test_client",
        client_secret="test_secret",
        secret="test_secret_key_32_chars_long!!",
        transaction_store=AsyncMock(),
        state_store=AsyncMock()
    )

    client._cache_max_entries = 2

    async def mock_fetch(domain):
        return {"issuer": f"https://{domain}/"}

    client._fetch_oidc_metadata = mock_fetch

    # Fill cache
    await client._get_oidc_metadata_cached("domain1.auth0.com")
    await client._get_oidc_metadata_cached("domain2.auth0.com")

    assert len(client._discovery_cache) == 2

    # Add third - should evict first
    await client._get_oidc_metadata_cached("domain3.auth0.com")

    assert len(client._discovery_cache) == 2
    assert "domain1.auth0.com" not in client._discovery_cache
    assert "domain3.auth0.com" in client._discovery_cache


# =============================================================================
# JWKS Signature Verification Tests
# =============================================================================


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _make_jwks_verify_client() -> ServerClient:
    return ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        secret="test_secret_key_32_chars_long!!",
        transaction_store=AsyncMock(),
        state_store=AsyncMock(),
    )


def _rsa_signing_material(kid: str):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk_dict = jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key(), as_dict=True)
    jwk_dict.update({"kid": kid, "alg": "RS256", "use": "sig"})
    return key, jwk_dict


def _ml_dsa_jwk(kid: str) -> dict:
    public_key = mldsa.MLDSA65PrivateKey.generate().public_key()
    raw = public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return {"kty": "AKP", "alg": "ML-DSA-65", "kid": kid, "pub": _b64url(raw)}


def _jwt_claims() -> dict:
    now = int(time.time())
    return {"iss": "https://auth0.local/", "aud": "<client_id>", "sub": "user-1",
            "iat": now, "exp": now + 300}


def _ml_dsa_header_token(kid: str) -> str:
    header = _b64url(json.dumps({"alg": "ML-DSA-65", "typ": "JWT", "kid": kid}).encode())
    payload = _b64url(json.dumps(_jwt_claims()).encode())
    return f"{header}.{payload}.{_b64url(b'0' * 3309)}"


@pytest.mark.asyncio
@pytest.mark.parametrize("other_keys_first", [True, False])
async def test_verify_and_decode_jwt_rs256_ignores_other_key_types_in_jwks(other_keys_first):
    """An RS256 token still verifies when the JWKS also holds keys of other types."""
    client = _make_jwks_verify_client()
    rsa_key, rsa_jwk = _rsa_signing_material("rsa-1")
    token = jwt.encode(_jwt_claims(), rsa_key, algorithm="RS256", headers={"kid": "rsa-1"})
    other_keys = [_ml_dsa_jwk("pq-1"), {"kty": "XYZ", "kid": "unknown-1"}]
    keys = [*other_keys, rsa_jwk] if other_keys_first else [rsa_jwk, *other_keys]

    claims = await client._verify_and_decode_jwt(token, {"keys": keys}, audience="<client_id>")

    assert claims["sub"] == "user-1"


@pytest.mark.asyncio
async def test_verify_and_decode_jwt_ml_dsa_token_with_invalid_signature_rejected():
    """An ML-DSA token with a bad signature is never accepted, whichever key types the JWKS holds."""
    client = _make_jwks_verify_client()
    _, rsa_jwk = _rsa_signing_material("rsa-1")

    with pytest.raises((jwt.PyJWTError, ValueError)):
        await client._verify_and_decode_jwt(
            _ml_dsa_header_token("pq-1"),
            {"keys": [rsa_jwk, _ml_dsa_jwk("pq-1")]},
            audience="<client_id>",
        )


# =============================================================================
# Issuer Validation Tests
# =============================================================================


@pytest.mark.asyncio
async def test_complete_login_issuer_validation_success(mocker):
    """Test complete login with valid issuer in ID token."""
    mock_tx_store = AsyncMock()
    mock_tx_store.get.return_value = TransactionData(
        code_verifier="123",
        domain="tenant.auth0.com",
    )

    mock_state_store = AsyncMock()

    client = ServerClient(
        domain="tenant.auth0.com",
        client_id="test_client",
        client_secret="test_secret",
        transaction_store=mock_tx_store,
        state_store=mock_state_store,
        secret="test_secret_key_32_chars_long!!",
    )

    # Mock OIDC metadata
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"issuer": "https://tenant.auth0.com/", "token_endpoint": "https://tenant.auth0.com/token"}
    )

    # Mock JWKS fetch
    mocker.patch.object(
        client,
        "_get_jwks_cached",
        return_value={"keys": [{"kty": "RSA", "kid": "test-key"}]}
    )

    # Mock OAuth fetch_token
    async_fetch_token = AsyncMock()
    async_fetch_token.return_value = {
        "access_token": "token123",
        "id_token": "id_token_jwt",
        "scope": "openid profile"
    }
    mocker.patch.object(client._oauth, "fetch_token", async_fetch_token)

    # Mock jwt.get_unverified_header
    mocker.patch("jwt.get_unverified_header", return_value={"kid": "test-key"})

    # Mock PyJWK.from_dict
    mock_signing_key = mocker.MagicMock()
    mock_signing_key.key = "mock_pem_key"
    mocker.patch("jwt.PyJWK.from_dict", return_value=mock_signing_key)

    # Mock jwt.decode with valid issuer
    mocker.patch("jwt.decode", return_value={
        "sub": "user123",
        "iss": "https://tenant.auth0.com/",  # Matches metadata issuer
        "aud": "test_client"
    })

    # Should succeed without raising error
    result = await client.complete_interactive_login("http://localhost/callback?code=abc&state=xyz")

    assert result is not None
    assert "state_data" in result


@pytest.mark.asyncio
async def test_complete_login_sid_sourced_from_id_token_claim(mocker):
    """
    ID-token-only login must persist the session sid from the ID token's `sid`
    claim (not a random value) so OIDC back-channel logout, which matches on
    sid, can target the session.
    """
    mock_tx_store = AsyncMock()
    mock_tx_store.get.return_value = TransactionData(
        code_verifier="123",
        domain="tenant.auth0.com",
    )

    mock_state_store = AsyncMock()

    client = ServerClient(
        domain="tenant.auth0.com",
        client_id="test_client",
        client_secret="test_secret",
        transaction_store=mock_tx_store,
        state_store=mock_state_store,
        secret="test_secret_key_32_chars_long!!",
    )

    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"issuer": "https://tenant.auth0.com/", "token_endpoint": "https://tenant.auth0.com/token"}
    )

    mocker.patch.object(
        client,
        "_get_jwks_cached",
        return_value={"keys": [{"kty": "RSA", "kid": "test-key"}]}
    )

    async_fetch_token = AsyncMock()
    async_fetch_token.return_value = {
        "access_token": "token123",
        "id_token": "id_token_jwt"
    }
    mocker.patch.object(client._oauth, "fetch_token", async_fetch_token)

    mocker.patch.object(
        client,
        "_verify_and_decode_jwt",
        return_value={"sub": "user123", "iss": "https://tenant.auth0.com/", "sid": "SID-from-claim"}
    )

    result = await client.complete_interactive_login("http://localhost/callback?code=abc&state=xyz")

    assert result["state_data"]["internal"]["sid"] == "SID-from-claim"


@pytest.mark.asyncio
async def test_complete_login_sid_falls_back_to_random_without_claim(mocker):
    """
    When the ID token carries no `sid`, a random one is generated so the session
    is still persisted (back-channel logout simply cannot target it).
    """
    mock_tx_store = AsyncMock()
    mock_tx_store.get.return_value = TransactionData(
        code_verifier="123",
        domain="tenant.auth0.com",
    )

    mock_state_store = AsyncMock()

    client = ServerClient(
        domain="tenant.auth0.com",
        client_id="test_client",
        client_secret="test_secret",
        transaction_store=mock_tx_store,
        state_store=mock_state_store,
        secret="test_secret_key_32_chars_long!!",
    )

    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"issuer": "https://tenant.auth0.com/", "token_endpoint": "https://tenant.auth0.com/token"}
    )

    mocker.patch.object(
        client,
        "_get_jwks_cached",
        return_value={"keys": [{"kty": "RSA", "kid": "test-key"}]}
    )

    async_fetch_token = AsyncMock()
    async_fetch_token.return_value = {
        "access_token": "token123",
        "id_token": "id_token_jwt"
    }
    mocker.patch.object(client._oauth, "fetch_token", async_fetch_token)

    mocker.patch.object(
        client,
        "_verify_and_decode_jwt",
        return_value={"sub": "user123", "iss": "https://tenant.auth0.com/"}
    )

    result = await client.complete_interactive_login("http://localhost/callback?code=abc&state=xyz")

    sid = result["state_data"]["internal"]["sid"]
    assert sid and sid != "user123"


@pytest.mark.asyncio
async def test_complete_login_issuer_mismatch_raises_error(mocker):
    """Test that issuer mismatch in ID token raises IssuerValidationError."""
    mock_tx_store = AsyncMock()
    mock_tx_store.get.return_value = TransactionData(
        code_verifier="123",
        domain="tenant.auth0.com",
    )

    mock_state_store = AsyncMock()

    client = ServerClient(
        domain="tenant.auth0.com",
        client_id="test_client",
        client_secret="test_secret",
        transaction_store=mock_tx_store,
        state_store=mock_state_store,
        secret="test_secret_key_32_chars_long!!",
    )

    # Mock OIDC metadata
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"issuer": "https://tenant.auth0.com/", "token_endpoint": "https://tenant.auth0.com/token"}
    )

    # Mock JWKS fetch
    mocker.patch.object(
        client,
        "_get_jwks_cached",
        return_value={"keys": [{"kty": "RSA", "kid": "test-key"}]}
    )

    # Mock OAuth fetch_token
    async_fetch_token = AsyncMock()
    async_fetch_token.return_value = {
        "access_token": "token123",
        "id_token": "id_token_jwt",
        "scope": "openid profile"
    }
    mocker.patch.object(client._oauth, "fetch_token", async_fetch_token)

    # Mock jwt.get_unverified_header
    mocker.patch("jwt.get_unverified_header", return_value={"kid": "test-key"})

    # Mock PyJWK.from_dict
    mock_signing_key = mocker.MagicMock()
    mock_signing_key.key = "mock_pem_key"
    mocker.patch("jwt.PyJWK.from_dict", return_value=mock_signing_key)

    # Mock jwt.decode to return claims with a WRONG issuer
    # Our custom normalized issuer validation should catch this mismatch
    mocker.patch("jwt.decode", return_value={
        "sub": "user123",
        "iss": "https://wrong-issuer.auth0.com/",  # Different from expected: https://tenant.auth0.com/
        "aud": "test_client",
        "exp": 9999999999
    })

    # Should raise IssuerValidationError
    with pytest.raises(IssuerValidationError) as exc_info:
        await client.complete_interactive_login("http://localhost/callback?code=abc&state=xyz")

    assert exc_info.value.code == "issuer_validation_error"
    assert "issuer mismatch" in str(exc_info.value).lower()


@pytest.mark.asyncio
async def test_normalize_url_handles_different_schemes():
    """Test that _normalize_url handles various URL schemes correctly."""
    client = ServerClient(
        domain="tenant.auth0.com",
        client_id="test_client",
        client_secret="test_secret",
        secret="test_secret_key_32_chars_long!!",
        transaction_store=AsyncMock(),
        state_store=AsyncMock()
    )

    # Test domain without scheme
    assert client._normalize_url("auth0.com") == "https://auth0.com"

    # Test domain with https scheme (should remain unchanged)
    assert client._normalize_url("https://auth0.com") == "https://auth0.com"

    # Test domain with http scheme (should convert to https)
    assert client._normalize_url("http://auth0.com") == "https://auth0.com"

    # Test domain with trailing slash (should strip it)
    assert client._normalize_url("https://auth0.com/") == "https://auth0.com"


@pytest.mark.asyncio
async def test_normalize_url_handles_edge_cases():
    """Test that _normalize_url handles edge cases for robust URL comparison.

    This test documents the edge cases that could cause validation failures
    with strict string comparison:
    - Trailing slash differences
    - Case sensitivity
    - HTTP vs HTTPS schemes
    - Missing scheme
    """
    client = ServerClient(
        domain="tenant.auth0.com",
        client_id="test_client",
        client_secret="test_secret",
        secret="test_secret_key_32_chars_long!!",
        transaction_store=AsyncMock(),
        state_store=AsyncMock()
    )

    # Test trailing slash normalization
    assert client._normalize_url("https://auth0.com/") == "https://auth0.com"
    assert client._normalize_url("https://auth0.com") == "https://auth0.com"
    assert client._normalize_url("https://auth0.com/") == client._normalize_url("https://auth0.com")

    # Test case insensitivity
    assert client._normalize_url("HTTPS://AUTH0.COM/") == "https://auth0.com"
    assert client._normalize_url("Https://Auth0.Com") == "https://auth0.com"
    assert client._normalize_url("HTTPS://AUTH0.COM/") == client._normalize_url("https://auth0.com")

    # Test HTTP to HTTPS conversion
    assert client._normalize_url("http://auth0.com") == "https://auth0.com"
    assert client._normalize_url("HTTP://AUTH0.COM/") == "https://auth0.com"

    # Test missing scheme
    assert client._normalize_url("auth0.com") == "https://auth0.com"
    assert client._normalize_url("AUTH0.COM/") == "https://auth0.com"

    # Test empty/None handling
    assert client._normalize_url("") == ""
    assert client._normalize_url(None) is None


# =============================================================================
# MCD Tests : Multiple Issuer Configuration Methods Tests
# =============================================================================

@pytest.mark.asyncio
async def test_domain_as_static_string():
    """Test Method 1: Static domain string configuration."""
    client = ServerClient(
        domain="tenant.auth0.com",
        client_id="test_client_id",
        client_secret="test_client_secret",
        secret="test_secret_key_32_chars_long!!"
    )

    assert client._domain == "tenant.auth0.com"
    assert client._domain_resolver is None


@pytest.mark.asyncio
async def test_domain_as_callable_function():
    """Test Method 2: Domain resolver function configuration."""
    async def domain_resolver(store_options):
        return "tenant.auth0.com"

    client = ServerClient(
        domain=domain_resolver,
        client_id="test_client_id",
        client_secret="test_client_secret",
        secret="test_secret_key_32_chars_long!!"
    )

    assert client._domain is None
    assert client._domain_resolver == domain_resolver


@pytest.mark.asyncio
async def test_missing_domain_raises_configuration_error():
    """Test that missing domain parameter raises ConfigurationError."""
    with pytest.raises(ConfigurationError, match="Domain is required"):
        ServerClient(
            domain=None,
            client_id="test_client_id",
            client_secret="test_client_secret",
            secret="test_secret_key_32_chars_long!!"
        )


@pytest.mark.asyncio
async def test_invalid_domain_type_list():
    """Test that list domain raises ConfigurationError."""
    with pytest.raises(ConfigurationError, match="must be either a string or a callable"):
        ServerClient(
            domain=["tenant.auth0.com"],
            client_id="test_client_id",
            client_secret="test_client_secret",
            secret="test_secret_key_32_chars_long!!"
        )


@pytest.mark.asyncio
async def test_empty_domain_string():
    """Test that empty domain string raises ConfigurationError."""
    with pytest.raises(ConfigurationError, match="Domain cannot be empty"):
        ServerClient(
            domain="",
            client_id="test_client_id",
            client_secret="test_client_secret",
            secret="test_secret_key_32_chars_long!!"
        )


# =============================================================================
# MCD Tests : Domain Resolver Context Tests
# =============================================================================

@pytest.mark.asyncio
async def test_domain_resolver_receives_context(mocker):
    """Test that domain resolver receives DomainResolverContext with request data."""
    received_context = None

    async def domain_resolver(context):
        nonlocal received_context
        received_context = context
        return "tenant.auth0.com"

    client = ServerClient(
        domain=domain_resolver,
        client_id="test_client",
        client_secret="test_secret",
        secret="test_secret_key_32_chars_long!!",
        transaction_store=AsyncMock(),
        state_store=AsyncMock()
    )

    # Mock request with headers
    mock_request = MagicMock()
    mock_request.url = "https://a.my-app.com/auth/login"
    mock_request.headers = {"host": "a.my-app.com", "x-forwarded-host": "a.my-app.com"}

    # Mock OIDC metadata fetch
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"issuer": "https://tenant.auth0.com/", "authorization_endpoint": "https://tenant.auth0.com/authorize"}
    )

    try:
        await client.start_interactive_login(store_options={"request": mock_request})
    except Exception:  # noqa: S110
        pass  # We only care about context being passed

    assert received_context is not None
    assert isinstance(received_context, DomainResolverContext)
    assert received_context.request_url == "https://a.my-app.com/auth/login"
    assert received_context.request_headers.get("host") == "a.my-app.com"


@pytest.mark.asyncio
async def test_domain_resolver_error_on_none():
    """Test that domain resolver returning None raises DomainResolverError."""
    async def bad_resolver(context):
        return None

    client = ServerClient(
        domain=bad_resolver,
        client_id="test_client",
        client_secret="test_secret",
        secret="test_secret_key_32_chars_long!!",
        transaction_store=AsyncMock(),
        state_store=AsyncMock()
    )

    with pytest.raises(DomainResolverError, match="returned None"):
        await client.start_interactive_login(store_options={"request": MagicMock()})


@pytest.mark.asyncio
async def test_domain_resolver_error_on_empty_string():
    """Test that domain resolver returning empty string raises DomainResolverError."""
    async def bad_resolver(context):
        return ""

    client = ServerClient(
        domain=bad_resolver,
        client_id="test_client",
        client_secret="test_secret",
        secret="test_secret_key_32_chars_long!!",
        transaction_store=AsyncMock(),
        state_store=AsyncMock()
    )

    with pytest.raises(DomainResolverError, match="empty string"):
        await client.start_interactive_login(store_options={"request": MagicMock()})


@pytest.mark.asyncio
async def test_domain_resolver_error_on_exception():
    """Test that domain resolver exceptions are wrapped in DomainResolverError."""
    async def bad_resolver(context):
        raise ValueError("Something went wrong")

    client = ServerClient(
        domain=bad_resolver,
        client_id="test_client",
        client_secret="test_secret",
        secret="test_secret_key_32_chars_long!!",
        transaction_store=AsyncMock(),
        state_store=AsyncMock()
    )

    with pytest.raises(DomainResolverError, match="raised an exception"):
        await client.start_interactive_login(store_options={"request": MagicMock()})


@pytest.mark.asyncio
async def test_domain_resolver_with_no_request(mocker):
    """Test that domain resolver works with empty context when no request."""
    received_context = None

    async def domain_resolver(context):
        nonlocal received_context
        received_context = context
        return "tenant.auth0.com"

    client = ServerClient(
        domain=domain_resolver,
        client_id="test_client",
        client_secret="test_secret",
        secret="test_secret_key_32_chars_long!!",
        transaction_store=AsyncMock(),
        state_store=AsyncMock()
    )

    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"issuer": "https://tenant.auth0.com/", "authorization_endpoint": "https://tenant.auth0.com/authorize"}
    )

    try:
        await client.start_interactive_login(store_options=None)
    except Exception:  # noqa: S110
        pass  # We only care about context being passed
    assert received_context is not None
    assert received_context.request_url is None
    assert received_context.request_headers is None


@pytest.mark.asyncio
async def test_domain_resolver_error_on_non_string_type():
    """Test that domain resolver returning non-string raises DomainResolverError."""
    async def bad_resolver(context):
        return 12345

    client = ServerClient(
        domain=bad_resolver,
        client_id="test_client",
        client_secret="test_secret",
        secret="test_secret_key_32_chars_long!!",
        transaction_store=AsyncMock(),
        state_store=AsyncMock()
    )

    with pytest.raises(DomainResolverError, match="must return a string"):
        await client.start_interactive_login(store_options={"request": MagicMock()})


@pytest.mark.asyncio
async def test_sync_callable_as_domain_resolver_raises_error():
    """Test that a non-async (sync) callable raises DomainResolverError.

    The SDK always awaits the resolver, so sync callables are not supported.
    Domain resolvers must be async functions.
    """
    def sync_resolver(context):
        return "tenant1.auth0.com"

    mock_state_store = AsyncMock()
    mock_state_store.get.return_value = StateData(
        user={"sub": "user123"},
        domain="tenant1.auth0.com",
        token_sets=[],
        internal={"sid": "123", "created_at": int(time.time())}
    )

    client = ServerClient(
        domain=sync_resolver,
        client_id="test_client",
        client_secret="test_secret",
        transaction_store=AsyncMock(),
        state_store=mock_state_store,
        secret="test_secret_key_32_chars_long!!",
    )

    with pytest.raises(DomainResolverError):
        await client.get_user(store_options={"request": {}})


@pytest.mark.asyncio
async def test_resolver_returns_domain_with_scheme_prefix():
    """Test that domain resolver returning 'https://domain' works with session matching."""
    async def resolver_with_scheme(context):
        return "https://tenant1.auth0.com"

    mock_state_store = AsyncMock()
    mock_state_store.get.return_value = StateData(
        user={"sub": "user123"},
        domain="https://tenant1.auth0.com",
        token_sets=[],
        internal={"sid": "123", "created_at": int(time.time())}
    )

    client = ServerClient(
        domain=resolver_with_scheme,
        client_id="test_client",
        client_secret="test_secret",
        transaction_store=AsyncMock(),
        state_store=mock_state_store,
        secret="test_secret_key_32_chars_long!!",
    )

    user = await client.get_user(store_options={"request": {}})
    assert user is not None
    assert user["sub"] == "user123"


# =============================================================================
# MCD Tests : Domain-specific Session Management Tests
# =============================================================================


@pytest.mark.asyncio
async def test_session_stores_domain(mocker):
    """Test that session stores domain from login (Requirement 5)."""
    mock_tx_store = AsyncMock()
    mock_tx_store.get.return_value = TransactionData(
        code_verifier="123",
        domain="tenant1.auth0.com",
    )

    captured_state = None
    async def capture_state(identifier, state_data, options=None):
        nonlocal captured_state
        captured_state = state_data

    mock_state_store = AsyncMock()
    mock_state_store.set = AsyncMock(side_effect=capture_state)

    client = ServerClient(
        domain="tenant1.auth0.com",
        client_id="test_client",
        client_secret="test_secret",
        transaction_store=mock_tx_store,
        state_store=mock_state_store,
        secret="test_secret_key_32_chars_long!!",
    )

    mocker.patch.object(client, "_get_oidc_metadata_cached", return_value={
        "issuer": "https://tenant1.auth0.com/",
        "token_endpoint": "https://tenant1.auth0.com/token"
    })
    mocker.patch.object(client, "_get_jwks_cached", return_value={"keys": [{"kty": "RSA", "kid": "test-key"}]})

    async_fetch_token = AsyncMock(return_value={
        "access_token": "token123",
        "id_token": "id_token_jwt",
        "scope": "openid"
    })
    mocker.patch.object(client._oauth, "fetch_token", async_fetch_token)

    # Mock JWT verification
    mocker.patch("jwt.get_unverified_header", return_value={"kid": "test-key"})
    mock_signing_key = mocker.MagicMock()
    mock_signing_key.key = "mock_pem_key"
    mocker.patch("jwt.PyJWK.from_dict", return_value=mock_signing_key)
    mocker.patch("jwt.decode", return_value={"sub": "user123", "iss": "https://tenant1.auth0.com/"})

    await client.complete_interactive_login("http://localhost/callback?code=abc&state=xyz")

    # Verify session has domain field set
    assert captured_state.domain == "tenant1.auth0.com"


@pytest.mark.asyncio
async def test_cross_domain_session_rejected():
    """Test that session from domain1 cannot be used with domain2 (Requirement 5)."""
    # Create session with domain1
    session_data = StateData(
        user={"sub": "user123"},
        domain="tenant1.auth0.com",
        token_sets=[],
        internal={"sid": "123", "created_at": int(time.time())}
    )

    mock_state_store = AsyncMock()
    mock_state_store.get.return_value = session_data

    # Domain resolver returns domain2 (different from session)
    async def domain_resolver(context):
        return "tenant2.auth0.com"

    client = ServerClient(
        domain=domain_resolver,
        client_id="test_client",
        client_secret="test_secret",
        transaction_store=AsyncMock(),
        state_store=mock_state_store,
        secret="test_secret_key_32_chars_long!!",
    )

    # get_user should return None (session rejected)
    user = await client.get_user(store_options={"request": {}})
    assert user is None


@pytest.mark.asyncio
async def test_logout_uses_current_domain(mocker):
    """Test that logout uses current resolved domain (Requirement 7)."""
    current_domain = "tenant2.auth0.com"

    async def domain_resolver(context):
        return current_domain

    mock_state_store = AsyncMock()
    mock_state_store.get.return_value = {"domain": current_domain, "user": {"sub": "user1"}}

    client = ServerClient(
        domain=domain_resolver,
        client_id="test_client",
        client_secret="test_secret",
        transaction_store=AsyncMock(),
        state_store=mock_state_store,
        secret="test_secret_key_32_chars_long!!",
    )

    logout_url = await client.logout(store_options={"request": {}})

    # Verify logout URL uses current domain
    assert current_domain in logout_url
    assert logout_url.startswith(f"https://{current_domain}")
    # Verify session was deleted (domains match)
    mock_state_store.delete.assert_called_once()


@pytest.mark.asyncio
async def test_logout_clears_session_for_current_domain():
    """Test that logout clears session (Requirement 7)."""
    mock_state_store = AsyncMock()

    client = ServerClient(
        domain="tenant.auth0.com",
        client_id="test_client",
        client_secret="test_secret",
        transaction_store=AsyncMock(),
        state_store=mock_state_store,
        secret="test_secret_key_32_chars_long!!",
    )

    await client.logout()

    # Verify session was deleted
    mock_state_store.delete.assert_called_once()


@pytest.mark.asyncio
async def test_domain_migration_old_sessions_remain_valid():
    """Test that old sessions remain valid with old domain requests (Requirement 8)."""
    old_domain = "old-tenant.auth0.com"

    # Session from old domain
    session_data = StateData(
        user={"sub": "user123"},
        domain=old_domain,
        token_sets=[],
        internal={"sid": "123", "created_at": int(time.time())}
    )

    mock_state_store = AsyncMock()
    mock_state_store.get.return_value = session_data

    # Domain resolver returns old domain
    async def domain_resolver(context):
        return old_domain

    client = ServerClient(
        domain=domain_resolver,
        client_id="test_client",
        client_secret="test_secret",
        transaction_store=AsyncMock(),
        state_store=mock_state_store,
        secret="test_secret_key_32_chars_long!!",
    )

    # Should successfully retrieve user
    user = await client.get_user(store_options={"request": {}})
    assert user is not None
    assert user["sub"] == "user123"


@pytest.mark.asyncio
async def test_domain_migration_new_sessions_use_new_domain(mocker):
    """Test that new logins create sessions with new domain (Requirement 8)."""
    new_domain = "new-tenant.auth0.com"

    mock_tx_store = AsyncMock()
    mock_tx_store.get.return_value = TransactionData(
        code_verifier="123",
        domain=new_domain,
    )

    captured_state = None
    async def capture_state(identifier, state_data, options=None):
        nonlocal captured_state
        captured_state = state_data

    mock_state_store = AsyncMock()
    mock_state_store.set = AsyncMock(side_effect=capture_state)

    client = ServerClient(
        domain=new_domain,
        client_id="test_client",
        client_secret="test_secret",
        transaction_store=mock_tx_store,
        state_store=mock_state_store,
        secret="test_secret_key_32_chars_long!!",
    )

    mocker.patch.object(client, "_get_oidc_metadata_cached", return_value={
        "issuer": f"https://{new_domain}/",
        "token_endpoint": f"https://{new_domain}/token"
    })
    mocker.patch.object(client, "_get_jwks_cached", return_value={"keys": [{"kty": "RSA", "kid": "test-key"}]})

    async_fetch_token = AsyncMock(return_value={
        "access_token": "token123",
        "id_token": "id_token_jwt",
        "scope": "openid"
    })
    mocker.patch.object(client._oauth, "fetch_token", async_fetch_token)

    # Mock JWT verification
    mocker.patch("jwt.get_unverified_header", return_value={"kid": "test-key"})
    mock_signing_key = mocker.MagicMock()
    mock_signing_key.key = "mock_pem_key"
    mocker.patch("jwt.PyJWK.from_dict", return_value=mock_signing_key)
    mocker.patch("jwt.decode", return_value={"sub": "user123", "iss": f"https://{new_domain}/"})

    await client.complete_interactive_login("http://localhost/callback?code=abc&state=xyz")

    # Verify new session has new domain
    assert captured_state.domain == new_domain


@pytest.mark.asyncio
async def test_domain_migration_sessions_isolated():
    """Test that old domain sessions cannot be used with new domain (Requirement 8)."""
    old_domain = "old-tenant.auth0.com"
    new_domain = "new-tenant.auth0.com"

    # Session from old domain
    session_data = StateData(
        user={"sub": "user123"},
        domain=old_domain,
        token_sets=[],
        internal={"sid": "123", "created_at": int(time.time())}
    )

    mock_state_store = AsyncMock()
    mock_state_store.get.return_value = session_data

    # Domain resolver returns NEW domain (migration happened)
    async def domain_resolver(context):
        return new_domain

    client = ServerClient(
        domain=domain_resolver,
        client_id="test_client",
        client_secret="test_secret",
        transaction_store=AsyncMock(),
        state_store=mock_state_store,
        secret="test_secret_key_32_chars_long!!",
    )

    # Should reject old session
    user = await client.get_user(store_options={"request": {}})
    assert user is None

# =============================================================================
# MFA  Tests
# =============================================================================


@pytest.mark.asyncio
async def test_server_client_mfa_property():
    """
    The ServerClient should expose an 'mfa' property returning an MfaClient instance.
    """
    mock_secret = "a-test-secret-with-enough-length"
    mock_store = MagicMock()
    mock_store.get = AsyncMock(return_value=None)
    mock_store.set = AsyncMock()
    mock_store.delete = AsyncMock()

    # Patch OIDC metadata
    original_fetch = ServerClient._fetch_oidc_metadata

    async def _fake_fetch(self, domain):
        return {
            "authorization_endpoint": f"https://{domain}/authorize",
            "token_endpoint": f"https://{domain}/oauth/token",
            "end_session_endpoint": f"https://{domain}/v2/logout",
            "backchannel_logout_supported": True,
        }

    ServerClient._fetch_oidc_metadata = _fake_fetch
    try:
        client = ServerClient(
            domain="auth0.local",
            client_id="cid",
            client_secret="csecret",
            secret=mock_secret,
            transaction_store=mock_store,
            state_store=mock_store,
        )
        assert isinstance(client.mfa, MfaClient)
    finally:
        ServerClient._fetch_oidc_metadata = original_fetch


@pytest.mark.asyncio
async def test_server_client_mfa_receives_callable_domain():
    """
    When ServerClient is given a callable domain (MCD), the MfaClient
    should receive that callable — not None or a resolved string.
    """
    mock_secret = "a-test-secret-with-enough-length"
    mock_store = MagicMock()
    mock_store.get = AsyncMock(return_value=None)
    mock_store.set = AsyncMock()
    mock_store.delete = AsyncMock()

    async def my_resolver(context):
        return "tenant-x.auth0.local"

    original_fetch = ServerClient._fetch_oidc_metadata

    async def _fake_fetch(self, domain):
        return {
            "authorization_endpoint": f"https://{domain}/authorize",
            "token_endpoint": f"https://{domain}/oauth/token",
            "end_session_endpoint": f"https://{domain}/v2/logout",
            "backchannel_logout_supported": True,
        }

    ServerClient._fetch_oidc_metadata = _fake_fetch
    try:
        client = ServerClient(
            domain=my_resolver,
            client_id="cid",
            client_secret="csecret",
            secret=mock_secret,
            transaction_store=mock_store,
            state_store=mock_store,
        )
        mfa = client.mfa
        assert isinstance(mfa, MfaClient)
        assert mfa._domain_resolver is my_resolver
        assert mfa._domain is None
    finally:
        ServerClient._fetch_oidc_metadata = original_fetch


@pytest.mark.asyncio
async def test_get_access_token_mfa_required(mocker):
    """
    When get_token_by_refresh_token returns an mfa_required error,
    get_access_token should raise MfaRequiredError with an encrypted mfa_token.
    """
    mock_secret = "a-test-secret-with-enough-length"
    mock_store = MagicMock()
    mock_store.get = AsyncMock(return_value=None)
    mock_store.set = AsyncMock()
    mock_store.delete = AsyncMock()

    original_fetch = ServerClient._fetch_oidc_metadata

    async def _fake_fetch(self, domain):
        return {
            "authorization_endpoint": f"https://{domain}/authorize",
            "token_endpoint": f"https://{domain}/oauth/token",
            "end_session_endpoint": f"https://{domain}/v2/logout",
            "backchannel_logout_supported": True,
        }

    ServerClient._fetch_oidc_metadata = _fake_fetch
    try:
        client = ServerClient(
            domain="auth0.local",
            client_id="cid",
            client_secret="csecret",
            secret=mock_secret,
            transaction_store=mock_store,
            state_store=mock_store,
        )

        # Simulate state with a refresh_token and expired access token
        mock_store.get = AsyncMock(return_value={
            "refresh_token": "rt_123",
            "token_sets": [
                {
                    "audience": "default",
                    "access_token": "expired_at",
                    "expires_at": 0,
                }
            ]
        })

        # Simulate mfa_required ApiError from token refresh
        mfa_err = ApiError(
            code="mfa_required",
            message="Multifactor authentication required",
        )
        mfa_err.mfa_token = "raw_mfa_token_xyz"
        mfa_err.mfa_requirements = None

        mocker.patch.object(client, "get_token_by_refresh_token",
                           new_callable=AsyncMock, side_effect=mfa_err)

        with pytest.raises(MfaRequiredError) as exc:
            await client.get_access_token()

        assert exc.value.mfa_token is not None
        assert exc.value.mfa_token != "raw_mfa_token_xyz"  # encrypted
    finally:
        ServerClient._fetch_oidc_metadata = original_fetch


@pytest.mark.asyncio
async def test_get_access_token_mfa_required_with_enroll_requirements(mocker):
    """
    When get_token_by_refresh_token returns mfa_required with enroll requirements,
    get_access_token should raise MfaRequiredError with mfa_requirements containing enroll.
    """
    mock_secret = "a-test-secret-with-enough-length"
    mock_store = MagicMock()
    mock_store.get = AsyncMock(return_value=None)
    mock_store.set = AsyncMock()
    mock_store.delete = AsyncMock()

    original_fetch = ServerClient._fetch_oidc_metadata

    async def _fake_fetch(self, domain):
        return {
            "authorization_endpoint": f"https://{domain}/authorize",
            "token_endpoint": f"https://{domain}/oauth/token",
            "end_session_endpoint": f"https://{domain}/v2/logout",
            "backchannel_logout_supported": True,
        }

    ServerClient._fetch_oidc_metadata = _fake_fetch
    try:
        client = ServerClient(
            domain="auth0.local",
            client_id="cid",
            client_secret="csecret",
            secret=mock_secret,
            transaction_store=mock_store,
            state_store=mock_store,
        )

        # Simulate state with a refresh_token and expired access token
        mock_store.get = AsyncMock(return_value={
            "refresh_token": "rt_123",
            "token_sets": [
                {
                    "audience": "default",
                    "access_token": "expired_at",
                    "expires_at": 0,
                }
            ]
        })

        # Simulate mfa_required with enroll requirements
        mfa_err = ApiError(
            code="mfa_required",
            message="Multifactor authentication required",
        )
        mfa_err.mfa_token = "raw_mfa_token_enroll"
        mfa_err.mfa_requirements = MfaRequirements(
            enroll=[
                {"type": "otp"},
                {"type": "phone"},
                {"type": "push-notification"}
            ]
        )

        mocker.patch.object(client, "get_token_by_refresh_token",
                           new_callable=AsyncMock, side_effect=mfa_err)

        with pytest.raises(MfaRequiredError) as exc:
            await client.get_access_token()

        assert exc.value.mfa_token is not None
        assert exc.value.mfa_token != "raw_mfa_token_enroll"  # encrypted
        assert exc.value.mfa_requirements is not None
    finally:
        ServerClient._fetch_oidc_metadata = original_fetch


# =============================================================================
# ORGANIZATIONS AND INVITATION TESTS
# =============================================================================


def _make_org_client(mocker, transaction_data: TransactionData, **extra):
    """Helper: build a ServerClient with mocked stores and standard JWT mocks."""
    mock_tx_store = AsyncMock()
    mock_tx_store.get.return_value = transaction_data
    mock_state_store = AsyncMock()

    client = ServerClient(
        domain="tenant.auth0.com",
        client_id="test_client",
        client_secret="test_secret",
        transaction_store=mock_tx_store,
        state_store=mock_state_store,
        secret="test_secret_key_32_chars_long!!",
        **extra
    )

    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={
            "issuer": "https://tenant.auth0.com/",
            "token_endpoint": "https://tenant.auth0.com/token",
            "authorization_endpoint": "https://tenant.auth0.com/authorize",
        }
    )
    mocker.patch.object(
        client,
        "_get_jwks_cached",
        return_value={"keys": [{"kty": "RSA", "kid": "test-key"}]}
    )
    async_fetch_token = AsyncMock(return_value={
        "access_token": "at123",
        "id_token": "id_token_jwt",
        "scope": "openid profile",
    })
    mocker.patch.object(client._oauth, "fetch_token", async_fetch_token)
    mocker.patch("jwt.get_unverified_header", return_value={"kid": "test-key"})
    mock_signing_key = mocker.MagicMock()
    mock_signing_key.key = "mock_pem_key"
    mocker.patch("jwt.PyJWK.from_dict", return_value=mock_signing_key)
    return client



@pytest.mark.asyncio
async def test_org_by_id_matching_claim_succeeds(mocker):
    """Token with matching org_id passes validation."""
    client = _make_org_client(
        mocker,
        TransactionData(code_verifier="cv", domain="tenant.auth0.com", organization="org_abc123"),
    )
    mocker.patch("jwt.decode", return_value={
        "sub": "u1", "iss": "https://tenant.auth0.com/",
        "aud": "test_client", "org_id": "org_abc123",
    })
    result = await client.complete_interactive_login("http://localhost/cb?code=abc&state=xyz")
    assert result["state_data"]["user"]["org_id"] == "org_abc123"



@pytest.mark.asyncio
async def test_org_by_id_missing_claim_raises(mocker):
    """Token missing org_id raises OrganizationTokenValidationError."""
    client = _make_org_client(
        mocker,
        TransactionData(code_verifier="cv", domain="tenant.auth0.com", organization="org_abc123"),
    )
    mocker.patch("jwt.decode", return_value={
        "sub": "u1", "iss": "https://tenant.auth0.com/", "aud": "test_client",
        # no org_id
    })
    with pytest.raises(OrganizationTokenValidationError) as exc:
        await client.complete_interactive_login("http://localhost/cb?code=abc&state=xyz")
    assert "org_id" in str(exc.value)
    assert "must be a string present" in str(exc.value)



@pytest.mark.asyncio
async def test_org_by_id_wrong_claim_raises(mocker):
    """Token with wrong org_id raises OrganizationTokenValidationError with mismatch detail."""
    client = _make_org_client(
        mocker,
        TransactionData(code_verifier="cv", domain="tenant.auth0.com", organization="org_abc123"),
    )
    mocker.patch("jwt.decode", return_value={
        "sub": "u1", "iss": "https://tenant.auth0.com/", "aud": "test_client",
        "org_id": "org_attacker",
    })
    with pytest.raises(OrganizationTokenValidationError) as exc:
        await client.complete_interactive_login("http://localhost/cb?code=abc&state=xyz")
    assert "mismatch" in str(exc.value)



@pytest.mark.asyncio
async def test_org_by_id_null_claim_raises(mocker):
    """Token with null org_id raises OrganizationTokenValidationError."""
    client = _make_org_client(
        mocker,
        TransactionData(code_verifier="cv", domain="tenant.auth0.com", organization="org_abc123"),
    )
    mocker.patch("jwt.decode", return_value={
        "sub": "u1", "iss": "https://tenant.auth0.com/", "aud": "test_client",
        "org_id": None,
    })
    with pytest.raises(OrganizationTokenValidationError) as exc:
        await client.complete_interactive_login("http://localhost/cb?code=abc&state=xyz")
    assert "org_id" in str(exc.value)



@pytest.mark.asyncio
async def test_org_by_name_exact_match_succeeds(mocker):
    """Token with matching org_name (exact case) passes validation."""
    client = _make_org_client(
        mocker,
        TransactionData(code_verifier="cv", domain="tenant.auth0.com", organization="acme-corp"),
    )
    mocker.patch("jwt.decode", return_value={
        "sub": "u1", "iss": "https://tenant.auth0.com/", "aud": "test_client",
        "org_name": "acme-corp",
    })
    result = await client.complete_interactive_login("http://localhost/cb?code=abc&state=xyz")
    assert result is not None



@pytest.mark.asyncio
async def test_org_by_name_case_insensitive_match_succeeds(mocker):
    """Token with org_name differing only in case passes validation."""
    client = _make_org_client(
        mocker,
        TransactionData(code_verifier="cv", domain="tenant.auth0.com", organization="ACME-CORP"),
    )
    mocker.patch("jwt.decode", return_value={
        "sub": "u1", "iss": "https://tenant.auth0.com/", "aud": "test_client",
        "org_name": "acme-corp",
    })
    result = await client.complete_interactive_login("http://localhost/cb?code=abc&state=xyz")
    assert result is not None



@pytest.mark.asyncio
async def test_org_by_name_missing_claim_raises(mocker):
    """Token missing org_name raises OrganizationTokenValidationError."""
    client = _make_org_client(
        mocker,
        TransactionData(code_verifier="cv", domain="tenant.auth0.com", organization="acme-corp"),
    )
    mocker.patch("jwt.decode", return_value={
        "sub": "u1", "iss": "https://tenant.auth0.com/", "aud": "test_client",
        # no org_name
    })
    with pytest.raises(OrganizationTokenValidationError) as exc:
        await client.complete_interactive_login("http://localhost/cb?code=abc&state=xyz")
    assert "org_name" in str(exc.value)
    assert "must be a string present" in str(exc.value)



@pytest.mark.asyncio
async def test_org_by_name_wrong_claim_raises(mocker):
    """Token with wrong org_name raises OrganizationTokenValidationError with detail."""
    client = _make_org_client(
        mocker,
        TransactionData(code_verifier="cv", domain="tenant.auth0.com", organization="acme-corp"),
    )
    mocker.patch("jwt.decode", return_value={
        "sub": "u1", "iss": "https://tenant.auth0.com/", "aud": "test_client",
        "org_name": "evil-corp",
    })
    with pytest.raises(OrganizationTokenValidationError) as exc:
        await client.complete_interactive_login("http://localhost/cb?code=abc&state=xyz")
    assert "mismatch" in str(exc.value)



@pytest.mark.asyncio
async def test_no_org_requested_token_with_org_id_passes(mocker):
    """When no org was requested, tokens carrying org_id must not be rejected."""
    client = _make_org_client(
        mocker,
        TransactionData(code_verifier="cv", domain="tenant.auth0.com"),  # no organization
    )
    mocker.patch("jwt.decode", return_value={
        "sub": "u1", "iss": "https://tenant.auth0.com/", "aud": "test_client",
        "org_id": "org_abc123", "org_name": "acme",
    })
    result = await client.complete_interactive_login("http://localhost/cb?code=abc&state=xyz")
    assert result["state_data"]["user"]["org_id"] == "org_abc123"
    assert result["state_data"]["user"]["org_name"] == "acme"



@pytest.mark.asyncio
async def test_no_org_requested_plain_token_passes(mocker):
    """When no org was requested, a token without org claims passes normally."""
    client = _make_org_client(
        mocker,
        TransactionData(code_verifier="cv", domain="tenant.auth0.com"),
    )
    mocker.patch("jwt.decode", return_value={
        "sub": "u1", "iss": "https://tenant.auth0.com/", "aud": "test_client",
    })
    result = await client.complete_interactive_login("http://localhost/cb?code=abc&state=xyz")
    assert result is not None



@pytest.mark.asyncio
async def test_invitation_and_org_forwarded_to_authorize(mocker):
    """organization and invitation appear in the authorization URL."""
    mock_tx_store = AsyncMock()
    mock_state_store = AsyncMock()
    client = ServerClient(
        domain="tenant.auth0.com",
        client_id="test_client",
        client_secret="test_secret",
        redirect_uri="https://app.example.com/callback",
        transaction_store=mock_tx_store,
        state_store=mock_state_store,
        secret="test_secret_key_32_chars_long!!",
    )
    mocker.patch.object(client, "_get_oidc_metadata_cached", return_value={
        "issuer": "https://tenant.auth0.com/",
        "authorization_endpoint": "https://tenant.auth0.com/authorize",
    })

    url = await client.start_interactive_login(
        StartInteractiveLoginOptions(
            organization="org_abc123",
            invitation="inv_token_xyz",
        )
    )

    assert "organization=org_abc123" in url
    assert "invitation=inv_token_xyz" in url

    # Confirm transaction stores the organization
    stored = mock_tx_store.set.call_args[0][1]
    assert stored.organization == "org_abc123"


@pytest.mark.asyncio
async def test_invitation_without_org_forwarded_to_authorize(mocker):
    """invitation alone appears in the URL; no organization param."""
    mock_tx_store = AsyncMock()
    mock_state_store = AsyncMock()
    client = ServerClient(
        domain="tenant.auth0.com",
        client_id="test_client",
        client_secret="test_secret",
        redirect_uri="https://app.example.com/callback",
        transaction_store=mock_tx_store,
        state_store=mock_state_store,
        secret="test_secret_key_32_chars_long!!",
    )
    mocker.patch.object(client, "_get_oidc_metadata_cached", return_value={
        "issuer": "https://tenant.auth0.com/",
        "authorization_endpoint": "https://tenant.auth0.com/authorize",
    })

    url = await client.start_interactive_login(
        StartInteractiveLoginOptions(
            invitation="inv_token_xyz",
        )
    )

    assert "invitation=inv_token_xyz" in url
    assert "organization=" not in url


@pytest.mark.asyncio
async def test_per_login_org_overrides_client_org(mocker):
    """Per-login organization overrides the client-level default."""
    mock_tx_store = AsyncMock()
    mock_state_store = AsyncMock()
    client = ServerClient(
        domain="tenant.auth0.com",
        client_id="test_client",
        client_secret="test_secret",
        redirect_uri="https://app.example.com/callback",
        transaction_store=mock_tx_store,
        state_store=mock_state_store,
        secret="test_secret_key_32_chars_long!!",
        organization="org_default",
    )
    mocker.patch.object(client, "_get_oidc_metadata_cached", return_value={
        "issuer": "https://tenant.auth0.com/",
        "authorization_endpoint": "https://tenant.auth0.com/authorize",
    })

    url = await client.start_interactive_login(
        StartInteractiveLoginOptions(organization="org_override")
    )

    assert "organization=org_override" in url
    assert "org_default" not in url

    stored = mock_tx_store.set.call_args[0][1]
    assert stored.organization == "org_override"



@pytest.mark.asyncio
async def test_client_level_org_used_when_no_per_login_org(mocker):
    """Client-level organization is used when no per-login org is set."""
    mock_tx_store = AsyncMock()
    mock_state_store = AsyncMock()
    client = ServerClient(
        domain="tenant.auth0.com",
        client_id="test_client",
        client_secret="test_secret",
        redirect_uri="https://app.example.com/callback",
        transaction_store=mock_tx_store,
        state_store=mock_state_store,
        secret="test_secret_key_32_chars_long!!",
        organization="org_default",
    )
    mocker.patch.object(client, "_get_oidc_metadata_cached", return_value={
        "issuer": "https://tenant.auth0.com/",
        "authorization_endpoint": "https://tenant.auth0.com/authorize",
    })

    url = await client.start_interactive_login(StartInteractiveLoginOptions())

    assert "organization=org_default" in url
    stored = mock_tx_store.set.call_args[0][1]
    assert stored.organization == "org_default"



@pytest.mark.asyncio
async def test_org_name_present_in_user_claims_after_org_login(mocker):
    """org_id and org_name both surface in session user claims."""
    client = _make_org_client(
        mocker,
        TransactionData(code_verifier="cv", domain="tenant.auth0.com", organization="org_abc123"),
    )
    mocker.patch("jwt.decode", return_value={
        "sub": "u1", "iss": "https://tenant.auth0.com/", "aud": "test_client",
        "org_id": "org_abc123", "org_name": "acme-corp",
    })
    result = await client.complete_interactive_login("http://localhost/cb?code=abc&state=xyz")
    user = result["state_data"]["user"]
    assert user["org_id"] == "org_abc123"
    assert user["org_name"] == "acme-corp"


# Adversarial tests

@pytest.mark.asyncio
async def test_adv_org_id_is_integer_not_string_raises(mocker):
    """org_id claim as integer (not string) raises OrganizationTokenValidationError."""
    client = _make_org_client(
        mocker,
        TransactionData(code_verifier="cv", domain="tenant.auth0.com", organization="org_abc123"),
    )
    mocker.patch("jwt.decode", return_value={
        "sub": "u1", "iss": "https://tenant.auth0.com/", "aud": "test_client",
        "org_id": 12345,
    })
    with pytest.raises(OrganizationTokenValidationError):
        await client.complete_interactive_login("http://localhost/cb?code=abc&state=xyz")


@pytest.mark.asyncio
async def test_adv_org_name_is_array_raises(mocker):
    """org_name claim as array raises OrganizationTokenValidationError."""
    client = _make_org_client(
        mocker,
        TransactionData(code_verifier="cv", domain="tenant.auth0.com", organization="acme"),
    )
    mocker.patch("jwt.decode", return_value={
        "sub": "u1", "iss": "https://tenant.auth0.com/", "aud": "test_client",
        "org_name": ["acme", "other"],
    })
    with pytest.raises(OrganizationTokenValidationError):
        await client.complete_interactive_login("http://localhost/cb?code=abc&state=xyz")


@pytest.mark.asyncio
async def test_adv_empty_string_org_id_raises(mocker):
    """Empty string org_id claim raises OrganizationTokenValidationError (mismatch)."""
    client = _make_org_client(
        mocker,
        TransactionData(code_verifier="cv", domain="tenant.auth0.com", organization="org_abc123"),
    )
    mocker.patch("jwt.decode", return_value={
        "sub": "u1", "iss": "https://tenant.auth0.com/", "aud": "test_client",
        "org_id": "",
    })
    with pytest.raises(OrganizationTokenValidationError) as exc:
        await client.complete_interactive_login("http://localhost/cb?code=abc&state=xyz")
    assert "mismatch" in str(exc.value)


@pytest.mark.asyncio
async def test_adv_org_in_authorization_params_is_forwarded(mocker):
    """organization passed via authorization_params is forwarded to /authorize."""
    mock_tx_store = AsyncMock()
    mock_state_store = AsyncMock()
    client = ServerClient(
        domain="tenant.auth0.com",
        client_id="test_client",
        client_secret="test_secret",
        redirect_uri="https://app.example.com/callback",
        transaction_store=mock_tx_store,
        state_store=mock_state_store,
        secret="test_secret_key_32_chars_long!!",
    )
    mocker.patch.object(client, "_get_oidc_metadata_cached", return_value={
        "issuer": "https://tenant.auth0.com/",
        "authorization_endpoint": "https://tenant.auth0.com/authorize",
    })

    url = await client.start_interactive_login(
        StartInteractiveLoginOptions(
            authorization_params={"organization": "org_via_dict"},
        )
    )

    parsed = parse_qs(urlparse(url).query)
    assert parsed["organization"] == ["org_via_dict"]


@pytest.mark.asyncio
async def test_adv_invitation_in_authorization_params_is_forwarded(mocker):
    """invitation passed via authorization_params is forwarded to /authorize."""
    mock_tx_store = AsyncMock()
    mock_state_store = AsyncMock()
    client = ServerClient(
        domain="tenant.auth0.com",
        client_id="test_client",
        client_secret="test_secret",
        redirect_uri="https://app.example.com/callback",
        transaction_store=mock_tx_store,
        state_store=mock_state_store,
        secret="test_secret_key_32_chars_long!!",
    )
    mocker.patch.object(client, "_get_oidc_metadata_cached", return_value={
        "issuer": "https://tenant.auth0.com/",
        "authorization_endpoint": "https://tenant.auth0.com/authorize",
    })

    url = await client.start_interactive_login(
        StartInteractiveLoginOptions(
            authorization_params={"invitation": "inv_via_dict"},
        )
    )

    parsed = parse_qs(urlparse(url).query)
    assert parsed["invitation"] == ["inv_via_dict"]


@pytest.mark.asyncio
async def test_adv_typed_invitation_wins_over_dict(mocker):
    """Typed invitation field wins when both typed and dict values are present."""
    mock_tx_store = AsyncMock()
    mock_state_store = AsyncMock()
    client = ServerClient(
        domain="tenant.auth0.com",
        client_id="test_client",
        client_secret="test_secret",
        redirect_uri="https://app.example.com/callback",
        transaction_store=mock_tx_store,
        state_store=mock_state_store,
        secret="test_secret_key_32_chars_long!!",
    )
    mocker.patch.object(client, "_get_oidc_metadata_cached", return_value={
        "issuer": "https://tenant.auth0.com/",
        "authorization_endpoint": "https://tenant.auth0.com/authorize",
    })

    url = await client.start_interactive_login(
        StartInteractiveLoginOptions(
            invitation="inv_typed",
            authorization_params={"invitation": "inv_via_dict"},
        )
    )

    parsed = parse_qs(urlparse(url).query)
    assert parsed["invitation"] == ["inv_typed"]


@pytest.mark.asyncio
async def test_adv_typed_org_wins_over_dict_injection(mocker):
    """Typed organization field wins when both typed and dict values are present."""
    mock_tx_store = AsyncMock()
    mock_state_store = AsyncMock()
    client = ServerClient(
        domain="tenant.auth0.com",
        client_id="test_client",
        client_secret="test_secret",
        redirect_uri="https://app.example.com/callback",
        transaction_store=mock_tx_store,
        state_store=mock_state_store,
        secret="test_secret_key_32_chars_long!!",
    )
    mocker.patch.object(client, "_get_oidc_metadata_cached", return_value={
        "issuer": "https://tenant.auth0.com/",
        "authorization_endpoint": "https://tenant.auth0.com/authorize",
    })

    url = await client.start_interactive_login(
        StartInteractiveLoginOptions(
            organization="org_legitimate",
            authorization_params={"organization": "org_attacker"},
        )
    )

    # TransactionData stores the typed value
    stored = mock_tx_store.set.call_args[0][1]
    assert stored.organization == "org_legitimate"

    # URL must contain only the typed value
    parsed = parse_qs(urlparse(url).query)
    org_values = parsed.get("organization", [])
    assert org_values == ["org_legitimate"]


@pytest.mark.asyncio
async def test_adv_unicode_nfc_nfd_org_name_matches(mocker):
    """ADV-005: NFC and NFD representations of the same org name are treated as equal."""
    # "café" NFC: é is U+00E9 (single precomposed codepoint)
    # "café" NFD: é is U+0065 U+0301 (base letter + combining accent)
    nfc_name = unicodedata.normalize("NFC", "café")
    nfd_name = unicodedata.normalize("NFD", "café")
    assert nfc_name != nfd_name, "precondition: NFC and NFD byte sequences differ"

    client = _make_org_client(
        mocker,
        TransactionData(code_verifier="cv", domain="tenant.auth0.com", organization=nfd_name),
    )
    mocker.patch("jwt.decode", return_value={
        "sub": "u1", "iss": "https://tenant.auth0.com/", "aud": "test_client",
        "org_name": nfc_name,
    })
    result = await client.complete_interactive_login("http://localhost/cb?code=abc&state=xyz")
    assert result is not None


# Error class properties

def test_organization_token_validation_error_code():
    """OrganizationTokenValidationError has the correct code and message."""
    err = OrganizationTokenValidationError("test message")
    assert err.code == "organization_token_validation_error"
    assert err.name == "OrganizationTokenValidationError"
    assert str(err) == "test message"



@pytest.mark.asyncio
async def test_org_userinfo_path_matching_org_id_succeeds(mocker):
    """userinfo response with matching org_id passes validation."""
    mock_tx_store = AsyncMock()
    mock_tx_store.get.return_value = TransactionData(
        code_verifier="cv", domain="tenant.auth0.com", organization="org_abc123"
    )
    mock_state_store = AsyncMock()
    mock_state_store.get.return_value = None
    client = ServerClient(
        domain="tenant.auth0.com",
        client_id="test_client",
        client_secret="test_secret",
        secret="test_secret_key_32_chars_long!!",
        transaction_store=mock_tx_store,
        state_store=mock_state_store,
    )
    mocker.patch.object(
        client, "_get_oidc_metadata_cached",
        return_value={
            "issuer": "https://tenant.auth0.com/",
            "token_endpoint": "https://tenant.auth0.com/token",
        }
    )
    # Token response returns userinfo (no id_token)
    mocker.patch.object(client._oauth, "fetch_token", AsyncMock(return_value={
        "access_token": "at123",
        "userinfo": {"sub": "u1", "org_id": "org_abc123"},
    }))
    result = await client.complete_interactive_login("http://localhost/cb?code=abc&state=xyz")
    assert result["state_data"]["user"]["org_id"] == "org_abc123"


@pytest.mark.asyncio
async def test_org_userinfo_path_wrong_org_id_raises(mocker):
    """userinfo response with wrong org_id raises OrganizationTokenValidationError."""
    mock_tx_store = AsyncMock()
    mock_tx_store.get.return_value = TransactionData(
        code_verifier="cv", domain="tenant.auth0.com", organization="org_abc123"
    )
    mock_state_store = AsyncMock()
    mock_state_store.get.return_value = None
    client = ServerClient(
        domain="tenant.auth0.com",
        client_id="test_client",
        client_secret="test_secret",
        secret="test_secret_key_32_chars_long!!",
        transaction_store=mock_tx_store,
        state_store=mock_state_store,
    )
    mocker.patch.object(
        client, "_get_oidc_metadata_cached",
        return_value={
            "issuer": "https://tenant.auth0.com/",
            "token_endpoint": "https://tenant.auth0.com/token",
        }
    )
    mocker.patch.object(client._oauth, "fetch_token", AsyncMock(return_value={
        "access_token": "at123",
        "userinfo": {"sub": "u1", "org_id": "org_different"},
    }))
    with pytest.raises(OrganizationTokenValidationError) as exc:
        await client.complete_interactive_login("http://localhost/cb?code=abc&state=xyz")
    assert "mismatch" in str(exc.value)


@pytest.mark.asyncio
async def test_org_userinfo_path_missing_org_id_raises(mocker):
    """userinfo response missing org_id raises OrganizationTokenValidationError."""
    mock_tx_store = AsyncMock()
    mock_tx_store.get.return_value = TransactionData(
        code_verifier="cv", domain="tenant.auth0.com", organization="org_abc123"
    )
    mock_state_store = AsyncMock()
    mock_state_store.get.return_value = None
    client = ServerClient(
        domain="tenant.auth0.com",
        client_id="test_client",
        client_secret="test_secret",
        secret="test_secret_key_32_chars_long!!",
        transaction_store=mock_tx_store,
        state_store=mock_state_store,
    )
    mocker.patch.object(
        client, "_get_oidc_metadata_cached",
        return_value={
            "issuer": "https://tenant.auth0.com/",
            "token_endpoint": "https://tenant.auth0.com/token",
        }
    )
    mocker.patch.object(client._oauth, "fetch_token", AsyncMock(return_value={
        "access_token": "at123",
        "userinfo": {"sub": "u1"},  # no org_id
    }))
    with pytest.raises(OrganizationTokenValidationError) as exc:
        await client.complete_interactive_login("http://localhost/cb?code=abc&state=xyz")
    assert "must be a string present" in str(exc.value)



@pytest.mark.asyncio
async def test_org_requested_no_userinfo_no_id_token_fails_closed(mocker):
    """org was requested but token response has neither user_info nor id_token — fails closed."""
    mock_tx_store = AsyncMock()
    mock_tx_store.get.return_value = TransactionData(
        code_verifier="cv", domain="tenant.auth0.com", organization="org_abc123"
    )
    mock_state_store = AsyncMock()
    mock_state_store.get.return_value = None
    client = ServerClient(
        domain="tenant.auth0.com",
        client_id="test_client",
        client_secret="test_secret",
        secret="test_secret_key_32_chars_long!!",
        transaction_store=mock_tx_store,
        state_store=mock_state_store,
    )
    mocker.patch.object(
        client, "_get_oidc_metadata_cached",
        return_value={
            "issuer": "https://tenant.auth0.com/",
            "token_endpoint": "https://tenant.auth0.com/token",
        }
    )
    mocker.patch.object(client._oauth, "fetch_token", AsyncMock(return_value={
        "access_token": "at123",
        # neither user_info nor id_token
    }))
    with pytest.raises(OrganizationTokenValidationError) as exc:
        await client.complete_interactive_login("http://localhost/cb?code=abc&state=xyz")
    assert "neither" in str(exc.value)



@pytest.mark.asyncio
async def test_org_userinfo_non_dict_raises_organization_error(mocker):
    """Non-dict truthy userinfo raises OrganizationTokenValidationError when org is requested."""
    mock_tx_store = AsyncMock()
    mock_tx_store.get.return_value = TransactionData(
        code_verifier="cv", domain="tenant.auth0.com", organization="org_abc123"
    )
    mock_state_store = AsyncMock()
    mock_state_store.get.return_value = None
    client = ServerClient(
        domain="tenant.auth0.com",
        client_id="test_client",
        client_secret="test_secret",
        secret="test_secret_key_32_chars_long!!",
        transaction_store=mock_tx_store,
        state_store=mock_state_store,
    )
    mocker.patch.object(
        client, "_get_oidc_metadata_cached",
        return_value={
            "issuer": "https://tenant.auth0.com/",
            "token_endpoint": "https://tenant.auth0.com/token",
        }
    )
    # Return a string (truthy, but not a dict) as userinfo
    mocker.patch.object(client._oauth, "fetch_token", AsyncMock(return_value={
        "access_token": "at123",
        "userinfo": "not-a-dict",
    }))
    with pytest.raises(OrganizationTokenValidationError) as exc:
        await client.complete_interactive_login("http://localhost/cb?code=abc&state=xyz")
    assert "valid claims dictionary" in str(exc.value)


@pytest.mark.asyncio
async def test_userinfo_non_dict_no_org_raises_api_error(mocker):
    """Non-dict truthy userinfo without org requested raises ApiError (not OrganizationTokenValidationError)."""
    mock_tx_store = AsyncMock()
    mock_tx_store.get.return_value = TransactionData(
        code_verifier="cv", domain="tenant.auth0.com",
    )
    mock_state_store = AsyncMock()
    mock_state_store.get.return_value = None
    client = ServerClient(
        domain="tenant.auth0.com",
        client_id="test_client",
        client_secret="test_secret",
        secret="test_secret_key_32_chars_long!!",
        transaction_store=mock_tx_store,
        state_store=mock_state_store,
    )
    mocker.patch.object(
        client, "_get_oidc_metadata_cached",
        return_value={
            "issuer": "https://tenant.auth0.com/",
            "token_endpoint": "https://tenant.auth0.com/token",
        }
    )
    mocker.patch.object(client._oauth, "fetch_token", AsyncMock(return_value={
        "access_token": "at123",
        "userinfo": "not-a-dict",
    }))
    with pytest.raises(ApiError) as exc:
        await client.complete_interactive_login("http://localhost/cb?code=abc&state=xyz")
    assert exc.value.code == "invalid_response"
    assert "valid claims dictionary" in str(exc.value)


# ---------------------------------------------------------------------------
# complete_interactive_login — org errors raised as ApiError
# ---------------------------------------------------------------------------

def _make_org_callback_client(mock_tx_store, mock_state_store, org=None):
    return ServerClient(
        domain="tenant.auth0.com",
        client_id="test_client",
        client_secret="test_secret",
        secret="test_secret_key_32_chars_long!!",
        organization=org,
        transaction_store=mock_tx_store,
        state_store=mock_state_store,
    )


@pytest.mark.asyncio
async def test_callback_org_access_denied_raises_api_error():
    """access_denied from org membership check → ApiError with original code and description."""
    mock_tx_store = AsyncMock()
    mock_tx_store.get.return_value = TransactionData(
        code_verifier="cv", domain="tenant.auth0.com", organization="org_abc"
    )
    client = _make_org_callback_client(mock_tx_store, AsyncMock(), org="org_abc")
    desc = "user u1 is not part of the org_abc organization"
    url = f"http://localhost/cb?state=xyz&error=access_denied&error_description={desc}"
    with pytest.raises(ApiError) as exc:
        await client.complete_interactive_login(url)
    assert exc.value.code == "access_denied"
    assert desc in exc.value.message


@pytest.mark.asyncio
async def test_callback_org_invalid_format_raises_api_error():
    """invalid_request with bad org format → ApiError with original code and description."""
    mock_tx_store = AsyncMock()
    mock_tx_store.get.return_value = TransactionData(
        code_verifier="cv", domain="tenant.auth0.com", organization="my-org"
    )
    client = _make_org_callback_client(mock_tx_store, AsyncMock())
    desc = "authorization request parameter organization must be an organization id"
    url = f"http://localhost/cb?state=xyz&error=invalid_request&error_description={desc}"
    with pytest.raises(ApiError) as exc:
        await client.complete_interactive_login(url)
    assert exc.value.code == "invalid_request"
    assert desc in exc.value.message


@pytest.mark.asyncio
async def test_callback_invitation_error_raises_api_error():
    """Expired/invalid invitation ticket → ApiError with original code and description."""
    mock_tx_store = AsyncMock()
    mock_tx_store.get.return_value = TransactionData(
        code_verifier="cv", domain="tenant.auth0.com", organization="org_abc"
    )
    client = _make_org_callback_client(mock_tx_store, AsyncMock(), org="org_abc")
    desc = "invalid_user_invitation_ticket: ticket has already been used"
    url = f"http://localhost/cb?state=xyz&error=invalid_request&error_description={desc}"
    with pytest.raises(ApiError) as exc:
        await client.complete_interactive_login(url)
    assert exc.value.code == "invalid_request"
    assert desc in exc.value.message


@pytest.mark.asyncio
async def test_callback_error_raises_api_error():
    """Any auth error → ApiError preserving the raw error code and description."""
    mock_tx_store = AsyncMock()
    mock_tx_store.get.return_value = TransactionData(
        code_verifier="cv", domain="tenant.auth0.com",
    )
    client = _make_org_callback_client(mock_tx_store, AsyncMock())
    url = "http://localhost/cb?state=xyz&error=access_denied&error_description=User+cancelled"
    with pytest.raises(ApiError) as exc:
        await client.complete_interactive_login(url)
    assert type(exc.value) is ApiError
    assert exc.value.code == "access_denied"


# ---------------------------------------------------------------------------
# Org resolution — per-login vs client-level precedence
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_per_login_org_overrides_client_default(mocker):
    """
    A per-login org value overrides the client-level default.
    Both paths end up in TransactionData — this is the multi-org scenario regression guard.
    """
    mock_tx_store = AsyncMock()
    stored_tx = None

    async def capture_set(key, value, options=None):
        nonlocal stored_tx
        stored_tx = value

    mock_tx_store.set.side_effect = capture_set

    client = ServerClient(
        domain="tenant.auth0.com",
        client_id="cid",
        client_secret="csec",
        secret="test_secret_key_32_chars_long!!",
        organization="org_default",
        redirect_uri="https://app.example.com/callback",
        transaction_store=mock_tx_store,
        state_store=AsyncMock(),
    )
    mocker.patch.object(client, "_get_oidc_metadata_cached", return_value={
        "issuer": "https://tenant.auth0.com/",
        "authorization_endpoint": "https://tenant.auth0.com/authorize",
    })
    mocker.patch.object(client._oauth, "create_authorization_url",
                        return_value=("https://tenant.auth0.com/authorize?state=x", "x"))

    await client.start_interactive_login(
        StartInteractiveLoginOptions(organization="org_override")
    )

    assert stored_tx.organization == "org_override"


@pytest.mark.asyncio
async def test_blank_org_raises_invalid_argument_error(mocker):
    """Whitespace-only organization value is rejected with InvalidArgumentError."""
    client = ServerClient(
        domain="tenant.auth0.com",
        client_id="cid",
        client_secret="csec",
        secret="test_secret_key_32_chars_long!!",
        redirect_uri="https://app.example.com/callback",
        transaction_store=AsyncMock(),
        state_store=AsyncMock(),
    )
    mocker.patch.object(client, "_get_oidc_metadata_cached", return_value={
        "issuer": "https://tenant.auth0.com/",
        "authorization_endpoint": "https://tenant.auth0.com/authorize",
    })

    with pytest.raises(InvalidArgumentError) as exc:
        await client.start_interactive_login(
            StartInteractiveLoginOptions(organization="   ")
        )
    assert "organization" in exc.value.argument


@pytest.mark.asyncio
async def test_client_level_org_used_when_options_org_is_none_not_set(mocker):
    """
    When StartInteractiveLoginOptions does not set organization (defaults to None),
    the client-level default is used — same as before the fix.
    """
    mock_tx_store = AsyncMock()
    stored_tx = None

    async def capture_set(key, value, options=None):
        nonlocal stored_tx
        stored_tx = value

    mock_tx_store.set.side_effect = capture_set

    client = ServerClient(
        domain="tenant.auth0.com",
        client_id="cid",
        client_secret="csec",
        secret="test_secret_key_32_chars_long!!",
        organization="org_default",
        redirect_uri="https://app.example.com/callback",
        transaction_store=mock_tx_store,
        state_store=AsyncMock(),
    )
    mocker.patch.object(client, "_get_oidc_metadata_cached", return_value={
        "issuer": "https://tenant.auth0.com/",
        "authorization_endpoint": "https://tenant.auth0.com/authorize",
    })
    mocker.patch.object(client._oauth, "create_authorization_url",
                        return_value=("https://tenant.auth0.com/authorize?state=x", "x"))

    await client.start_interactive_login(StartInteractiveLoginOptions())

    assert stored_tx.organization == "org_default"


# =============================================================================
# PASSKEY AUTHENTICATION
# =============================================================================

_PASSKEY_SIGNUP_CHALLENGE_RESPONSE = {
    "auth_session": "session_abc123",
    "authn_params_public_key": {
        "challenge": "dGVzdC1jaGFsbGVuZ2U",
        "rp": {"id": "auth0.local", "name": "Test App"},
        "user": {"id": "dXNlcl8x", "name": "user@example.com", "displayName": "Jane"},
        "pubKeyCredParams": [{"type": "public-key", "alg": -7}],
        "authenticatorSelection": {
            "residentKey": "required",
            "userVerification": "preferred",
        },
        "timeout": 60000,
    },
}

_PASSKEY_LOGIN_CHALLENGE_RESPONSE = {
    "auth_session": "session_login_xyz",
    "authn_params_public_key": {
        "challenge": "bG9naW4tY2hhbGxlbmdl",
        "rpId": "auth0.local",
        "timeout": 60000,
        "userVerification": "preferred",
    },
}

_PASSKEY_TOKEN_RESPONSE = {
    "access_token": "at_passkey_123",
    "id_token": "eyJ.test.jwt",
    "token_type": "Bearer",
    "expires_in": 86400,
    "scope": "openid profile",
}

_PASSKEY_TOKEN_RESPONSE_DPOP = {
    "access_token": "at_passkey_dpop_123",
    "id_token": "eyJ.test.jwt",
    "token_type": "DPoP",
    "expires_in": 86400,
    "scope": "openid profile",
}


def _make_passkey_authn_response():
    return PasskeyAuthResponse(
        id="cred_abc123",
        raw_id="Y3JlZF9hYmMxMjM",
        type="public-key",
        authenticator_attachment="platform",
        response={
            "clientDataJSON": "eyJ0eXBlIjoid2ViYXV0aG4uZ2V0In0",
            "authenticatorData": "SZYN5YgOjGh0NBcPZHZgW4_krrmihjLHmVzzuoMdl2M",
            "signature": "MEUCIQC",
            "userHandle": "dXNlcl8x",
        },
    )


@pytest.mark.asyncio
async def test_passkey_signup_challenge_success(mocker):
    client = ServerClient(
        domain="auth0.local",
        client_id="test_client_id",
        client_secret="test_client_secret",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        secret="test-secret-value",
    )
    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)
    mock_response = AsyncMock()
    mock_response.status_code = 200
    mock_response.json = MagicMock(return_value=_PASSKEY_SIGNUP_CHALLENGE_RESPONSE)
    mock_post.return_value = mock_response

    result = await client.passkey_signup_challenge(
        user_profile=PasskeyUserProfile(email="user@example.com", name="Jane Doe"),
        connection="Username-Password-Authentication",
    )

    assert isinstance(result, PasskeySignupChallengeResponse)
    assert result.auth_session == "session_abc123"
    assert result.authn_params_public_key.challenge == "dGVzdC1jaGFsbGVuZ2U"
    assert result.authn_params_public_key.rp.id == "auth0.local"
    assert result.authn_params_public_key.user.display_name == "Jane"
    assert result.authn_params_public_key.pub_key_cred_params[0].alg == -7
    assert result.authn_params_public_key.authenticator_selection.resident_key == "required"

    mock_post.assert_awaited_once()
    args, kwargs = mock_post.call_args
    assert "/passkey/register" in args[0]
    body = kwargs["json"]
    assert body["client_id"] == "test_client_id"
    assert body["client_secret"] == "test_client_secret"
    assert body["user_profile"]["email"] == "user@example.com"
    assert body["user_profile"]["name"] == "Jane Doe"
    assert body["realm"] == "Username-Password-Authentication"


@pytest.mark.asyncio
async def test_passkey_signup_challenge_user_profile_fields(mocker):
    client = ServerClient(
        domain="auth0.local",
        client_id="test_client_id",
        client_secret="test_client_secret",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        secret="test-secret-value",
    )
    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)
    mock_response = AsyncMock()
    mock_response.status_code = 200
    mock_response.json = MagicMock(return_value=_PASSKEY_SIGNUP_CHALLENGE_RESPONSE)
    mock_post.return_value = mock_response

    await client.passkey_signup_challenge(
        user_profile=PasskeyUserProfile(
            email="u@e.com",
            username="jdoe",
            phone_number="+1234567890",
            given_name="Jane",
            family_name="Doe",
            nickname="jd",
            picture="https://example.com/pic.jpg",
        ),
        user_metadata={"role": "admin"},
        organization="org_123",
    )

    args, kwargs = mock_post.call_args
    body = kwargs["json"]
    assert body["user_profile"]["email"] == "u@e.com"
    assert body["user_profile"]["username"] == "jdoe"
    assert body["user_profile"]["phone_number"] == "+1234567890"
    assert body["user_profile"]["given_name"] == "Jane"
    assert body["user_profile"]["family_name"] == "Doe"
    assert body["user_profile"]["nickname"] == "jd"
    assert body["user_profile"]["picture"] == "https://example.com/pic.jpg"
    assert "user_metadata" not in body["user_profile"]
    assert body["user_metadata"] == {"role": "admin"}
    assert body["organization"] == "org_123"


@pytest.mark.asyncio
async def test_passkey_signup_challenge_minimal_body(mocker):
    client = ServerClient(
        domain="auth0.local",
        client_id="test_client_id",
        client_secret="test_client_secret",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        secret="test-secret-value",
    )
    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)
    mock_response = AsyncMock()
    mock_response.status_code = 200
    mock_response.json = MagicMock(return_value=_PASSKEY_SIGNUP_CHALLENGE_RESPONSE)
    mock_post.return_value = mock_response

    await client.passkey_signup_challenge()

    args, kwargs = mock_post.call_args
    body = kwargs["json"]
    assert body == {"client_id": "test_client_id", "client_secret": "test_client_secret"}
    assert "user_profile" not in body
    assert "user_metadata" not in body
    assert "realm" not in body
    assert "organization" not in body


@pytest.mark.asyncio
async def test_passkey_signup_challenge_user_metadata_root_level(mocker):
    """user_metadata must be sent at root level, not nested inside user_profile."""
    client = ServerClient(
        domain="auth0.local",
        client_id="test_client_id",
        client_secret="test_client_secret",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        secret="test-secret-value",
    )
    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)
    mock_response = AsyncMock()
    mock_response.status_code = 200
    mock_response.json = MagicMock(return_value=_PASSKEY_SIGNUP_CHALLENGE_RESPONSE)
    mock_post.return_value = mock_response

    await client.passkey_signup_challenge(
        user_metadata={"preferred_language": "en"},
    )

    args, kwargs = mock_post.call_args
    body = kwargs["json"]
    assert body["user_metadata"] == {"preferred_language": "en"}
    assert "user_profile" not in body


@pytest.mark.asyncio
async def test_passkey_signup_challenge_api_error(mocker):
    client = ServerClient(
        domain="auth0.local",
        client_id="test_client_id",
        client_secret="test_client_secret",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        secret="test-secret-value",
    )
    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)
    mock_response = AsyncMock()
    mock_response.status_code = 403
    mock_response.json = MagicMock(return_value={
        "error": "access_denied",
        "error_description": "Passkey not enabled",
    })
    mock_post.return_value = mock_response

    with pytest.raises(PasskeyError) as exc:
        await client.passkey_signup_challenge(
            user_profile=PasskeyUserProfile(email="test@example.com")
        )
    assert exc.value.code == "access_denied"


@pytest.mark.asyncio
async def test_passkey_signup_challenge_non_json_error(mocker):
    client = ServerClient(
        domain="auth0.local",
        client_id="test_client_id",
        client_secret="test_client_secret",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        secret="test-secret-value",
    )
    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)
    mock_response = AsyncMock()
    mock_response.status_code = 502
    mock_response.json = MagicMock(side_effect=json.JSONDecodeError("bad", "", 0))
    mock_post.return_value = mock_response

    with pytest.raises(PasskeyError) as exc:
        await client.passkey_signup_challenge()
    assert exc.value.code == PasskeyErrorCode.CHALLENGE_FAILED


@pytest.mark.asyncio
async def test_passkey_signup_challenge_network_error(mocker):
    client = ServerClient(
        domain="auth0.local",
        client_id="test_client_id",
        client_secret="test_client_secret",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        secret="test-secret-value",
    )
    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)
    mock_post.side_effect = Exception("Connection refused")

    with pytest.raises(PasskeyError) as exc:
        await client.passkey_signup_challenge()
    assert exc.value.code == PasskeyErrorCode.CHALLENGE_FAILED


@pytest.mark.asyncio
async def test_passkey_login_challenge_success(mocker):
    client = ServerClient(
        domain="auth0.local",
        client_id="test_client_id",
        client_secret="test_client_secret",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        secret="test-secret-value",
    )
    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)
    mock_response = AsyncMock()
    mock_response.status_code = 200
    mock_response.json = MagicMock(return_value=_PASSKEY_LOGIN_CHALLENGE_RESPONSE)
    mock_post.return_value = mock_response

    result = await client.passkey_login_challenge(
        connection="Username-Password-Authentication",
        organization="org_abc",
    )

    assert isinstance(result, PasskeyLoginChallengeResponse)
    assert result.auth_session == "session_login_xyz"
    assert result.authn_params_public_key.challenge == "bG9naW4tY2hhbGxlbmdl"
    assert result.authn_params_public_key.rp_id == "auth0.local"
    assert result.authn_params_public_key.user_verification == "preferred"

    args, kwargs = mock_post.call_args
    body = kwargs["json"]
    assert body["client_id"] == "test_client_id"
    assert body["realm"] == "Username-Password-Authentication"
    assert body["organization"] == "org_abc"
    assert "username" not in body


@pytest.mark.asyncio
async def test_passkey_login_challenge_minimal_body(mocker):
    """No optional fields sent when called with no arguments."""
    client = ServerClient(
        domain="auth0.local",
        client_id="test_client_id",
        client_secret="test_client_secret",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        secret="test-secret-value",
    )
    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)
    mock_response = AsyncMock()
    mock_response.status_code = 200
    mock_response.json = MagicMock(return_value=_PASSKEY_LOGIN_CHALLENGE_RESPONSE)
    mock_post.return_value = mock_response

    await client.passkey_login_challenge()

    args, kwargs = mock_post.call_args
    body = kwargs["json"]
    assert body == {"client_id": "test_client_id", "client_secret": "test_client_secret"}
    assert "username" not in body
    assert "realm" not in body
    assert "organization" not in body


@pytest.mark.asyncio
async def test_passkey_login_challenge_ignores_username(mocker):
    """username is deprecated and never forwarded: Auth0 rejects it on the login
    challenge (passkey login is discoverable/usernameless). Passing it emits a
    DeprecationWarning and leaves the request body unchanged."""
    client = ServerClient(
        domain="auth0.local",
        client_id="test_client_id",
        client_secret="test_client_secret",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        secret="test-secret-value",
    )
    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)
    mock_response = AsyncMock()
    mock_response.status_code = 200
    mock_response.json = MagicMock(return_value=_PASSKEY_LOGIN_CHALLENGE_RESPONSE)
    mock_post.return_value = mock_response

    with pytest.warns(DeprecationWarning):
        await client.passkey_login_challenge(username="jane@example.com")

    args, kwargs = mock_post.call_args
    body = kwargs["json"]
    assert "username" not in body


@pytest.mark.asyncio
async def test_passkey_login_challenge_api_error(mocker):
    client = ServerClient(
        domain="auth0.local",
        client_id="test_client_id",
        client_secret="test_client_secret",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        secret="test-secret-value",
    )
    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)
    mock_response = AsyncMock()
    mock_response.status_code = 400
    mock_response.json = MagicMock(return_value={
        "error": "invalid_request",
        "error_description": "Missing client_id",
    })
    mock_post.return_value = mock_response

    with pytest.raises(PasskeyError):
        await client.passkey_login_challenge()


@pytest.mark.asyncio
async def test_passkey_login_challenge_network_error(mocker):
    client = ServerClient(
        domain="auth0.local",
        client_id="test_client_id",
        client_secret="test_client_secret",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        secret="test-secret-value",
    )
    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)
    mock_post.side_effect = Exception("timeout")

    with pytest.raises(PasskeyError):
        await client.passkey_login_challenge()


@pytest.mark.asyncio
async def test_signin_with_passkey_success(mocker):
    state_store = AsyncMock()
    client = ServerClient(
        domain="auth0.local",
        client_id="test_client_id",
        client_secret="test_client_secret",
        state_store=state_store,
        transaction_store=AsyncMock(),
        secret="test-secret-value",
    )
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"token_endpoint": "https://auth0.local/oauth/token", "issuer": "https://auth0.local/"},
    )
    mocker.patch.object(client, "_get_jwks_cached", return_value={})
    mocker.patch.object(client, "_verify_and_decode_jwt", return_value={
        "sub": "auth0|user123", "name": "Jane", "iss": "https://auth0.local/", "sid": "sid_abc",
        "org_id": "org_abc",
    })
    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)
    mock_response = AsyncMock()
    mock_response.status_code = 200
    mock_response.json = MagicMock(return_value=_PASSKEY_TOKEN_RESPONSE)
    mock_post.return_value = mock_response
    authn_response = _make_passkey_authn_response()

    result = await client.signin_with_passkey(
        auth_session="session_xyz",
        authn_response=authn_response,
        scope="openid profile",
        audience="https://api.example.com",
        connection="Username-Password-Authentication",
        organization="org_abc",
    )

    assert isinstance(result, PasskeyLoginResult)
    assert "token_sets" in result.state_data
    assert result.state_data["token_sets"][0]["access_token"] == "at_passkey_123"
    assert result.state_data["token_sets"][0]["audience"] == "https://api.example.com"

    # Session must be persisted
    state_store.set.assert_awaited_once()

    mock_post.assert_awaited_once()
    args, kwargs = mock_post.call_args
    body = kwargs["json"]
    assert body["grant_type"] == "urn:okta:params:oauth:grant-type:webauthn"
    assert body["client_id"] == "test_client_id"
    assert body["client_secret"] == "test_client_secret"
    assert body["auth_session"] == "session_xyz"
    assert body["scope"] == "openid profile"
    assert body["audience"] == "https://api.example.com"
    assert body["realm"] == "Username-Password-Authentication"
    assert body["organization"] == "org_abc"
    assert body["authn_response"]["rawId"] == "Y3JlZF9hYmMxMjM"
    assert body["authn_response"]["authenticatorAttachment"] == "platform"
    assert "raw_id" not in body["authn_response"]


@pytest.mark.asyncio
async def test_signin_with_passkey_uses_private_key_jwt_assertion(mocker):
    """Passkey signin authenticates with a client assertion in the body when a signing key is set."""
    private_key = _generate_rsa_private_key_pem()
    client = ServerClient(
        domain="auth0.local",
        client_id="my_client",
        client_assertion_signing_key=private_key,
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        secret="test-secret-value",
    )
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"token_endpoint": "https://auth0.local/oauth/token", "issuer": "https://auth0.local/"},
    )
    mocker.patch.object(client, "_get_jwks_cached", return_value={})
    mocker.patch.object(client, "_verify_and_decode_jwt", return_value={
        "sub": "auth0|user123", "iss": "https://auth0.local/"
    })
    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)
    mock_response = AsyncMock()
    mock_response.status_code = 200
    mock_response.json = MagicMock(return_value=_PASSKEY_TOKEN_RESPONSE)
    mock_post.return_value = mock_response

    await client.signin_with_passkey(auth_session="session_xyz", authn_response=_make_passkey_authn_response())

    _, kwargs = mock_post.call_args
    body = kwargs["json"]
    assert "client_secret" not in body
    assert body["client_assertion_type"] == "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
    assert len(body["client_assertion"].split(".")) == 3
    claims = jwt.decode(
        body["client_assertion"],
        _public_key_pem(private_key),
        algorithms=["RS256"],
        audience="https://auth0.local/",
    )
    assert claims["iss"] == "my_client"
    assert claims["sub"] == "my_client"


@pytest.mark.asyncio
async def test_signin_with_passkey_uses_json_content_type(mocker):
    client = ServerClient(
        domain="auth0.local",
        client_id="test_client_id",
        client_secret="test_client_secret",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        secret="test-secret-value",
    )
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"token_endpoint": "https://auth0.local/oauth/token", "issuer": "https://auth0.local/"},
    )
    mocker.patch.object(client, "_get_jwks_cached", return_value={})
    mocker.patch.object(client, "_verify_and_decode_jwt", return_value={
        "sub": "auth0|user123", "iss": "https://auth0.local/"
    })
    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)
    mock_response = AsyncMock()
    mock_response.status_code = 200
    mock_response.json = MagicMock(return_value=_PASSKEY_TOKEN_RESPONSE)
    mock_post.return_value = mock_response

    await client.signin_with_passkey(
        auth_session="s",
        authn_response=_make_passkey_authn_response(),
    )

    args, kwargs = mock_post.call_args
    assert "json" in kwargs
    assert "data" not in kwargs


@pytest.mark.asyncio
@pytest.mark.parametrize("auth_session", [None, ""])
async def test_signin_with_passkey_missing_auth_session(auth_session):
    client = ServerClient(
        domain="auth0.local",
        client_id="test_client_id",
        client_secret="test_client_secret",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        secret="test-secret-value",
    )
    with pytest.raises(MissingRequiredArgumentError):
        await client.signin_with_passkey(
            auth_session=auth_session,
            authn_response=_make_passkey_authn_response(),
        )


@pytest.mark.asyncio
async def test_signin_with_passkey_missing_authn_response():
    client = ServerClient(
        domain="auth0.local",
        client_id="test_client_id",
        client_secret="test_client_secret",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        secret="test-secret-value",
    )
    with pytest.raises(MissingRequiredArgumentError):
        await client.signin_with_passkey(
            auth_session="session_abc",
            authn_response=None,
        )


@pytest.mark.asyncio
async def test_signin_with_passkey_api_error(mocker):
    client = ServerClient(
        domain="auth0.local",
        client_id="test_client_id",
        client_secret="test_client_secret",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        secret="test-secret-value",
    )
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"token_endpoint": "https://auth0.local/oauth/token"},
    )
    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)
    mock_response = AsyncMock()
    mock_response.status_code = 401
    mock_response.json = MagicMock(return_value={
        "error": "invalid_grant",
        "error_description": "Invalid auth_session",
    })
    mock_post.return_value = mock_response

    with pytest.raises(PasskeyError) as exc:
        await client.signin_with_passkey(
            auth_session="expired_session",
            authn_response=_make_passkey_authn_response(),
        )
    assert "invalid_grant" in str(exc.value) or "Invalid auth_session" in str(exc.value)


@pytest.mark.asyncio
async def test_signin_with_passkey_missing_token_endpoint(mocker):
    client = ServerClient(
        domain="auth0.local",
        client_id="test_client_id",
        client_secret="test_client_secret",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        secret="test-secret-value",
    )
    mocker.patch.object(client, "_get_oidc_metadata_cached", return_value={})

    with pytest.raises(PasskeyError) as exc:
        await client.signin_with_passkey(
            auth_session="session",
            authn_response=_make_passkey_authn_response(),
        )
    assert "token endpoint" in str(exc.value).lower()


@pytest.mark.asyncio
async def test_signin_with_passkey_network_error(mocker):
    client = ServerClient(
        domain="auth0.local",
        client_id="test_client_id",
        client_secret="test_client_secret",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        secret="test-secret-value",
    )
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"token_endpoint": "https://auth0.local/oauth/token"},
    )
    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)
    mock_post.side_effect = Exception("Connection reset")

    with pytest.raises(PasskeyError):
        await client.signin_with_passkey(
            auth_session="session",
            authn_response=_make_passkey_authn_response(),
        )


@pytest.mark.asyncio
async def test_signin_with_passkey_no_client_secret(mocker):
    client = ServerClient(
        domain="auth0.local",
        client_id="public_client",
        client_secret=None,
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        secret="test-secret",
    )
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"token_endpoint": "https://auth0.local/oauth/token", "issuer": "https://auth0.local/"},
    )
    mocker.patch.object(client, "_get_jwks_cached", return_value={})
    mocker.patch.object(client, "_verify_and_decode_jwt", return_value={
        "sub": "auth0|user123", "iss": "https://auth0.local/"
    })
    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)
    mock_response = AsyncMock()
    mock_response.status_code = 200
    mock_response.json = MagicMock(return_value=_PASSKEY_TOKEN_RESPONSE)
    mock_post.return_value = mock_response

    authn_resp = PasskeyAuthResponse(
        id="cred",
        raw_id="cmF3",
        type="public-key",
        response={"clientDataJSON": "abc", "authenticatorData": "def", "signature": "ghi"},
    )
    await client.signin_with_passkey(auth_session="session", authn_response=authn_resp)

    args, kwargs = mock_post.call_args
    body = kwargs["json"]
    assert "client_secret" not in body
    assert body["client_id"] == "public_client"


@pytest.mark.asyncio
async def test_signin_with_passkey_preserves_server_expires_at(mocker):
    client = ServerClient(
        domain="auth0.local",
        client_id="test_client_id",
        client_secret="test_client_secret",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        secret="test-secret-value",
    )
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"token_endpoint": "https://auth0.local/oauth/token", "issuer": "https://auth0.local/"},
    )
    mocker.patch.object(client, "_get_jwks_cached", return_value={})
    mocker.patch.object(client, "_verify_and_decode_jwt", return_value={
        "sub": "auth0|user123", "iss": "https://auth0.local/"
    })
    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)
    mock_response = AsyncMock()
    mock_response.status_code = 200
    mock_response.json = MagicMock(return_value={
        "access_token": "at_123",
        "token_type": "Bearer",
        "expires_in": 3600,
        "expires_at": 9999999999,
    })
    mock_post.return_value = mock_response

    result = await client.signin_with_passkey(
        auth_session="session",
        authn_response=_make_passkey_authn_response(),
    )
    assert result.state_data["token_sets"][0]["expires_at"] == 9999999999


@pytest.mark.asyncio
async def test_signin_with_passkey_missing_expires_at_calculates(mocker):
    client = ServerClient(
        domain="auth0.local",
        client_id="test_client_id",
        client_secret="test_client_secret",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        secret="test-secret-value",
    )
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"token_endpoint": "https://auth0.local/oauth/token", "issuer": "https://auth0.local/"},
    )
    mocker.patch.object(client, "_get_jwks_cached", return_value={})
    mocker.patch.object(client, "_verify_and_decode_jwt", return_value={
        "sub": "auth0|user123", "iss": "https://auth0.local/"
    })
    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)
    mock_response = AsyncMock()
    mock_response.status_code = 200
    mock_response.json = MagicMock(return_value={
        "access_token": "at_123",
        "token_type": "Bearer",
        "expires_in": 60,
    })
    mock_post.return_value = mock_response

    result = await client.signin_with_passkey(
        auth_session="session",
        authn_response=_make_passkey_authn_response(),
    )
    assert abs(result.state_data["token_sets"][0]["expires_at"] - (int(time.time()) + 60)) <= 2


@pytest.mark.asyncio
async def test_signin_with_passkey_dpop_attaches_proof_header(mocker):
    client = ServerClient(
        domain="auth0.local",
        client_id="test_client_id",
        client_secret="test_client_secret",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        secret="test-secret-value",
    )
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"token_endpoint": "https://auth0.local/oauth/token", "issuer": "https://auth0.local/"},
    )
    mocker.patch.object(client, "_get_jwks_cached", return_value={})
    mocker.patch.object(client, "_verify_and_decode_jwt", return_value={
        "sub": "auth0|user123", "iss": "https://auth0.local/"
    })
    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)
    mock_response = AsyncMock()
    mock_response.status_code = 200
    mock_response.json = MagicMock(return_value=_PASSKEY_TOKEN_RESPONSE_DPOP)
    mock_post.return_value = mock_response

    dpop_key = jwk.JWK.generate(kty="EC", crv="P-256")
    await client.signin_with_passkey(
        auth_session="session_xyz",
        authn_response=_make_passkey_authn_response(),
        dpop_key=dpop_key,
    )

    args, kwargs = mock_post.call_args
    assert "DPoP" in kwargs["headers"]

    # Decode proof and assert no ath claim (token endpoint proof — RFC 9449 §4.2)
    proof = kwargs["headers"]["DPoP"]
    payload_b64 = proof.split(".")[1]
    padding = 4 - len(payload_b64) % 4
    payload = json.loads(base64.urlsafe_b64decode(payload_b64 + "=" * padding))
    assert "ath" not in payload
    assert "jti" in payload
    assert payload["htm"] == "POST"
    assert payload["htu"] == "https://auth0.local/oauth/token"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "response_body",
    [
        {"error": "invalid_grant", "error_description": "Wrong code", "auth_session": "session_abc123"},
        None,
    ],
    ids=["invalid_grant_with_nonce", "non_json_body_with_nonce"],
)
async def test_signin_with_passkey_dpop_nonce_header_not_retried_without_use_dpop_nonce(
    mocker, response_body
):
    client = _make_passkey_signin_client(mocker)
    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)
    rejected = AsyncMock()
    rejected.status_code = 400
    rejected.headers = {"DPoP-Nonce": "server-nonce-other"}
    if response_body is None:
        rejected.json = MagicMock(side_effect=json.JSONDecodeError("bad", "", 0))
    else:
        rejected.json = MagicMock(return_value=response_body)
    mock_post.side_effect = [rejected]

    dpop_key = jwk.JWK.generate(kty="EC", crv="P-256")
    with pytest.raises(PasskeyError):
        await client.signin_with_passkey(
            auth_session="session_abc123",
            authn_response=_make_passkey_authn_response(),
            dpop_key=dpop_key,
            verification={"email": "000000"},
        )

    assert mock_post.await_count == 1


@pytest.mark.asyncio
async def test_signin_with_passkey_dpop_nonce_retry(mocker):
    client = ServerClient(
        domain="auth0.local",
        client_id="test_client_id",
        client_secret="test_client_secret",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        secret="test-secret-value",
    )
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"token_endpoint": "https://auth0.local/oauth/token", "issuer": "https://auth0.local/"},
    )
    mocker.patch.object(client, "_get_jwks_cached", return_value={})
    mocker.patch.object(client, "_verify_and_decode_jwt", return_value={
        "sub": "auth0|user123", "iss": "https://auth0.local/"
    })
    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)

    # RFC 9449 §8.1 — the token endpoint signals a required nonce with HTTP 400.
    nonce_response = AsyncMock()
    nonce_response.status_code = 400
    nonce_response.headers = {"DPoP-Nonce": "server-nonce-abc"}
    nonce_response.json = MagicMock(return_value={"error": "use_dpop_nonce"})

    success_response = AsyncMock()
    success_response.status_code = 200
    success_response.json = MagicMock(return_value=_PASSKEY_TOKEN_RESPONSE_DPOP)

    mock_post.side_effect = [nonce_response, success_response]

    dpop_key = jwk.JWK.generate(kty="EC", crv="P-256")
    result = await client.signin_with_passkey(
        auth_session="session_xyz",
        authn_response=_make_passkey_authn_response(),
        dpop_key=dpop_key,
    )

    assert mock_post.await_count == 2
    assert result.state_data["token_sets"][0]["access_token"] == "at_passkey_dpop_123"

    # Second call must include the nonce in the DPoP proof
    second_call_kwargs = mock_post.call_args_list[1][1]
    proof = second_call_kwargs["headers"]["DPoP"]
    payload_b64 = proof.split(".")[1]
    padding = 4 - len(payload_b64) % 4
    payload = json.loads(base64.urlsafe_b64decode(payload_b64 + "=" * padding))
    assert payload["nonce"] == "server-nonce-abc"


@pytest.mark.parametrize(
    "body",
    [
        {"error": "use_dpop_nonce"},
        {"error": "invalid_dpop_proof"},
        {"error": "use_dpop_nonce", "error_description": "DPoP nonce is too old"},
    ],
)
def test_is_dpop_nonce_challenge_true(body):
    response = MagicMock()
    response.json.return_value = body

    assert ServerClient._is_dpop_nonce_challenge(response) is True


@pytest.mark.parametrize(
    "body",
    [
        {"error": "invalid_grant"},
        {"error": "access_denied"},
        {"error": "USE_DPOP_NONCE"},
        {"error": " invalid_dpop_proof"},
        {"error": None},
        {"error": ["use_dpop_nonce"]},
        {"error": {"use_dpop_nonce": True}},
        {"error_description": "use_dpop_nonce"},
        {},
        ["use_dpop_nonce"],
        "use_dpop_nonce",
        None,
    ],
)
def test_is_dpop_nonce_challenge_false(body):
    response = MagicMock()
    response.json.return_value = body

    assert ServerClient._is_dpop_nonce_challenge(response) is False


@pytest.mark.parametrize(
    "exc",
    [ValueError("not json"), json.JSONDecodeError("bad", "", 0), UnicodeDecodeError("utf-8", b"", 0, 1, "bad")],
)
def test_is_dpop_nonce_challenge_false_for_non_json_body(exc):
    response = MagicMock()
    response.json.side_effect = exc

    assert ServerClient._is_dpop_nonce_challenge(response) is False


@pytest.mark.asyncio
@pytest.mark.parametrize("status_code", [400, 401])
@pytest.mark.parametrize("error", ["use_dpop_nonce", "invalid_dpop_proof"])
async def test_signin_with_passkey_dpop_nonce_retried_once_with_fresh_proof(mocker, status_code, error):
    """invalid_dpop_proof is what the server returns, with a nonce, for an expired proof."""
    client = _make_passkey_signin_client(mocker)
    _stub_passkey_token_verification(mocker, client)
    calls = _record_passkey_posts(
        mocker,
        [
            _passkey_response(status_code, {"error": error}, {"DPoP-Nonce": "server-nonce-abc"}),
            _passkey_response(200, _PASSKEY_TOKEN_RESPONSE_DPOP),
        ],
    )

    result = await client.signin_with_passkey(
        auth_session="session_xyz",
        authn_response=_make_passkey_authn_response(),
        dpop_key=jwk.JWK.generate(kty="EC", crv="P-256"),
    )

    assert result.state_data["token_sets"][0]["access_token"] == "at_passkey_dpop_123"
    assert len(calls) == 2
    first, second = (_dpop_proof_claims(call["headers"]["DPoP"]) for call in calls)
    assert "nonce" not in first
    assert second["nonce"] == "server-nonce-abc"
    assert first["jti"] != second["jti"]
    assert calls[0]["json"] == calls[1]["json"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("status_code", "headers", "body", "with_dpop_key"),
    [
        (400, {}, {"error": "use_dpop_nonce"}, True),
        (400, {}, {"error": "invalid_dpop_proof"}, True),
        (400, {"DPoP-Nonce": ""}, {"error": "use_dpop_nonce"}, True),
        (400, {"DPoP-Nonce": ""}, {"error": "invalid_dpop_proof"}, True),
        (403, {"DPoP-Nonce": "n"}, {"error": "use_dpop_nonce"}, True),
        (429, {"DPoP-Nonce": "n"}, {"error": "invalid_dpop_proof"}, True),
        (500, {"DPoP-Nonce": "n"}, {"error": "invalid_dpop_proof"}, True),
        (400, {"DPoP-Nonce": "n"}, {"error": "use_dpop_nonce"}, False),
        (400, {"DPoP-Nonce": "n"}, {"error": "invalid_dpop_proof"}, False),
        (400, {"DPoP-Nonce": "n"}, {"error": "invalid_grant"}, True),
        (400, {"DPoP-Nonce": "n"}, {"error": "access_denied"}, True),
    ],
    ids=[
        "nonce_error_without_header",
        "invalid_proof_without_header",
        "nonce_error_empty_header",
        "invalid_proof_empty_header",
        "nonce_error_403",
        "invalid_proof_429",
        "invalid_proof_500",
        "nonce_error_without_dpop_key",
        "invalid_proof_without_dpop_key",
        "invalid_grant_with_header",
        "access_denied_with_header",
    ],
)
async def test_signin_with_passkey_dpop_nonce_not_retried(mocker, status_code, headers, body, with_dpop_key):
    client = _make_passkey_signin_client(mocker)
    calls = _record_passkey_posts(mocker, [_passkey_response(status_code, body, headers)])
    dpop_key = jwk.JWK.generate(kty="EC", crv="P-256") if with_dpop_key else None

    error = await _signin_expecting_error(client, dpop_key=dpop_key)

    assert len(calls) == 1
    assert error.status_code == status_code
    assert error.code == body["error"]
    if not with_dpop_key:
        assert "DPoP" not in calls[0]["headers"]


@pytest.mark.asyncio
@pytest.mark.parametrize("error_code", ["use_dpop_nonce", "invalid_dpop_proof"])
async def test_signin_with_passkey_dpop_nonce_retry_stops_after_one(mocker, error_code):
    client = _make_passkey_signin_client(mocker)
    calls = _record_passkey_posts(
        mocker,
        [
            _passkey_response(400, {"error": error_code}, {"DPoP-Nonce": "nonce-1"}),
            _passkey_response(400, {"error": error_code}, {"DPoP-Nonce": "nonce-2"}),
        ],
    )

    error = await _signin_expecting_error(client, dpop_key=jwk.JWK.generate(kty="EC", crv="P-256"))

    assert len(calls) == 2
    assert error.code == error_code
    assert error.status_code == 400


@pytest.mark.asyncio
async def test_signin_with_passkey_dpop_nonce_retry_then_wrong_code_is_verification_retryable(mocker):
    client = _make_passkey_signin_client(mocker)
    calls = _record_passkey_posts(
        mocker,
        [
            _passkey_response(400, {"error": "invalid_dpop_proof"}, {"DPoP-Nonce": "server-nonce-abc"}),
            _passkey_response(
                400,
                {"error": "invalid_grant", "error_description": "Wrong code", "auth_session": "session_abc123"},
            ),
        ],
    )

    error = await _signin_expecting_error(
        client, dpop_key=jwk.JWK.generate(kty="EC", crv="P-256"), verification={"email": "000000"}
    )

    assert len(calls) == 2
    assert calls[1]["json"]["verification"] == {"email": "000000"}
    assert error.code == "invalid_grant"
    assert error.is_verification_retryable
    assert error.auth_session == "session_abc123"


@pytest.mark.asyncio
@pytest.mark.parametrize("error_code", ["use_dpop_nonce", "invalid_dpop_proof"])
async def test_signin_with_passkey_dpop_nonce_retry_keeps_request_context(mocker, error_code):
    client = _make_passkey_signin_client(mocker)
    _stub_passkey_token_verification(mocker, client)
    calls = _record_passkey_posts(
        mocker,
        [
            _passkey_response(400, {"error": error_code}, {"DPoP-Nonce": "server-nonce-abc"}),
            _passkey_response(200, _PASSKEY_TOKEN_RESPONSE_DPOP),
        ],
    )

    await client.signin_with_passkey(
        auth_session="session_xyz",
        authn_response=_make_passkey_authn_response(),
        dpop_key=jwk.JWK.generate(kty="EC", crv="P-256"),
        verification={"email": "123456"},
        client_ip="203.0.113.7",
    )

    assert len(calls) == 2
    for call in calls:
        assert call["headers"]["auth0-forwarded-for"] == "203.0.113.7"
        assert call["json"]["verification"] == {"email": "123456"}
        assert call["json"]["auth_session"] == "session_xyz"


@pytest.mark.asyncio
async def test_signin_with_passkey_wrong_code_with_reissued_nonce_is_not_replayed(mocker):
    """The server can attach a reissued DPoP-Nonce to any response, including a wrong-code
    invalid_grant. Replaying that request would spend another verification attempt."""
    client = _make_passkey_signin_client(mocker)
    calls = _record_passkey_posts(
        mocker,
        [
            _passkey_response(
                400,
                {"error": "invalid_grant", "error_description": "Wrong code", "auth_session": "session_abc123"},
                {"DPoP-Nonce": "reissued"},
            )
        ],
    )

    error = await _signin_expecting_error(
        client, dpop_key=jwk.JWK.generate(kty="EC", crv="P-256"), verification={"email": "000000"}
    )

    assert len(calls) == 1
    assert error.is_verification_retryable
    assert error.auth_session == "session_abc123"


@pytest.mark.asyncio
async def test_signin_with_passkey_nonce_header_on_success_not_retried(mocker):
    client = _make_passkey_signin_client(mocker)
    _stub_passkey_token_verification(mocker, client)
    calls = _record_passkey_posts(
        mocker, [_passkey_response(200, _PASSKEY_TOKEN_RESPONSE_DPOP, {"DPoP-Nonce": "next-nonce"})]
    )

    result = await client.signin_with_passkey(
        auth_session="session_xyz",
        authn_response=_make_passkey_authn_response(),
        dpop_key=jwk.JWK.generate(kty="EC", crv="P-256"),
    )

    assert len(calls) == 1
    assert result.state_data["token_sets"][0]["access_token"] == "at_passkey_dpop_123"


@pytest.mark.asyncio
async def test_signin_with_passkey_rate_limited_after_dpop_nonce_retry(mocker):
    client = _make_passkey_signin_client(mocker)
    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)
    nonce_response = AsyncMock()
    nonce_response.status_code = 400
    nonce_response.headers = {"DPoP-Nonce": "server-nonce-abc"}
    nonce_response.json = MagicMock(return_value={"error": "use_dpop_nonce"})
    rate_limited = AsyncMock()
    rate_limited.status_code = 429
    rate_limited.headers = {"Retry-After": "30"}
    rate_limited.json = MagicMock(return_value={"error": "access_denied", "error_description": "Too Many Requests"})
    mock_post.side_effect = [nonce_response, rate_limited]

    error = await _signin_expecting_error(client, dpop_key=jwk.JWK.generate(kty="EC", crv="P-256"))

    assert mock_post.await_count == 2
    assert error.code == "access_denied"
    assert error.status_code == 429
    assert error.retry_after == 30


@pytest.mark.asyncio
async def test_signin_with_passkey_dpop_nonce_retry_on_401(mocker):
    """Token endpoint nonce retry must also hold when the server returns 401 + DPoP-Nonce."""
    client = ServerClient(
        domain="auth0.local",
        client_id="test_client_id",
        client_secret="test_client_secret",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        secret="test-secret-value",
    )
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"token_endpoint": "https://auth0.local/oauth/token", "issuer": "https://auth0.local/"},
    )
    mocker.patch.object(client, "_get_jwks_cached", return_value={})
    mocker.patch.object(client, "_verify_and_decode_jwt", return_value={
        "sub": "auth0|user123", "iss": "https://auth0.local/"
    })
    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)

    nonce_response = AsyncMock()
    nonce_response.status_code = 401
    nonce_response.headers = {"DPoP-Nonce": "server-nonce-401"}
    nonce_response.json = MagicMock(return_value={"error": "use_dpop_nonce"})

    success_response = AsyncMock()
    success_response.status_code = 200
    success_response.json = MagicMock(return_value=_PASSKEY_TOKEN_RESPONSE_DPOP)

    mock_post.side_effect = [nonce_response, success_response]

    dpop_key = jwk.JWK.generate(kty="EC", crv="P-256")
    result = await client.signin_with_passkey(
        auth_session="session_xyz",
        authn_response=_make_passkey_authn_response(),
        dpop_key=dpop_key,
    )

    assert mock_post.await_count == 2
    assert result.state_data["token_sets"][0]["access_token"] == "at_passkey_dpop_123"
    second_call_kwargs = mock_post.call_args_list[1][1]
    proof = second_call_kwargs["headers"]["DPoP"]
    payload_b64 = proof.split(".")[1]
    padding = 4 - len(payload_b64) % 4
    payload = json.loads(base64.urlsafe_b64decode(payload_b64 + "=" * padding))
    assert payload["nonce"] == "server-nonce-401"


@pytest.mark.asyncio
async def test_signin_with_passkey_dpop_rejects_bearer_downgrade(mocker):
    """Server returning token_type=Bearer when DPoP was requested must raise PasskeyError."""

    client = ServerClient(
        domain="auth0.local",
        client_id="test_client_id",
        client_secret="test_client_secret",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        secret="test-secret-value",
    )
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"token_endpoint": "https://auth0.local/oauth/token", "issuer": "https://auth0.local/"},
    )
    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)
    mock_response = AsyncMock()
    mock_response.status_code = 200
    mock_response.json = MagicMock(return_value=_PASSKEY_TOKEN_RESPONSE)
    mock_post.return_value = mock_response

    dpop_key = jwk.JWK.generate(kty="EC", crv="P-256")
    with pytest.raises(PasskeyError) as exc:
        await client.signin_with_passkey(
            auth_session="session_xyz",
            authn_response=_make_passkey_authn_response(),
            dpop_key=dpop_key,
        )
    assert exc.value.code == PasskeyErrorCode.TOKEN_EXCHANGE_FAILED


@pytest.mark.asyncio
async def test_signin_with_passkey_dpop_bound_token_without_key_rejected(mocker):
    """Server returning token_type=DPoP when no dpop_key was passed must fail
    closed, not store a DPoP-bound token the SDK can never prove possession of."""

    client = ServerClient(
        domain="auth0.local",
        client_id="test_client_id",
        client_secret="test_client_secret",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        secret="test-secret-value",
    )
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"token_endpoint": "https://auth0.local/oauth/token", "issuer": "https://auth0.local/"},
    )
    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)
    mock_response = AsyncMock()
    mock_response.status_code = 200
    mock_response.json = MagicMock(return_value=_PASSKEY_TOKEN_RESPONSE_DPOP)
    mock_post.return_value = mock_response

    with pytest.raises(PasskeyError) as exc:
        await client.signin_with_passkey(
            auth_session="session_xyz",
            authn_response=_make_passkey_authn_response(),
        )
    assert exc.value.code == PasskeyErrorCode.TOKEN_EXCHANGE_FAILED
    client._state_store.set.assert_not_called()


@pytest.mark.asyncio
async def test_signin_with_passkey_missing_issuer_in_metadata(mocker):
    """Missing 'issuer' in OIDC metadata must raise IssuerValidationError, not silently pass."""
    client = ServerClient(
        domain="auth0.local",
        client_id="test_client_id",
        client_secret="test_client_secret",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        secret="test-secret-value",
    )
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"token_endpoint": "https://auth0.local/oauth/token"},
    )
    mocker.patch.object(client, "_get_jwks_cached", return_value={})
    mocker.patch.object(client, "_verify_and_decode_jwt", return_value={
        "sub": "auth0|user123", "iss": "https://auth0.local/"
    })
    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)
    mock_response = AsyncMock()
    mock_response.status_code = 200
    mock_response.json = MagicMock(return_value=_PASSKEY_TOKEN_RESPONSE)
    mock_post.return_value = mock_response

    with pytest.raises(IssuerValidationError):
        await client.signin_with_passkey(
            auth_session="session_xyz",
            authn_response=_make_passkey_authn_response(),
        )


@pytest.mark.asyncio
async def test_signin_with_passkey_without_dpop_no_dpop_header(mocker):
    client = ServerClient(
        domain="auth0.local",
        client_id="test_client_id",
        client_secret="test_client_secret",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        secret="test-secret-value",
    )
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"token_endpoint": "https://auth0.local/oauth/token", "issuer": "https://auth0.local/"},
    )
    mocker.patch.object(client, "_get_jwks_cached", return_value={})
    mocker.patch.object(client, "_verify_and_decode_jwt", return_value={
        "sub": "auth0|user123", "iss": "https://auth0.local/"
    })
    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)
    mock_response = AsyncMock()
    mock_response.status_code = 200
    mock_response.json = MagicMock(return_value=_PASSKEY_TOKEN_RESPONSE)
    mock_post.return_value = mock_response

    await client.signin_with_passkey(
        auth_session="session_xyz",
        authn_response=_make_passkey_authn_response(),
    )

    args, kwargs = mock_post.call_args
    assert "DPoP" not in kwargs.get("headers", {})


@pytest.mark.asyncio
async def test_signin_with_passkey_creates_session_in_state_store(mocker):
    """signin_with_passkey must persist a session — consistent with complete_interactive_login."""
    state_store = AsyncMock()
    client = ServerClient(
        domain="auth0.local",
        client_id="test_client_id",
        client_secret="test_client_secret",
        state_store=state_store,
        transaction_store=AsyncMock(),
        secret="test-secret-value",
    )
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"token_endpoint": "https://auth0.local/oauth/token", "issuer": "https://auth0.local/"},
    )
    mocker.patch.object(client, "_get_jwks_cached", return_value={})
    mocker.patch.object(client, "_verify_and_decode_jwt", return_value={
        "sub": "auth0|user123",
        "name": "Jane Doe",
        "email": "jane@example.com",
        "iss": "https://auth0.local/",
        "sid": "session_sid_abc",
    })
    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)
    mock_response = AsyncMock()
    mock_response.status_code = 200
    mock_response.json = MagicMock(return_value=_PASSKEY_TOKEN_RESPONSE)
    mock_post.return_value = mock_response

    result = await client.signin_with_passkey(
        auth_session="session_xyz",
        authn_response=_make_passkey_authn_response(),
    )

    # State store must be called exactly once
    state_store.set.assert_awaited_once()

    # Result must be PasskeyLoginResult, not bare tokens
    assert isinstance(result, PasskeyLoginResult)

    # State data must contain user, token_sets, domain, internal
    sd = result.state_data
    assert sd["user"]["sub"] == "auth0|user123"
    assert sd["user"]["name"] == "Jane Doe"
    assert sd["token_sets"][0]["access_token"] == "at_passkey_123"
    assert sd["id_token"] == "eyJ.test.jwt"
    assert sd["refresh_token"] is None
    assert sd["domain"] == "auth0.local"
    assert sd["internal"]["sid"] == "session_sid_abc"
    assert "created_at" in sd["internal"]


@pytest.mark.asyncio
async def test_signin_with_passkey_session_without_id_token(mocker):
    """When no id_token is returned, session is still created with user=None."""
    state_store = AsyncMock()
    client = ServerClient(
        domain="auth0.local",
        client_id="test_client_id",
        client_secret="test_client_secret",
        state_store=state_store,
        transaction_store=AsyncMock(),
        secret="test-secret-value",
    )
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"token_endpoint": "https://auth0.local/oauth/token", "issuer": "https://auth0.local/"},
    )
    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)
    mock_response = AsyncMock()
    mock_response.status_code = 200
    mock_response.json = MagicMock(return_value={
        "access_token": "at_no_id_token",
        "token_type": "Bearer",
        "expires_in": 3600,
    })
    mock_post.return_value = mock_response

    result = await client.signin_with_passkey(
        auth_session="session_xyz",
        authn_response=_make_passkey_authn_response(),
    )

    assert isinstance(result, PasskeyLoginResult)
    state_store.set.assert_awaited_once()
    assert result.state_data["user"] is None
    assert result.state_data["token_sets"][0]["access_token"] == "at_no_id_token"


@pytest.mark.asyncio
async def test_signin_with_passkey_mfa_required_raises_mfa_required_error(mocker):
    """Server returns 403 mfa_required — SDK raises MfaRequiredError with encrypted token."""
    client = ServerClient(
        domain="auth0.local",
        client_id="test_client_id",
        client_secret="test_client_secret",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        secret="test-secret-value",
    )
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"token_endpoint": "https://auth0.local/oauth/token"},
    )
    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)
    mock_response = AsyncMock()
    mock_response.status_code = 403
    mock_response.json = MagicMock(return_value={
        "error": "mfa_required",
        "error_description": "MFA required",
        "mfa_token": "raw_mfa_token_xyz",
    })
    mock_post.return_value = mock_response

    with pytest.raises(MfaRequiredError) as exc:
        await client.signin_with_passkey(
            auth_session="session_abc",
            authn_response=_make_passkey_authn_response(),
        )
    assert exc.value.mfa_token is not None
    assert exc.value.mfa_token != "raw_mfa_token_xyz"


@pytest.mark.asyncio
async def test_signin_with_passkey_mfa_required_with_requirements(mocker):
    """mfa_required response including mfa_requirements is propagated correctly."""
    client = ServerClient(
        domain="auth0.local",
        client_id="test_client_id",
        client_secret="test_client_secret",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        secret="test-secret-value",
    )
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"token_endpoint": "https://auth0.local/oauth/token"},
    )
    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)
    mock_response = AsyncMock()
    mock_response.status_code = 403
    mock_response.json = MagicMock(return_value={
        "error": "mfa_required",
        "error_description": "MFA required",
        "mfa_token": "raw_mfa_token_xyz",
        "mfa_requirements": {"challengeTypes": ["oob"], "mfaToken": "raw_mfa_token_xyz"},
    })
    mock_post.return_value = mock_response

    with pytest.raises(MfaRequiredError) as exc:
        await client.signin_with_passkey(
            auth_session="session_abc",
            authn_response=_make_passkey_authn_response(),
        )
    assert exc.value.mfa_token is not None
    assert exc.value.mfa_requirements is not None


@pytest.mark.asyncio
async def test_signin_with_passkey_mfa_required_without_mfa_token_falls_through(mocker):
    """mfa_required response missing mfa_token raises PasskeyError (server misconfiguration)."""
    client = ServerClient(
        domain="auth0.local",
        client_id="test_client_id",
        client_secret="test_client_secret",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        secret="test-secret-value",
    )
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"token_endpoint": "https://auth0.local/oauth/token"},
    )
    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)
    mock_response = AsyncMock()
    mock_response.status_code = 403
    mock_response.json = MagicMock(return_value={
        "error": "mfa_required",
        "error_description": "MFA required",
    })
    mock_post.return_value = mock_response

    with pytest.raises(PasskeyError) as exc:
        await client.signin_with_passkey(
            auth_session="session_abc",
            authn_response=_make_passkey_authn_response(),
        )
    assert exc.value.code == "mfa_required"


@pytest.mark.asyncio
async def test_signin_with_passkey_mfa_required_stores_pending_mfa(mocker):
    """When signin_with_passkey raises MfaRequiredError, the encrypted token is stored in the state store."""
    mock_store = AsyncMock()
    mock_store.get = AsyncMock(return_value=None)
    mock_store.set = AsyncMock()
    client = ServerClient(
        domain="auth0.local",
        client_id="test_client_id",
        client_secret="test_client_secret",
        state_store=mock_store,
        transaction_store=AsyncMock(),
        secret="test-secret-value",
    )
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"token_endpoint": "https://auth0.local/oauth/token"},
    )
    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)
    mock_response = AsyncMock()
    mock_response.status_code = 403
    mock_response.json = MagicMock(return_value={
        "error": "mfa_required",
        "error_description": "MFA required",
        "mfa_token": "raw_mfa_token_xyz",
    })
    mock_post.return_value = mock_response

    with pytest.raises(MfaRequiredError) as exc:
        await client.signin_with_passkey(
            auth_session="session_abc",
            authn_response=_make_passkey_authn_response(),
        )

    mock_store.set.assert_called_once()
    store_key, store_payload = mock_store.set.call_args[0][:2]
    assert store_key == "_a0_mfa_pending"
    assert store_payload["mfa_token"] == exc.value.mfa_token


@pytest.mark.asyncio
async def test_dpop_passkey_mfa_verify_preserves_binding(mocker):
    """End-to-end: a DPoP passkey login that steps up through MFA keeps the
    sender constraint when the caller re-supplies dpop_key to mfa.verify."""
    dpop_key = jwk.JWK.generate(kty="EC", crv="P-256")
    mock_store = AsyncMock()
    mock_store.get = AsyncMock(return_value=None)
    mock_store.set = AsyncMock()
    client = ServerClient(
        domain="auth0.local",
        client_id="test_client_id",
        client_secret="test_client_secret",
        state_store=mock_store,
        transaction_store=AsyncMock(),
        secret="test-secret-value",
    )
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"token_endpoint": "https://auth0.local/oauth/token", "issuer": "https://auth0.local/"},
    )

    # 1. Passkey grant returns mfa_required (DPoP proof was attached to this call).
    mfa_required = AsyncMock()
    mfa_required.status_code = 403
    mfa_required.headers = {}
    mfa_required.json = MagicMock(return_value={
        "error": "mfa_required",
        "error_description": "MFA required",
        "mfa_token": "raw_mfa_token_xyz",
    })
    mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock, return_value=mfa_required)

    with pytest.raises(MfaRequiredError) as exc:
        await client.signin_with_passkey(
            auth_session="session_abc",
            authn_response=_make_passkey_authn_response(),
            dpop_key=dpop_key,
        )

    encrypted_mfa_token = exc.value.mfa_token

    # 2. Caller re-supplies the same dpop_key to mfa.verify; token must be DPoP-bound.
    captured = {}

    async def mock_verify_post(self_client, url, **kwargs):
        captured["headers"] = kwargs.get("headers", {})
        bound = AsyncMock()
        bound.status_code = 200
        bound.headers = {}
        bound.json = MagicMock(return_value={
            "access_token": "bound_at", "token_type": "DPoP", "expires_in": 3600
        })
        return bound

    mocker.patch("httpx.AsyncClient.post", new=mock_verify_post)

    result = await client.mfa.verify(
        {"mfa_token": encrypted_mfa_token, "otp": "123456"},
        dpop_key=dpop_key,
    )

    assert result.token_type == "DPoP"
    assert "DPoP" in captured["headers"]


@pytest.mark.asyncio
async def test_dpop_auth_async_json_body_survives_nonce_retry():
    """A DPoP-bound POST over AsyncClient (the MyAccount path) must resend an
    identical, non-empty body when the server answers 401 + DPoP-Nonce."""
    key = jwk.JWK.generate(kty="EC", crv="P-256")
    seen_bodies = []

    async def handler(request: httpx.Request) -> httpx.Response:
        seen_bodies.append(await request.aread())
        if len(seen_bodies) == 1:
            return httpx.Response(401, headers={"DPoP-Nonce": "srv-nonce-1"})
        return httpx.Response(200, json={"ok": True})

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        response = await client.post(
            "https://example.com/me/v1/authentication-methods",
            json={"type": "passkey", "nested": {"a": 1, "b": [1, 2, 3]}},
            auth=DPoPAuth("access_token_xyz", key),
        )

    assert response.status_code == 200
    assert len(seen_bodies) == 2
    assert seen_bodies[0] == seen_bodies[1]
    assert len(seen_bodies[0]) > 0


@pytest.mark.asyncio
async def test_dpop_auth_async_streaming_body_survives_nonce_retry():
    """A streaming (async-generator) body must not crash the DPoP nonce retry
    and must arrive identical on both sends. Guards against a manual sync
    request.read() inside auth_flow, which raises on async streaming bodies."""
    key = jwk.JWK.generate(kty="EC", crv="P-256")
    seen_bodies = []

    async def body_stream():
        yield b'{"type":"passkey"}'

    async def handler(request: httpx.Request) -> httpx.Response:
        seen_bodies.append(await request.aread())
        if len(seen_bodies) == 1:
            return httpx.Response(401, headers={"DPoP-Nonce": "srv-nonce-1"})
        return httpx.Response(200, json={"ok": True})

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        response = await client.post(
            "https://example.com/me/v1/authentication-methods",
            content=body_stream(),
            headers={"content-type": "application/json"},
            auth=DPoPAuth("access_token_xyz", key),
        )

    assert response.status_code == 200
    assert len(seen_bodies) == 2
    assert seen_bodies[0] == seen_bodies[1] == b'{"type":"passkey"}'


@pytest.mark.asyncio
async def test_passkey_signup_challenge_uses_client_default_organization(mocker):
    """When organization is not passed, self._organization is used."""
    client = ServerClient(
        domain="auth0.local",
        client_id="test_client_id",
        client_secret="test_client_secret",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        secret="test-secret-value",
        organization="org_default",
    )
    mocker.patch.object(client, "_resolve_current_domain", return_value="auth0.local")
    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)
    mock_response = AsyncMock()
    mock_response.status_code = 200
    mock_response.json = MagicMock(return_value=_PASSKEY_SIGNUP_CHALLENGE_RESPONSE)
    mock_post.return_value = mock_response

    await client.passkey_signup_challenge()

    _, kwargs = mock_post.call_args
    assert kwargs["json"]["organization"] == "org_default"


@pytest.mark.asyncio
async def test_passkey_signup_challenge_call_arg_overrides_client_default_organization(mocker):
    """Call-level organization overrides self._organization."""
    client = ServerClient(
        domain="auth0.local",
        client_id="test_client_id",
        client_secret="test_client_secret",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        secret="test-secret-value",
        organization="org_default",
    )
    mocker.patch.object(client, "_resolve_current_domain", return_value="auth0.local")
    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)
    mock_response = AsyncMock()
    mock_response.status_code = 200
    mock_response.json = MagicMock(return_value=_PASSKEY_SIGNUP_CHALLENGE_RESPONSE)
    mock_post.return_value = mock_response

    await client.passkey_signup_challenge(organization="org_override")

    _, kwargs = mock_post.call_args
    assert kwargs["json"]["organization"] == "org_override"


@pytest.mark.asyncio
async def test_passkey_login_challenge_uses_client_default_organization(mocker):
    """When organization is not passed, self._organization is used."""
    client = ServerClient(
        domain="auth0.local",
        client_id="test_client_id",
        client_secret="test_client_secret",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        secret="test-secret-value",
        organization="org_default",
    )
    mocker.patch.object(client, "_resolve_current_domain", return_value="auth0.local")
    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)
    mock_response = AsyncMock()
    mock_response.status_code = 200
    mock_response.json = MagicMock(return_value=_PASSKEY_LOGIN_CHALLENGE_RESPONSE)
    mock_post.return_value = mock_response

    await client.passkey_login_challenge()

    _, kwargs = mock_post.call_args
    assert kwargs["json"]["organization"] == "org_default"


@pytest.mark.asyncio
async def test_passkey_login_challenge_call_arg_overrides_client_default_organization(mocker):
    """Call-level organization overrides self._organization."""
    client = ServerClient(
        domain="auth0.local",
        client_id="test_client_id",
        client_secret="test_client_secret",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        secret="test-secret-value",
        organization="org_default",
    )
    mocker.patch.object(client, "_resolve_current_domain", return_value="auth0.local")
    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)
    mock_response = AsyncMock()
    mock_response.status_code = 200
    mock_response.json = MagicMock(return_value=_PASSKEY_LOGIN_CHALLENGE_RESPONSE)
    mock_post.return_value = mock_response

    await client.passkey_login_challenge(organization="org_override")

    _, kwargs = mock_post.call_args
    assert kwargs["json"]["organization"] == "org_override"


@pytest.mark.asyncio
async def test_signin_with_passkey_uses_client_default_organization(mocker):
    """When organization is not passed, self._organization is forwarded and validated."""
    state_store = AsyncMock()
    client = ServerClient(
        domain="auth0.local",
        client_id="test_client_id",
        client_secret="test_client_secret",
        state_store=state_store,
        transaction_store=AsyncMock(),
        secret="test-secret-value",
        organization="org_default",
    )
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"token_endpoint": "https://auth0.local/oauth/token", "issuer": "https://auth0.local/"},
    )
    mocker.patch.object(client, "_get_jwks_cached", return_value={})
    mocker.patch.object(client, "_verify_and_decode_jwt", return_value={
        "sub": "auth0|user123", "iss": "https://auth0.local/", "org_id": "org_default",
    })
    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)
    mock_response = AsyncMock()
    mock_response.status_code = 200
    mock_response.json = MagicMock(return_value=_PASSKEY_TOKEN_RESPONSE)
    mock_post.return_value = mock_response

    await client.signin_with_passkey(
        auth_session="session_xyz",
        authn_response=_make_passkey_authn_response(),
    )

    _, kwargs = mock_post.call_args
    assert kwargs["json"]["organization"] == "org_default"


@pytest.mark.asyncio
async def test_signin_with_passkey_call_arg_overrides_client_default_organization(mocker):
    """Call-level organization overrides self._organization."""
    state_store = AsyncMock()
    client = ServerClient(
        domain="auth0.local",
        client_id="test_client_id",
        client_secret="test_client_secret",
        state_store=state_store,
        transaction_store=AsyncMock(),
        secret="test-secret-value",
        organization="org_default",
    )
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"token_endpoint": "https://auth0.local/oauth/token", "issuer": "https://auth0.local/"},
    )
    mocker.patch.object(client, "_get_jwks_cached", return_value={})
    mocker.patch.object(client, "_verify_and_decode_jwt", return_value={
        "sub": "auth0|user123", "iss": "https://auth0.local/", "org_id": "org_override",
    })
    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)
    mock_response = AsyncMock()
    mock_response.status_code = 200
    mock_response.json = MagicMock(return_value=_PASSKEY_TOKEN_RESPONSE)
    mock_post.return_value = mock_response

    await client.signin_with_passkey(
        auth_session="session_xyz",
        authn_response=_make_passkey_authn_response(),
        organization="org_override",
    )

    _, kwargs = mock_post.call_args
    assert kwargs["json"]["organization"] == "org_override"


@pytest.mark.asyncio
async def test_signin_with_passkey_org_requested_no_id_token_raises_and_no_session_stored(mocker):
    """Organization requested but token response has no id_token: fail closed, no session stored."""
    state_store = AsyncMock()
    client = ServerClient(
        domain="auth0.local",
        client_id="test_client_id",
        client_secret="test_client_secret",
        state_store=state_store,
        transaction_store=AsyncMock(),
        secret="test-secret-value",
    )
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"token_endpoint": "https://auth0.local/oauth/token", "issuer": "https://auth0.local/"},
    )
    mocker.patch.object(client, "_get_jwks_cached", return_value={})
    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)
    mock_response = AsyncMock()
    mock_response.status_code = 200
    mock_response.json = MagicMock(return_value={**_PASSKEY_TOKEN_RESPONSE, "id_token": None})
    mock_post.return_value = mock_response

    with pytest.raises(OrganizationTokenValidationError):
        await client.signin_with_passkey(
            auth_session="session_xyz",
            authn_response=_make_passkey_authn_response(),
            organization="org_expected",
        )

    state_store.set.assert_not_awaited()


@pytest.mark.asyncio
async def test_signin_with_passkey_org_id_mismatch_raises_and_no_session_stored(mocker):
    """org_id in ID token not matching raises OrganizationTokenValidationError; session not stored."""
    state_store = AsyncMock()
    client = ServerClient(
        domain="auth0.local",
        client_id="test_client_id",
        client_secret="test_client_secret",
        state_store=state_store,
        transaction_store=AsyncMock(),
        secret="test-secret-value",
    )
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"token_endpoint": "https://auth0.local/oauth/token", "issuer": "https://auth0.local/"},
    )
    mocker.patch.object(client, "_get_jwks_cached", return_value={})
    mocker.patch.object(client, "_verify_and_decode_jwt", return_value={
        "sub": "auth0|user123", "iss": "https://auth0.local/", "org_id": "org_different",
    })
    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)
    mock_response = AsyncMock()
    mock_response.status_code = 200
    mock_response.json = MagicMock(return_value=_PASSKEY_TOKEN_RESPONSE)
    mock_post.return_value = mock_response

    with pytest.raises(OrganizationTokenValidationError):
        await client.signin_with_passkey(
            auth_session="session_xyz",
            authn_response=_make_passkey_authn_response(),
            organization="org_expected",
        )

    state_store.set.assert_not_awaited()


@pytest.mark.asyncio
async def test_signin_with_passkey_org_name_mismatch_raises_and_no_session_stored(mocker):
    """org_name in ID token not matching raises OrganizationTokenValidationError; session not stored."""
    state_store = AsyncMock()
    client = ServerClient(
        domain="auth0.local",
        client_id="test_client_id",
        client_secret="test_client_secret",
        state_store=state_store,
        transaction_store=AsyncMock(),
        secret="test-secret-value",
    )
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"token_endpoint": "https://auth0.local/oauth/token", "issuer": "https://auth0.local/"},
    )
    mocker.patch.object(client, "_get_jwks_cached", return_value={})
    mocker.patch.object(client, "_verify_and_decode_jwt", return_value={
        "sub": "auth0|user123", "iss": "https://auth0.local/", "org_name": "acme",
    })
    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)
    mock_response = AsyncMock()
    mock_response.status_code = 200
    mock_response.json = MagicMock(return_value=_PASSKEY_TOKEN_RESPONSE)
    mock_post.return_value = mock_response

    with pytest.raises(OrganizationTokenValidationError):
        await client.signin_with_passkey(
            auth_session="session_xyz",
            authn_response=_make_passkey_authn_response(),
            organization="different-org",
        )

    state_store.set.assert_not_awaited()


@pytest.mark.asyncio
async def test_signin_with_passkey_client_default_org_is_validated_against_id_token(mocker):
    """self._organization fallback is validated against the ID token org claims."""
    state_store = AsyncMock()
    client = ServerClient(
        domain="auth0.local",
        client_id="test_client_id",
        client_secret="test_client_secret",
        state_store=state_store,
        transaction_store=AsyncMock(),
        secret="test-secret-value",
        organization="org_mismatch",
    )
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"token_endpoint": "https://auth0.local/oauth/token", "issuer": "https://auth0.local/"},
    )
    mocker.patch.object(client, "_get_jwks_cached", return_value={})
    mocker.patch.object(client, "_verify_and_decode_jwt", return_value={
        "sub": "auth0|user123", "iss": "https://auth0.local/", "org_id": "org_different",
    })
    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)
    mock_response = AsyncMock()
    mock_response.status_code = 200
    mock_response.json = MagicMock(return_value=_PASSKEY_TOKEN_RESPONSE)
    mock_post.return_value = mock_response

    with pytest.raises(OrganizationTokenValidationError):
        await client.signin_with_passkey(
            auth_session="session_xyz",
            authn_response=_make_passkey_authn_response(),
        )

    state_store.set.assert_not_awaited()


@pytest.mark.asyncio
async def test_signin_with_passkey_rejects_dpop_under_mtls(mocker):
    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        use_mtls=True,
        ssl_context=ssl.create_default_context(),
        secret="<secret>",
    )
    with pytest.raises(ConfigurationError):
        await client.signin_with_passkey(
            auth_session="sess",
            authn_response=mocker.Mock(),
            dpop_key=object(),
        )


# === Passkey identifier verification ===


def _make_passkey_client():
    return ServerClient(
        domain="auth0.local",
        client_id="test_client_id",
        client_secret="test_client_secret",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        secret="test-secret-value",
    )


def _make_passkey_signin_client(mocker):
    client = _make_passkey_client()
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"token_endpoint": "https://auth0.local/oauth/token", "issuer": "https://auth0.local/"},
    )
    return client


def _mock_passkey_post(mocker, status_code, json_body=None):
    """Patch the HTTP post. A json_body of None simulates a non-JSON response body."""
    mock_post = mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock)
    response = AsyncMock()
    response.status_code = status_code
    response.headers = {}
    if json_body is None:
        response.json = MagicMock(side_effect=json.JSONDecodeError("bad", "", 0))
    else:
        response.json = MagicMock(return_value=json_body)
    mock_post.return_value = response
    return mock_post


async def _signin_expecting_error(client, **kwargs):
    with pytest.raises(PasskeyError) as exc:
        await client.signin_with_passkey(
            auth_session="session_abc123",
            authn_response=_make_passkey_authn_response(),
            **kwargs,
        )
    return exc.value


def _passkey_response(status_code, body, headers=None):
    response = AsyncMock()
    response.status_code = status_code
    response.headers = headers or {}
    response.json = MagicMock(return_value=body)
    return response


def _record_passkey_posts(mocker, responses):
    """Patch the HTTP post and snapshot every call. The SDK reuses one headers dict across a
    DPoP nonce retry, so inspecting call_args afterwards would show the retry's proof twice.
    A call beyond the supplied responses raises IndexError, which fails the test."""
    calls = []

    async def _post(url, json=None, headers=None):
        calls.append({"json": dict(json), "headers": dict(headers)})
        return responses[len(calls) - 1]

    mocker.patch("httpx.AsyncClient.post", new_callable=AsyncMock, side_effect=_post)
    return calls


def _stub_passkey_token_verification(mocker, client):
    mocker.patch.object(client, "_get_jwks_cached", return_value={})
    mocker.patch.object(
        client,
        "_verify_and_decode_jwt",
        return_value={"sub": "auth0|user123", "iss": "https://auth0.local/"},
    )


def _dpop_proof_claims(proof):
    payload_b64 = proof.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload_b64 + "=" * (-len(payload_b64) % 4)))


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("extra", "expected"),
    [
        ({}, None),
        ({"verification_required": ["email"]}, ["email"]),
        ({"verification_required": ["phone"]}, ["phone"]),
        ({"verification_required": ["email", "phone"]}, ["email", "phone"]),
    ],
    ids=["absent", "email_only", "phone_only", "email_and_phone"],
)
async def test_passkey_signup_challenge_verification_required_states_parse(mocker, extra, expected):
    client = _make_passkey_client()
    _mock_passkey_post(mocker, 200, {**_PASSKEY_SIGNUP_CHALLENGE_RESPONSE, **extra})

    result = await client.passkey_signup_challenge()

    assert result.verification_required == expected


@pytest.mark.asyncio
@pytest.mark.parametrize("delivery_method", ["text", "voice"])
async def test_passkey_signup_challenge_delivery_method_forwarded(mocker, delivery_method):
    client = _make_passkey_client()
    mock_post = _mock_passkey_post(mocker, 200, _PASSKEY_SIGNUP_CHALLENGE_RESPONSE)

    await client.passkey_signup_challenge(delivery_method=delivery_method)

    assert mock_post.call_args.kwargs["json"]["delivery_method"] == delivery_method


@pytest.mark.parametrize(
    "model, payload",
    [
        (PasskeySignupChallengeResponse, _PASSKEY_SIGNUP_CHALLENGE_RESPONSE),
        (PasskeyLoginChallengeResponse, _PASSKEY_LOGIN_CHALLENGE_RESPONSE),
    ],
    ids=["signup", "login"],
)
def test_passkey_challenge_response_hides_auth_session_from_repr_and_str(model, payload):
    challenge = model.model_validate(payload)

    assert payload["auth_session"] not in repr(challenge)
    assert payload["auth_session"] not in str(challenge)
    assert challenge.auth_session == payload["auth_session"]
    assert challenge.model_dump()["auth_session"] == payload["auth_session"]


@pytest.mark.parametrize(
    "model, payload, secret",
    [
        (PasskeySignupChallengeResponse, {"auth_session": "sess-secret-1"}, "sess-secret-1"),
        (PasskeyLoginChallengeResponse, {"auth_session": "sess-secret-2"}, "sess-secret-2"),
        (PasskeySignupChallengeResponse, "sess-secret-3", "sess-secret-3"),
        (
            PasskeyTokenResponse,
            {"access_token": "at-secret", "refresh_token": "rt-secret"},
            "rt-secret",
        ),
    ],
    ids=["signup_missing_field", "login_missing_field", "signup_non_dict", "token_missing_field"],
)
def test_passkey_models_hide_input_from_validation_errors(model, payload, secret):
    with pytest.raises(ValidationError) as exc:
        model.model_validate(payload)

    assert secret not in str(exc.value)
    assert exc.value.error_count() >= 1


@pytest.mark.asyncio
async def test_passkey_signup_challenge_delivery_method_omitted_when_not_set(mocker):
    client = _make_passkey_client()
    mock_post = _mock_passkey_post(mocker, 200, _PASSKEY_SIGNUP_CHALLENGE_RESPONSE)

    await client.passkey_signup_challenge()

    assert "delivery_method" not in mock_post.call_args.kwargs["json"]


@pytest.mark.asyncio
@pytest.mark.parametrize("delivery_method", ["sms", "", "Text", "VOICE"])
async def test_passkey_signup_challenge_rejects_unsupported_delivery_method_before_request(
    mocker, delivery_method
):
    client = _make_passkey_client()
    mock_post = _mock_passkey_post(mocker, 200, _PASSKEY_SIGNUP_CHALLENGE_RESPONSE)

    with pytest.raises(InvalidArgumentError) as exc:
        await client.passkey_signup_challenge(delivery_method=delivery_method)

    assert "delivery_method" in str(exc.value)
    mock_post.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "method, payload",
    [
        ("passkey_signup_challenge", _PASSKEY_SIGNUP_CHALLENGE_RESPONSE),
        ("passkey_login_challenge", _PASSKEY_LOGIN_CHALLENGE_RESPONSE),
    ],
    ids=["signup", "login"],
)
async def test_passkey_challenge_client_ip_sent_as_forwarded_for_header(mocker, method, payload):
    client = _make_passkey_client()
    mock_post = _mock_passkey_post(mocker, 200, payload)

    await getattr(client, method)(client_ip="203.0.113.7")

    assert mock_post.call_args.kwargs["headers"]["auth0-forwarded-for"] == "203.0.113.7"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "method, payload",
    [
        ("passkey_signup_challenge", _PASSKEY_SIGNUP_CHALLENGE_RESPONSE),
        ("passkey_login_challenge", _PASSKEY_LOGIN_CHALLENGE_RESPONSE),
    ],
    ids=["signup", "login"],
)
async def test_passkey_challenge_forwarded_for_header_omitted_without_client_ip(mocker, method, payload):
    client = _make_passkey_client()
    mock_post = _mock_passkey_post(mocker, 200, payload)

    await getattr(client, method)()

    assert "auth0-forwarded-for" not in mock_post.call_args.kwargs.get("headers", {})


@pytest.mark.asyncio
async def test_signin_with_passkey_client_ip_sent_as_forwarded_for_header(mocker):
    client = _make_passkey_signin_client(mocker)
    mock_post = _mock_passkey_post(mocker, 400, {"error": "invalid_grant"})

    await _signin_expecting_error(client, client_ip="203.0.113.7")

    assert mock_post.call_args.kwargs["headers"]["auth0-forwarded-for"] == "203.0.113.7"


@pytest.mark.asyncio
async def test_signin_with_passkey_forwarded_for_header_omitted_without_client_ip(mocker):
    client = _make_passkey_signin_client(mocker)
    mock_post = _mock_passkey_post(mocker, 400, {"error": "invalid_grant"})

    await _signin_expecting_error(client)

    assert "auth0-forwarded-for" not in mock_post.call_args.kwargs["headers"]


@pytest.mark.asyncio
async def test_signin_with_passkey_client_ip_and_dpop_key_send_both_headers(mocker):
    client = _make_passkey_signin_client(mocker)
    mocker.patch.object(client, "_get_jwks_cached", return_value={})
    mocker.patch.object(client, "_verify_and_decode_jwt", return_value={
        "sub": "auth0|user123", "iss": "https://auth0.local/"
    })
    mock_post = _mock_passkey_post(mocker, 200, _PASSKEY_TOKEN_RESPONSE_DPOP)

    await client.signin_with_passkey(
        auth_session="session_abc123",
        authn_response=_make_passkey_authn_response(),
        dpop_key=jwk.JWK.generate(kty="EC", crv="P-256"),
        client_ip="203.0.113.7",
    )

    headers = mock_post.call_args.kwargs["headers"]
    assert headers["auth0-forwarded-for"] == "203.0.113.7"
    assert "DPoP" in headers


@pytest.mark.asyncio
async def test_passkey_signup_challenge_unsupported_delivery_method_surfaces_server_error(mocker):
    client = _make_passkey_client()
    _mock_passkey_post(mocker, 400, {
        "error": "invalid_request",
        "error_description": "The requested media is not supported for this connection",
    })

    with pytest.raises(PasskeyError) as exc:
        await client.passkey_signup_challenge(delivery_method="voice")

    assert exc.value.code == PasskeyErrorCode.INVALID_REQUEST
    assert "media is not supported" in exc.value.message


async def _call_passkey_method(mocker, method):
    if method == "signin_with_passkey":
        client = _make_passkey_signin_client(mocker)
        return client, lambda: _signin_expecting_error(client)
    client = _make_passkey_client()

    async def call():
        with pytest.raises(PasskeyError) as exc:
            await getattr(client, method)()
        return exc.value

    return client, call


_PASSKEY_429_METHODS = ["passkey_signup_challenge", "passkey_login_challenge", "signin_with_passkey"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("method", "body", "code", "message"),
    [
        ("passkey_signup_challenge", None, PasskeyErrorCode.CHALLENGE_FAILED,
         "Passkey signup challenge failed with status 429"),
        ("passkey_signup_challenge", {"error": "too_many_requests", "error_description": "Global rate limit exceeded"},
         "too_many_requests", "Global rate limit exceeded"),
        ("passkey_login_challenge", None, PasskeyErrorCode.CHALLENGE_FAILED,
         "Passkey login challenge failed with status 429"),
        ("passkey_login_challenge", {"error": "too_many_requests", "error_description": "Global rate limit exceeded"},
         "too_many_requests", "Global rate limit exceeded"),
        ("signin_with_passkey", None, PasskeyErrorCode.TOKEN_EXCHANGE_FAILED,
         "Passkey token exchange failed with status 429"),
        ("signin_with_passkey", {"error": "access_denied", "error_description": "Too Many Requests"},
         "access_denied", "Too Many Requests"),
    ],
    ids=["signup_plain_text", "signup_json", "login_plain_text", "login_json", "token_plain_text", "token_json"],
)
async def test_passkey_rate_limited_keeps_released_code_and_sets_status_code(mocker, method, body, code, message):
    _, call = await _call_passkey_method(mocker, method)
    _mock_passkey_post(mocker, 429, body)

    error = await call()

    assert error.code == code
    assert error.message == message
    assert error.status_code == 429
    assert error.is_verification_retryable is False


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("method", "code"),
    [
        ("passkey_signup_challenge", PasskeyErrorCode.CHALLENGE_FAILED),
        ("passkey_login_challenge", PasskeyErrorCode.CHALLENGE_FAILED),
        ("signin_with_passkey", PasskeyErrorCode.TOKEN_EXCHANGE_FAILED),
    ],
)
async def test_passkey_non_dict_json_error_body_keeps_status_code(mocker, method, code):
    _, call = await _call_passkey_method(mocker, method)
    _mock_passkey_post(mocker, 429, ["not", "a", "dict"])

    error = await call()

    assert error.code == code
    assert error.status_code == 429
    assert error.cause is None


@pytest.mark.asyncio
@pytest.mark.parametrize("method", _PASSKEY_429_METHODS)
@pytest.mark.parametrize(
    ("header", "expected"),
    [("30", 30), (None, None), ("Wed, 21 Oct 2026 07:28:00 GMT", None), ("soon", None), ("-5", None)],
    ids=["seconds", "absent", "http_date", "garbage", "negative"],
)
async def test_passkey_rate_limited_exposes_retry_after(mocker, method, header, expected):
    _, call = await _call_passkey_method(mocker, method)
    mock_post = _mock_passkey_post(mocker, 429)
    if header is not None:
        mock_post.return_value.headers = {"Retry-After": header}

    error = await call()

    assert error.status_code == 429
    assert error.retry_after == expected


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("method", "code"),
    [
        ("passkey_signup_challenge", PasskeyErrorCode.CHALLENGE_FAILED),
        ("passkey_login_challenge", PasskeyErrorCode.CHALLENGE_FAILED),
        ("signin_with_passkey", PasskeyErrorCode.TOKEN_EXCHANGE_FAILED),
    ],
)
async def test_passkey_unavailable_exposes_status_code_and_retry_after(mocker, method, code):
    _, call = await _call_passkey_method(mocker, method)
    mock_post = _mock_passkey_post(mocker, 503)
    mock_post.return_value.headers = {"Retry-After": "120"}

    error = await call()

    assert error.code == code
    assert error.status_code == 503
    assert error.retry_after == 120


@pytest.mark.asyncio
async def test_signin_with_passkey_wrong_code_error_is_verification_retryable(mocker):
    client = _make_passkey_signin_client(mocker)
    _mock_passkey_post(mocker, 400, {
        "error": "invalid_grant",
        "error_description": "Invalid or expired session",
        "auth_session": "session_abc123",
        "verification_required": ["email"],
    })

    error = await _signin_expecting_error(client, verification={"email": "000000"})

    assert error.is_verification_retryable is True
    assert error.code == "invalid_grant"
    assert error.status_code == 400
    assert error.auth_session == "session_abc123"
    assert error.verification_required == ["email"]
    assert "session_abc123" not in str(error)
    assert "session_abc123" not in repr(error)


@pytest.mark.asyncio
async def test_signin_with_passkey_wrong_code_error_lists_every_remaining_identifier(mocker):
    client = _make_passkey_signin_client(mocker)
    _mock_passkey_post(mocker, 400, {
        "error": "invalid_grant",
        "error_description": "Invalid or expired session",
        "auth_session": "session_abc123",
        "verification_required": ["email", "phone"],
    })

    error = await _signin_expecting_error(client, verification={"email": "1", "phone": "2"})

    assert error.verification_required == ["email", "phone"]


@pytest.mark.asyncio
async def test_signin_with_passkey_terminal_invalid_grant_is_not_retryable(mocker):
    client = _make_passkey_signin_client(mocker)
    _mock_passkey_post(mocker, 400, {
        "error": "invalid_grant",
        "error_description": "Invalid or expired session",
    })

    error = await _signin_expecting_error(client, verification={"email": "000000"})

    assert error.is_verification_retryable is False
    assert error.auth_session is None
    assert error.verification_required is None


@pytest.mark.asyncio
async def test_signin_with_passkey_missing_code_is_invalid_request_and_not_retryable(mocker):
    client = _make_passkey_signin_client(mocker)
    _mock_passkey_post(mocker, 400, {
        "error": "invalid_request",
        "error_description": "Missing required parameter: verification.email",
    })

    error = await _signin_expecting_error(client)

    assert error.code == PasskeyErrorCode.INVALID_REQUEST
    assert error.is_verification_retryable is False
    assert error.auth_session is None


@pytest.mark.asyncio
@pytest.mark.parametrize("status_code", [400, 403])
async def test_signin_with_passkey_unknown_session_is_not_retryable(mocker, status_code):
    client = _make_passkey_signin_client(mocker)
    _mock_passkey_post(mocker, status_code, {
        "error": "invalid_grant",
        "error_description": "Invalid or expired session",
    })

    error = await _signin_expecting_error(client)

    assert error.is_verification_retryable is False


@pytest.mark.asyncio
async def test_signin_with_passkey_server_error_is_not_verification_retryable(mocker):
    client = _make_passkey_signin_client(mocker)
    _mock_passkey_post(mocker, 500, {"error": "server_error", "error_description": "unavailable"})

    error = await _signin_expecting_error(client, verification={"email": "000000"})

    assert error.code == "server_error"
    assert error.is_verification_retryable is False


@pytest.mark.asyncio
async def test_signin_with_passkey_verification_forwarded(mocker):
    client = _make_passkey_signin_client(mocker)
    mock_post = _mock_passkey_post(mocker, 400, {"error": "invalid_grant"})

    await _signin_expecting_error(client, verification={"email": "123456", "phone": "654321"})

    assert mock_post.call_args.kwargs["json"]["verification"] == {"email": "123456", "phone": "654321"}


@pytest.mark.asyncio
async def test_signin_with_passkey_verification_sent_as_json_object_on_the_wire(mocker):
    client = _make_passkey_signin_client(mocker)
    captured = {}

    def handler(request):
        captured["content_type"] = request.headers.get("content-type")
        captured["body"] = json.loads(request.content)
        return httpx.Response(400, json={"error": "invalid_grant"})

    mocker.patch.object(
        client,
        "_get_http_client",
        side_effect=lambda **kwargs: httpx.AsyncClient(transport=httpx.MockTransport(handler)),
    )

    await _signin_expecting_error(client, verification={"email": "123456", "phone": "654321"})

    assert captured["content_type"] == "application/json"
    assert captured["body"]["verification"] == {"email": "123456", "phone": "654321"}


@pytest.mark.asyncio
async def test_signin_with_passkey_verification_none_values_dropped(mocker):
    client = _make_passkey_signin_client(mocker)
    mock_post = _mock_passkey_post(mocker, 400, {"error": "invalid_grant"})

    await _signin_expecting_error(client, verification={"email": "123456", "phone": None})

    assert mock_post.call_args.kwargs["json"]["verification"] == {"email": "123456"}


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "verification",
    ["123456", ["123456"], 123456],
    ids=["str", "list", "int"],
)
async def test_signin_with_passkey_verification_non_dict_raises_before_request(mocker, verification):
    client = _make_passkey_signin_client(mocker)
    mock_post = _mock_passkey_post(mocker, 400, {"error": "invalid_grant"})

    with pytest.raises(InvalidArgumentError) as exc:
        await client.signin_with_passkey(
            auth_session="session_abc123",
            authn_response=_make_passkey_authn_response(),
            verification=verification,
        )

    assert exc.value.argument == "verification"
    assert "123456" not in str(exc.value)
    mock_post.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "verification",
    [{"phone_number": "123456"}, {"email": "123456", "otp": "654321"}, {"EMAIL": "123456"}],
    ids=["phone_number", "extra_key", "wrong_case"],
)
async def test_signin_with_passkey_verification_unknown_key_raises_before_request(mocker, verification):
    client = _make_passkey_signin_client(mocker)
    mock_post = _mock_passkey_post(mocker, 400, {"error": "invalid_grant"})

    with pytest.raises(InvalidArgumentError) as exc:
        await client.signin_with_passkey(
            auth_session="session_abc123",
            authn_response=_make_passkey_authn_response(),
            verification=verification,
        )

    assert exc.value.argument == "verification"
    assert "123456" not in str(exc.value)
    mock_post.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize("code", [123456, ["123456"], b"123456"], ids=["int", "list", "bytes"])
async def test_signin_with_passkey_verification_non_string_code_raises_before_request(mocker, code):
    client = _make_passkey_signin_client(mocker)
    mock_post = _mock_passkey_post(mocker, 400, {"error": "invalid_grant"})

    with pytest.raises(InvalidArgumentError) as exc:
        await client.signin_with_passkey(
            auth_session="session_abc123",
            authn_response=_make_passkey_authn_response(),
            verification={"email": code},
        )

    assert exc.value.argument == "verification"
    mock_post.assert_not_called()


@pytest.mark.asyncio
async def test_signin_with_passkey_verification_blank_codes_dropped(mocker):
    client = _make_passkey_signin_client(mocker)
    mock_post = _mock_passkey_post(mocker, 400, {"error": "invalid_grant"})

    await _signin_expecting_error(client, verification={"email": "123456", "phone": "   "})

    assert mock_post.call_args.kwargs["json"]["verification"] == {"email": "123456"}


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "verification",
    [None, {}, {"email": None}, {"email": ""}, {"email": " ", "phone": None}],
    ids=["none", "empty", "all_none", "blank", "blank_and_none"],
)
async def test_signin_with_passkey_verification_omitted_when_nothing_to_send(mocker, verification):
    client = _make_passkey_signin_client(mocker)
    mock_post = _mock_passkey_post(mocker, 400, {"error": "invalid_grant"})

    await _signin_expecting_error(client, verification=verification)

    assert "verification" not in mock_post.call_args.kwargs["json"]


@pytest.mark.asyncio
async def test_signin_with_passkey_wrong_code_then_corrected_code_succeeds_on_same_session(mocker):
    client = _make_passkey_signin_client(mocker)
    mocker.patch.object(client, "_get_jwks_cached", return_value={})
    mocker.patch.object(client, "_verify_and_decode_jwt", return_value={
        "sub": "auth0|user123", "iss": "https://auth0.local/"
    })
    mock_post = _mock_passkey_post(mocker, 400, {
        "error": "invalid_grant",
        "error_description": "Invalid or expired session",
        "auth_session": "session_abc123",
        "verification_required": ["email"],
    })
    success = AsyncMock()
    success.status_code = 200
    success.headers = {}
    success.json = MagicMock(return_value=_PASSKEY_TOKEN_RESPONSE)
    mock_post.side_effect = [mock_post.return_value, success]
    authn_response = _make_passkey_authn_response()

    with pytest.raises(PasskeyError) as exc:
        await client.signin_with_passkey(
            auth_session="session_abc123",
            authn_response=authn_response,
            verification={"email": "000000"},
        )
    assert exc.value.is_verification_retryable is True

    result = await client.signin_with_passkey(
        auth_session=exc.value.auth_session,
        authn_response=authn_response,
        verification={"email": "123456"},
    )

    assert isinstance(result, PasskeyLoginResult)
    first_body, second_body = (call.kwargs["json"] for call in mock_post.call_args_list)
    assert first_body["auth_session"] == second_body["auth_session"] == "session_abc123"
    assert first_body["authn_response"] == second_body["authn_response"]
    assert first_body["verification"] == {"email": "000000"}
    assert second_body["verification"] == {"email": "123456"}


@pytest.mark.asyncio
async def test_signin_with_passkey_verification_with_dpop_key_sends_both(mocker):
    client = _make_passkey_signin_client(mocker)
    mocker.patch.object(client, "_get_jwks_cached", return_value={})
    mocker.patch.object(client, "_verify_and_decode_jwt", return_value={
        "sub": "auth0|user123", "iss": "https://auth0.local/"
    })
    mock_post = _mock_passkey_post(mocker, 200, _PASSKEY_TOKEN_RESPONSE_DPOP)

    await client.signin_with_passkey(
        auth_session="session_abc123",
        authn_response=_make_passkey_authn_response(),
        dpop_key=jwk.JWK.generate(kty="EC", crv="P-256"),
        verification={"email": "123456"},
    )

    kwargs = mock_post.call_args.kwargs
    assert kwargs["json"]["verification"] == {"email": "123456"}
    assert "DPoP" in kwargs["headers"]


# =============================================================================
# IPSIE session_expiry enforcement
# =============================================================================


def test_is_session_ceiling_reached_none_never_expires():
    assert State.is_session_ceiling_reached(None) is False


def test_is_session_ceiling_reached_future_and_past():
    now = int(time.time())
    # Comfortably in the future (beyond the leeway window) -> not reached.
    assert State.is_session_ceiling_reached(now + 3600) is False
    # In the past -> reached.
    assert State.is_session_ceiling_reached(now - 10) is True


def test_is_session_ceiling_reached_applies_negative_leeway():
    now = int(time.time())
    # Ceiling is 10s away but leeway is 30s, so it's treated as already reached.
    assert State.is_session_ceiling_reached(now + 10) is True


def test_is_session_ceiling_in_past_none_is_safe_default():
    # No ceiling asserted -> never treated as expired.
    assert State.is_session_ceiling_in_past(None, 1893456000) is False
    assert State.is_session_ceiling_in_past(None, None) is False


def test_is_session_ceiling_in_past_past_ceiling_relative_to_iat():
    iat = 1893456000
    # Ceiling well before iat -> already lapsed at login.
    assert State.is_session_ceiling_in_past(iat - 3600, iat) is True


def test_is_session_ceiling_in_past_future_ceiling_relative_to_iat():
    iat = 1893456000
    # Ceiling well after iat -> not lapsed.
    assert State.is_session_ceiling_in_past(iat + 3600, iat) is False


def test_is_session_ceiling_in_past_falls_back_to_now_when_iat_absent():
    now = int(time.time())
    # No iat -> compare against wall-clock now; a past ceiling is lapsed.
    assert State.is_session_ceiling_in_past(now - 100, None) is True


def test_is_session_ceiling_in_past_leeway_boundary():
    iat = 1893456000
    leeway = State.SESSION_EXPIRY_LEEWAY_SECONDS
    # Ceiling exactly at iat + leeway is treated as already lapsed...
    assert State.is_session_ceiling_in_past(iat + leeway, iat) is True
    # ...one second beyond the leeway window is not.
    assert State.is_session_ceiling_in_past(iat + leeway + 1, iat) is False


def test_session_expired_error_message_is_generic():
    message = str(SessionExpiredError())
    # States the reason without leaking any timestamps or values.
    assert message == "The session has expired and the user must re-authenticate."
    assert not any(ch.isdigit() for ch in message)
    assert SessionExpiredError().code == AccessTokenErrorCode.SESSION_EXPIRED


@pytest.mark.parametrize("value,expected", [
    (1900000000, 1900000000),       # plausible seconds -> kept
    (1748566800000, None),          # milliseconds -> rejected
    (10_000_000_000, None),         # at the implausible-future bound -> rejected
    (0, None),                      # non-positive -> rejected
    (-5, None),                     # negative -> rejected
    (True, None),                   # bool is not a valid int here -> rejected
    ("1748566800", None),           # numeric string -> rejected
    ("not-a-number", None),         # garbage string -> rejected
    (1.5, None),                    # float -> rejected
    (None, None),                   # absent/null -> no ceiling
])
def test_user_claims_sanitizes_session_expiry(value, expected):
    assert UserClaims(sub="u", session_expiry=value).session_expiry == expected


def test_user_claims_session_expiry_absent_is_none():
    assert UserClaims(sub="u").session_expiry is None


def test_update_state_data_preserves_ceiling_across_refresh():
    now = int(time.time())
    ceiling = now + 3600
    existing_state = {
        "refresh_token": "refresh_xyz",
        "token_sets": [],
        "internal": {"sid": "some_sid", "created_at": now, "session_expires_at": ceiling},
    }
    # A refresh-token grant never carries session_expiry; the login ceiling stands.
    refresh_response = {"access_token": "new_token", "scope": "openid", "expires_in": 3600}

    updated = State.update_state_data("default", existing_state, refresh_response)

    assert updated["internal"]["session_expires_at"] == ceiling


@pytest.mark.asyncio
async def test_get_session_expired_by_ceiling_returns_none_and_deletes():
    now = int(time.time())
    mock_state_store = AsyncMock()
    mock_state_store.get.return_value = {
        "user": {"sub": "user123"},
        "id_token": "token123",
        "internal": {"sid": "some_sid", "created_at": now - 100, "session_expires_at": now - 10},
    }

    client = ServerClient(
        domain="auth0.local",
        client_id="client_id",
        client_secret="client_secret",
        transaction_store=AsyncMock(),
        state_store=mock_state_store,
        secret="some-secret"
    )

    session_data = await client.get_session()
    assert session_data is None
    mock_state_store.delete.assert_awaited_once()


@pytest.mark.asyncio
async def test_get_session_within_ceiling_ok():
    now = int(time.time())
    mock_state_store = AsyncMock()
    mock_state_store.get.return_value = {
        "user": {"sub": "user123"},
        "id_token": "token123",
        "internal": {"sid": "some_sid", "created_at": now, "session_expires_at": now + 3600},
    }

    client = ServerClient(
        domain="auth0.local",
        client_id="client_id",
        client_secret="client_secret",
        transaction_store=AsyncMock(),
        state_store=mock_state_store,
        secret="some-secret"
    )

    session_data = await client.get_session()
    assert session_data is not None
    assert session_data["user"] == {"sub": "user123"}
    mock_state_store.delete.assert_not_awaited()


@pytest.mark.asyncio
async def test_get_user_expired_by_ceiling_returns_none_and_deletes():
    now = int(time.time())
    mock_state_store = AsyncMock()
    mock_state_store.get.return_value = {
        "user": {"sub": "user123"},
        "internal": {"sid": "some_sid", "created_at": now - 100, "session_expires_at": now - 10},
    }

    client = ServerClient(
        domain="auth0.local",
        client_id="client_id",
        client_secret="client_secret",
        transaction_store=AsyncMock(),
        state_store=mock_state_store,
        secret="some-secret"
    )

    user = await client.get_user()
    assert user is None
    mock_state_store.delete.assert_awaited_once()


@pytest.mark.asyncio
async def test_get_user_no_ceiling_unaffected():
    mock_state_store = AsyncMock()
    mock_state_store.get.return_value = {
        "user": {"sub": "user123"},
        "internal": {"sid": "some_sid", "created_at": int(time.time())},
    }

    client = ServerClient(
        domain="auth0.local",
        client_id="client_id",
        client_secret="client_secret",
        transaction_store=AsyncMock(),
        state_store=mock_state_store,
        secret="some-secret"
    )

    user = await client.get_user()
    assert user == {"sub": "user123"}
    mock_state_store.delete.assert_not_awaited()


@pytest.mark.asyncio
async def test_get_access_token_expired_by_ceiling_raises_without_refresh(mocker):
    now = int(time.time())
    mock_state_store = AsyncMock()
    mock_state_store.get.return_value = {
        "refresh_token": "refresh_xyz",
        "token_sets": [
            {
                "audience": "default",
                "access_token": "cached_token",
                "expires_at": now + 500,  # still valid, but ceiling overrides
            }
        ],
        "internal": {"sid": "some_sid", "created_at": now - 100, "session_expires_at": now - 10},
    }

    client = ServerClient(
        domain="auth0.local",
        client_id="client_id",
        client_secret="client_secret",
        transaction_store=AsyncMock(),
        state_store=mock_state_store,
        secret="some-secret"
    )

    # If the refresh path is reached, that's a bug — make it explode.
    refresh_spy = mocker.patch.object(
        client, "get_token_by_refresh_token", new_callable=AsyncMock,
        side_effect=AssertionError("refresh must not be attempted after ceiling"),
    )

    with pytest.raises(SessionExpiredError) as exc:
        await client.get_access_token()

    assert exc.value.code == AccessTokenErrorCode.SESSION_EXPIRED
    refresh_spy.assert_not_awaited()
    mock_state_store.delete.assert_awaited_once()


@pytest.mark.asyncio
async def test_get_access_token_within_ceiling_serves_cached():
    now = int(time.time())
    mock_state_store = AsyncMock()
    mock_state_store.get.return_value = {
        "refresh_token": "refresh_xyz",
        "token_sets": [
            {
                "audience": "default",
                "access_token": "cached_token",
                "expires_at": now + 500,
            }
        ],
        "internal": {"sid": "some_sid", "created_at": now, "session_expires_at": now + 3600},
    }

    client = ServerClient(
        domain="auth0.local",
        client_id="client_id",
        client_secret="client_secret",
        transaction_store=AsyncMock(),
        state_store=mock_state_store,
        secret="some-secret"
    )

    token = await client.get_access_token()
    assert token == "cached_token"
    mock_state_store.delete.assert_not_awaited()


@pytest.mark.asyncio
async def test_get_access_token_for_connection_not_gated_by_ceiling():
    # Token Vault connection tokens follow the upstream IdP's own expires_in,
    # so a passed session ceiling must NOT block or tear down the session here.
    now = int(time.time())
    mock_state_store = AsyncMock()
    mock_state_store.get.return_value = {
        "refresh_token": "refresh_xyz",
        "connection_token_sets": [
            {
                "connection": "google-oauth2",
                "login_hint": "user@example.com",
                "access_token": "cached_conn_token",
                "expires_at": now + 500,
            }
        ],
        "internal": {"sid": "some_sid", "created_at": now - 100, "session_expires_at": now - 10},
    }

    client = ServerClient(
        domain="auth0.local",
        client_id="client_id",
        client_secret="client_secret",
        transaction_store=AsyncMock(),
        state_store=mock_state_store,
        secret="some-secret"
    )

    token = await client.get_access_token_for_connection({"connection": "google-oauth2"})
    assert token == "cached_conn_token"
    mock_state_store.delete.assert_not_awaited()


@pytest.mark.asyncio
async def test_complete_interactive_login_rejects_already_expired_ceiling(mocker):
    """A session_expiry already in the past at login is rejected, not persisted."""
    iat = int(time.time())

    mock_tx_store = AsyncMock()
    mock_tx_store.get.return_value = TransactionData(
        code_verifier="123",
        domain="tenant.auth0.com",
    )
    mock_state_store = AsyncMock()

    client = ServerClient(
        domain="tenant.auth0.com",
        client_id="test_client",
        client_secret="test_secret",
        transaction_store=mock_tx_store,
        state_store=mock_state_store,
        secret="test_secret_key_32_chars_long!!",
    )

    # Mock OIDC metadata
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"issuer": "https://tenant.auth0.com/", "token_endpoint": "https://tenant.auth0.com/token"}
    )

    # Mock JWKS fetch
    mocker.patch.object(
        client,
        "_get_jwks_cached",
        return_value={"keys": [{"kty": "RSA", "kid": "test-key"}]}
    )

    # Mock OAuth fetch_token
    async_fetch_token = AsyncMock()
    async_fetch_token.return_value = {
        "access_token": "token123",
        "id_token": "id_token_jwt",
        "scope": "openid profile"
    }
    mocker.patch.object(client._oauth, "fetch_token", async_fetch_token)

    # Mock jwt.get_unverified_header
    mocker.patch("jwt.get_unverified_header", return_value={"kid": "test-key"})

    # Mock PyJWK.from_dict
    mock_signing_key = mocker.MagicMock()
    mock_signing_key.key = "mock_pem_key"
    mocker.patch("jwt.PyJWK.from_dict", return_value=mock_signing_key)

    # Mock jwt.decode with a ceiling already in the past relative to iat
    mocker.patch("jwt.decode", return_value={
        "sub": "user123",
        "iss": "https://tenant.auth0.com/",
        "aud": "test_client",
        "iat": iat,
        "session_expiry": iat - 3600,
    })

    with pytest.raises(SessionExpiredError) as exc:
        await client.complete_interactive_login("http://localhost/callback?code=abc&state=xyz")

    assert exc.value.code == AccessTokenErrorCode.SESSION_EXPIRED
    # The already-expired session must never be persisted. The transaction is
    # cleaned up because its authorization code was already spent and cannot be
    # reused — a retry starts a fresh login with a new transaction.
    mock_state_store.set.assert_not_awaited()
    mock_tx_store.delete.assert_awaited_once()


@pytest.mark.asyncio
async def test_complete_interactive_login_future_ceiling_persists(mocker):
    """A future session_expiry is stamped on the session and login succeeds."""
    iat = int(time.time())
    ceiling = iat + 3600

    mock_tx_store = AsyncMock()
    mock_tx_store.get.return_value = TransactionData(
        code_verifier="123",
        domain="tenant.auth0.com",
    )
    mock_state_store = AsyncMock()

    client = ServerClient(
        domain="tenant.auth0.com",
        client_id="test_client",
        client_secret="test_secret",
        transaction_store=mock_tx_store,
        state_store=mock_state_store,
        secret="test_secret_key_32_chars_long!!",
    )

    # Mock OIDC metadata
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"issuer": "https://tenant.auth0.com/", "token_endpoint": "https://tenant.auth0.com/token"}
    )

    # Mock JWKS fetch
    mocker.patch.object(
        client,
        "_get_jwks_cached",
        return_value={"keys": [{"kty": "RSA", "kid": "test-key"}]}
    )

    # Mock OAuth fetch_token
    async_fetch_token = AsyncMock()
    async_fetch_token.return_value = {
        "access_token": "token123",
        "id_token": "id_token_jwt",
        "scope": "openid profile"
    }
    mocker.patch.object(client._oauth, "fetch_token", async_fetch_token)

    # Mock jwt.get_unverified_header
    mocker.patch("jwt.get_unverified_header", return_value={"kid": "test-key"})

    # Mock PyJWK.from_dict
    mock_signing_key = mocker.MagicMock()
    mock_signing_key.key = "mock_pem_key"
    mocker.patch("jwt.PyJWK.from_dict", return_value=mock_signing_key)

    # Mock jwt.decode with a ceiling comfortably in the future
    mocker.patch("jwt.decode", return_value={
        "sub": "user123",
        "iss": "https://tenant.auth0.com/",
        "aud": "test_client",
        "iat": iat,
        "session_expiry": ceiling,
    })

    result = await client.complete_interactive_login("http://localhost/callback?code=abc&state=xyz")

    assert "state_data" in result
    mock_state_store.set.assert_awaited_once()
    stored_state = mock_state_store.set.call_args.args[1]
    assert stored_state.internal.session_expires_at == ceiling


@pytest.mark.asyncio
async def test_complete_interactive_login_no_ceiling_persists_normally(mocker):
    """No session_expiry claim -> login behaves exactly as before (no ceiling)."""
    iat = int(time.time())

    mock_tx_store = AsyncMock()
    mock_tx_store.get.return_value = TransactionData(
        code_verifier="123",
        domain="tenant.auth0.com",
    )
    mock_state_store = AsyncMock()

    client = ServerClient(
        domain="tenant.auth0.com",
        client_id="test_client",
        client_secret="test_secret",
        transaction_store=mock_tx_store,
        state_store=mock_state_store,
        secret="test_secret_key_32_chars_long!!",
    )

    # Mock OIDC metadata
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"issuer": "https://tenant.auth0.com/", "token_endpoint": "https://tenant.auth0.com/token"}
    )

    # Mock JWKS fetch
    mocker.patch.object(
        client,
        "_get_jwks_cached",
        return_value={"keys": [{"kty": "RSA", "kid": "test-key"}]}
    )

    # Mock OAuth fetch_token
    async_fetch_token = AsyncMock()
    async_fetch_token.return_value = {
        "access_token": "token123",
        "id_token": "id_token_jwt",
        "scope": "openid profile"
    }
    mocker.patch.object(client._oauth, "fetch_token", async_fetch_token)

    # Mock jwt.get_unverified_header
    mocker.patch("jwt.get_unverified_header", return_value={"kid": "test-key"})

    # Mock PyJWK.from_dict
    mock_signing_key = mocker.MagicMock()
    mock_signing_key.key = "mock_pem_key"
    mocker.patch("jwt.PyJWK.from_dict", return_value=mock_signing_key)

    # Mock jwt.decode without a session_expiry claim
    mocker.patch("jwt.decode", return_value={
        "sub": "user123",
        "iss": "https://tenant.auth0.com/",
        "aud": "test_client",
        "iat": iat,
    })

    result = await client.complete_interactive_login("http://localhost/callback?code=abc&state=xyz")

    assert "state_data" in result
    mock_state_store.set.assert_awaited_once()
    stored_state = mock_state_store.set.call_args.args[1]
    assert stored_state.internal.session_expires_at is None


@pytest.mark.asyncio
async def test_complete_interactive_login_ignores_ceiling_from_userinfo(mocker):
    """The ceiling is read only from the verified ID token. A session_expiry
    present in the unverified userinfo response must NOT be persisted."""
    iat = int(time.time())

    mock_tx_store = AsyncMock()
    mock_tx_store.get.return_value = TransactionData(
        code_verifier="123",
        domain="tenant.auth0.com",
    )
    mock_state_store = AsyncMock()

    client = ServerClient(
        domain="tenant.auth0.com",
        client_id="test_client",
        client_secret="test_secret",
        transaction_store=mock_tx_store,
        state_store=mock_state_store,
        secret="test_secret_key_32_chars_long!!",
    )

    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"issuer": "https://tenant.auth0.com/", "token_endpoint": "https://tenant.auth0.com/token"}
    )

    # fetch_token returns a userinfo dict (no id_token), driving the userinfo
    # branch. Its session_expiry must be ignored, not stamped on the session.
    async_fetch_token = AsyncMock()
    async_fetch_token.return_value = {
        "access_token": "token123",
        "scope": "openid profile",
        "userinfo": {
            "sub": "user123",
            "iat": iat,
            "session_expiry": iat + 3600,
        },
    }
    mocker.patch.object(client._oauth, "fetch_token", async_fetch_token)

    result = await client.complete_interactive_login("http://localhost/callback?code=abc&state=xyz")

    assert "state_data" in result
    mock_state_store.set.assert_awaited_once()
    stored_state = mock_state_store.set.call_args.args[1]
    assert stored_state.internal.session_expires_at is None


@pytest.mark.asyncio
async def test_complete_interactive_login_malformed_ceiling_fails_open(mocker):
    """A non-numeric session_expiry is treated as no ceiling, never a hard fail."""
    iat = int(time.time())

    mock_tx_store = AsyncMock()
    mock_tx_store.get.return_value = TransactionData(
        code_verifier="123",
        domain="tenant.auth0.com",
    )
    mock_state_store = AsyncMock()

    client = ServerClient(
        domain="tenant.auth0.com",
        client_id="test_client",
        client_secret="test_secret",
        transaction_store=mock_tx_store,
        state_store=mock_state_store,
        secret="test_secret_key_32_chars_long!!",
    )

    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"issuer": "https://tenant.auth0.com/", "token_endpoint": "https://tenant.auth0.com/token"}
    )
    mocker.patch.object(
        client,
        "_get_jwks_cached",
        return_value={"keys": [{"kty": "RSA", "kid": "test-key"}]}
    )

    async_fetch_token = AsyncMock()
    async_fetch_token.return_value = {
        "access_token": "token123",
        "id_token": "id_token_jwt",
        "scope": "openid profile"
    }
    mocker.patch.object(client._oauth, "fetch_token", async_fetch_token)
    mocker.patch("jwt.get_unverified_header", return_value={"kid": "test-key"})
    mock_signing_key = mocker.MagicMock()
    mock_signing_key.key = "mock_pem_key"
    mocker.patch("jwt.PyJWK.from_dict", return_value=mock_signing_key)

    mocker.patch("jwt.decode", return_value={
        "sub": "user123",
        "iss": "https://tenant.auth0.com/",
        "aud": "test_client",
        "iat": iat,
        "session_expiry": "not-a-number",
    })

    # Must not raise — garbage claim degrades to no ceiling.
    result = await client.complete_interactive_login("http://localhost/callback?code=abc&state=xyz")

    assert "state_data" in result
    mock_state_store.set.assert_awaited_once()
    stored_state = mock_state_store.set.call_args.args[1]
    assert stored_state.internal.session_expires_at is None


@pytest.mark.asyncio
async def test_complete_interactive_login_milliseconds_ceiling_fails_open(mocker):
    """A millisecond-scale session_expiry is rejected as implausible -> no ceiling."""
    iat = int(time.time())

    mock_tx_store = AsyncMock()
    mock_tx_store.get.return_value = TransactionData(
        code_verifier="123",
        domain="tenant.auth0.com",
    )
    mock_state_store = AsyncMock()

    client = ServerClient(
        domain="tenant.auth0.com",
        client_id="test_client",
        client_secret="test_secret",
        transaction_store=mock_tx_store,
        state_store=mock_state_store,
        secret="test_secret_key_32_chars_long!!",
    )

    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"issuer": "https://tenant.auth0.com/", "token_endpoint": "https://tenant.auth0.com/token"}
    )
    mocker.patch.object(
        client,
        "_get_jwks_cached",
        return_value={"keys": [{"kty": "RSA", "kid": "test-key"}]}
    )

    async_fetch_token = AsyncMock()
    async_fetch_token.return_value = {
        "access_token": "token123",
        "id_token": "id_token_jwt",
        "scope": "openid profile"
    }
    mocker.patch.object(client._oauth, "fetch_token", async_fetch_token)
    mocker.patch("jwt.get_unverified_header", return_value={"kid": "test-key"})
    mock_signing_key = mocker.MagicMock()
    mock_signing_key.key = "mock_pem_key"
    mocker.patch("jwt.PyJWK.from_dict", return_value=mock_signing_key)

    mocker.patch("jwt.decode", return_value={
        "sub": "user123",
        "iss": "https://tenant.auth0.com/",
        "aud": "test_client",
        "iat": iat,
        "session_expiry": 1748566800000,
    })

    # Must not raise — a ms value is implausible as Unix seconds, so no ceiling.
    result = await client.complete_interactive_login("http://localhost/callback?code=abc&state=xyz")

    assert "state_data" in result
    mock_state_store.set.assert_awaited_once()
    stored_state = mock_state_store.set.call_args.args[1]
    assert stored_state.internal.session_expires_at is None


# =============================================================================
# ANONYMOUS SESSIONS - WIRING AND LOGIN-INJECTION TESTS
# =============================================================================


def _make_anon_context(**overrides):
    ts_keys = {"access_token", "expires_at", "audience", "scope"}
    ts_defaults = {
        "access_token": "anon_at1",
        "expires_at": int(time.time()) + 3600,
    }
    ctx_defaults = {
        "session_token": "ANON_TOKEN_1",
        "created_at": int(time.time()),
    }
    for k in list(overrides):
        if k in ts_keys:
            ts_defaults[k] = overrides.pop(k)
        else:
            ctx_defaults[k] = overrides.pop(k)
    token_set = AnonymousTokenSetEntry(**ts_defaults)
    context = AnonymousSessionContext(token_sets=[token_set], **ctx_defaults)
    return context.model_dump()


@pytest.mark.asyncio
async def test_server_client_anonymous_property():
    """ServerClient exposes an 'anonymous' property returning an AnonymousClient instance."""
    client = ServerClient(
        domain="auth0.local",
        client_id="cid",
        client_secret="csecret",
        secret="a-test-secret-with-enough-length",
        transaction_store=AsyncMock(),
        state_store=AsyncMock(),
    )
    assert isinstance(client.anonymous, AnonymousClient)


@pytest.mark.asyncio
async def test_anonymous_client_receives_own_store_not_state_store():
    """The anonymous client must never share the authenticated state store instance."""
    state_store = AsyncMock()
    anon_store = OneSlotStore()
    client = ServerClient(
        domain="auth0.local",
        client_id="cid",
        client_secret="csecret",
        secret="a-test-secret-with-enough-length",
        transaction_store=AsyncMock(),
        state_store=state_store,
        anonymous_store=anon_store,
    )
    assert client.anonymous._anonymous_store is anon_store
    assert client.anonymous._anonymous_store is not state_store


@pytest.mark.asyncio
async def test_start_interactive_login_no_anonymous_session_is_byte_identical(mocker):
    """No anonymous store configured -> injection is a complete no-op, existing behaviour unchanged."""
    mock_transaction_store = AsyncMock()
    mock_state_store = AsyncMock()
    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        state_store=mock_state_store,
        transaction_store=mock_transaction_store,
        secret="some-secret",
        authorization_params={"redirect_uri": "/test_redirect_uri"},
    )
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"authorization_endpoint": "https://auth0.local/authorize"},
    )
    captured = {}

    def fake_create_url(endpoint, **kwargs):
        captured.update(kwargs)
        return ("https://auth0.local/authorize?client_id=<client_id>", "some_state")

    mocker.patch.object(client._oauth, "create_authorization_url", side_effect=fake_create_url)
    await client.start_interactive_login()
    assert "session_token" not in captured


@pytest.mark.asyncio
async def test_start_interactive_login_injects_transfer_ticket_not_session_token(mocker):
    """The /authorize URL carries the minted anon_transfer_token, never the raw session_token."""
    secret = "a-test-secret-with-enough-length"
    anon_store = OneSlotStore()
    anon_store.slot = (ANON_IDENTIFIER, _make_anon_context())
    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        anonymous_store=anon_store,
        secret=secret,
        authorization_params={"redirect_uri": "/test_redirect_uri"},
    )
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"authorization_endpoint": "https://auth0.local/authorize"},
    )
    mocker.patch.object(
        client._anonymous_client,
        "exchange_transfer_token_for_injection",
        AsyncMock(return_value="TICKET_ABC"),
    )
    captured = {}

    def fake_create_url(endpoint, **kwargs):
        captured.update(kwargs)
        return ("https://auth0.local/authorize?client_id=<client_id>", "some_state")

    mocker.patch.object(client._oauth, "create_authorization_url", side_effect=fake_create_url)
    await client.start_interactive_login()
    assert captured.get("anon_transfer_token") == "TICKET_ABC"
    assert "session_token" not in captured


@pytest.mark.asyncio
async def test_start_interactive_login_does_not_persist_transfer_token_in_transaction_data(mocker):
    """The short-lived ticket rides the URL only and is never written to the transaction record."""
    secret = "a-test-secret-with-enough-length"
    anon_store = OneSlotStore()
    anon_store.slot = (ANON_IDENTIFIER, _make_anon_context())
    mock_transaction_store = AsyncMock()
    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        state_store=AsyncMock(),
        transaction_store=mock_transaction_store,
        anonymous_store=anon_store,
        secret=secret,
        authorization_params={"redirect_uri": "/test_redirect_uri"},
    )
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"authorization_endpoint": "https://auth0.local/authorize"},
    )
    mocker.patch.object(
        client._anonymous_client,
        "exchange_transfer_token_for_injection",
        AsyncMock(return_value="TICKET_ABC"),
    )
    mocker.patch.object(
        client._oauth,
        "create_authorization_url",
        return_value=("https://auth0.local/authorize?client_id=<client_id>", "some_state"),
    )
    await client.start_interactive_login()
    stored_tx = mock_transaction_store.set.call_args.args[1]
    assert not hasattr(stored_tx, "session_token")
    assert not hasattr(stored_tx, "anon_transfer_token")


@pytest.mark.asyncio
async def test_start_interactive_login_absent_session_no_param(mocker):
    """An empty anonymous store behaves exactly like no anonymous_store configured."""
    anon_store = OneSlotStore()
    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        anonymous_store=anon_store,
        secret="a-test-secret-with-enough-length",
        authorization_params={"redirect_uri": "/test_redirect_uri"},
    )
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"authorization_endpoint": "https://auth0.local/authorize"},
    )
    captured = {}

    def fake_create_url(endpoint, **kwargs):
        captured.update(kwargs)
        return ("https://auth0.local/authorize?client_id=<client_id>", "some_state")

    mocker.patch.object(client._oauth, "create_authorization_url", side_effect=fake_create_url)
    await client.start_interactive_login()
    assert "session_token" not in captured


@pytest.mark.asyncio
async def test_start_interactive_login_malformed_anonymous_token_denies_link_allows_login(mocker):
    """An undecryptable stored token denies the link but never aborts the login."""
    anon_store = OneSlotStore()
    anon_store.slot = (ANON_IDENTIFIER, {"context": "not-a-valid-jwe"})
    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        anonymous_store=anon_store,
        secret="a-test-secret-with-enough-length",
        authorization_params={"redirect_uri": "/test_redirect_uri"},
    )
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"authorization_endpoint": "https://auth0.local/authorize"},
    )
    mocker.patch.object(
        client._oauth,
        "create_authorization_url",
        return_value=("https://auth0.local/authorize?client_id=<client_id>", "some_state"),
    )
    url = await client.start_interactive_login()
    assert url == "https://auth0.local/authorize?client_id=<client_id>"


@pytest.mark.asyncio
async def test_start_interactive_login_injects_transfer_token_on_par_branch(mocker):
    """PAR includes anon_transfer_token in the PAR request body when a session is active."""
    secret = "a-test-secret-with-enough-length"
    anon_store = OneSlotStore()
    anon_store.slot = (ANON_IDENTIFIER, _make_anon_context())
    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        anonymous_store=anon_store,
        secret=secret,
        authorization_params={"redirect_uri": "/test_redirect_uri", "response_type": "code"},
        pushed_authorization_requests=True,
    )
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={
            "authorization_endpoint": "https://auth0.local/authorize",
            "pushed_authorization_request_endpoint": "https://auth0.local/oauth/par",
        },
    )
    exchange = mocker.patch.object(
        client._anonymous_client,
        "exchange_transfer_token_for_injection",
        AsyncMock(return_value="TICKET_ABC"),
    )
    captured = {}

    class _FakePost:
        status_code = 201

        def json(self):
            return {"request_uri": "urn:ietf:params:oauth:request_uri:xyz"}

    class _FakeHttpClient:
        def __init__(self, *a, **k):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def post(self, url, **kwargs):
            captured.update(kwargs.get("data", {}))
            return _FakePost()

    mocker.patch("httpx.AsyncClient", _FakeHttpClient)
    await client.start_interactive_login()
    exchange.assert_awaited_once()
    assert captured.get("anon_transfer_token") == "TICKET_ABC"
    assert "session_token" not in captured


@pytest.mark.asyncio
async def test_start_interactive_login_constructor_fixation_blocked_no_active_session():
    """The unconditional pop() at the injection site blocks a session_token supplied via constructor authorization_params."""
    assert "session_token" in INTERNAL_AUTHORIZE_PARAMS  # belt-and-braces still present

    anon_store = OneSlotStore()  # no session -> the vulnerable case
    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        anonymous_store=anon_store,
        secret="a-test-secret-with-enough-length",
        authorization_params={
            "redirect_uri": "/test_redirect_uri",
            "session_token": "ATTACKER_SUPPLIED",
        },
    )
    with patch.object(
        client,
        "_get_oidc_metadata_cached",
        AsyncMock(return_value={"authorization_endpoint": "https://auth0.local/authorize"}),
    ):
        captured = {}

        def fake_create_url(endpoint, **kwargs):
            captured.update(kwargs)
            return ("https://auth0.local/authorize?client_id=<client_id>", "some_state")

        with patch.object(client._oauth, "create_authorization_url", side_effect=fake_create_url):
            await client.start_interactive_login()
    assert captured.get("session_token") is None


@pytest.mark.asyncio
async def test_start_interactive_login_per_call_fixation_also_blocked(mocker):
    """The same vector via options.authorization_params (per-call) is caught by the existing filter."""
    anon_store = OneSlotStore()
    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        anonymous_store=anon_store,
        secret="a-test-secret-with-enough-length",
        authorization_params={"redirect_uri": "/test_redirect_uri"},
    )
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"authorization_endpoint": "https://auth0.local/authorize"},
    )
    captured = {}

    def fake_create_url(endpoint, **kwargs):
        captured.update(kwargs)
        return ("https://auth0.local/authorize?client_id=<client_id>", "some_state")

    mocker.patch.object(client._oauth, "create_authorization_url", side_effect=fake_create_url)
    await client.start_interactive_login(
        StartInteractiveLoginOptions(authorization_params={"session_token": "ATTACKER_SUPPLIED"})
    )
    assert captured.get("session_token") is None


@pytest.mark.asyncio
async def test_start_interactive_login_does_not_clobber_organization_or_invitation(mocker):
    secret = "a-test-secret-with-enough-length"
    anon_store = OneSlotStore()
    anon_store.slot = (ANON_IDENTIFIER, _make_anon_context())
    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        anonymous_store=anon_store,
        secret=secret,
        authorization_params={"redirect_uri": "/test_redirect_uri"},
    )
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"authorization_endpoint": "https://auth0.local/authorize"},
    )
    mocker.patch.object(
        client._anonymous_client,
        "exchange_transfer_token_for_injection",
        AsyncMock(return_value="TICKET_ABC"),
    )
    captured = {}

    def fake_create_url(endpoint, **kwargs):
        captured.update(kwargs)
        return ("https://auth0.local/authorize?client_id=<client_id>", "some_state")

    mocker.patch.object(client._oauth, "create_authorization_url", side_effect=fake_create_url)
    await client.start_interactive_login(
        StartInteractiveLoginOptions(organization="org_abc123", invitation="inv_xyz")
    )
    assert captured.get("organization") == "org_abc123"
    assert captured.get("invitation") == "inv_xyz"
    assert captured.get("anon_transfer_token") == "TICKET_ABC"


@pytest.mark.asyncio
async def test_start_interactive_login_injects_on_enterprise_connect(mocker):
    """Enterprise Connect injects the transfer ticket the same as any other flow."""
    secret = "a-test-secret-with-enough-length"
    anon_store = OneSlotStore()
    anon_store.slot = (ANON_IDENTIFIER, _make_anon_context())
    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        anonymous_store=anon_store,
        secret=secret,
        enterprise_connect=True,
        authorization_params={"redirect_uri": "/test_redirect_uri"},
    )
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"authorization_endpoint": "https://auth0.local/authorize"},
    )
    exchange = mocker.patch.object(
        client._anonymous_client,
        "exchange_transfer_token_for_injection",
        AsyncMock(return_value="TICKET_ABC"),
    )
    captured = {}

    def fake_create_url(endpoint, **kwargs):
        captured.update(kwargs)
        return ("https://auth0.local/authorize?client_id=<client_id>", "some_state")

    mocker.patch.object(client._oauth, "create_authorization_url", side_effect=fake_create_url)
    await client.start_interactive_login()
    exchange.assert_awaited_once()
    assert captured.get("anon_transfer_token") == "TICKET_ABC"
    assert "session_token" not in captured


@pytest.mark.asyncio
async def test_start_interactive_login_fail_open_when_exchange_returns_none(mocker):
    """A failed/absent exchange yields no param and still returns the login URL."""
    secret = "a-test-secret-with-enough-length"
    anon_store = OneSlotStore()
    anon_store.slot = (ANON_IDENTIFIER, _make_anon_context())
    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        anonymous_store=anon_store,
        secret=secret,
        authorization_params={"redirect_uri": "/test_redirect_uri"},
    )
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"authorization_endpoint": "https://auth0.local/authorize"},
    )
    mocker.patch.object(
        client._anonymous_client,
        "exchange_transfer_token_for_injection",
        AsyncMock(return_value=None),
    )
    captured = {}

    def fake_create_url(endpoint, **kwargs):
        captured.update(kwargs)
        return ("https://auth0.local/authorize?client_id=<client_id>", "some_state")

    mocker.patch.object(client._oauth, "create_authorization_url", side_effect=fake_create_url)
    url = await client.start_interactive_login()
    assert "anon_transfer_token" not in captured
    assert url == "https://auth0.local/authorize?client_id=<client_id>"


# ── end anonymous session on authenticated logout ───────────────────────────────


# ── clear_anonymous_session_on_login ────────────────────────────────────────────


def _setup_complete_interactive_login(client, mocker):
    """Patch the minimum set of collaborators needed for complete_interactive_login to succeed."""
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"issuer": "https://auth0.local/", "token_endpoint": "https://auth0.local/token"},
    )
    mocker.patch.object(client, "_get_jwks_cached", return_value={"keys": [{"kty": "RSA", "kid": "k1"}]})
    mocker.patch.object(
        client._oauth,
        "fetch_token",
        AsyncMock(return_value={"access_token": "at1", "id_token": "id_jwt", "scope": "openid"}),
    )
    mocker.patch("jwt.get_unverified_header", return_value={"kid": "k1"})
    mock_key = mocker.MagicMock()
    mock_key.key = "pem"
    mocker.patch("jwt.PyJWK.from_dict", return_value=mock_key)
    mocker.patch(
        "jwt.decode",
        return_value={"sub": "u1", "iss": "https://auth0.local/", "aud": "cid"},
    )


@pytest.mark.asyncio
async def test_complete_interactive_login_does_not_clear_anonymous_session_when_disabled(mocker):
    """With clear_anonymous_session_on_login=False, the anonymous session is not touched on login."""
    secret = "a-test-secret-with-enough-length"
    anon_store = OneSlotStore()
    anon_store.slot = (ANON_IDENTIFIER, _make_anon_context())
    tx_store = AsyncMock()
    tx_store.get.return_value = TransactionData(code_verifier="cv1", domain="auth0.local")
    client = ServerClient(
        domain="auth0.local",
        client_id="cid",
        client_secret="csecret",
        transaction_store=tx_store,
        state_store=AsyncMock(),
        anonymous_store=anon_store,
        secret=secret,
        clear_anonymous_session_on_login=False,
    )
    _setup_complete_interactive_login(client, mocker)
    logout_spy = mocker.patch.object(client._anonymous_client, "logout", AsyncMock())

    await client.complete_interactive_login("https://auth0.local/cb?code=c&state=s")

    logout_spy.assert_not_awaited()
    assert anon_store.slot is not None


@pytest.mark.asyncio
async def test_complete_interactive_login_clears_anonymous_session_by_default(mocker):
    """By default (clear_anonymous_session_on_login=True), anonymous.logout() is called after the session is written."""
    secret = "a-test-secret-with-enough-length"
    anon_store = OneSlotStore()
    anon_store.slot = (ANON_IDENTIFIER, _make_anon_context())
    tx_store = AsyncMock()
    tx_store.get.return_value = TransactionData(code_verifier="cv1", domain="auth0.local")
    client = ServerClient(
        domain="auth0.local",
        client_id="cid",
        client_secret="csecret",
        transaction_store=tx_store,
        state_store=AsyncMock(),
        anonymous_store=anon_store,
        secret=secret,
    )
    _setup_complete_interactive_login(client, mocker)
    logout_spy = mocker.patch.object(client._anonymous_client, "logout", AsyncMock())

    result = await client.complete_interactive_login("https://auth0.local/cb?code=c&state=s")

    assert "state_data" in result
    logout_spy.assert_awaited_once()


@pytest.mark.asyncio
async def test_complete_interactive_login_cleanup_failure_does_not_fail_login(mocker):
    """A failing anonymous.logout() is swallowed and must never fail an otherwise-successful login."""
    secret = "a-test-secret-with-enough-length"
    anon_store = OneSlotStore()
    anon_store.slot = (ANON_IDENTIFIER, _make_anon_context())
    tx_store = AsyncMock()
    tx_store.get.return_value = TransactionData(code_verifier="cv1", domain="auth0.local")
    client = ServerClient(
        domain="auth0.local",
        client_id="cid",
        client_secret="csecret",
        transaction_store=tx_store,
        state_store=AsyncMock(),
        anonymous_store=anon_store,
        secret=secret,
        clear_anonymous_session_on_login=True,
    )
    _setup_complete_interactive_login(client, mocker)
    mocker.patch.object(
        client._anonymous_client, "logout", AsyncMock(side_effect=Exception("store down"))
    )

    result = await client.complete_interactive_login("https://auth0.local/cb?code=c&state=s")

    assert "state_data" in result


class _CapturingHttpClient:
    """Fake httpx.AsyncClient that records POST URLs and returns a fixed status."""

    posted: list = []
    status = 204

    def __init__(self, *a, **k):
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False

    async def post(self, url, **kwargs):
        type(self).posted.append(url)

        class _Resp:
            status_code = _CapturingHttpClient.status

            def json(self):
                return {}

        return _Resp()


@pytest.mark.asyncio
async def test_logout_ends_active_anonymous_session(mocker):
    """Authenticated logout clears the local anonymous session with no remote call."""
    secret = "a-test-secret-with-enough-length"
    anon_store = OneSlotStore()
    anon_store.slot = (ANON_IDENTIFIER, _make_anon_context())
    client = ServerClient(
        domain="auth0.local",
        client_id="cid",
        client_secret="csecret",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        anonymous_store=anon_store,
        secret=secret,
    )
    _CapturingHttpClient.posted = []
    _CapturingHttpClient.status = 204
    mocker.patch("httpx.AsyncClient", _CapturingHttpClient)

    url = await client.logout()

    assert not any(u.endswith("/anonymous/logout") for u in _CapturingHttpClient.posted)
    assert anon_store.slot is None
    assert "logout" in url


@pytest.mark.asyncio
async def test_logout_no_anonymous_session_makes_no_remote_call(mocker):
    """With no active anonymous session, authenticated logout makes no anonymous remote call."""
    anon_store = OneSlotStore()
    client = ServerClient(
        domain="auth0.local",
        client_id="cid",
        client_secret="csecret",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        anonymous_store=anon_store,
        secret="a-test-secret-with-enough-length",
    )
    _CapturingHttpClient.posted = []
    _CapturingHttpClient.status = 204
    mocker.patch("httpx.AsyncClient", _CapturingHttpClient)

    await client.logout()

    assert _CapturingHttpClient.posted == []


@pytest.mark.asyncio
async def test_logout_unchanged_without_anonymous_store(mocker):
    """With no anonymous_store configured, logout is unchanged and makes no anonymous remote call."""
    mock_state_store = AsyncMock()
    client = ServerClient(
        domain="auth0.local",
        client_id="cid",
        client_secret="csecret",
        state_store=mock_state_store,
        secret="a-test-secret-with-enough-length",
    )
    _CapturingHttpClient.posted = []
    _CapturingHttpClient.status = 204
    mocker.patch("httpx.AsyncClient", _CapturingHttpClient)

    url = await client.logout()

    mock_state_store.delete.assert_awaited_once()
    assert _CapturingHttpClient.posted == []
    assert "logout" in url


@pytest.mark.asyncio
async def test_logout_survives_anonymous_session_cleanup_failure(mocker):
    """A failure clearing the anonymous session must not break the authenticated logout."""
    anon_store = AsyncMock()
    anon_store.get = AsyncMock(return_value={"context": "encrypted"})
    anon_store.delete = AsyncMock(side_effect=RuntimeError("store delete failed"))
    client = ServerClient(
        domain="auth0.local",
        client_id="cid",
        client_secret="csecret",
        state_store=AsyncMock(),
        transaction_store=AsyncMock(),
        anonymous_store=anon_store,
        secret="a-test-secret-with-enough-length",
    )
    _CapturingHttpClient.posted = []
    _CapturingHttpClient.status = 204
    mocker.patch("httpx.AsyncClient", _CapturingHttpClient)

    url = await client.logout()

    assert "logout" in url
    anon_store.delete.assert_awaited_once()


# ── Store-collision regression ─────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_anonymous_write_cannot_destroy_authenticated_session_on_shared_store():
    """A write to the anonymous store instance never touches the authenticated session on a separate store instance."""
    shared_store = OneSlotStore()
    shared_store.slot = ("_a0_session", {"user": {"sub": "real_user"}})

    anon_store = OneSlotStore()
    client = ServerClient(
        domain="auth0.local",
        client_id="cid",
        client_secret="csecret",
        secret="a-test-secret-with-enough-length",
        transaction_store=AsyncMock(),
        state_store=shared_store,
        anonymous_store=anon_store,
    )
    await client.anonymous._anonymous_store.set(
        ANON_IDENTIFIER, _make_anon_context()
    )

    assert shared_store.slot == ("_a0_session", {"user": {"sub": "real_user"}})
    session = await client.get_session()
    assert session is not None
    assert session.get("user", {}).get("sub") == "real_user"


@pytest.mark.asyncio
async def test_missing_anonymous_store_fails_closed_never_falls_back_to_state_store():
    """A missing anonymous_store raises before any write, never silently falling back to state_store."""
    shared_store = OneSlotStore()
    shared_store.slot = ("_a0_session", {"user": {"sub": "real_user"}})
    client = ServerClient(
        domain="auth0.local",
        client_id="cid",
        client_secret="csecret",
        secret="a-test-secret-with-enough-length",
        transaction_store=AsyncMock(),
        state_store=shared_store,
        # anonymous_store intentionally omitted
    )
    with pytest.raises(ConfigurationError):
        await client.anonymous.create_session(audience="aud", scope="s")
    assert shared_store.slot == ("_a0_session", {"user": {"sub": "real_user"}})


def test_anonymous_store_same_instance_as_state_store_raises_at_init():
    """Passing the same store instance for both anonymous_store and state_store raises at construction."""
    shared_store = OneSlotStore()
    with pytest.raises(ConfigurationError, match="distinct store instance"):
        ServerClient(
            domain="auth0.local",
            client_id="cid",
            client_secret="csecret",
            secret="a-test-secret-with-enough-length",
            transaction_store=AsyncMock(),
            state_store=shared_store,
            anonymous_store=shared_store,
        )


@pytest.mark.asyncio
async def test_get_session_and_get_user_unaffected_by_active_anonymous_session():
    """Anonymous state never touches _a0_session. get_session()/get_user() see no new keys."""
    secret = "a-test-secret-with-enough-length"
    anon_store = OneSlotStore()
    anon_store.slot = (ANON_IDENTIFIER, _make_anon_context())
    mock_state_store = AsyncMock()
    mock_state_store.get = AsyncMock(return_value=None)
    client = ServerClient(
        domain="auth0.local",
        client_id="cid",
        client_secret="csecret",
        secret=secret,
        transaction_store=AsyncMock(),
        state_store=mock_state_store,
        anonymous_store=anon_store,
    )
    assert await client.get_session() is None
    assert await client.get_user() is None


# === Enterprise Connect ===

def _make_ec_client(**overrides):
    kwargs = {
        "domain": "auth0.local",
        "client_id": "client_id",
        "client_secret": "client_secret",
        "secret": "some-secret",
        "transaction_store": AsyncMock(),
        "enterprise_connect": True,
    }
    kwargs.update(overrides)
    return ServerClient(**kwargs)


def _webfinger_response(status_code):
    response = MagicMock()
    response.status_code = status_code
    return response


@pytest.mark.asyncio
async def test_enterprise_connect_warns_on_offline_access_scope():
    with pytest.warns(UserWarning, match="offline_access"):
        _make_ec_client(authorization_params={"scope": "openid profile offline_access"})


@pytest.mark.asyncio
async def test_enterprise_connect_warns_on_static_organization():
    with pytest.warns(UserWarning, match="organization"):
        _make_ec_client(organization="org_static")


@pytest.mark.asyncio
async def test_enterprise_connect_clean_config_does_not_warn():
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        _make_ec_client(authorization_params={"scope": "openid profile email"})


@pytest.mark.asyncio
async def test_offline_access_without_enterprise_connect_does_not_warn():
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        ServerClient(
            domain="auth0.local",
            client_id="client_id",
            client_secret="client_secret",
            secret="some-secret",
            transaction_store=AsyncMock(),
            organization="org_static",
            authorization_params={"scope": "openid offline_access"},
        )


@pytest.mark.asyncio
async def test_complete_interactive_login_uses_mtls_token_endpoint(mocker):
    mock_tx_store = AsyncMock()
    mock_tx_store.get.return_value = TransactionData(
        code_verifier="cv",
        domain="auth0.local",
        app_state=None,
    )
    mock_tx_store.delete = AsyncMock()
    mock_state_store = AsyncMock()
    mock_state_store.get = AsyncMock(return_value=None)
    mock_state_store.set = AsyncMock()

    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        use_mtls=True,
        ssl_context=ssl.create_default_context(),
        secret="<secret>",
        redirect_uri="https://app/cb",
        transaction_store=mock_tx_store,
        state_store=mock_state_store,
    )

    mtls_metadata = {
        "issuer": "https://auth0.local/",
        "token_endpoint": "https://auth0.local/oauth/token",
        "mtls_endpoint_aliases": {"token_endpoint": "https://mtls.auth0.local/oauth/token"},
    }
    mocker.patch.object(client, "_get_oidc_metadata_cached", AsyncMock(return_value=mtls_metadata))
    mocker.patch.object(client._oauth, "metadata", mtls_metadata)

    fetch_token = AsyncMock(return_value={"access_token": "at", "expires_in": 3600})
    mocker.patch.object(client._oauth, "fetch_token", fetch_token)

    await client.complete_interactive_login("https://app/cb?code=abc&state=xyz")

    called_endpoint = fetch_token.call_args[0][0]
    assert called_endpoint == "https://mtls.auth0.local/oauth/token"


@pytest.mark.asyncio
async def test_complete_interactive_login_warns_when_token_not_cert_bound(mocker):
    mock_tx_store = AsyncMock()
    mock_tx_store.get.return_value = TransactionData(
        code_verifier="cv", domain="auth0.local", app_state=None
    )
    mock_tx_store.delete = AsyncMock()
    mock_state_store = AsyncMock()
    mock_state_store.get = AsyncMock(return_value=None)
    mock_state_store.set = AsyncMock()

    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        use_mtls=True,
        ssl_context=ssl.create_default_context(),
        secret="<secret>",
        redirect_uri="https://app/cb",
        transaction_store=mock_tx_store,
        state_store=mock_state_store,
    )
    mtls_metadata = {
        "issuer": "https://auth0.local/",
        "token_endpoint": "https://auth0.local/oauth/token",
        "mtls_endpoint_aliases": {"token_endpoint": "https://mtls.auth0.local/oauth/token"},
    }
    mocker.patch.object(client, "_get_oidc_metadata_cached", AsyncMock(return_value=mtls_metadata))
    mocker.patch.object(client._oauth, "metadata", mtls_metadata)
    mocker.patch.object(
        client._oauth, "fetch_token",
        AsyncMock(return_value={
            "access_token": jwt.encode({"sub": "user123"}, "s", algorithm="HS256"),
            "expires_in": 3600,
        })
    )
    mock_logger = mocker.patch("auth0_server_python.auth_server.server_client.logger")

    await client.complete_interactive_login("https://app/cb?code=abc&state=xyz")

    mock_logger.warning.assert_called_once()


# ============================================================================
# mTLS CLIENT AUTHENTICATION
# ============================================================================


def _dummy_ssl_context():
    return ssl.create_default_context()


@pytest.mark.asyncio
async def test_mtls_requires_ssl_context():
    with pytest.raises(ConfigurationError):
        ServerClient(
            domain="auth0.local",
            client_id="<client_id>",
            use_mtls=True,
            secret="<secret>",
        )


@pytest.mark.asyncio
async def test_is_federated_domain_true_on_200(mocker):
    client = _make_ec_client()
    mocker.patch(
        "httpx.AsyncClient.get",
        new_callable=AsyncMock,
        return_value=_webfinger_response(200),
    )
    assert await client._is_federated_domain("managed.example") is True


@pytest.mark.asyncio
async def test_is_federated_domain_fails_closed_on_403(mocker):
    client = _make_ec_client()
    mocker.patch(
        "httpx.AsyncClient.get",
        new_callable=AsyncMock,
        return_value=_webfinger_response(403),
    )
    assert await client._is_federated_domain("managed.example") is False


@pytest.mark.asyncio
async def test_is_federated_domain_fails_closed_on_network_error(mocker):
    client = _make_ec_client()
    mocker.patch(
        "httpx.AsyncClient.get",
        new_callable=AsyncMock,
        side_effect=httpx.ConnectError("boom"),
    )
    assert await client._is_federated_domain("managed.example") is False


@pytest.mark.asyncio
async def test_is_federated_domain_empty_input_returns_false(mocker):
    client = _make_ec_client()
    get = mocker.patch("httpx.AsyncClient.get", new_callable=AsyncMock)
    assert await client._is_federated_domain("") is False
    get.assert_not_awaited()


@pytest.mark.asyncio
async def test_is_federated_domain_caches_positive_result(mocker):
    client = _make_ec_client()
    get = mocker.patch(
        "httpx.AsyncClient.get",
        new_callable=AsyncMock,
        return_value=_webfinger_response(200),
    )
    assert await client._is_federated_domain("managed.example") is True
    assert await client._is_federated_domain("managed.example") is True
    assert get.await_count == 1


@pytest.mark.asyncio
async def test_is_federated_domain_does_not_cache_403(mocker):
    client = _make_ec_client()
    get = mocker.patch(
        "httpx.AsyncClient.get",
        new_callable=AsyncMock,
        return_value=_webfinger_response(403),
    )
    assert await client._is_federated_domain("managed.example") is False
    assert await client._is_federated_domain("managed.example") is False
    assert get.await_count == 2


@pytest.mark.asyncio
async def test_is_federated_domain_warns_and_fails_closed_on_429(mocker):
    client = _make_ec_client()
    mocker.patch(
        "httpx.AsyncClient.get",
        new_callable=AsyncMock,
        return_value=_webfinger_response(429),
    )
    with pytest.warns(UserWarning, match="rate-limited"):
        assert await client._is_federated_domain("managed.example") is False


@pytest.mark.asyncio
async def test_is_federated_domain_true_cached_for_60s(mocker):
    client = _make_ec_client()
    mocker.patch(
        "httpx.AsyncClient.get",
        new_callable=AsyncMock,
        return_value=_webfinger_response(200),
    )
    before = time.time()
    await client._is_federated_domain("managed.example")
    entry = client._webfinger_cache.get("auth0.local:managed.example")
    assert entry is not None
    assert 59 <= entry["expires_at"] - before <= 61


@pytest.mark.asyncio
async def test_is_federated_domain_false_404_cached_for_15s(mocker):
    client = _make_ec_client()
    mocker.patch(
        "httpx.AsyncClient.get",
        new_callable=AsyncMock,
        return_value=_webfinger_response(404),
    )
    before = time.time()
    await client._is_federated_domain("managed.example")
    entry = client._webfinger_cache.get("auth0.local:managed.example")
    assert entry is not None
    assert 14 <= entry["expires_at"] - before <= 16


@pytest.mark.asyncio
async def test_is_federated_domain_error_responses_not_cached(mocker):
    for status in (403, 429, 500):
        client = _make_ec_client()
        mocker.patch(
            "httpx.AsyncClient.get",
            new_callable=AsyncMock,
            return_value=_webfinger_response(status),
        )
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            await client._is_federated_domain("managed.example")
        assert "auth0.local:managed.example" not in client._webfinger_cache


@pytest.mark.asyncio
async def test_standalone_is_federated_domain(mocker):
    mocker.patch(
        "httpx.AsyncClient.get",
        new_callable=AsyncMock,
        return_value=_webfinger_response(200),
    )
    assert await is_federated_domain("auth0.local", "managed.example") is True


@pytest.mark.asyncio
async def test_standalone_is_federated_domain_fails_closed(mocker):
    mocker.patch(
        "httpx.AsyncClient.get",
        new_callable=AsyncMock,
        side_effect=httpx.ConnectError("boom"),
    )
    assert await is_federated_domain("auth0.local", "managed.example") is False


@pytest.mark.asyncio
async def test_start_enterprise_login_returns_none_for_unmanaged_domain(mocker):
    client = _make_ec_client()
    mocker.patch.object(client, "_is_federated_domain", AsyncMock(return_value=False))
    delegate = mocker.patch.object(client, "start_interactive_login", AsyncMock())

    result = await client.start_enterprise_login(
        StartEnterpriseLoginOptions(email="user@gmail.com")
    )

    assert result is None
    delegate.assert_not_awaited()


@pytest.mark.asyncio
async def test_start_enterprise_login_injects_login_hint_for_managed_domain(mocker):
    client = _make_ec_client()
    mocker.patch.object(client, "_is_federated_domain", AsyncMock(return_value=True))
    delegate = mocker.patch.object(
        client, "start_interactive_login", AsyncMock(return_value="https://auth0.local/authorize?x=1")
    )

    result = await client.start_enterprise_login(
        StartEnterpriseLoginOptions(email="user@managed.example")
    )

    assert result == "https://auth0.local/authorize?x=1"
    login_options = delegate.await_args.args[0]
    assert login_options.authorization_params["login_hint"] == "user@managed.example"
    assert login_options.organization is None


@pytest.mark.asyncio
async def test_start_enterprise_login_missing_email_raises():
    client = _make_ec_client()
    with pytest.raises(MissingRequiredArgumentError):
        await client.start_enterprise_login(StartEnterpriseLoginOptions(email=""))


@pytest.mark.asyncio
async def test_start_enterprise_login_invalid_email_raises(mocker):
    client = _make_ec_client()
    mocker.patch.object(client, "_is_federated_domain", AsyncMock(return_value=True))
    with pytest.raises(InvalidArgumentError):
        await client.start_enterprise_login(StartEnterpriseLoginOptions(email="not-an-email"))


@pytest.mark.asyncio
async def test_start_interactive_login_ignores_static_org_in_enterprise_connect(mocker):
    client = _make_ec_client(organization="org_static", redirect_uri="https://app.example/cb")
    client._organization = "org_static"
    mock_tx = client._transaction_store
    mock_tx.set = AsyncMock()
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={
            "issuer": "https://auth0.local/",
            "authorization_endpoint": "https://auth0.local/authorize",
        },
    )

    options = StartInteractiveLoginOptions(authorization_params={"login_hint": "user@managed.example"})
    url = await client.start_interactive_login(options)

    query = parse_qs(urlparse(url).query)
    assert "organization" not in query


@pytest.mark.asyncio
async def test_complete_interactive_login_enterprise_connect_returns_claims(mocker):
    mock_tx_store = AsyncMock()
    mock_tx_store.get.return_value = TransactionData(
        code_verifier="123",
        app_state={"foo": "bar"},
        domain="auth0.local",
    )
    mock_state_store = AsyncMock()

    client = ServerClient(
        domain="auth0.local",
        client_id="client_id",
        client_secret="client_secret",
        transaction_store=mock_tx_store,
        state_store=mock_state_store,
        secret="some-secret",
        enterprise_connect=True,
    )
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"issuer": "https://auth0.local/", "token_endpoint": "https://auth0.local/token"},
    )
    mocker.patch.object(client._oauth, "metadata", {"token_endpoint": "https://auth0.local/token"})
    async_fetch_token = AsyncMock(
        return_value={
            "access_token": "token123",
            "id_token": "raw-id-token",
            "expires_in": 3600,
            "scope": "openid profile",
            "userinfo": {"sub": "user123", "org_id": "org_xyz"},
        }
    )
    mocker.patch.object(client._oauth, "fetch_token", async_fetch_token)

    result = await client.complete_interactive_login("https://myapp.com/callback?code=abc&state=xyz")

    assert result["user"]["sub"] == "user123"
    assert result["user"]["org_id"] == "org_xyz"
    assert result["id_token"] == "raw-id-token"
    assert result["domain"] == "auth0.local"
    assert result["token_set"]["access_token"] == "token123"
    assert result["app_state"] == {"foo": "bar"}
    assert "state_data" not in result
    mock_state_store.set.assert_not_awaited()
    mock_tx_store.delete.assert_awaited_once()


@pytest.mark.asyncio
async def test_get_session_raises_in_enterprise_connect():
    client = _make_ec_client()
    with pytest.raises(EnterpriseConnectError) as exc:
        await client.get_session()
    assert exc.value.code == EnterpriseConnectErrorCode.NOT_SUPPORTED


@pytest.mark.asyncio
async def test_complete_interactive_login_enterprise_connect_no_claims_raises(mocker):
    mock_tx_store = AsyncMock()
    mock_tx_store.get.return_value = TransactionData(
        code_verifier="123",
        app_state={"foo": "bar"},
        domain="auth0.local",
    )

    client = ServerClient(
        domain="auth0.local",
        client_id="client_id",
        client_secret="client_secret",
        transaction_store=mock_tx_store,
        state_store=AsyncMock(),
        secret="some-secret",
        enterprise_connect=True,
    )
    mocker.patch.object(
        client,
        "_get_oidc_metadata_cached",
        return_value={"issuer": "https://auth0.local/", "token_endpoint": "https://auth0.local/token"},
    )
    mocker.patch.object(client._oauth, "metadata", {"token_endpoint": "https://auth0.local/token"})
    mocker.patch.object(
        client._oauth,
        "fetch_token",
        AsyncMock(return_value={"access_token": "token123", "expires_in": 3600, "scope": "openid"}),
    )

    with pytest.raises(ApiError) as exc:
        await client.complete_interactive_login("https://myapp.com/callback?code=abc&state=xyz")

    assert exc.value.code == "invalid_response"
    mock_tx_store.delete.assert_not_awaited()


@pytest.mark.asyncio
async def test_get_access_token_raises_in_enterprise_connect():
    client = _make_ec_client()
    with pytest.raises(EnterpriseConnectError) as exc:
        await client.get_access_token()
    assert exc.value.code == EnterpriseConnectErrorCode.NOT_SUPPORTED


def test_ec_allowed_methods_set():
    assert _EC_ALLOWED_METHODS == frozenset({
        "start_interactive_login",
        "start_enterprise_login",
        "complete_interactive_login",
        "logout",
        "custom_token_exchange",
        "handle_backchannel_logout",
    })


@pytest.mark.asyncio
async def test_enterprise_connect_blocks_non_allowed_async_methods():
    client = _make_ec_client()
    for name, attr in vars(client).items():
        if name.startswith("_") or not callable(attr):
            continue
        if not inspect.iscoroutinefunction(getattr(type(client), name)):
            continue
        assert inspect.iscoroutinefunction(attr), name
        with pytest.raises(EnterpriseConnectError) as exc:
            await attr()
        assert exc.value.code == EnterpriseConnectErrorCode.NOT_SUPPORTED


def test_enterprise_connect_blocks_non_allowed_sync_methods():
    client = _make_ec_client()
    for name, attr in vars(client).items():
        if name.startswith("_") or not callable(attr):
            continue
        if inspect.iscoroutinefunction(getattr(type(client), name)):
            continue
        assert not inspect.iscoroutinefunction(attr), name
        with pytest.raises(EnterpriseConnectError) as exc:
            attr()
        assert exc.value.code == EnterpriseConnectErrorCode.NOT_SUPPORTED


@pytest.mark.parametrize("property_name", ["mfa", "passwordless"])
def test_enterprise_connect_blocks_property_access(property_name):
    client = _make_ec_client()
    with pytest.raises(EnterpriseConnectError) as exc:
        getattr(client, property_name)
    assert exc.value.code == EnterpriseConnectErrorCode.NOT_SUPPORTED


def test_non_ec_client_has_no_method_stubs():
    client = ServerClient(
        domain="auth0.local",
        client_id="client_id",
        client_secret="client_secret",
        secret="some-secret",
        transaction_store=AsyncMock(),
        state_store=AsyncMock(),
    )
    public_callables = {
        name for name, attr in vars(client).items()
        if not name.startswith("_") and callable(attr)
    }
    assert not public_callables
    assert client.mfa is not None
    assert client.passwordless is not None


@pytest.mark.asyncio
async def test_handle_backchannel_logout_is_noop_in_enterprise_connect():
    client = _make_ec_client()
    assert await client.handle_backchannel_logout("") is None


@pytest.mark.asyncio
async def test_logout_without_state_store_does_not_crash_in_enterprise_connect():
    client = _make_ec_client()
    with pytest.warns(UserWarning, match="federated=True"):
        url = await client.logout(LogoutOptions(return_to="https://app.example/login"))
    assert url.startswith("https://auth0.local/v2/logout")
    assert "returnTo=https" in url


@pytest.mark.asyncio
async def test_logout_federated_appends_flag():
    client = _make_ec_client()
    url = await client.logout(LogoutOptions(return_to="https://app.example/login", federated=True))
    assert "federated=true" in url


@pytest.mark.asyncio
async def test_logout_warns_in_enterprise_connect_without_federated():
    client = _make_ec_client()
    with pytest.warns(UserWarning, match="federated=True"):
        await client.logout(LogoutOptions(return_to="https://app.example/login"))


@pytest.mark.asyncio
async def test_logout_no_warn_in_enterprise_connect_with_federated():
    client = _make_ec_client()
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        await client.logout(LogoutOptions(return_to="https://app.example/login", federated=True))


@pytest.mark.asyncio
async def test_logout_non_federated_omits_flag():
    mock_state_store = AsyncMock()
    client = ServerClient(
        domain="auth0.local",
        client_id="client_id",
        client_secret="client_secret",
        secret="some-secret",
        transaction_store=AsyncMock(),
        state_store=mock_state_store,
    )
    url = await client.logout(LogoutOptions(return_to="https://app.example/login"))
    assert "federated" not in url


@pytest.mark.asyncio
async def test_mtls_rejects_client_secret():
    with pytest.raises(ConfigurationError):
        ServerClient(
            domain="auth0.local",
            client_id="<client_id>",
            client_secret="<client_secret>",
            use_mtls=True,
            ssl_context=_dummy_ssl_context(),
            secret="<secret>",
        )


@pytest.mark.asyncio
async def test_mtls_rejects_client_assertion_signing_key():
    with pytest.raises(ConfigurationError):
        ServerClient(
            domain="auth0.local",
            client_id="<client_id>",
            client_assertion_signing_key="<key>",
            use_mtls=True,
            ssl_context=_dummy_ssl_context(),
            secret="<secret>",
        )


@pytest.mark.asyncio
async def test_mtls_happy_path_constructs():
    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        use_mtls=True,
        ssl_context=_dummy_ssl_context(),
        secret="<secret>",
    )
    assert client._use_mtls is True
    assert client._ssl_context is not None


@pytest.mark.asyncio
async def test_mtls_oauth_client_constructed_with_no_credential_and_ssl_context(mocker):
    ctx = _dummy_ssl_context()
    spy = mocker.patch("auth0_server_python.auth_server.server_client.AsyncOAuth2Client")
    ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        use_mtls=True,
        ssl_context=ctx,
        secret="<secret>",
    )
    _, kwargs = spy.call_args
    assert kwargs.get("client_secret") is None
    assert kwargs.get("verify") is ctx


@pytest.mark.asyncio
async def test_mtls_get_http_client_passes_ssl_context(mocker):
    ctx = _dummy_ssl_context()
    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        use_mtls=True,
        ssl_context=ctx,
        secret="<secret>",
    )
    spy = mocker.patch("auth0_server_python.auth_server.server_client.httpx.AsyncClient")
    client._get_http_client()
    _, kwargs = spy.call_args
    assert kwargs.get("verify") is ctx


def _mtls_client():
    return ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        use_mtls=True,
        ssl_context=_dummy_ssl_context(),
        secret="<secret>",
    )


@pytest.mark.asyncio
async def test_resolve_token_endpoint_uses_alias_under_mtls():
    client = _mtls_client()
    metadata = {
        "token_endpoint": "https://auth0.local/oauth/token",
        "mtls_endpoint_aliases": {"token_endpoint": "https://mtls.auth0.local/oauth/token"},
    }
    assert client._resolve_token_endpoint(metadata) == "https://mtls.auth0.local/oauth/token"


@pytest.mark.asyncio
async def test_resolve_token_endpoint_raises_when_alias_missing():
    client = _mtls_client()
    with pytest.raises(ConfigurationError):
        client._resolve_token_endpoint({"token_endpoint": "https://auth0.local/oauth/token"})


@pytest.mark.asyncio
async def test_resolve_token_endpoint_standard_when_not_mtls():
    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        secret="<secret>",
    )
    metadata = {"token_endpoint": "https://auth0.local/oauth/token"}
    assert client._resolve_token_endpoint(metadata) == "https://auth0.local/oauth/token"


def test_resolve_par_endpoint_uses_alias_under_mtls():
    client = _mtls_client()
    metadata = {
        "pushed_authorization_request_endpoint": "https://auth0.local/oauth/par",
        "mtls_endpoint_aliases": {"pushed_authorization_request_endpoint": "https://mtls.auth0.local/oauth/par"},
    }
    assert client._resolve_par_endpoint(metadata) == "https://mtls.auth0.local/oauth/par"


def test_resolve_par_endpoint_raises_when_mtls_alias_missing():
    client = _mtls_client()
    with pytest.raises(ConfigurationError):
        client._resolve_par_endpoint({"pushed_authorization_request_endpoint": "https://auth0.local/oauth/par"})


def test_resolve_par_endpoint_standard_when_not_mtls():
    client = ServerClient(
        domain="auth0.local",
        client_id="<client_id>",
        client_secret="<client_secret>",
        secret="<secret>",
    )
    metadata = {"pushed_authorization_request_endpoint": "https://auth0.local/oauth/par"}
    assert client._resolve_par_endpoint(metadata) == "https://auth0.local/oauth/par"


@pytest.mark.asyncio
async def test_apply_client_auth_mtls_returns_none_and_strips_creds():
    client = _mtls_client()
    params = {"grant_type": "refresh_token", "client_secret": "leaked", "client_assertion": "x"}
    result = client._apply_client_authentication(params, "https://auth0.local/")
    assert result is None
    assert "client_secret" not in params
    assert "client_assertion" not in params
    assert "client_assertion_type" not in params


def _make_access_token(cnf=None):
    payload = {"sub": "user123"}
    if cnf is not None:
        payload["cnf"] = cnf
    return jwt.encode(payload, "test-secret", algorithm="HS256")


def test_warn_if_not_cert_bound_warns_when_cnf_absent(mocker):
    client = _mtls_client()
    mock_logger = mocker.patch("auth0_server_python.auth_server.server_client.logger")
    client._warn_if_not_cert_bound({"access_token": _make_access_token()})
    mock_logger.warning.assert_called_once()


def test_warn_if_not_cert_bound_no_warn_when_cert_bound(mocker):
    client = _mtls_client()
    mock_logger = mocker.patch("auth0_server_python.auth_server.server_client.logger")
    client._warn_if_not_cert_bound({"access_token": _make_access_token(cnf={"x5t#S256": "abc123"})})
    mock_logger.warning.assert_not_called()


def test_warn_if_not_cert_bound_silent_on_opaque_token(mocker):
    client = _mtls_client()
    mock_logger = mocker.patch("auth0_server_python.auth_server.server_client.logger")
    client._warn_if_not_cert_bound({"access_token": "opaque-token"})
    mock_logger.warning.assert_not_called()


def test_warn_if_not_cert_bound_silent_when_no_access_token(mocker):
    client = _mtls_client()
    mock_logger = mocker.patch("auth0_server_python.auth_server.server_client.logger")
    client._warn_if_not_cert_bound({})
    mock_logger.warning.assert_not_called()

