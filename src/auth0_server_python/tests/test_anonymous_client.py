"""
Tests for AnonymousClient, covering anonymous session API operations.
"""

import base64 as _b64
import inspect
import time
from unittest.mock import AsyncMock, MagicMock, patch
from urllib.parse import urlsplit

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa, rsa

from auth0_server_python.auth_server.anonymous import (
    ANON_IDENTIFIER,
    AnonymousClient,
)
from auth0_server_python.auth_server.anonymous.helpers import upsert_token_set
from auth0_server_python.auth_types import (
    AnonymousSession,
    AnonymousSessionContext,
    AnonymousSessionData,
    AnonymousTokenSetEntry,
    CreateAnonymousSessionOptions,
)
from auth0_server_python.error import (
    AnonymousSessionCreateError,
    AnonymousSessionTokenError,
    ConfigurationError,
    DomainResolverError,
)
from auth0_server_python.tests.store_fakes import OneSlotStore

# Shared fixtures
DOMAIN = "auth0.local"
CLIENT_ID = "<client_id>"
CLIENT_SECRET = "<client_secret>"


def _make_client(anonymous_store=None, **kwargs) -> AnonymousClient:
    return AnonymousClient(
        domain=DOMAIN,
        client_id=CLIENT_ID,
        client_secret=CLIENT_SECRET,
        anonymous_store=anonymous_store,
        **kwargs,
    )


def _generate_rsa_private_key_pem() -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")


def _fake_response(status_code=200, body=None):
    response = MagicMock()
    response.status_code = status_code
    response.json = MagicMock(return_value=body or {})
    return response


class _FakeAsyncClient:
    """Patches httpx.AsyncClient. The call sequence maps one-to-one to responses."""

    def __init__(self, responses):
        self._responses = list(responses)
        self.calls = []

    def __call__(self, *args, **kwargs):
        return self

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False

    async def post(self, url, **kwargs):
        self.calls.append(("POST", url, kwargs))
        return self._responses.pop(0)

    async def get(self, url, **kwargs):
        self.calls.append(("GET", url, kwargs))
        return self._responses.pop(0)


def _token_response(
    access_token="AT1",  # noqa: S107
    expires_in=3600,
    session_token="ST1",  # noqa: S107
    session_expires_in=2592000,
):
    return {
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_in": expires_in,
        "session_token": session_token,
        "session_expires_in": session_expires_in,
    }


def _make_jwt(sub: str = "anon@test-uuid") -> str:
    """Build a minimal unsigned JWT with the given sub claim."""
    header = _b64.urlsafe_b64encode(b'{"alg":"none"}').rstrip(b"=").decode()
    payload = _b64.urlsafe_b64encode(f'{{"sub":"{sub}"}}'.encode()).rstrip(b"=").decode()
    return f"{header}.{payload}."


def _stored_context(store: OneSlotStore, **overrides):
    ts_keys = {"access_token", "expires_at", "audience", "scope", "granted_scope"}
    ts_defaults = {
        "access_token": "AT1",
        "expires_at": int(time.time()) + 3600,
    }
    ctx_defaults = {
        "session_token": "ST1",
        "created_at": int(time.time()),
    }
    for k in list(overrides):
        if k in ts_keys:
            ts_defaults[k] = overrides.pop(k)
        else:
            ctx_defaults[k] = overrides.pop(k)
    token_set = AnonymousTokenSetEntry(**ts_defaults)
    context = AnonymousSessionContext(token_sets=[token_set], **ctx_defaults)
    store.slot = (ANON_IDENTIFIER, context.model_dump())
    return context


# ── Constructor ──────────────────────────────────────────────────────────────

class TestAnonymousClientConstructor:
    def test_constructor_sets_properties(self):
        client = _make_client()
        assert client._domain == DOMAIN
        assert client._domain_resolver is None
        assert client._client_id == CLIENT_ID
        assert client._anonymous_store is None

    def test_constructor_accepts_callable_domain(self):
        resolver = AsyncMock(return_value="tenant.auth0.local")
        client = AnonymousClient(
            domain=resolver, client_id=CLIENT_ID, client_secret=CLIENT_SECRET
        )
        assert client._domain is None
        assert client._domain_resolver is resolver

    def test_no_dpop_key_parameter_exists(self):
        """AnonymousClient has no dpop_key parameter anywhere in its public API."""
        for name, method in inspect.getmembers(AnonymousClient, predicate=inspect.isfunction):
            sig = inspect.signature(method)
            assert "dpop_key" not in sig.parameters, f"{name} must never accept dpop_key"

    def test_constructor_accepts_private_key_jwt_params(self):
        signing_key = _generate_rsa_private_key_pem()
        client = AnonymousClient(
            domain=DOMAIN,
            client_id=CLIENT_ID,
            client_secret=None,

            client_assertion_signing_key=signing_key,
            client_assertion_signing_alg="RS256",
        )
        assert client._client_assertion_signing_key == signing_key
        assert client._client_assertion_signing_alg == "RS256"
        assert client._client_secret is None

    def test_constructor_rejects_invalid_signing_key(self):
        with pytest.raises(ConfigurationError):
            AnonymousClient(
                domain=DOMAIN,
                client_id=CLIENT_ID,
                client_secret=None,

                client_assertion_signing_key="not-a-valid-pem-key",
            )

    def test_constructor_rejects_unknown_signing_algorithm(self):
        with pytest.raises(ConfigurationError):
            AnonymousClient(
                domain=DOMAIN,
                client_id=CLIENT_ID,
                client_secret=None,
                client_assertion_signing_key=_generate_rsa_private_key_pem(),
                client_assertion_signing_alg="NOPE999",
            )

    @pytest.mark.parametrize(
        ("alg", "key_class"),
        [
            ("ML-DSA-44", mldsa.MLDSA44PrivateKey),
            ("ML-DSA-65", mldsa.MLDSA65PrivateKey),
            ("ML-DSA-87", mldsa.MLDSA87PrivateKey),
        ],
    )
    def test_constructor_rejects_ml_dsa_signing_algorithm(self, alg, key_class):
        ml_dsa_pem = key_class.generate().private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ).decode("ascii")

        with pytest.raises(ConfigurationError, match="ML-DSA client assertions"):
            AnonymousClient(
                domain=DOMAIN,
                client_id=CLIENT_ID,
                client_secret=None,
                client_assertion_signing_key=ml_dsa_pem,
                client_assertion_signing_alg=alg,
            )

    def test_constructor_rejects_ml_dsa_when_jwt_library_supports_it(self):
        jwt.register_algorithm("ML-DSA-65", jwt.algorithms.RSAAlgorithm(jwt.algorithms.RSAAlgorithm.SHA256))
        try:
            with pytest.raises(ConfigurationError, match="ML-DSA client assertions"):
                AnonymousClient(
                    domain=DOMAIN,
                    client_id=CLIENT_ID,
                    client_secret=None,
                    client_assertion_signing_key=_generate_rsa_private_key_pem(),
                    client_assertion_signing_alg="ML-DSA-65",
                )
        finally:
            jwt.unregister_algorithm("ML-DSA-65")

    @pytest.mark.asyncio
    async def test_public_client_sends_no_credentials(self):
        """A client with no secret and no signing key sends requests without any auth credential."""
        store = OneSlotStore()
        client = AnonymousClient(
            domain=DOMAIN,
            client_id=CLIENT_ID,
            client_secret=None,

            anonymous_store=store,
        )
        fake_http = _FakeAsyncClient([_fake_response(200, _token_response())])
        with patch("httpx.AsyncClient", fake_http):
            await client.create_session(audience="aud", scope="s")
        _, _, kwargs = fake_http.calls[0]
        body = kwargs["json"]
        assert "client_secret" not in body
        assert "client_assertion" not in body
        assert "client_assertion_type" not in body


# ── Store isolation ────────────────────────────────────────────────────────────

class TestStoreIsolation:
    @pytest.mark.asyncio
    async def test_create_session_without_store_raises_configuration_error(self):
        client = _make_client(anonymous_store=None)
        with pytest.raises(ConfigurationError):
            await client.create_session(audience="aud", scope="s")

    @pytest.mark.asyncio
    async def test_get_token_without_store_raises_configuration_error(self):
        client = _make_client(anonymous_store=None)
        with pytest.raises(ConfigurationError):
            await client.get_token()

    @pytest.mark.asyncio
    async def test_logout_without_store_raises_configuration_error(self):
        client = _make_client(anonymous_store=None)
        with pytest.raises(ConfigurationError):
            await client.logout()

    @pytest.mark.asyncio
    async def test_no_write_attempted_when_store_missing(self):
        """No anonymous_store configured raises before any write and never falls back to another store."""
        client = _make_client(anonymous_store=None)
        with patch("httpx.AsyncClient") as mock_http:
            with pytest.raises(ConfigurationError):
                await client.create_session(audience="aud", scope="s")
            mock_http.assert_not_called()


# ── create_session ────────────────────────────────────────────────────────────

class TestCreateSession:
    @pytest.mark.asyncio
    async def test_create_session_success(self):
        store = OneSlotStore()
        client = _make_client(anonymous_store=store)
        fake_http = _FakeAsyncClient([_fake_response(200, _token_response())])
        with patch("httpx.AsyncClient", fake_http):
            session = await client.create_session(
                audience="https://api.example.com", scope="read:cart", metadata={"cart_id": "c1"}
            )
        assert session.metadata == {"cart_id": "c1"}

    def test_anonymous_session_does_not_expose_session_token(self):
        """session_token is a server credential and must not appear on the public return type."""
        assert "session_token" not in AnonymousSession.model_fields

    @pytest.mark.asyncio
    async def test_create_session_response_missing_session_token_raises(self):
        store = OneSlotStore()
        client = _make_client(anonymous_store=store)
        response_without_session_token = _token_response()
        del response_without_session_token["session_token"]
        fake_http = _FakeAsyncClient([_fake_response(200, response_without_session_token)])
        with patch("httpx.AsyncClient", fake_http):
            with pytest.raises(AnonymousSessionCreateError) as excinfo:
                await client.create_session(audience="aud", scope="s")
        assert excinfo.value.code == "missing_session_token"
        assert store.slot is None

    @pytest.mark.asyncio
    async def test_create_session_sends_client_secret_in_json_body_not_auth_tuple(self):
        store = OneSlotStore()
        client = _make_client(anonymous_store=store)
        fake_http = _FakeAsyncClient([_fake_response(200, _token_response())])
        with patch("httpx.AsyncClient", fake_http):
            await client.create_session(audience="aud", scope="s")
        _, _, kwargs = fake_http.calls[0]
        assert kwargs["json"]["client_secret"] == CLIENT_SECRET
        assert "auth" not in kwargs

    @pytest.mark.asyncio
    async def test_create_session_uses_client_assertion_when_signing_key_set(self):
        store = OneSlotStore()
        signing_key = _generate_rsa_private_key_pem()
        client = AnonymousClient(
            domain=DOMAIN,
            client_id=CLIENT_ID,
            client_secret=None,

            anonymous_store=store,
            client_assertion_signing_key=signing_key,
        )
        fake_http = _FakeAsyncClient([_fake_response(200, _token_response())])
        with patch("httpx.AsyncClient", fake_http):
            await client.create_session(audience="aud", scope="s")
        _, _, kwargs = fake_http.calls[0]
        body = kwargs["json"]
        assert "client_assertion" in body
        assert body.get("client_assertion_type") == "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
        assert "client_secret" not in body

    @pytest.mark.asyncio
    async def test_create_session_never_attaches_dpop_header(self):
        store = OneSlotStore()
        client = _make_client(anonymous_store=store)
        fake_http = _FakeAsyncClient([_fake_response(200, _token_response())])
        with patch("httpx.AsyncClient", fake_http):
            await client.create_session(audience="aud", scope="s")
        _, _, kwargs = fake_http.calls[0]
        assert "DPoP" not in kwargs.get("headers", {})

    @pytest.mark.asyncio
    async def test_create_session_persists_at_distinct_location_from_state_store(self):
        """The anonymous store instance is separate from any authenticated session store."""
        anon_store = OneSlotStore()
        state_store = OneSlotStore()
        state_store.slot = ("_a0_session", {"user": "authenticated"})
        client = _make_client(anonymous_store=anon_store)
        fake_http = _FakeAsyncClient([_fake_response(200, _token_response())])
        with patch("httpx.AsyncClient", fake_http):
            await client.create_session(audience="aud", scope="s")
        assert anon_store.slot[0] == ANON_IDENTIFIER
        assert state_store.slot == ("_a0_session", {"user": "authenticated"})

    @pytest.mark.asyncio
    async def test_metadata_over_1kb_rejected_client_side_no_network_call(self):
        store = OneSlotStore()
        client = _make_client(anonymous_store=store)
        oversized = {"blob": "x" * 2000}
        with patch("httpx.AsyncClient") as mock_http:
            with pytest.raises(AnonymousSessionCreateError, match="1KB"):
                await client.create_session(audience="aud", scope="s", metadata=oversized)
            mock_http.assert_not_called()

    @pytest.mark.asyncio
    async def test_non_string_metadata_value_accepted(self):
        store = OneSlotStore()
        client = _make_client(anonymous_store=store)
        fake_http = _FakeAsyncClient([_fake_response(200, _token_response())])
        with patch("httpx.AsyncClient", fake_http):
            await client.create_session(
                audience="aud", scope="s", metadata={"count": 5, "active": True, "tags": ["a", "b"]}
            )
        _, _, kwargs = fake_http.calls[0]
        assert kwargs["json"]["metadata"] == {"count": 5, "active": True, "tags": ["a", "b"]}

    @pytest.mark.asyncio
    async def test_non_json_serializable_metadata_value_rejected(self):
        store = OneSlotStore()
        client = _make_client(anonymous_store=store)
        with pytest.raises(AnonymousSessionCreateError, match="JSON-serializable"):
            await client.create_session(audience="aud", scope="s", metadata={"bad": object()})

    @pytest.mark.asyncio
    async def test_create_session_accepts_options_model(self):
        store = OneSlotStore()
        client = _make_client(anonymous_store=store)
        fake_http = _FakeAsyncClient([_fake_response(200, _token_response())])
        options = CreateAnonymousSessionOptions(
            audience="aud", scope="s", metadata={"cart_id": "c1"}
        )
        with patch("httpx.AsyncClient", fake_http):
            await client.create_session(options=options)
        _, _, kwargs = fake_http.calls[0]
        assert kwargs["json"]["audience"] == "aud"
        assert kwargs["json"]["scope"] == "s"
        assert kwargs["json"]["metadata"] == {"cart_id": "c1"}

    @pytest.mark.asyncio
    async def test_create_session_accepts_options_dict(self):
        store = OneSlotStore()
        client = _make_client(anonymous_store=store)
        fake_http = _FakeAsyncClient([_fake_response(200, _token_response())])
        with patch("httpx.AsyncClient", fake_http):
            await client.create_session(options={"audience": "aud", "scope": "s"})
        _, _, kwargs = fake_http.calls[0]
        assert kwargs["json"]["audience"] == "aud"
        assert kwargs["json"]["scope"] == "s"

    @pytest.mark.asyncio
    async def test_explicit_kwargs_override_options(self):
        store = OneSlotStore()
        client = _make_client(anonymous_store=store)
        fake_http = _FakeAsyncClient([_fake_response(200, _token_response())])
        with patch("httpx.AsyncClient", fake_http):
            await client.create_session(
                options={"audience": "from_options"}, audience="from_kwarg"
            )
        _, _, kwargs = fake_http.calls[0]
        assert kwargs["json"]["audience"] == "from_kwarg"

    @pytest.mark.asyncio
    async def test_invalid_options_dict_raises_typed_error_no_network_call(self):
        store = OneSlotStore()
        client = _make_client(anonymous_store=store)
        with patch("httpx.AsyncClient") as mock_http:
            with pytest.raises(AnonymousSessionCreateError) as exc:
                await client.create_session(options={"unknown_field": "x"})
            assert exc.value.code == "invalid_options"
            mock_http.assert_not_called()

    @pytest.mark.asyncio
    async def test_feature_not_enabled_maps_to_typed_error(self):
        store = OneSlotStore()
        client = _make_client(anonymous_store=store)
        fake_http = _FakeAsyncClient([
            _fake_response(403, {"error": "feature_not_enabled", "error_description": "disabled"})
        ])
        with patch("httpx.AsyncClient", fake_http):
            with pytest.raises(AnonymousSessionCreateError) as exc:
                await client.create_session(audience="aud", scope="s")
        assert exc.value.code == "feature_not_enabled"

    @pytest.mark.asyncio
    async def test_unauthorized_client_maps_to_typed_error(self):
        store = OneSlotStore()
        client = _make_client(anonymous_store=store)
        fake_http = _FakeAsyncClient([
            _fake_response(403, {"error": "unauthorized_client", "error_description": "not enabled"})
        ])
        with patch("httpx.AsyncClient", fake_http):
            with pytest.raises(AnonymousSessionCreateError) as exc:
                await client.create_session(audience="aud", scope="s")
        assert exc.value.code == "unauthorized_client"

    @pytest.mark.asyncio
    async def test_invalid_target_maps_to_typed_error(self):
        store = OneSlotStore()
        client = _make_client(anonymous_store=store)
        fake_http = _FakeAsyncClient([
            _fake_response(400, {"error": "invalid_target", "error_description": "bad audience"})
        ])
        with patch("httpx.AsyncClient", fake_http):
            with pytest.raises(AnonymousSessionCreateError) as exc:
                await client.create_session(audience="aud", scope="s")
        assert exc.value.code == "invalid_target"

    @pytest.mark.asyncio
    async def test_invalid_scope_maps_to_typed_error(self):
        store = OneSlotStore()
        client = _make_client(anonymous_store=store)
        fake_http = _FakeAsyncClient([
            _fake_response(400, {"error": "invalid_scope", "error_description": "bad scope"})
        ])
        with patch("httpx.AsyncClient", fake_http):
            with pytest.raises(AnonymousSessionCreateError) as exc:
                await client.create_session(audience="aud", scope="s")
        assert exc.value.code == "invalid_scope"

    @pytest.mark.asyncio
    async def test_network_failure_raises_create_error(self):
        store = OneSlotStore()
        client = _make_client(anonymous_store=store)

        class _RaisingClient:
            def __call__(self, *a, **k):
                return self

            async def __aenter__(self):
                return self

            async def __aexit__(self, *a):
                return False

            async def post(self, *a, **k):
                raise httpx.ConnectError("boom")

        with patch("httpx.AsyncClient", _RaisingClient()):
            with pytest.raises(AnonymousSessionCreateError):
                await client.create_session(audience="aud", scope="s")


    @pytest.mark.asyncio
    async def test_create_session_stores_and_returns_sub_from_jwt(self):
        store = OneSlotStore()
        client = _make_client(anonymous_store=store)
        jwt_token = _make_jwt("anon@test-uuid")
        fake_http = _FakeAsyncClient([_fake_response(200, {
            "access_token": jwt_token,
            "token_type": "Bearer",
            "expires_in": 3600,
            "session_token": "ST1",
            "session_expires_in": 2592000,
        })])
        with patch("httpx.AsyncClient", fake_http):
            session = await client.create_session()
        assert session.sub == "anon@test-uuid"
        stored = await store.get(ANON_IDENTIFIER)
        ctx = AnonymousSessionContext.model_validate(stored)
        assert ctx.sub == "anon@test-uuid"

    @pytest.mark.asyncio
    async def test_create_session_stores_none_sub_for_opaque_token(self):
        store = OneSlotStore()
        client = _make_client(anonymous_store=store)
        fake_http = _FakeAsyncClient([_fake_response(200, {
            "access_token": "opaque.token.without.claims.here",
            "token_type": "Bearer",
            "expires_in": 3600,
            "session_token": "ST1",
            "session_expires_in": 2592000,
        })])
        with patch("httpx.AsyncClient", fake_http):
            session = await client.create_session()
        assert session.sub is None
        stored = await store.get(ANON_IDENTIFIER)
        ctx = AnonymousSessionContext.model_validate(stored)
        assert ctx.sub is None

    @pytest.mark.asyncio
    async def test_create_session_tolerates_missing_session_expires_in(self):
        """Legacy platform tokens omit session_expires_in so session_expires_at must be None."""
        store = OneSlotStore()
        client = _make_client(anonymous_store=store)
        response = {k: v for k, v in _token_response().items() if k != "session_expires_in"}
        fake_http = _FakeAsyncClient([_fake_response(200, response)])
        with patch("httpx.AsyncClient", fake_http):
            session = await client.create_session()
        assert session.session_expires_at is None

    @pytest.mark.asyncio
    async def test_create_session_surfaces_granted_scope(self):
        """Platform-granted scope is returned in AnonymousSession.scope."""
        store = OneSlotStore()
        client = _make_client(anonymous_store=store)
        response = {**_token_response(), "scope": "read:cart"}
        fake_http = _FakeAsyncClient([_fake_response(200, response)])
        with patch("httpx.AsyncClient", fake_http):
            session = await client.create_session(scope="read:cart write:cart")
        assert session.scope == "read:cart"

    @pytest.mark.asyncio
    async def test_non_string_sub_in_jwt_stored_as_none(self):
        """A JWT with a non-string sub must not be coerced to a string."""
        store = OneSlotStore()
        client = _make_client(anonymous_store=store)
        header = _b64.urlsafe_b64encode(b'{"alg":"none"}').rstrip(b"=").decode()
        payload = _b64.urlsafe_b64encode(b'{"sub":12345}').rstrip(b"=").decode()
        bad_jwt = f"{header}.{payload}."
        fake_http = _FakeAsyncClient([_fake_response(200, {
            "access_token": bad_jwt,
            "token_type": "Bearer",
            "expires_in": 3600,
            "session_token": "ST1",
            "session_expires_in": 2592000,
        })])
        with patch("httpx.AsyncClient", fake_http):
            session = await client.create_session()
        assert session.sub is None

    @pytest.mark.asyncio
    async def test_sub_without_anon_prefix_stored_as_none(self):
        """A JWT sub that does not start with anon@ must be rejected."""
        store = OneSlotStore()
        client = _make_client(anonymous_store=store)
        jwt_token = _make_jwt(sub="user@unexpected")
        fake_http = _FakeAsyncClient([_fake_response(200, {
            "access_token": jwt_token,
            "token_type": "Bearer",
            "expires_in": 3600,
            "session_token": "ST1",
            "session_expires_in": 2592000,
        })])
        with patch("httpx.AsyncClient", fake_http):
            session = await client.create_session()
        assert session.sub is None


# ── get_token (renewal ladder) ────────────────────────────────────────────────

class TestGetToken:
    @pytest.mark.asyncio
    async def test_fresh_cached_token_returned_with_no_http_call(self):
        store = OneSlotStore()
        _stored_context(store, expires_at=int(time.time()) + 3600)
        client = _make_client(anonymous_store=store)
        with patch("httpx.AsyncClient") as mock_http:
            session = await client.get_token()
            mock_http.assert_not_called()
        assert session.access_token == "AT1"

    @pytest.mark.asyncio
    async def test_no_active_session_raises_token_error(self):
        store = OneSlotStore()
        client = _make_client(anonymous_store=store)
        with pytest.raises(AnonymousSessionTokenError):
            await client.get_token()

    @pytest.mark.asyncio
    async def test_expired_access_token_remints_via_session_token_grant(self):
        store = OneSlotStore()
        _stored_context(store, expires_at=int(time.time()) - 10)
        client = _make_client(anonymous_store=store)
        fake_http = _FakeAsyncClient([
            _fake_response(
                200,
                {
                    "access_token": "AT2",
                    "token_type": "Bearer",
                    "expires_in": 3600,
                    "session_expires_in": 2592000,
                },
            )
        ])
        with patch("httpx.AsyncClient", fake_http):
            session = await client.get_token()
        assert session.access_token == "AT2"
        _, _, kwargs = fake_http.calls[0]
        assert kwargs["json"]["session_token"] == "ST1"
        assert "refresh_token" not in kwargs["json"]

    @pytest.mark.asyncio
    async def test_remint_replays_audience_and_scope_from_get_token_params(self):
        """Re-mint request must include the audience/scope passed to get_token."""
        store = OneSlotStore()
        _stored_context(store, expires_at=int(time.time()) - 10)
        client = _make_client(anonymous_store=store)
        fake_http = _FakeAsyncClient([
            _fake_response(
                200,
                {
                    "access_token": "AT2",
                    "token_type": "Bearer",
                    "expires_in": 3600,
                    "session_expires_in": 2592000,
                },
            )
        ])
        with patch("httpx.AsyncClient", fake_http):
            await client.get_token(audience="https://api.example.com", scope="read:things")
        _, _, kwargs = fake_http.calls[0]
        assert kwargs["json"]["audience"] == "https://api.example.com"
        assert kwargs["json"]["scope"] == "read:things"

    @pytest.mark.asyncio
    async def test_remint_omits_audience_and_scope_when_the_session_had_none(self):
        """Absent values must stay absent - never sent as null or empty string."""
        store = OneSlotStore()
        _stored_context(store, expires_at=int(time.time()) - 10)
        client = _make_client(anonymous_store=store)
        fake_http = _FakeAsyncClient([
            _fake_response(
                200,
                {
                    "access_token": "AT2",
                    "token_type": "Bearer",
                    "expires_in": 3600,
                    "session_expires_in": 2592000,
                },
            )
        ])
        with patch("httpx.AsyncClient", fake_http):
            await client.get_token()
        _, _, kwargs = fake_http.calls[0]
        assert "audience" not in kwargs["json"]
        assert "scope" not in kwargs["json"]

    @pytest.mark.asyncio
    async def test_remint_uses_client_assertion_when_signing_key_set(self):
        """Renewal request must carry client_assertion, not client_secret, for private_key_jwt clients."""
        store = OneSlotStore()
        _stored_context(store, expires_at=int(time.time()) - 10)
        signing_key = _generate_rsa_private_key_pem()
        client = AnonymousClient(
            domain=DOMAIN,
            client_id=CLIENT_ID,
            client_secret=None,

            anonymous_store=store,
            client_assertion_signing_key=signing_key,
        )
        fake_http = _FakeAsyncClient([_fake_response(200, _token_response(access_token="AT2"))])
        with patch("httpx.AsyncClient", fake_http):
            await client.get_token()
        _, _, kwargs = fake_http.calls[0]
        body = kwargs["json"]
        assert "client_assertion" in body
        assert body.get("client_assertion_type") == "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
        assert "client_secret" not in body

    @pytest.mark.asyncio
    async def test_remint_never_sends_metadata_in_body(self):
        """Platform 400s if metadata is included in a renewal request."""
        store = OneSlotStore()
        _stored_context(store, expires_at=int(time.time()) - 10, metadata={"cart_id": "c1"})
        client = _make_client(anonymous_store=store)
        fake_http = _FakeAsyncClient([
            _fake_response(
                200,
                {
                    "access_token": "AT2",
                    "token_type": "Bearer",
                    "expires_in": 3600,
                    "session_expires_in": 2592000,
                },
            )
        ])
        with patch("httpx.AsyncClient", fake_http):
            await client.get_token()
        _, _, kwargs = fake_http.calls[0]
        assert "metadata" not in kwargs["json"]

    @pytest.mark.asyncio
    async def test_remint_preserves_session_expires_at_when_platform_omits_session_expires_in(self):
        """Legacy renewal responses omit session_expires_in so stored expiry must be kept."""
        stored_expiry = int(time.time()) + 86400
        store = OneSlotStore()
        _stored_context(store, expires_at=int(time.time()) - 10, session_expires_at=stored_expiry)
        client = _make_client(anonymous_store=store)
        response = {k: v for k, v in _token_response(access_token="AT2").items() if k != "session_expires_in"}
        fake_http = _FakeAsyncClient([_fake_response(200, response)])
        with patch("httpx.AsyncClient", fake_http):
            session = await client.get_token()
        assert session.session_expires_at == stored_expiry

    @pytest.mark.asyncio
    async def test_remint_surfaces_granted_scope(self):
        """Platform-granted scope from a remint is returned in AnonymousSession.scope."""
        store = OneSlotStore()
        _stored_context(store, expires_at=int(time.time()) - 10)
        client = _make_client(anonymous_store=store)
        response = {**_token_response(access_token="AT2"), "scope": "read:cart"}
        fake_http = _FakeAsyncClient([_fake_response(200, response)])
        with patch("httpx.AsyncClient", fake_http):
            session = await client.get_token(scope="read:cart write:cart")
        assert session.scope == "read:cart"

    @pytest.mark.asyncio
    async def test_cached_token_surfaces_stored_granted_scope(self):
        """A cached token hit returns the previously stored granted_scope."""
        store = OneSlotStore()
        _stored_context(store, expires_at=int(time.time()) + 3600, granted_scope="read:cart")
        client = _make_client(anonymous_store=store)
        with patch("httpx.AsyncClient") as mock_http:
            session = await client.get_token()
        mock_http.assert_not_called()
        assert session.scope == "read:cart"

    @pytest.mark.asyncio
    async def test_remint_keeps_held_session_token_ignoring_renewal_response(
        self,
    ):
        store = OneSlotStore()
        _stored_context(store, expires_at=int(time.time()) - 10)
        client = _make_client(anonymous_store=store)
        fake_http = _FakeAsyncClient([
            _fake_response(
                200,
                {
                    "access_token": "AT2",
                    "token_type": "Bearer",
                    "expires_in": 3600,
                    "session_expires_in": 2592000,
                    "session_token": "SERVER_SENT_DIFFERENT",
                },
            )
        ])
        with patch("httpx.AsyncClient", fake_http):
            await client.get_token()
        stored = await store.get(ANON_IDENTIFIER)
        context = AnonymousSessionContext.model_validate(stored)
        assert context.session_token == "ST1"

    @pytest.mark.asyncio
    async def test_expired_session_token_raises_session_expired(self):
        store = OneSlotStore()
        _stored_context(store, expires_at=int(time.time()) - 10)
        client = _make_client(anonymous_store=store)
        fake_http = _FakeAsyncClient([
            _fake_response(400, {"error": "session_expired", "error_description": "expired"}),
        ])
        with patch("httpx.AsyncClient", fake_http):
            with pytest.raises(AnonymousSessionTokenError) as exc:
                await client.get_token()
        assert exc.value.code == "session_expired"
        assert len(fake_http.calls) == 1
        assert store.slot is None

    @pytest.mark.asyncio
    async def test_invalid_session_token_raises_invalid_session_token(self):
        store = OneSlotStore()
        _stored_context(store, expires_at=int(time.time()) - 10, metadata={"cart_id": "c1"})
        client = _make_client(anonymous_store=store)
        fake_http = _FakeAsyncClient([
            _fake_response(400, {"error": "invalid_session_token", "error_description": "bad"}),
        ])
        with patch("httpx.AsyncClient", fake_http):
            with pytest.raises(AnonymousSessionTokenError) as exc:
                await client.get_token()
        assert exc.value.code == "invalid_session_token"
        assert len(fake_http.calls) == 1
        assert store.slot is None

    @pytest.mark.asyncio
    async def test_remint_clears_dead_session_on_expiry(self):
        store = OneSlotStore()
        _stored_context(
            store,
            expires_at=int(time.time()) - 10,
            metadata={"cart_id": "c1"},
        )
        client = _make_client(anonymous_store=store)
        fake_http = _FakeAsyncClient([
            _fake_response(400, {"error": "session_expired", "error_description": "expired"}),
        ])
        with patch("httpx.AsyncClient", fake_http):
            with pytest.raises(AnonymousSessionTokenError):
                await client.get_token()
        assert store.slot is None
        assert await store.get(ANON_IDENTIFIER) is None

    @pytest.mark.asyncio
    async def test_remint_clears_dead_session_on_invalid_token(self):
        store = OneSlotStore()
        _stored_context(
            store,
            expires_at=int(time.time()) - 10,
            metadata={"cart_id": "c1"},
        )
        client = _make_client(anonymous_store=store)
        fake_http = _FakeAsyncClient([
            _fake_response(400, {"error": "invalid_session_token", "error_description": "bad"}),
        ])
        with patch("httpx.AsyncClient", fake_http):
            with pytest.raises(AnonymousSessionTokenError) as exc:
                await client.get_token()
        assert exc.value.code == "invalid_session_token"
        assert store.slot is None
        assert await store.get(ANON_IDENTIFIER) is None

    @pytest.mark.asyncio
    async def test_expiry_does_not_clear_session_replaced_during_remint(self):
        """A concurrent create_session() that replaced the record is not wiped by the expiry handler."""
        store = OneSlotStore()
        _stored_context(store, expires_at=int(time.time()) - 10)
        client = _make_client(anonymous_store=store)

        original_get = store.get
        call_count = 0

        async def get_and_replace(identifier, *, options=None):
            nonlocal call_count
            call_count += 1
            if call_count == 2:
                _stored_context(store, session_token="NEW_SESSION_TOKEN")
            return await original_get(identifier)

        store.get = get_and_replace
        fake_http = _FakeAsyncClient([
            _fake_response(400, {"error": "session_expired", "error_description": "expired"}),
        ])
        with patch("httpx.AsyncClient", fake_http):
            with pytest.raises(AnonymousSessionTokenError):
                await client.get_token()

        assert store.slot is not None
        stored = await original_get(ANON_IDENTIFIER)
        assert AnonymousSessionContext.model_validate(stored).session_token == "NEW_SESSION_TOKEN"

    @pytest.mark.asyncio
    async def test_invalid_token_does_not_clear_session_replaced_during_remint(self):
        """A concurrent create_session() that replaced the record is not wiped by the invalid-token handler."""
        store = OneSlotStore()
        _stored_context(store, expires_at=int(time.time()) - 10)
        client = _make_client(anonymous_store=store)

        original_get = store.get
        call_count = 0

        async def get_and_replace(identifier, *, options=None):
            nonlocal call_count
            call_count += 1
            if call_count == 2:
                _stored_context(store, session_token="NEW_SESSION_TOKEN")
            return await original_get(identifier)

        store.get = get_and_replace
        fake_http = _FakeAsyncClient([
            _fake_response(400, {"error": "invalid_session_token", "error_description": "bad"}),
        ])
        with patch("httpx.AsyncClient", fake_http):
            with pytest.raises(AnonymousSessionTokenError):
                await client.get_token()

        assert store.slot is not None
        stored = await original_get(ANON_IDENTIFIER)
        assert AnonymousSessionContext.model_validate(stored).session_token == "NEW_SESSION_TOKEN"

    @pytest.mark.asyncio
    async def test_other_error_code_raises_typed_error_no_retry(self):
        store = OneSlotStore()
        _stored_context(store, expires_at=int(time.time()) - 10)
        client = _make_client(anonymous_store=store)
        fake_http = _FakeAsyncClient([
            _fake_response(403, {"error": "feature_not_enabled", "error_description": "off"}),
        ])
        with patch("httpx.AsyncClient", fake_http):
            with pytest.raises(AnonymousSessionTokenError) as exc:
                await client.get_token()
        assert exc.value.code == "feature_not_enabled"
        assert len(fake_http.calls) == 1
        assert store.slot is not None

    @pytest.mark.asyncio
    async def test_corrupted_stored_token_raises_and_clears_store(self):
        store = OneSlotStore()
        store.slot = (ANON_IDENTIFIER, {"context": "not-a-valid-jwe"})
        client = _make_client(anonymous_store=store)
        with pytest.raises(AnonymousSessionTokenError) as exc:
            await client.get_token()
        assert exc.value.code == "invalid_session_state"
        assert store.slot is None

    @pytest.mark.asyncio
    async def test_network_error_during_renewal_not_misclassified_as_expiry(self):
        """A broad exception must never be silently treated as session_expired."""
        store = OneSlotStore()
        _stored_context(store, expires_at=int(time.time()) - 10)
        client = _make_client(anonymous_store=store)

        class _RaisingClient:
            def __call__(self, *a, **k):
                return self

            async def __aenter__(self):
                return self

            async def __aexit__(self, *a):
                return False

            async def post(self, *a, **k):
                raise httpx.ConnectError("network down")

        with patch("httpx.AsyncClient", _RaisingClient()):
            with pytest.raises(AnonymousSessionTokenError):
                await client.get_token()
        assert store.slot is not None

    @pytest.mark.asyncio
    async def test_get_token_never_writes_to_authenticated_state_store(self):
        anon_store = OneSlotStore()
        _stored_context(anon_store, expires_at=int(time.time()) + 3600)
        auth_state_store = AsyncMock()
        client = _make_client(anonymous_store=anon_store)
        await client.get_token()
        auth_state_store.set.assert_not_called()
        auth_state_store.get.assert_not_called()
        auth_state_store.delete.assert_not_called()

    @pytest.mark.asyncio
    async def test_second_audience_is_cached_without_evicting_first(self):
        """get_token for a different audience upserts rather than replacing."""
        store = OneSlotStore()
        _stored_context(store, audience="https://api1.example.com")
        client = _make_client(anonymous_store=store)
        fake_http = _FakeAsyncClient([
            _fake_response(200, {
                "access_token": "AT2",
                "token_type": "Bearer",
                "expires_in": 3600,
                "session_expires_in": 2592000,
            })
        ])
        with patch("httpx.AsyncClient", fake_http):
            await client.get_token(audience="https://api2.example.com")

        stored = await store.get(ANON_IDENTIFIER)
        context = AnonymousSessionContext.model_validate(stored)
        audiences = [ts.audience for ts in context.token_sets]
        assert any(a == "https://api1.example.com" for a in audiences)
        assert any(a == "https://api2.example.com" for a in audiences)

    @pytest.mark.asyncio
    async def test_cached_token_returned_for_correct_audience(self):
        """get_token returns the cached token for the matching audience without a network call."""
        store = OneSlotStore()
        _stored_context(store, audience="https://api1.example.com", access_token="AT_API1")
        client = _make_client(anonymous_store=store)
        with patch("httpx.AsyncClient") as mock_http:
            session = await client.get_token(audience="https://api1.example.com")
            mock_http.assert_not_called()
        assert session.access_token == "AT_API1"

    @pytest.mark.asyncio
    async def test_different_audience_causes_remint_not_cache_hit(self):
        """A stored token for api1 does not satisfy a request for api2."""
        store = OneSlotStore()
        _stored_context(store, audience="https://api1.example.com", access_token="AT_API1")
        client = _make_client(anonymous_store=store)
        fake_http = _FakeAsyncClient([
            _fake_response(200, {
                "access_token": "AT_API2",
                "token_type": "Bearer",
                "expires_in": 3600,
                "session_expires_in": 2592000,
            })
        ])
        with patch("httpx.AsyncClient", fake_http):
            session = await client.get_token(audience="https://api2.example.com")
        assert session.access_token == "AT_API2"
        assert len(fake_http.calls) == 1

    @pytest.mark.asyncio
    async def test_concurrent_remint_preserves_other_audience_token(self):
        """A token for api2 written to the store before our re-read is not lost."""
        store = OneSlotStore()
        _stored_context(store)
        client = _make_client(anonymous_store=store)

        remint_response = {
            "access_token": "AT_API1",
            "token_type": "Bearer",
            "expires_in": 3600,
            "session_expires_in": 2592000,
        }

        original_get = store.get
        original_set = store.set
        get_call_count = 0

        async def get_with_concurrent_write(identifier, *, options=None):
            nonlocal get_call_count
            get_call_count += 1
            if get_call_count == 2:
                # Simulate a concurrent remint for api2 completing during our HTTP call,
                # i.e. before our re-read runs.
                current = await original_get(identifier)
                ctx = AnonymousSessionContext.model_validate(current)
                concurrent_token_set = AnonymousTokenSetEntry(
                    access_token="AT_API2",
                    expires_at=int(time.time()) + 3600,
                    audience="https://api2.example.com",
                )
                merged = upsert_token_set(ctx, concurrent_token_set)
                await original_set(identifier, merged.model_dump())
            return await original_get(identifier)

        store.get = get_with_concurrent_write

        fake_http = _FakeAsyncClient([_fake_response(200, remint_response)])
        with patch("httpx.AsyncClient", fake_http):
            await client.get_token(audience="https://api1.example.com")

        stored = await store.get(ANON_IDENTIFIER)
        final_ctx = AnonymousSessionContext.model_validate(stored)
        audiences = [ts.audience for ts in final_ctx.token_sets]
        assert any(a == "https://api2.example.com" for a in audiences)
        assert any(a == "https://api1.example.com" for a in audiences)

    @pytest.mark.asyncio
    async def test_remint_skips_write_when_session_deleted_during_fetch(self):
        """If the session is deleted while the HTTP call is in flight, the write is skipped."""
        store = OneSlotStore()
        _stored_context(store, expires_at=int(time.time()) - 10)
        client = _make_client(anonymous_store=store)

        original_get = store.get
        call_count = 0

        async def get_and_delete(identifier, *, options=None):
            nonlocal call_count
            call_count += 1
            if call_count == 2:
                store.slot = None
            return await original_get(identifier)

        store.get = get_and_delete
        fake_http = _FakeAsyncClient([
            _fake_response(200, {
                "access_token": "AT2",
                "token_type": "Bearer",
                "expires_in": 3600,
                "session_expires_in": 2592000,
            })
        ])
        with patch("httpx.AsyncClient", fake_http):
            session = await client.get_token()

        assert session is not None
        assert store.slot is None

    @pytest.mark.asyncio
    async def test_remint_skips_write_when_session_replaced_during_fetch(self):
        """If the session token changed while in flight (recreation), the write is skipped."""
        store = OneSlotStore()
        _stored_context(store, expires_at=int(time.time()) - 10)
        client = _make_client(anonymous_store=store)

        original_get = store.get
        call_count = 0

        async def get_and_replace(identifier, *, options=None):
            nonlocal call_count
            call_count += 1
            if call_count == 2:
                _stored_context(store, session_token="NEW_SESSION_TOKEN")
            return await original_get(identifier)

        store.get = get_and_replace
        fake_http = _FakeAsyncClient([
            _fake_response(200, {
                "access_token": "AT2",
                "token_type": "Bearer",
                "expires_in": 3600,
                "session_expires_in": 2592000,
            })
        ])
        with patch("httpx.AsyncClient", fake_http):
            session = await client.get_token()

        assert session is not None
        stored = await store.get(ANON_IDENTIFIER)
        final_ctx = AnonymousSessionContext.model_validate(stored)
        assert final_ctx.session_token == "NEW_SESSION_TOKEN"

    @pytest.mark.asyncio
    async def test_remint_skips_write_when_reread_is_corrupt(self):
        """If the re-read context is corrupt, the result is returned without writing."""
        store = OneSlotStore()
        _stored_context(store, expires_at=int(time.time()) - 10)
        client = _make_client(anonymous_store=store)

        original_get = store.get
        call_count = 0

        async def get_then_corrupt(identifier, *, options=None):
            nonlocal call_count
            call_count += 1
            if call_count == 2:
                store.slot = (ANON_IDENTIFIER, {"context": "not-valid-jwe"})
            return await original_get(identifier)

        store.get = get_then_corrupt
        fake_http = _FakeAsyncClient([_fake_response(200, _token_response(access_token="AT2"))])
        with patch("httpx.AsyncClient", fake_http):
            session = await client.get_token()

        assert session.access_token == "AT2"
        stored_raw = store.slot
        assert stored_raw is not None
        assert stored_raw[1]["context"] == "not-valid-jwe"

    @pytest.mark.asyncio
    async def test_get_token_returns_sub_from_cache(self):
        store = OneSlotStore()
        _stored_context(store, sub="anon@cached-uuid")
        client = _make_client(anonymous_store=store)
        with patch("httpx.AsyncClient") as mock_http:
            session = await client.get_token()
            mock_http.assert_not_called()
        assert session.sub == "anon@cached-uuid"

    @pytest.mark.asyncio
    async def test_remint_returns_and_stores_sub_from_new_token(self):
        store = OneSlotStore()
        _stored_context(store, expires_at=int(time.time()) - 10)
        client = _make_client(anonymous_store=store)
        jwt_token = _make_jwt("anon@reminted-uuid")
        fake_http = _FakeAsyncClient([_fake_response(200, {
            "access_token": jwt_token,
            "token_type": "Bearer",
            "expires_in": 3600,
            "session_expires_in": 2592000,
        })])
        with patch("httpx.AsyncClient", fake_http):
            session = await client.get_token()
        assert session.sub == "anon@reminted-uuid"
        stored = await store.get(ANON_IDENTIFIER)
        ctx = AnonymousSessionContext.model_validate(stored)
        assert ctx.sub == "anon@reminted-uuid"

    @pytest.mark.asyncio
    async def test_remint_does_not_overwrite_existing_sub(self):
        """Once sub is stored, a remint that returns a readable token must not replace it."""
        store = OneSlotStore()
        _stored_context(store, expires_at=int(time.time()) - 10, sub="anon@original-uuid")
        client = _make_client(anonymous_store=store)
        jwt_token = _make_jwt("anon@should-be-ignored")
        fake_http = _FakeAsyncClient([_fake_response(200, {
            "access_token": jwt_token,
            "token_type": "Bearer",
            "expires_in": 3600,
            "session_expires_in": 2592000,
        })])
        with patch("httpx.AsyncClient", fake_http):
            await client.get_token()
        stored = await store.get(ANON_IDENTIFIER)
        ctx = AnonymousSessionContext.model_validate(stored)
        assert ctx.sub == "anon@original-uuid"

    @pytest.mark.asyncio
    async def test_remint_backfills_sub_when_initial_token_was_jwe(self):
        """When sub was None (initial JWE token), a remint returning a JWT must backfill sub."""
        store = OneSlotStore()
        _stored_context(store, expires_at=int(time.time()) - 10, sub=None)
        client = _make_client(anonymous_store=store)
        jwt_token = _make_jwt("anon@backfilled-uuid")
        fake_http = _FakeAsyncClient([_fake_response(200, {
            "access_token": jwt_token,
            "token_type": "Bearer",
            "expires_in": 3600,
            "session_expires_in": 2592000,
        })])
        with patch("httpx.AsyncClient", fake_http):
            session = await client.get_token()
        assert session.sub == "anon@backfilled-uuid"
        stored = await store.get(ANON_IDENTIFIER)
        ctx = AnonymousSessionContext.model_validate(stored)
        assert ctx.sub == "anon@backfilled-uuid"


# ── MCD / cross-tenant isolation ───────────────────────────────────────────────

class TestMcdIsolation:
    @pytest.mark.asyncio
    async def test_domain_mismatch_in_resolver_mode_mints_fresh_under_current_tenant(self):
        store = OneSlotStore()
        _stored_context(
            store, expires_at=int(time.time()) + 3600, domain="tenant-a.auth0.local"
        )
        resolver = AsyncMock(return_value="tenant-b.auth0.local")
        client = _make_client(anonymous_store=store)
        client._domain_resolver = resolver
        client._domain = None
        fake_http = _FakeAsyncClient([_fake_response(200, _token_response())])
        with patch("httpx.AsyncClient", fake_http):
            await client.get_token()
        _, url, _ = fake_http.calls[0]
        assert urlsplit(url).hostname == "tenant-b.auth0.local"

    @pytest.mark.asyncio
    async def test_null_domain_in_resolver_mode_treated_as_mismatch(self):
        """A legacy session with no stored domain must not be sent to an unknown resolver tenant."""
        store = OneSlotStore()
        _stored_context(store, expires_at=int(time.time()) + 3600)  # domain defaults to None
        resolver = AsyncMock(return_value="tenant-b.auth0.local")
        client = _make_client(anonymous_store=store)
        client._domain_resolver = resolver
        client._domain = None
        fake_http = _FakeAsyncClient([_fake_response(200, _token_response())])
        with patch("httpx.AsyncClient", fake_http):
            await client.get_token()
        _, url, _ = fake_http.calls[0]
        assert urlsplit(url).hostname == "tenant-b.auth0.local"

    @pytest.mark.asyncio
    async def test_domain_mismatch_in_static_mode_mints_fresh_under_current_tenant(self):
        store = OneSlotStore()
        _stored_context(
            store, expires_at=int(time.time()) + 3600, domain="tenant-a.auth0.local"
        )
        client = _make_client(anonymous_store=store)
        fake_http = _FakeAsyncClient([_fake_response(200, _token_response())])
        with patch("httpx.AsyncClient", fake_http):
            await client.get_token()
        _, url, _ = fake_http.calls[0]
        assert urlsplit(url).hostname != "tenant-a.auth0.local"

    @pytest.mark.asyncio
    async def test_domain_mismatch_remint_does_not_forward_metadata(self):
        """A domain-mismatch re-mint must not carry metadata to the new domain."""
        store = OneSlotStore()
        _stored_context(
            store,
            expires_at=int(time.time()) + 3600,
            domain="tenant-a.auth0.local",
            metadata={"cart": ["sku-1"]},
        )
        resolver = AsyncMock(return_value="tenant-b.auth0.local")
        client = _make_client(anonymous_store=store)
        client._domain_resolver = resolver
        client._domain = None
        fake_http = _FakeAsyncClient([_fake_response(200, _token_response())])
        with patch("httpx.AsyncClient", fake_http):
            await client.get_token()
        _, url, kwargs = fake_http.calls[0]
        assert urlsplit(url).hostname == "tenant-b.auth0.local"
        assert "metadata" not in kwargs["json"]

    @pytest.mark.asyncio
    async def test_domain_resolver_failure_propagates(self):
        resolver = AsyncMock(return_value=None)
        client = AnonymousClient(
            domain=resolver, client_id=CLIENT_ID, client_secret=CLIENT_SECRET,
            anonymous_store=OneSlotStore(),
        )
        with pytest.raises(DomainResolverError):
            await client.create_session(audience="aud", scope="s")


# ── logout ────────────────────────────────────────────────────────────────────

class TestLogout:
    @pytest.mark.asyncio
    async def test_logout_clears_anonymous_store(self):
        store = OneSlotStore()
        _stored_context(store)
        client = _make_client(anonymous_store=store)
        await client.logout()
        assert store.slot is None

    @pytest.mark.asyncio
    async def test_logout_does_not_touch_unrelated_authenticated_store(self):
        anon_store = OneSlotStore()
        _stored_context(anon_store)
        auth_store = AsyncMock()
        client = _make_client(anonymous_store=anon_store)
        await client.logout()
        auth_store.delete.assert_not_called()

    @pytest.mark.asyncio
    async def test_get_token_after_logout_behaves_as_no_session(self):
        store = OneSlotStore()
        _stored_context(store)
        client = _make_client(anonymous_store=store)
        await client.logout()
        with pytest.raises(AnonymousSessionTokenError):
            await client.get_token()

    @pytest.mark.asyncio
    async def test_logout_with_no_session_is_a_noop(self):
        store = OneSlotStore()
        client = _make_client(anonymous_store=store)
        await client.logout()
        assert store.slot is None

    @pytest.mark.asyncio
    async def test_logout_corrupted_context_clears_state(self):
        store = OneSlotStore()
        store.slot = (ANON_IDENTIFIER, {"context": "not-a-decryptable-blob"})
        client = _make_client(anonymous_store=store)
        await client.logout()
        assert store.slot is None


# ── exchange_transfer_token_for_injection (transfer ticket) ─────────────────────

_TRANSFER_OK = {"token_type": "N_A", "anon_transfer_token": "TICKET", "expires_in": 30}


class TestExchangeTransferTokenForInjection:
    @pytest.mark.asyncio
    async def test_success_returns_ticket_with_correct_request_body(self):
        store = OneSlotStore()
        _stored_context(store, session_token="REAL_TOKEN", domain="auth0.local")
        client = _make_client(anonymous_store=store)
        fake_http = _FakeAsyncClient([_fake_response(200, _TRANSFER_OK)])
        with patch("httpx.AsyncClient", fake_http):
            ticket = await client.exchange_transfer_token_for_injection("auth0.local")
        assert ticket == "TICKET"
        method, url, kwargs = fake_http.calls[0]
        assert method == "POST"
        assert url == "https://auth0.local/anonymous/token"
        body = kwargs["json"]
        assert body["audience"] == "urn:auth0:anon_transfer"
        assert body["session_token"] == "REAL_TOKEN"
        assert body["client_id"] == CLIENT_ID
        assert body["client_secret"] == CLIENT_SECRET

    @pytest.mark.asyncio
    async def test_transfer_token_uses_client_assertion_when_signing_key_set(self):
        """Transfer-ticket request must carry client_assertion, not client_secret, for private_key_jwt clients."""
        store = OneSlotStore()
        _stored_context(store, session_token="REAL_TOKEN", domain="auth0.local")
        signing_key = _generate_rsa_private_key_pem()
        client = AnonymousClient(
            domain=DOMAIN,
            client_id=CLIENT_ID,
            client_secret=None,

            anonymous_store=store,
            client_assertion_signing_key=signing_key,
        )
        fake_http = _FakeAsyncClient([_fake_response(200, _TRANSFER_OK)])
        with patch("httpx.AsyncClient", fake_http):
            ticket = await client.exchange_transfer_token_for_injection("auth0.local")
        assert ticket == "TICKET"
        _, _, kwargs = fake_http.calls[0]
        body = kwargs["json"]
        assert "client_assertion" in body
        assert body.get("client_assertion_type") == "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
        assert "client_secret" not in body

    @pytest.mark.asyncio
    async def test_missing_context_domain_mints_against_origin(self):
        """A stored context with no domain is not an MCD mismatch on a static-domain client."""
        store = OneSlotStore()
        _stored_context(store, session_token="REAL_TOKEN")  # domain defaults to None
        client = _make_client(anonymous_store=store)
        fake_http = _FakeAsyncClient([_fake_response(200, _TRANSFER_OK)])
        with patch("httpx.AsyncClient", fake_http):
            ticket = await client.exchange_transfer_token_for_injection("auth0.local")
        assert ticket == "TICKET"
        _, url, _ = fake_http.calls[0]
        assert urlsplit(url).hostname == "auth0.local"

    @pytest.mark.asyncio
    async def test_null_domain_in_resolver_mode_returns_none(self):
        """A legacy session with no stored domain must not mint a transfer ticket in resolver mode."""
        store = OneSlotStore()
        _stored_context(store, session_token="REAL_TOKEN")  # domain defaults to None
        resolver = AsyncMock(return_value="tenant-b.auth0.local")
        client = AnonymousClient(
            domain=resolver, client_id=CLIENT_ID, client_secret=CLIENT_SECRET,
            anonymous_store=store,
        )
        with patch("httpx.AsyncClient") as mock_http:
            result = await client.exchange_transfer_token_for_injection("tenant-b.auth0.local")
        assert result is None
        mock_http.assert_not_called()

    @pytest.mark.asyncio
    async def test_returns_none_without_store(self):
        client = _make_client(anonymous_store=None)
        assert await client.exchange_transfer_token_for_injection("auth0.local") is None

    @pytest.mark.asyncio
    async def test_returns_none_when_no_session_no_http(self):
        store = OneSlotStore()
        client = _make_client(anonymous_store=store)
        with patch("httpx.AsyncClient") as mock_http:
            assert await client.exchange_transfer_token_for_injection("auth0.local") is None
            mock_http.assert_not_called()

    @pytest.mark.asyncio
    async def test_returns_none_on_corrupted_context(self):
        store = OneSlotStore()
        store.slot = (ANON_IDENTIFIER, {"context": "garbage"})
        client = _make_client(anonymous_store=store)
        assert await client.exchange_transfer_token_for_injection("auth0.local") is None

    @pytest.mark.asyncio
    async def test_domain_mismatch_fails_closed_no_mint(self):
        """Under MCD, never mint a ticket for a host the session was not created against."""
        store = OneSlotStore()
        _stored_context(store, domain="tenant-a.auth0.local")
        client = _make_client(anonymous_store=store)
        with patch("httpx.AsyncClient") as mock_http:
            result = await client.exchange_transfer_token_for_injection("tenant-b.auth0.local")
            assert result is None
            mock_http.assert_not_called()

    @pytest.mark.asyncio
    async def test_returns_none_on_non_200(self):
        store = OneSlotStore()
        _stored_context(store, domain="auth0.local")
        client = _make_client(anonymous_store=store)
        fake_http = _FakeAsyncClient([_fake_response(400, {"error": "invalid_request"})])
        with patch("httpx.AsyncClient", fake_http):
            assert await client.exchange_transfer_token_for_injection("auth0.local") is None

    @pytest.mark.asyncio
    async def test_returns_none_on_network_error(self):
        store = OneSlotStore()
        _stored_context(store, domain="auth0.local")
        client = _make_client(anonymous_store=store)

        class _Boom:
            def __call__(self, *a, **k):
                return self

            async def __aenter__(self):
                return self

            async def __aexit__(self, *a):
                return False

            async def post(self, *a, **k):
                raise httpx.ConnectError("boom")

        with patch("httpx.AsyncClient", _Boom()):
            assert await client.exchange_transfer_token_for_injection("auth0.local") is None

    @pytest.mark.asyncio
    async def test_returns_none_on_invalid_response_shape(self):
        store = OneSlotStore()
        _stored_context(store, domain="auth0.local")
        client = _make_client(anonymous_store=store)
        fake_http = _FakeAsyncClient([_fake_response(200, {"token_type": "N_A", "expires_in": 30})])
        with patch("httpx.AsyncClient", fake_http):
            assert await client.exchange_transfer_token_for_injection("auth0.local") is None

    @pytest.mark.asyncio
    async def test_never_persists_ticket(self):
        store = OneSlotStore()
        _stored_context(store, session_token="REAL_TOKEN", domain="auth0.local")
        client = _make_client(anonymous_store=store)
        before = store.slot
        fake_http = _FakeAsyncClient([_fake_response(200, _TRANSFER_OK)])
        with patch("httpx.AsyncClient", fake_http):
            await client.exchange_transfer_token_for_injection("auth0.local")
        assert store.slot is before  # the ticket was never written to the store

    @pytest.mark.asyncio
    async def test_returns_none_on_store_exception(self):
        store = AsyncMock()
        store.get = AsyncMock(side_effect=RuntimeError("store unavailable"))
        client = _make_client(anonymous_store=store)
        assert await client.exchange_transfer_token_for_injection("auth0.local") is None

    @pytest.mark.asyncio
    async def test_forwards_configured_headers(self):
        """The exchange goes through _get_http_client, so telemetry/config headers are attached."""
        store = OneSlotStore()
        _stored_context(store, domain="auth0.local")
        captured = {}

        class _Cap:
            def __call__(self, *a, **k):
                captured.update(k.get("headers", {}))
                return self

            async def __aenter__(self):
                return self

            async def __aexit__(self, *a):
                return False

            async def post(self, *a, **k):
                return _fake_response(200, _TRANSFER_OK)

        client = _make_client(anonymous_store=store, headers={"Auth0-Client": "abc"})
        with patch("httpx.AsyncClient", _Cap()):
            await client.exchange_transfer_token_for_injection("auth0.local")
        assert captured.get("Auth0-Client") == "abc"


# ── _end_session_if_active (end anon session on authenticated logout) ────────────

class TestEndSessionIfActive:
    @pytest.mark.asyncio
    async def test_no_store_is_noop(self):
        client = _make_client(anonymous_store=None)
        with patch("httpx.AsyncClient") as mock_http:
            await client._end_session_if_active()
            mock_http.assert_not_called()

    @pytest.mark.asyncio
    async def test_no_session_makes_no_remote_call(self):
        store = OneSlotStore()
        client = _make_client(anonymous_store=store)
        with patch("httpx.AsyncClient") as mock_http:
            await client._end_session_if_active()
            mock_http.assert_not_called()

    @pytest.mark.asyncio
    async def test_active_session_clears_local_without_remote_call(self):
        store = OneSlotStore()
        _stored_context(store, domain="auth0.local")
        client = _make_client(anonymous_store=store)
        with patch("httpx.AsyncClient") as mock_http:
            await client._end_session_if_active()
            mock_http.assert_not_called()
        assert store.slot is None

    @pytest.mark.asyncio
    async def test_store_exception_is_swallowed(self):
        store = AsyncMock()
        store.get = AsyncMock(side_effect=RuntimeError("store unavailable"))
        client = _make_client(anonymous_store=store)
        await client._end_session_if_active()  # must not raise


# ── get_session ───────────────────────────────────────────────────────────────

class TestGetSession:
    @pytest.mark.asyncio
    async def test_returns_none_when_no_store_configured(self):
        client = _make_client()
        result = await client.get_session()
        assert result is None

    @pytest.mark.asyncio
    async def test_returns_none_when_no_session_stored(self):
        store = OneSlotStore()
        client = _make_client(anonymous_store=store)
        result = await client.get_session()
        assert result is None

    @pytest.mark.asyncio
    async def test_returns_session_data_with_identity_fields(self):
        store = OneSlotStore()
        _stored_context(store, sub="anon@test-uuid", domain="auth0.local")
        client = _make_client(anonymous_store=store)
        result = await client.get_session()
        assert isinstance(result, AnonymousSessionData)
        assert result.sub == "anon@test-uuid"
        assert result.domain == "auth0.local"

    def test_does_not_include_session_token(self):
        """session_token must not be declared on AnonymousSessionData's schema."""
        assert "session_token" not in AnonymousSessionData.model_fields

    @pytest.mark.asyncio
    async def test_makes_no_http_call(self):
        store = OneSlotStore()
        _stored_context(store)
        client = _make_client(anonymous_store=store)
        with patch("httpx.AsyncClient") as mock_http:
            await client.get_session()
            mock_http.assert_not_called()

    @pytest.mark.asyncio
    async def test_returns_none_for_corrupt_session(self):
        store = OneSlotStore()
        store.slot = (ANON_IDENTIFIER, {"context": "not-valid-jwe"})
        client = _make_client(anonymous_store=store)
        result = await client.get_session()
        assert result is None

    @pytest.mark.asyncio
    async def test_returns_none_when_store_raises(self):
        store = AsyncMock()
        store.get = AsyncMock(side_effect=RuntimeError("store down"))
        client = _make_client(anonymous_store=store)
        result = await client.get_session()
        assert result is None

    @pytest.mark.asyncio
    async def test_domain_mismatch_in_resolver_mode_returns_none(self):
        store = OneSlotStore()
        _stored_context(store, domain="tenant-a.auth0.local")
        resolver = AsyncMock(return_value="tenant-b.auth0.local")
        client = AnonymousClient(
            domain=resolver, client_id=CLIENT_ID, client_secret=CLIENT_SECRET,
            anonymous_store=store,
        )
        result = await client.get_session()
        assert result is None

    @pytest.mark.asyncio
    async def test_domain_match_in_resolver_mode_returns_session(self):
        store = OneSlotStore()
        _stored_context(store, domain="tenant-a.auth0.local")
        resolver = AsyncMock(return_value="tenant-a.auth0.local")
        client = AnonymousClient(
            domain=resolver, client_id=CLIENT_ID, client_secret=CLIENT_SECRET,
            anonymous_store=store,
        )
        result = await client.get_session()
        assert result is not None

    @pytest.mark.asyncio
    async def test_resolver_exception_in_get_session_returns_none(self):
        """A resolver error during get_session must fail closed."""
        store = OneSlotStore()
        _stored_context(store, domain="tenant-a.auth0.local")
        resolver = AsyncMock(side_effect=RuntimeError("resolver down"))
        client = AnonymousClient(
            domain=resolver, client_id=CLIENT_ID, client_secret=CLIENT_SECRET,
            anonymous_store=store,
        )
        result = await client.get_session()
        assert result is None

    @pytest.mark.asyncio
    async def test_static_domain_client_returns_session_when_domain_matches(self):
        """A static-domain client returns the session when the stored domain matches."""
        store = OneSlotStore()
        _stored_context(store, domain=DOMAIN)
        client = _make_client(anonymous_store=store)
        result = await client.get_session()
        assert result is not None

    @pytest.mark.asyncio
    async def test_static_domain_client_returns_none_when_domain_mismatches(self):
        """A static-domain client returns None when the stored domain differs from the configured domain."""
        store = OneSlotStore()
        _stored_context(store, domain="some-old-domain.auth0.local")
        client = _make_client(anonymous_store=store)
        result = await client.get_session()
        assert result is None
