"""
Main client for auth0-server-python SDK.
Handles authentication flows, token management, and user sessions.
"""

import asyncio
import inspect
import json
import logging
import ssl
import time
import warnings
from collections import OrderedDict
from collections.abc import Callable
from typing import TYPE_CHECKING, Any, Generic, Optional, TypeVar

if TYPE_CHECKING:
    from jwcrypto import jwk
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

import httpx
import jwt
from authlib.integrations.base_client.errors import OAuthError

# authlib warns on this import because its httpx fallback is deprecated, so AsyncOAuth2Client will be replaced with direct token endpoint calls in future.
from authlib.integrations.httpx_client import AsyncOAuth2Client
from pydantic import ValidationError

from auth0_server_python.auth_schemes.client_assertion import (
    CLIENT_ASSERTION_TYPE,
    build_client_assertion,
    validate_client_assertion_key,
)
from auth0_server_python.auth_schemes.dpop_auth import make_dpop_proof_for_token_endpoint
from auth0_server_python.auth_server.anonymous import AnonymousClient
from auth0_server_python.auth_server.mfa_client import DEFAULT_MFA_TOKEN_TTL, MfaClient
from auth0_server_python.auth_server.my_account_client import MyAccountClient
from auth0_server_python.auth_server.passwordless_client import (
    FORWARDED_FOR_HEADER,
    PasswordlessClient,
)
from auth0_server_python.auth_types import (
    CompleteConnectAccountRequest,
    CompleteConnectAccountResponse,
    ConnectAccountOptions,
    ConnectAccountRequest,
    CustomTokenExchangeOptions,
    ListConnectedAccountConnectionsResponse,
    ListConnectedAccountsResponse,
    LoginWithCustomTokenExchangeOptions,
    LoginWithCustomTokenExchangeResult,
    LogoutOptions,
    LogoutTokenClaims,
    MfaRequirements,
    MfaVerifyResponse,
    PasskeyAuthResponse,
    PasskeyDeliveryMethod,
    PasskeyLoginChallengeResponse,
    PasskeyLoginResult,
    PasskeySignupChallengeResponse,
    PasskeyTokenResponse,
    PasskeyUserProfile,
    SessionTransferTokenResult,
    StartEnterpriseLoginOptions,
    StartInteractiveLoginOptions,
    StateData,
    TokenExchangeResponse,
    TokenSet,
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
    MfaVerifyError,
    MissingRequiredArgumentError,
    MissingTransactionError,
    OrganizationTokenValidationError,
    PasskeyError,
    PasskeyErrorCode,
    PollingApiError,
    SessionExpiredError,
    StartLinkUserError,
)
from auth0_server_python.telemetry import Telemetry
from auth0_server_python.utils import PKCE, URL, State
from auth0_server_python.utils.helpers import (
    build_domain_resolver_context,
    validate_org_claims,
    validate_resolved_domain_value,
)

# Generic type for store options
TStoreOptions = TypeVar('TStoreOptions')
# redirect_uri is intentionally excluded — in MCD mode it is built
# dynamically from the resolved domain at login time.
INTERNAL_AUTHORIZE_PARAMS = ["client_id", "response_type",
                             "code_challenge", "code_challenge_method", "state", "nonce", "scope",
                             "session_token", "anon_transfer_token"]

# issued_token_type URN for a Session Transfer Token (STT).
SESSION_TRANSFER_TOKEN_TYPE = "urn:auth0:params:oauth:token-type:session_transfer_token"

# actor_token_type URN when the actor is sourced from the agent session's ID token.
ID_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:id_token"

logger = logging.getLogger(__name__)

# WebFinger rel identifying an OIDC issuer, per the OIDC Discovery spec.
WEBFINGER_ISSUER_REL = "http://openid.net/specs/connect/1.0/issuer"
# TTLs for the Enterprise Connect discovery cache. A managed domain rarely
# flips to unmanaged, so a positive result is held longer than a negative one.
WEBFINGER_CACHE_TTL_FOUND = 60
WEBFINGER_CACHE_TTL_NOT_FOUND = 15
WEBFINGER_CACHE_MAX_ENTRIES = 1000

# Public methods available on an Enterprise Connect client. Every other public
# callable is replaced with a throwing stub at construction time so new methods
# added to ServerClient are blocked in EC mode by default (fail-closed).
_EC_ALLOWED_METHODS: frozenset[str] = frozenset({
    "start_interactive_login",
    "start_enterprise_login",
    "complete_interactive_login",
    "logout",
    "custom_token_exchange",
    "handle_backchannel_logout",
})


class ServerClient(Generic[TStoreOptions]):
    """
    Main client for Auth0 server SDK. Handles authentication flows, session management,
    and token operations using Authlib for OIDC functionality.
    """
    DEFAULT_AUDIENCE_STATE_KEY = "default"
    GRANT_TYPE_PASSKEY = "urn:okta:params:oauth:grant-type:webauthn"
    PASSKEY_REGISTER_PATH = "/passkey/register"
    PASSKEY_CHALLENGE_PATH = "/passkey/challenge"
    PASSKEY_VERIFICATION_IDENTIFIERS = ("email", "phone")

    # ============================================================================
    # INITIALIZATION
    # ============================================================================

    def __init__(
        self,
        domain: str | Callable[[dict[str, Any] | None], str] | None = None,
        client_id: str | None = None,
        client_secret: str | None = None,
        client_assertion_signing_key: str | None = None,
        client_assertion_signing_alg: str | None = None,
        redirect_uri: str | None = None,
        secret: str | None = None,
        transaction_store=None,
        state_store=None,
        anonymous_store=None,
        transaction_identifier: str = "_a0_tx",
        state_identifier: str = "_a0_session",
        authorization_params: dict[str, Any] | None = None,
        pushed_authorization_requests: bool = False,
        organization: str | None = None,
        mfa_token_ttl: int = DEFAULT_MFA_TOKEN_TTL,
        enterprise_connect: bool = False,
        use_mtls: bool = False,
        ssl_context: ssl.SSLContext | None = None,
        clear_anonymous_session_on_login: bool = True,
    ):
        """
        Initialize the Auth0 server client.

        Args:
            domain: Auth0 domain - either a static string (e.g., 'tenant.auth0.com') or a callable that resolves domain dynamically.
            client_id: Auth0 client ID
            client_secret: Auth0 client secret
            client_assertion_signing_key: Private key (PKCS8 PEM) for private_key_jwt client authentication. When set, token requests authenticate with a signed client assertion instead of the client secret.
            client_assertion_signing_alg: Signing algorithm for the client assertion (defaults to "RS256").
            redirect_uri: Default redirect URI for authentication
            secret: Secret used for encryption
            transaction_store: Custom transaction store (defaults to MemoryTransactionStore)
            state_store: Custom state store (defaults to MemoryStateStore)
            anonymous_store: Store for anonymous session state (server_client.anonymous.*).
                Must be a distinct store *instance* from state_store, not merely a
                different identifier. On a store where the identifier is used only
                as an encryption salt rather than a location key, writing anonymous
                state through state_store would silently overwrite the authenticated
                session cookie. When omitted, the `.anonymous` sub-client fails
                closed on first use rather than sharing state_store implicitly.
            transaction_identifier: Identifier for transaction data
            state_identifier: Identifier for state data
            authorization_params: Default parameters for authorization requests
            pushed_authorization_requests: Whether to use Pushed Authorization Requests
            organization: Default organization for all login flows from this client.
                Can be an org ID (e.g. 'org_abc123') or an org name (e.g. 'acme-corp').
                Per-login values passed in StartInteractiveLoginOptions always override this.
            mfa_token_ttl: Seconds an encrypted MFA token remains valid before
                `mfa.verify()`/`mfa.challenge_authenticator()` reject it as expired.
                Defaults to 300 (5 minutes). Increase for authenticator flows that
                need more time (e.g. OOB push approval on a slow connection).
            enterprise_connect: Opt into Enterprise Connect mode, where Auth0 acts
                as a pure SSO relay and the integrator's app owns the session. The
                SDK persists no session and issues no refresh token. Off by default.
            use_mtls: Enable mTLS (RFC 8705) client authentication. When True, the
                client certificate in ssl_context is the sole credential - no
                client_secret or client_assertion is sent in the request body.
            ssl_context: TLS context carrying the client certificate and key.
                Required when use_mtls=True. Build with ssl.create_default_context()
                and load_cert_chain().
            clear_anonymous_session_on_login: When True and an anonymous_store is
                configured, the anonymous session is cleared via anonymous.logout()
                after a successful interactive login (complete_interactive_login).
                Defaults to True. Set to False to keep the anonymous session active
                across the login boundary. A failure clearing the anonymous session
                never fails the login.

        Raises:
            ConfigurationError: If `mfa_token_ttl` is not a positive number of seconds.
        """
        if not secret:
            raise MissingRequiredArgumentError("secret")

        if domain is None:
            raise ConfigurationError(
                "Domain is required"
            )

        # Validate domain type
        if not isinstance(domain, str) and not callable(domain):
            raise ConfigurationError(
                f"Domain must be either a string or a callable function. "
                f"Got {type(domain).__name__} instead."
            )

        # Determine if domain is static string or dynamic callable
        if callable(domain):
            self._domain = None
            self._domain_resolver = domain
        else:
            # Validate static domain string
            domain_str = str(domain)
            if not domain_str or domain_str.strip() == "":
                raise ConfigurationError("Domain cannot be empty.")
            self._domain = domain_str
            self._domain_resolver = None

        self._use_mtls = use_mtls
        self._ssl_context = ssl_context
        if use_mtls:
            if ssl_context is None:
                raise ConfigurationError(
                    "ssl_context is required when use_mtls=True. Create an ssl.SSLContext "
                    "and call load_cert_chain() to load the client certificate."
                )
            if client_secret:
                raise ConfigurationError(
                    "use_mtls cannot be combined with client_secret. The client "
                    "certificate is the sole credential under mTLS."
                )
            if client_assertion_signing_key:
                raise ConfigurationError(
                    "use_mtls cannot be combined with client_assertion_signing_key. "
                    "The client certificate is the sole credential under mTLS."
                )
            if anonymous_store is not None:
                raise ConfigurationError(
                    "Anonymous Sessions do not support mTLS. The AnonymousClient has no "
                    "client-certificate credential path."
                )

        self._client_id = client_id
        self._client_secret = client_secret
        self._client_assertion_signing_key = client_assertion_signing_key
        self._client_assertion_signing_alg = client_assertion_signing_alg or "RS256"
        if client_assertion_signing_key:
            validate_client_assertion_key(
                client_assertion_signing_key, self._client_assertion_signing_alg
            )
        self._redirect_uri = redirect_uri
        self._secret = secret
        self._default_authorization_params = authorization_params or {}
        self._pushed_authorization_requests = pushed_authorization_requests  # store the flag
        self._organization = organization
        self._enterprise_connect = enterprise_connect
        self._clear_anonymous_session_on_login = clear_anonymous_session_on_login
        self._webfinger_cache: OrderedDict[str, dict] = OrderedDict()

        if anonymous_store is not None and anonymous_store is state_store:
            raise ConfigurationError(
                "anonymous_store must be a distinct store instance from state_store. "
                "Passing the same instance causes anonymous and authenticated session "
                "data to share the same storage slot, leading to silent overwrites."
            )

        # Initialize stores
        self._transaction_store = transaction_store
        self._state_store = state_store
        self._anonymous_store = anonymous_store
        self._transaction_identifier = transaction_identifier
        self._state_identifier = state_identifier

        # Initialize telemetry
        self._telemetry = Telemetry.default()
        self._telemetry_headers = self._telemetry.headers

        # A signing key takes precedence, so the secret is withheld to keep client auth single.
        self._oauth = AsyncOAuth2Client(
            client_id=client_id,
            client_secret=None if client_assertion_signing_key else client_secret,
            headers=self._telemetry_headers,
            **({"verify": self._ssl_context} if self._use_mtls else {}),
        )

        self._my_account_client = MyAccountClient(
            domain=domain,
            headers=self._telemetry_headers,
            **({"ssl_context": self._ssl_context} if self._use_mtls else {}),
        )

        # Unified cache for OIDC metadata and JWKS per domain (LRU eviction + TTL)
        self._discovery_cache: OrderedDict[str, dict] = OrderedDict()
        self._cache_ttl = 600     # 10 mins. TTL
        self._cache_max_entries = 100 # Max 100 domains

        # Initialize MFA client
        self._mfa_client = MfaClient(
            domain=domain,
            client_id=self._client_id,
            client_secret=self._client_secret,
            secret=self._secret,
            state_store=self._state_store,
            state_identifier=self._state_identifier,
            headers=self._telemetry_headers,
            session_establisher=self._establish_session_from_mfa_verify_response,
            mfa_token_ttl=mfa_token_ttl,
            apply_client_authentication=self._apply_client_authentication,
            use_mtls=self._use_mtls,
            ssl_context=self._ssl_context,
            token_endpoint_resolver=self._resolve_mfa_token_endpoint if self._use_mtls else None,
        )

        # Its own store, never self._state_store, so anonymous state stays isolated.
        self._anonymous_client = AnonymousClient(
            domain=domain,
            client_id=self._client_id,
            client_secret=self._client_secret,
            anonymous_store=self._anonymous_store,
            default_audience=self._default_authorization_params.get("audience"),
            default_scope=self._default_authorization_params.get("scope")
            if isinstance(self._default_authorization_params.get("scope"), str)
            else None,
            headers=self._telemetry_headers,
            client_assertion_signing_key=self._client_assertion_signing_key,
            client_assertion_signing_alg=self._client_assertion_signing_alg,
        )
        self._passwordless_client = PasswordlessClient(self)

        if enterprise_connect:
            self._warn_on_enterprise_connect_config()
            self._apply_enterprise_connect_restrictions()

    def _warn_on_enterprise_connect_config(self) -> None:
        """
        Warn when Enterprise Connect is combined with settings it ignores.

        Enterprise Connect issues no refresh token and resolves the organization
        from the login email at Auth0, so a requested `offline_access` scope or a
        static `organization` is misleading configuration rather than an error.
        """
        default_scope = str(self._default_authorization_params.get("scope", ""))
        if "offline_access" in default_scope.split():
            warnings.warn(
                "enterprise_connect is enabled but 'offline_access' is in the default "
                "scope. Enterprise Connect issues no refresh token, so it has no effect.",
                stacklevel=2,
            )
        if self._organization:
            warnings.warn(
                "enterprise_connect is enabled but a static 'organization' is set. "
                "Enterprise Connect resolves the organization from the login email at "
                "Auth0, so the static value is ignored for enterprise logins.",
                stacklevel=2,
            )

    def _apply_enterprise_connect_restrictions(self) -> None:
        for name in dir(type(self)):
            if name.startswith("_"):
                continue
            cls_attr = getattr(type(self), name, None)
            if cls_attr is None or isinstance(cls_attr, property):
                continue
            if not callable(cls_attr) or name in _EC_ALLOWED_METHODS:
                continue
            _n = name
            if inspect.iscoroutinefunction(cls_attr):
                async def _stub(*args, _method=_n, **kwargs):
                    raise EnterpriseConnectError(
                        EnterpriseConnectErrorCode.NOT_SUPPORTED,
                        f"{_method} is not supported in Enterprise Connect mode.",
                    )
                setattr(self, name, _stub)
            else:
                def _stub(*args, _method=_n, **kwargs):
                    raise EnterpriseConnectError(
                        EnterpriseConnectErrorCode.NOT_SUPPORTED,
                        f"{_method} is not supported in Enterprise Connect mode.",
                    )
                setattr(self, name, _stub)

    def _get_http_client(self, **kwargs) -> httpx.AsyncClient:
        """Return an httpx.AsyncClient with telemetry headers injected."""
        headers = {**kwargs.pop("headers", {}), **self._telemetry_headers}
        if self._use_mtls and "verify" not in kwargs:
            kwargs["verify"] = self._ssl_context
        return httpx.AsyncClient(headers=headers, **kwargs)

    async def _resolve_mfa_token_endpoint(self, store_options) -> str:
        """Resolve the token endpoint for MfaClient, applying the mTLS alias when enabled."""
        domain = await self._resolve_current_domain(store_options)
        metadata = await self._get_oidc_metadata_cached(domain)
        return self._resolve_token_endpoint(metadata)

    def _resolve_token_endpoint(self, metadata: dict) -> str | None:
        """Return the token endpoint, routed to the mTLS alias when mTLS is enabled.

        Returns:
            The token endpoint URL, or None if not present and mTLS is not enabled.

        Raises:
            ConfigurationError: If mTLS is enabled but the discovery document does not
                advertise mtls_endpoint_aliases.token_endpoint.
        """
        if self._use_mtls:
            aliases = metadata.get("mtls_endpoint_aliases") or {}
            endpoint = aliases.get("token_endpoint")
            if not endpoint:
                raise ConfigurationError(
                    "use_mtls is enabled but the authorization server discovery document "
                    "does not advertise mtls_endpoint_aliases.token_endpoint. Ensure mTLS "
                    "endpoint aliases are enabled on your Auth0 tenant."
                )
            return endpoint
        return metadata.get("token_endpoint")

    def _resolve_par_endpoint(self, metadata: dict) -> str | None:
        """Return the PAR endpoint, routed to the mTLS alias when mTLS is enabled.

        Under mTLS, raises ConfigurationError immediately if the alias is absent.
        Under standard auth, returns None if the endpoint is missing (caller's guard handles it).
        """
        if self._use_mtls:
            aliases = metadata.get("mtls_endpoint_aliases") or {}
            endpoint = aliases.get("pushed_authorization_request_endpoint")
            if not endpoint:
                raise ConfigurationError(
                    "use_mtls is enabled but the authorization server discovery document "
                    "does not advertise mtls_endpoint_aliases.pushed_authorization_request_endpoint. "
                    "Ensure mTLS endpoint aliases are enabled on your Auth0 tenant."
                )
            return endpoint
        return metadata.get("pushed_authorization_request_endpoint")

    def _apply_client_authentication(
        self, params: dict, issuer: str, in_body: bool = False
    ) -> tuple[str, str] | None:
        """
        Apply client authentication to an outgoing token request.

        Args:
            params: The outgoing token request body. Any caller-supplied client-auth keys are removed, then the client assertion is added (or the client secret when in_body is True).
            issuer: The authorization server issuer identifier, used as the assertion audience.
            in_body: When True, place the client secret in params instead of returning it for HTTP basic auth (for endpoints that authenticate the client in the request body).

        Returns:
            The (client_id, client_secret) tuple for HTTP basic auth, or None when the client was authenticated in params.

        Raises:
            ConfigurationError: If neither client_secret nor client_assertion_signing_key is configured.
        """
        for reserved in ("client_secret", "client_assertion", "client_assertion_type"):
            params.pop(reserved, None)

        if self._use_mtls:
            # The client certificate presented in the TLS handshake is the sole
            # credential. No body credential or HTTP basic auth is sent.
            return None

        if self._client_assertion_signing_key:
            params["client_assertion"] = build_client_assertion(
                self._client_assertion_signing_key,
                self._client_id,
                issuer,
                self._client_assertion_signing_alg,
            )
            params["client_assertion_type"] = CLIENT_ASSERTION_TYPE
            return None

        if self._client_secret:
            if in_body:
                params["client_secret"] = self._client_secret
                return None
            return (self._client_id, self._client_secret)

        raise ConfigurationError(
            "Client authentication is not configured. Provide either client_secret or client_assertion_signing_key."
        )

    def _normalize_url(self, value: str) -> str:
        """
        Normalize a URL-like value (domain or issuer) for comparison.
        Ensures https:// scheme, lowercases, and strips trailing slashes.
        """
        if not value:
            return value

        value = value.lower()
        if value.startswith('https://'):
            pass
        elif value.startswith('http://'):
            value = value.replace('http://', 'https://')
        else:
            value = f'https://{value}'

        return value.rstrip('/')


    async def _resolve_current_domain(self, store_options=None) -> str:
        """Resolve domain from resolver function or return static domain."""
        if self._domain_resolver:
            context = build_domain_resolver_context(store_options)
            try:
                resolved = await self._domain_resolver(context)
                return validate_resolved_domain_value(resolved)
            except DomainResolverError:
                raise
            except Exception as e:
                raise DomainResolverError(
                    f"Domain resolver function raised an exception: {str(e)}",
                    original_error=e
                )
        return self._domain

    def _get_session_domain(self, state_data_dict: dict) -> str | None:
        """
        Get session domain with 3-tier fallback for backward compatibility.

        Legacy sessions created before MCD support may not have a 'domain' field.
        Fallback chain matches JS SDK's #getSessionDomain:
        1. state_data.domain — new sessions have this
        2. self._domain — static domain (if configured)
        3. Extract hostname from user.iss — derive from user's issuer claim
        """
        domain = state_data_dict.get('domain')
        if domain:
            return domain

        if self._domain:
            return self._domain

        user = state_data_dict.get('user')
        if isinstance(user, dict):
            iss = user.get('iss')
        else:
            iss = getattr(user, 'iss', None) if user else None

        if iss:
            parsed = urlparse(iss)
            return parsed.hostname

        return None

    async def _verify_and_decode_jwt(
        self, token: str, jwks: dict, audience: str | None = None
    ) -> dict:
        """
        Find signing key in JWKS by kid and decode JWT.

        Verifies signature but disables built-in issuer validation
        (callers perform normalized issuer comparison separately).

        Args:
            token: The JWT to verify and decode
            jwks: The JWKS dict containing signing keys
            audience: Optional expected audience claim

        Returns:
            Decoded claims dictionary

        Raises:
            ValueError: If no matching key found in JWKS for the token's kid
        """
        unverified_header = jwt.get_unverified_header(token)
        kid = unverified_header.get("kid")

        signing_key = None
        for key in jwks.get("keys", []):
            if key.get("kid") == kid:
                signing_key = jwt.PyJWK.from_dict(key)
                break

        if not signing_key:
            raise ValueError(f"No matching key found in JWKS for kid: {kid}")

        decode_options = {"verify_signature": True, "verify_iss": False}
        kwargs = {"algorithms": ["RS256"], "options": decode_options}
        if audience:
            kwargs["audience"] = audience

        return jwt.decode(token, signing_key.key, **kwargs)

    async def _fetch_oidc_metadata(self, domain: str) -> dict:
        """Fetch OIDC metadata from domain."""
        normalized_domain = self._normalize_url(domain)
        metadata_url = f"{normalized_domain}/.well-known/openid-configuration"
        async with self._get_http_client() as client:
            response = await client.get(metadata_url)
            response.raise_for_status()
            return response.json()

    def _purge_expired_cache_entries(self):
        """Purge all expired entries from the discovery cache."""
        now = time.time()
        expired = [k for k, v in self._discovery_cache.items() if v["expires_at"] <= now]
        for k in expired:
            del self._discovery_cache[k]

    def _ensure_cache_capacity(self):
        """Evict least recently used entry if cache is at capacity."""
        if len(self._discovery_cache) >= self._cache_max_entries:
            self._discovery_cache.popitem(last=False)

    async def _get_oidc_metadata_cached(self, domain: str) -> dict:
        """
        Get OIDC metadata with caching (LRU eviction + TTL).

        Uses a unified cache shared with JWKS when metadata expires,
        the corresponding JWKS is also invalidated.

        Args:
            domain: Auth0 domain

        Returns:
            OIDC metadata document
        """
        now = time.time()

        # Check cache
        if domain in self._discovery_cache:
            cached = self._discovery_cache[domain]
            if cached["expires_at"] > now:
                self._discovery_cache.move_to_end(domain)
                return cached["metadata"]
            # Expired — remove entire entry (metadata + jwks)
            del self._discovery_cache[domain]

        # Cache miss/expired - fetch fresh
        metadata = await self._fetch_oidc_metadata(domain)

        # Purge expired entries and ensure capacity
        self._purge_expired_cache_entries()
        self._ensure_cache_capacity()

        # Store in cache with jwks=None (lazily populated when needed)
        self._discovery_cache[domain] = {
            "metadata": metadata,
            "jwks": None,
            "expires_at": now + self._cache_ttl
        }

        return metadata

    async def _fetch_jwks(self, jwks_uri: str) -> dict:
        """
        Fetch JWKS (JSON Web Key Set) from jwks_uri.

        Args:
            jwks_uri: The JWKS endpoint URL

        Returns:
            JWKS document containing public keys

        Raises:
            ApiError: If JWKS fetch fails
        """
        try:
            async with self._get_http_client() as client:
                response = await client.get(jwks_uri)
                response.raise_for_status()
                return response.json()
        except Exception as e:
            raise ApiError("jwks_fetch_error", f"Failed to fetch JWKS from {jwks_uri}", e)

    async def _get_jwks_cached(self, domain: str, metadata: dict = None) -> dict:
        """
        Get JWKS with caching using OIDC discovery (LRU eviction + TTL).

        Uses a unified cache shared with metadata — JWKS is lazily populated
        on first access and invalidated when the cache entry expires.

        Args:
            domain: Auth0 domain
            metadata: Optional OIDC metadata (if already fetched)

        Returns:
            JWKS document

        Raises:
            ApiError: If JWKS fetch fails or jwks_uri missing from metadata
        """
        now = time.time()

        # Check cache — entry exists, not expired, and jwks already fetched
        if domain in self._discovery_cache:
            cached = self._discovery_cache[domain]
            if cached["expires_at"] > now:
                if cached["jwks"] is not None:
                    self._discovery_cache.move_to_end(domain)
                    return cached["jwks"]
                # Entry valid but jwks not yet fetched — use cached metadata
                metadata = cached["metadata"]
            else:
                # Expired — remove entire entry
                del self._discovery_cache[domain]

        # Get metadata if not available from cache or parameter
        if not metadata:
            metadata = await self._get_oidc_metadata_cached(domain)

        jwks_uri = metadata.get('jwks_uri')
        if not jwks_uri:
            raise ApiError(
                "missing_jwks_uri",
                f"OIDC metadata for {domain} does not contain jwks_uri. Provider may be non-RFC-compliant."
            )

        # Fetch JWKS
        jwks = await self._fetch_jwks(jwks_uri)

        # Update existing cache entry with jwks (entry created by _get_oidc_metadata_cached)
        if domain in self._discovery_cache:
            self._discovery_cache[domain]["jwks"] = jwks
            self._discovery_cache.move_to_end(domain)
        else:
            # Edge case: entry was evicted between metadata and jwks fetch
            self._purge_expired_cache_entries()
            self._ensure_cache_capacity()
            self._discovery_cache[domain] = {
                "metadata": metadata,
                "jwks": jwks,
                "expires_at": now + self._cache_ttl
            }

        return jwks

    def _warn_if_not_cert_bound(self, token_response: dict) -> None:
        """Warn if the access token lacks a cnf.x5t#S256 claim."""
        access_token = token_response.get("access_token")
        if not access_token:
            return
        try:
            claims = jwt.decode(
                access_token,
                options={"verify_signature": False},
            )
        except jwt.InvalidTokenError:
            return  # opaque or unparseable token - nothing to assert
        cnf = claims.get("cnf") if isinstance(claims, dict) else None
        if not (isinstance(cnf, dict) and cnf.get("x5t#S256")):
            logger.warning(
                "mTLS is enabled but the access token does not contain a cnf.x5t#S256 "
                "claim. The token is not certificate-bound. Configure Token "
                "Sender-Constraining (mTLS) on the API resource server."
            )

    # ============================================================================
    # INTERACTIVE LOGIN FLOW
    # Handles browser-based authentication using the Authorization Code flow
    # with PKCE for secure token exchange.
    # ============================================================================

    async def start_interactive_login(
        self,
        options: StartInteractiveLoginOptions | None = None,
        store_options: dict = None
    ) -> str:
        """
        Starts the interactive login process and returns a URL to redirect to.

        Args:
            options: Configuration options for the login process
            store_options: Store options containing request/response

        Returns:
            Authorization URL to redirect the user to

        Raises:
            ConfigurationError: If no client authentication is configured.
        """
        options = options or StartInteractiveLoginOptions()

        # Resolve domain (static or dynamic)
        origin_domain = await self._resolve_current_domain(store_options)

        # Fetch OIDC metadata from resolved domain
        try:
            metadata = await self._get_oidc_metadata_cached(origin_domain)
        except Exception as e:
            raise ApiError("metadata_error",
                           "Failed to fetch OIDC metadata", e)

        # Get effective authorization params (merge defaults with provided ones)
        auth_params = dict(self._default_authorization_params)
        if options.authorization_params:
            auth_params.update(
                {k: v for k, v in options.authorization_params.items(
                ) if k not in INTERNAL_AUTHORIZE_PARAMS}
            )

        # Ensure we have a redirect_uri
        if "redirect_uri" not in auth_params and not self._redirect_uri:
            raise MissingRequiredArgumentError("redirect_uri")

        # Use the default redirect_uri if none is specified
        if "redirect_uri" not in auth_params and self._redirect_uri:
            auth_params["redirect_uri"] = self._redirect_uri

        # Generate PKCE code verifier and challenge
        code_verifier = PKCE.generate_code_verifier()
        code_challenge = PKCE.generate_code_challenge(code_verifier)

        # Add PKCE parameters to the authorization request
        auth_params["code_challenge"] = code_challenge
        auth_params["code_challenge_method"] = "S256"

        # State parameter to prevent CSRF
        state = PKCE.generate_random_string(32)
        auth_params["state"] = state

        # Merge any requested scope with defaults
        requested_scope = options.authorization_params.get("scope", None) if options.authorization_params else None
        audience = auth_params.get("audience", None)
        merged_scope = self._merge_scope_with_defaults(requested_scope, audience)
        auth_params["scope"] = merged_scope

        # Typed org/invitation fields win over anything already in auth_params from authorization_params.
        # In Enterprise Connect the org is resolved from the login email at Auth0, so the
        # static client-level organization is never auto-applied - only an explicit per-login value.
        resolved_org = options.organization
        if not resolved_org and not self._enterprise_connect:
            resolved_org = self._organization
        if resolved_org and not resolved_org.strip():
            raise InvalidArgumentError("organization", "organization must not be blank")
        if resolved_org:
            auth_params["organization"] = resolved_org

        if options.invitation:
            auth_params["invitation"] = options.invitation

        # Pops close the session-fixation vector from constructor-seeded defaults.
        auth_params.pop("session_token", None)
        auth_params.pop("anon_transfer_token", None)
        anon_transfer_token = await self._anonymous_client.exchange_transfer_token_for_injection(
            origin_domain, store_options
        )
        if anon_transfer_token:
            auth_params["anon_transfer_token"] = anon_transfer_token

        # Build the transaction data to store with domain
        transaction_data = TransactionData(
            code_verifier=code_verifier,
            app_state=options.app_state,
            audience=audience,
            domain=origin_domain,
            redirect_uri=auth_params.get("redirect_uri"),
            organization=resolved_org,
        )

        # Store the transaction data
        await self._transaction_store.set(
            f"{self._transaction_identifier}:{state}",
            transaction_data,
            options=store_options
        )

        # Set metadata for OAuth client
        self._oauth.metadata = metadata
        # If PAR is enabled, use the PAR endpoint
        if self._pushed_authorization_requests:
            par_endpoint = self._resolve_par_endpoint(self._oauth.metadata)
            if not par_endpoint:
                raise ApiError(
                    "configuration_error", "PAR is enabled but pushed_authorization_request_endpoint is missing in metadata")

            auth_params["client_id"] = self._client_id
            # authlib supplies response_type on the non-PAR path, but the PAR post is built by hand.
            auth_params["response_type"] = "code"
            issuer = metadata.get("issuer") or f"https://{origin_domain}/"
            client_auth = self._apply_client_authentication(auth_params, issuer)
            # Post the auth_params to the PAR endpoint
            async with self._get_http_client() as client:
                par_response = await client.post(
                    par_endpoint,
                    data=auth_params,
                    auth=client_auth
                )
                if par_response.status_code not in (200, 201):
                    error_data = par_response.json()
                    raise ApiError(
                        error_data.get("error", "par_error"),
                        error_data.get(
                            "error_description", "Failed to obtain request_uri from PAR endpoint")
                    )
                par_data = par_response.json()
                request_uri = par_data.get("request_uri")
                if not request_uri:
                    raise ApiError(
                        "par_error", "No request_uri returned from PAR endpoint")

            auth_endpoint = self._oauth.metadata.get("authorization_endpoint")
            final_url = f"{auth_endpoint}?request_uri={request_uri}&response_type={auth_params['response_type']}&client_id={self._client_id}"
            return final_url
        else:
            if "authorization_endpoint" not in self._oauth.metadata:
                raise ApiError("configuration_error",
                               "Authorization endpoint missing in OIDC metadata")

            authorization_endpoint = self._oauth.metadata["authorization_endpoint"]

            try:
                auth_url, state = self._oauth.create_authorization_url(
                    authorization_endpoint, **auth_params)
            except Exception as e:
                raise ApiError("authorization_url_error",
                               "Failed to create authorization URL", e)

            return auth_url

    async def complete_interactive_login(
        self,
        url: str,
        store_options: dict = None
    ) -> dict[str, Any]:
        """
        Completes the login process after user is redirected back.

        Args:
            url: The full callback URL including query parameters
            store_options: Options to pass to the state store

        Returns:
            Dictionary containing session data and app state

        Raises:
            ConfigurationError: If no client authentication is configured.
        """
        # Parse the URL to get query parameters
        parsed_url = urlparse(url)
        query_params = parse_qs(parsed_url.query)

        # Get state parameter from the URL
        state = query_params.get("state", [""])[0]
        if not state:
            raise MissingRequiredArgumentError("state")

        # Retrieve the transaction data using the state
        transaction_identifier = f"{self._transaction_identifier}:{state}"
        transaction_data = await self._transaction_store.get(transaction_identifier, options=store_options)

        if not transaction_data:
            raise MissingTransactionError()

        # Check for error response from Auth0
        if "error" in query_params:
            error = query_params.get("error", [""])[0]
            error_description = query_params.get("error_description", [""])[0]
            raise ApiError(error, error_description)

        # Get the authorization code from the URL
        code = query_params.get("code", [""])[0]
        if not code:
            raise MissingRequiredArgumentError("code")

        # Get domain from transaction, or resolve domain if not present (resolver mode)
        origin_domain = transaction_data.domain or await self._resolve_current_domain(store_options)

        # Fetch metadata and derive issuer from the origin domain
        metadata = await self._get_oidc_metadata_cached(origin_domain)
        origin_issuer = metadata.get('issuer')
        self._oauth.metadata = metadata

        # Exchange the code for tokens
        # Use redirect_uri from transaction if available, otherwise fall back to default
        token_redirect_uri = transaction_data.redirect_uri or self._redirect_uri

        # client_secret is applied by self._oauth. private_key_jwt is passed to fetch_token as params.
        client_auth_params: dict = {}
        self._apply_client_authentication(
            client_auth_params, origin_issuer or f"https://{origin_domain}/"
        )

        try:
            token_endpoint = self._resolve_token_endpoint(self._oauth.metadata)
            if not token_endpoint:
                raise ApiError("configuration_error", "Token endpoint missing in OIDC metadata")
            token_response = await self._oauth.fetch_token(
                token_endpoint,
                code=code,
                code_verifier=transaction_data.code_verifier,
                redirect_uri=token_redirect_uri,
                **client_auth_params,
            )
        except OAuthError as e:
            # Raise a custom error (or handle it as appropriate)
            raise ApiError(
                "token_error", f"Token exchange failed: {str(e)}", e)

        if self._use_mtls:
            self._warn_if_not_cert_bound(token_response)

        # Use the userinfo field from the token_response for user claims
        user_info = token_response.get("userinfo")
        user_claims = None
         # IPSIE session_expiry ceiling, read from the verified ID token claims.
        session_expires_at = None
        # ID token `iat`, used to detect a ceiling that is already past at login.
        issued_at = None
        id_token = token_response.get("id_token")
        id_token_claims = None

        expected_org = transaction_data.organization

        if not user_info and not id_token and expected_org:
            raise OrganizationTokenValidationError(
                "Organization was requested but the token response included neither an ID token nor userinfo; "
                "cannot verify organization membership"
            )

        if user_info:
            if not isinstance(user_info, dict):
                if expected_org:
                    raise OrganizationTokenValidationError(
                        "Userinfo response is not a valid claims dictionary; cannot verify organization membership"
                    )
                raise ApiError(
                    "invalid_response",
                    "Userinfo response is not a valid claims dictionary"
                )
            if expected_org:
                validate_org_claims(user_info, expected_org)
            user_claims = UserClaims.parse_obj(user_info)
        elif id_token:
            # Fetch JWKS for signature verification
            jwks = await self._get_jwks_cached(origin_domain, metadata)

            # Decode and verify ID token with signature verification enabled
            try:
                claims = await self._verify_and_decode_jwt(
                    id_token, jwks, audience=self._client_id
                )

                # Custom normalized issuer validation
                token_issuer = claims.get("iss", "")
                if self._normalize_url(token_issuer) != self._normalize_url(origin_issuer):
                    raise IssuerValidationError("ID token issuer mismatch. Ensure your Auth0 domain is configured correctly.")

                # Organization claim validation — mandatory when org was requested.
                if expected_org:
                    validate_org_claims(claims, expected_org)

                user_claims = UserClaims.parse_obj(claims)
                id_token_claims = claims
                session_expires_at = user_claims.session_expiry
                issued_at = claims.get("iat")
            except ValueError as e:
                raise ApiError("jwks_key_not_found", str(e))
            except jwt.InvalidSignatureError as e:
                raise ApiError(
                    "invalid_signature",
                    f"ID token signature verification failed. The token may have been tampered with or is from an untrusted source: {str(e)}",
                    e
                )
            except jwt.InvalidAudienceError as e:
                raise ApiError(
                    "invalid_audience",
                    f"ID token audience mismatch. Expected: {self._client_id}. Ensure your client_id is configured correctly: {str(e)}",
                    e
                )
            except jwt.ExpiredSignatureError as e:
                raise ApiError(
                    "token_expired",
                    f"ID token has expired: {str(e)}",
                    e
                )
            except jwt.InvalidTokenError as e:
                raise ApiError(
                    "invalid_token",
                    f"ID token verification failed: {str(e)}",
                    e
                )


        if self._enterprise_connect:
            return await self._complete_enterprise_login(
                transaction_identifier=transaction_identifier,
                transaction_data=transaction_data,
                token_response=token_response,
                user_claims=user_claims,
                id_token=id_token,
                origin_domain=origin_domain,
                store_options=store_options,
            )

        try:
            state_data = await self._persist_session_from_token_response(
                token_response=token_response,
                user_claims=user_claims,
                origin_domain=origin_domain,
                audience=transaction_data.audience,
                session_expires_at=session_expires_at,
                issued_at=issued_at,
                id_token_claims=id_token_claims,
                user_info=user_info if isinstance(user_info, dict) else None,
                store_options=store_options,
            )
        except SessionExpiredError:
            await self._transaction_store.delete(transaction_identifier, options=store_options)
            raise

        # Clean up transaction data after successful login
        await self._transaction_store.delete(transaction_identifier, options=store_options)
        await self._clear_anonymous_session_after_login(store_options)

        result = {"state_data": state_data.dict()}
        if transaction_data.app_state:
            result["app_state"] = transaction_data.app_state

        authorization_details = token_response.get("authorization_details")
        if authorization_details:
            result["authorization_details"] = authorization_details

        return result

    async def _persist_session_from_token_response(
        self,
        token_response: dict[str, Any],
        user_claims: "UserClaims",
        origin_domain: str,
        audience: str | None,
        session_expires_at: int | None,
        issued_at: int | None,
        id_token_claims: dict[str, Any] | None = None,
        user_info: dict[str, Any] | None = None,
        store_options: dict[str, Any] | None = None,
    ) -> StateData:
        """
        Build and persist a session ``StateData`` from a token endpoint response.

        Args:
            token_response: The token endpoint response.
            user_claims: Claims parsed from the verified ID token or userinfo.
            origin_domain: Resolved Auth0 domain for the session.
            audience: Audience for the persisted token set, or None.
            session_expires_at: IPSIE session-expiry ceiling (Unix seconds), or None.
            issued_at: ID token ``iat``, used to reject an already-past ceiling.
            id_token_claims: Verified ID token claims, primary source of the ``sid``.
            user_info: Userinfo claims, a fallback source of the ``sid``.
            store_options: Options passed to the state store.

        Returns:
            The persisted ``StateData``.

        Raises:
            SessionExpiredError: If the session ceiling is already in the past.
        """
        if State.is_session_ceiling_in_past(session_expires_at, issued_at):
            raise SessionExpiredError()

        now = int(time.time())
        token_set = TokenSet(
            audience=audience or self.DEFAULT_AUDIENCE_STATE_KEY,
            access_token=token_response.get("access_token", ""),
            scope=token_response.get("scope", ""),
            expires_at=now + token_response.get("expires_in", 3600),
        )

        # A random sid would make the session untargetable by back-channel logout.
        sid = None
        if id_token_claims and id_token_claims.get("sid"):
            sid = id_token_claims["sid"]
        elif user_info and user_info.get("sid"):
            sid = user_info["sid"]
        if not sid:
            sid = PKCE.generate_random_string(32)

        state_data = StateData(
            user=user_claims,
            id_token=token_response.get("id_token"),
            refresh_token=token_response.get("refresh_token"),
            token_sets=[token_set],
            domain=origin_domain,
            internal={
                "sid": sid,
                "created_at": now,
                "session_expires_at": session_expires_at,
            },
        )

        await self._state_store.set(
            self._state_identifier, state_data, options=store_options
        )
        return state_data

    async def _complete_enterprise_login(
        self,
        *,
        transaction_identifier: str,
        transaction_data: "TransactionData",
        token_response: dict[str, Any],
        user_claims: Optional["UserClaims"],
        id_token: str | None,
        origin_domain: str,
        store_options: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """
        Finish an Enterprise Connect login without persisting a session.

        The token has already passed issuer and signature validation. Enterprise
        Connect hands the verified claims back to the integrator, which owns the
        session, so nothing is written to a state store and no refresh token is
        retained. The transaction is consumed on success.

        Args:
            transaction_identifier: Store key of the login transaction to consume.
            transaction_data: The login transaction, source of the token audience.
            token_response: The verified token endpoint response.
            user_claims: Claims parsed from the verified ID token or userinfo.
            id_token: The raw ID token, returned for the integrator's own use.
            origin_domain: Resolved Auth0 domain the login came from.
            store_options: Options passed to the transaction store.

        Returns:
            A dict with the verified `user` claims, an access-token `token_set`,
            the raw `id_token`, and the `domain`, plus `app_state` when present.

        Raises:
            ApiError: If the login returned no verifiable user claims.
        """
        if user_claims is None:
            raise ApiError(
                "invalid_response",
                "Enterprise Connect login returned no verifiable user claims",
            )

        await self._transaction_store.delete(transaction_identifier, options=store_options)

        now = int(time.time())
        token_set = {
            "audience": transaction_data.audience or self.DEFAULT_AUDIENCE_STATE_KEY,
            "access_token": token_response.get("access_token", ""),
            "scope": token_response.get("scope", ""),
            "expires_at": now + token_response.get("expires_in", 3600),
        }
        result = {
            "user": user_claims.dict(),
            "token_set": token_set,
            "id_token": id_token,
            "domain": origin_domain,
        }
        if transaction_data.app_state:
            result["app_state"] = transaction_data.app_state
        await self._clear_anonymous_session_after_login(store_options)
        return result

    async def _establish_session_from_mfa_verify_response(
        self,
        *,
        verify_response: MfaVerifyResponse,
        audience: str,
        scope: str | None,
        store_options: dict[str, Any] | None = None,
    ) -> None:
        """
        Create the initial SDK session after a first-login MFA flow completes.

        Args:
            verify_response: The final MFA verification response.
            audience: Audience for the persisted token set.
            scope: Scope associated with the token set, or None.
            store_options: Options passed to the state store.

        Raises:
            MfaVerifyError: When the response has no ID token, or the ID token
                fails signature, audience, or issuer validation.
        """
        token_response = verify_response.model_dump(exclude_none=True)
        id_token = token_response.get("id_token")
        if not id_token:
            raise MfaVerifyError(
                "MFA verification response did not include an ID token. Cannot create a session."
            )

        origin_domain = await self._resolve_current_domain(store_options)
        metadata = await self._get_oidc_metadata_cached(origin_domain)
        origin_issuer = metadata.get("issuer")
        jwks = await self._get_jwks_cached(origin_domain, metadata)

        try:
            claims = await self._verify_and_decode_jwt(
                id_token, jwks, audience=self._client_id
            )
        except ValueError as e:
            raise MfaVerifyError(str(e)) from e
        except jwt.InvalidAudienceError as e:
            raise MfaVerifyError(
                "ID token audience mismatch. Ensure your client_id is configured correctly."
            ) from e
        except jwt.ExpiredSignatureError as e:
            raise MfaVerifyError(f"ID token has expired: {str(e)}") from e
        except jwt.InvalidTokenError as e:
            raise MfaVerifyError(f"ID token verification failed: {str(e)}") from e

        token_issuer = claims.get("iss", "")
        if self._normalize_url(token_issuer) != self._normalize_url(origin_issuer):
            raise MfaVerifyError(
                "ID token issuer mismatch. Ensure your Auth0 domain is configured correctly."
            )

        user_claims = UserClaims.model_validate(claims)
        await self._persist_session_from_token_response(
            token_response=token_response,
            user_claims=user_claims,
            origin_domain=origin_domain,
            audience=audience,
            session_expires_at=user_claims.session_expiry,
            issued_at=claims.get("iat"),
            id_token_claims=claims,
            store_options=store_options,
        )
        await self._clear_anonymous_session_after_login(store_options)

    async def _clear_anonymous_session_after_login(
        self, store_options: dict[str, Any] | None = None
    ) -> None:
        """Clear the anonymous session after a successful interactive login.

        Args:
            store_options: Options passed to the anonymous store.
        """
        if not self._clear_anonymous_session_on_login:
            return
        if self._anonymous_store is None:
            return
        try:
            await self._anonymous_client.logout(store_options)
        except Exception:  # must not prevent login from completing  # noqa: S110
            pass

    # ============================================================================
    # USER SESSION MANAGEMENT
    # Methods for retrieving user information, session data, and logout operations.
    # ============================================================================

    async def _is_session_expired_by_ceiling(
        self, state_data_dict: dict, store_options: dict[str, Any] | None = None
    ) -> bool:
        """
        Enforce the IPSIE session_expiry ceiling on a session read.

        Returns True (and deletes the stored session) when the upstream
        IdP-asserted ceiling has been reached. Sessions without a
        session_expires_at value are never expired on this basis.
        """
        internal = state_data_dict.get("internal") or {}
        session_expires_at = internal.get("session_expires_at")
        if State.is_session_ceiling_reached(session_expires_at):
            await self._state_store.delete(self._state_identifier, options=store_options)
            return True
        return False

    async def get_user(self, store_options: dict[str, Any] | None = None) -> dict[str, Any] | None:
        """
        Retrieves the user from the store, or None if no user found.

        Args:
            store_options: Optional options used to pass to the Transaction and State Store.

        Returns:
            The user, or None if no user found in the store.

        Raises:
            EnterpriseConnectError: If the client is configured for Enterprise Connect.
        """
        state_data = await self._state_store.get(self._state_identifier, store_options)

        if state_data:
            # Domain check should work for both Pydantic models and plain dicts
            if hasattr(state_data, "dict") and callable(state_data.dict):
                state_data = state_data.dict()

            # In resolver mode, reject sessions with mismatched domain
            if self._domain_resolver:
                session_domain = self._get_session_domain(state_data)
                if not session_domain:
                    return None
                current_domain = await self._resolve_current_domain(store_options)
                if self._normalize_url(session_domain) != self._normalize_url(current_domain):
                    return None

            # IPSIE: force re-auth once the upstream IdP session ceiling passes.
            if await self._is_session_expired_by_ceiling(state_data, store_options):
                return None

            return state_data.get("user")
        return None

    async def get_session(self, store_options: dict[str, Any] | None = None) -> dict[str, Any] | None:
        """
        Retrieve the user session from the store, or None if no session found.

        Args:
            store_options: Optional options used to pass to the Transaction and State Store.

        Returns:
            The session, or None if no session found in the store.

        Raises:
            EnterpriseConnectError: If the client is configured for Enterprise Connect.
        """
        state_data = await self._state_store.get(self._state_identifier, store_options)

        if state_data:
            # Domain check should work for both Pydantic models and plain dicts
            if hasattr(state_data, "dict") and callable(state_data.dict):
                state_data = state_data.dict()

            # In resolver mode, reject sessions with mismatched domain
            if self._domain_resolver:
                session_domain = self._get_session_domain(state_data)
                if not session_domain:
                    return None
                current_domain = await self._resolve_current_domain(store_options)
                if self._normalize_url(session_domain) != self._normalize_url(current_domain):
                    return None

            # IPSIE: force re-auth once the upstream IdP session ceiling passes.
            if await self._is_session_expired_by_ceiling(state_data, store_options):
                return None

            session_data = {k: v for k, v in state_data.items()
                            if k != "internal"}
            return session_data
        return None

    async def logout(
        self,
        options: LogoutOptions | None = None,
        store_options: dict[str, Any] | None = None
    ) -> str:
        options = options or LogoutOptions()

        if self._enterprise_connect and not options.federated:
            warnings.warn(
                "Enterprise Connect logout without federated=True leaves the IdP session "
                "active. Pass LogoutOptions(federated=True) to end it.",
                stacklevel=2,
            )

        if not self._domain_resolver:
            # No domain resolver means one fixed domain. Delete the session when a
            # state store exists. Enterprise Connect has none, so nothing to delete.
            if self._state_store is not None:
                await self._state_store.delete(self._state_identifier, store_options)
            domain = self._domain
        else:
            # Resolver mode: delete session if domains match
            domain = await self._resolve_current_domain(store_options)
            if self._state_store is not None:
                state_data = await self._state_store.get(self._state_identifier, store_options)

                if state_data:
                    if hasattr(state_data, "dict") and callable(state_data.dict):
                        state_data = state_data.dict()
                    session_domain = self._get_session_domain(state_data)
                    if session_domain and self._normalize_url(session_domain) == self._normalize_url(domain):
                        await self._state_store.delete(self._state_identifier, store_options)

        # Closes the shared-device re-injection path.
        if self._anonymous_store is not None:
            try:
                await self._anonymous_client._end_session_if_active(store_options)
            except Exception:  # must not prevent logout from completing  # noqa: S110
                pass

        # Return logout URL for the current resolved domain
        logout_url = URL.create_logout_url(
            domain, self._client_id, options.return_to, federated=bool(options.federated))

        return logout_url

    async def handle_backchannel_logout(
        self,
        logout_token: str,
        store_options: dict[str, Any] | None = None
    ) -> None:
        """
        Handles backchannel logout requests.

        Args:
            logout_token: The logout token sent by Auth0
            store_options: Options to pass to the state store
        """
        # Enterprise Connect keeps no session to revoke, so back-channel logout is a no-op.
        if self._enterprise_connect:
            return

        if not logout_token:
            raise BackchannelLogoutError("Missing logout token")

        try:
            # Determine domain for JWKS fetch and issuer validation
            if self._domain_resolver:
                # Resolve domain from request context
                resolved_domain = await self._resolve_current_domain(store_options)

                # Read iss from unverified token for comparison
                try:
                    unverified = jwt.decode(
                        logout_token, algorithms=["RS256"],
                        options={"verify_signature": False}
                    )
                    token_issuer = unverified.get("iss", "")
                except Exception as e:
                    raise BackchannelLogoutError(
                        f"Failed to extract issuer from logout token: {str(e)}"
                    )

                if not token_issuer:
                    raise BackchannelLogoutError(
                        "Cannot determine domain: logout token has no valid issuer"
                    )

                # Validate token's iss matches the resolved domain
                normalized_iss = self._normalize_url(token_issuer)
                normalized_resolved = self._normalize_url(resolved_domain)
                if normalized_iss != normalized_resolved:
                    raise BackchannelLogoutError(
                        "Logout token issuer does not match the resolved domain"
                    )

                domain = resolved_domain
            else:
                domain = self._domain

            # Fetch JWKS and verify logout token
            jwks = await self._get_jwks_cached(domain)

            try:
                claims = await self._verify_and_decode_jwt(logout_token, jwks, audience=self._client_id)

                # Normalized issuer validation
                token_issuer = claims.get("iss", "")
                expected_issuer = self._normalize_url(domain)
                if self._normalize_url(token_issuer) != self._normalize_url(expected_issuer):
                    raise IssuerValidationError("Logout token issuer mismatch.Ensure your Auth0 domain is configured correctly."
                    )
            except ValueError as e:
                raise BackchannelLogoutError(str(e))
            except jwt.InvalidSignatureError as e:
                raise BackchannelLogoutError(
                    f"Logout token signature verification failed: {str(e)}"
                )
            except jwt.InvalidTokenError as e:
                raise BackchannelLogoutError(
                    f"Logout token verification failed: {str(e)}"
                )

            # Validate the token is a logout token
            events = claims.get("events", {})
            if "http://schemas.openid.net/event/backchannel-logout" not in events:
                raise BackchannelLogoutError(
                    "Invalid logout token: not a backchannel logout event")

            # Delete sessions associated with this token
            logout_claims = LogoutTokenClaims(
                sub=claims.get("sub"),
                sid=claims.get("sid"),
                iss=claims.get("iss")
            )

            await self._state_store.delete_by_logout_token(
                logout_claims.dict(), store_options
            )

        except (jwt.PyJWTError, ValidationError) as e:
            raise BackchannelLogoutError(
                f"Error processing logout token: {str(e)}")

    # ============================================================================
    # ACCESS TOKEN MANAGEMENT
    # Retrieves, validates, and refreshes access tokens for API calls.
    # ============================================================================

    async def get_access_token(
        self,
        store_options: dict[str, Any] | None = None,
        audience: str | None = None,
        scope: str | None = None,
    ) -> str:
        """
        Retrieves the access token from the store, or calls Auth0 when the access token
        is expired and a refresh token is available in the store.
        Also updates the store when a new token was retrieved from Auth0.

        Args:
            store_options: Optional options used to pass to the Transaction and State Store.

        Returns:
            The access token, retrieved from the store or Auth0.

        Raises:
            AccessTokenError: If the token is expired and no refresh token is available.
            EnterpriseConnectError: If the client is configured for Enterprise Connect.
        """
        state_data = await self._state_store.get(self._state_identifier, store_options)

        # Domain check should work for both Pydantic models and plain dicts
        if state_data and hasattr(state_data, "dict") and callable(state_data.dict):
            state_data_dict = state_data.dict()
        else:
            state_data_dict = state_data or {}

        # In resolver mode, reject sessions with mismatched domain
        if state_data and self._domain_resolver:
            session_domain = self._get_session_domain(state_data_dict)
            if not session_domain:
                raise AccessTokenError(
                    AccessTokenErrorCode.MISSING_SESSION_DOMAIN,
                    "Session domain does not match the current domain."
                )
            current_domain = await self._resolve_current_domain(store_options)
            if self._normalize_url(session_domain) != self._normalize_url(current_domain):
                raise AccessTokenError(
                    AccessTokenErrorCode.DOMAIN_MISMATCH,
                    "Session domain does not match the current domain."
                )

        auth_params = self._default_authorization_params or {}

        # Get audience passed in on options or use defaults
        if not audience:
            audience = auth_params.get("audience", None)

        merged_scope = self._merge_scope_with_defaults(scope, audience)

        # Once the session ceiling has passed, fail instead of serving or refreshing a token.
        internal = (state_data_dict or {}).get("internal") or {}
        if State.is_session_ceiling_reached(internal.get("session_expires_at")):
            await self._state_store.delete(self._state_identifier, options=store_options)
            raise SessionExpiredError()

        # Find matching token set
        token_set = None
        if state_data_dict and "token_sets" in state_data_dict:
            token_set = self._find_matching_token_set(state_data_dict["token_sets"], audience, merged_scope)

        # If token is valid, return it
        if token_set and token_set.get("expires_at", 0) > time.time():
            return token_set["access_token"]

        # Check for refresh token
        if not state_data_dict or not state_data_dict.get("refresh_token"):
            raise AccessTokenError(
                AccessTokenErrorCode.MISSING_REFRESH_TOKEN,
                "The access token has expired and a refresh token was not provided. The user needs to re-authenticate."
            )

        # Get new token with refresh token
        try:
            # Use session's domain for token refresh
            session_domain = state_data_dict.get("domain") or self._domain
            get_refresh_token_options = {
                "refresh_token": state_data_dict["refresh_token"],
                "domain": session_domain
            }
            if audience:
                get_refresh_token_options["audience"] = audience

            if merged_scope:
                get_refresh_token_options["scope"] = merged_scope

            token_endpoint_response = await self.get_token_by_refresh_token(get_refresh_token_options)

            # Update state data with new token
            existing_state_data = await self._state_store.get(self._state_identifier, store_options)
            updated_state_data = State.update_state_data(
                audience, existing_state_data, token_endpoint_response)

            # Store updated state
            await self._state_store.set(self._state_identifier, updated_state_data, options=store_options)

            return token_endpoint_response["access_token"]
        except Exception as e:
            # Check for mfa_required error from token refresh
            if isinstance(e, ApiError) and e.code == "mfa_required":
                raw_mfa_token = getattr(e, "mfa_token", None)
                mfa_requirements = getattr(e, "mfa_requirements", None)

                if raw_mfa_token:
                    encrypted_token = self._mfa_client._encrypt_mfa_token(
                        raw_mfa_token=raw_mfa_token,
                        audience=audience or self.DEFAULT_AUDIENCE_STATE_KEY,
                        scope=merged_scope or "",
                        mfa_requirements=mfa_requirements
                    )
                    raise MfaRequiredError(
                        "Multifactor authentication required",
                        mfa_token=encrypted_token,
                        mfa_requirements=mfa_requirements
                    )

            if isinstance(e, AccessTokenError):
                raise
            raise AccessTokenError(
                AccessTokenErrorCode.REFRESH_TOKEN_ERROR,
                f"Failed to get token with refresh token: {str(e)}"
            )


    async def get_token_by_refresh_token(self, options: dict[str, Any]) -> dict[str, Any]:
        """
        Retrieves a token by exchanging a refresh token.

        Args:
            options: Dictionary containing the refresh token and any additional options.
                Must include a 'refresh_token' key.

        Raises:
            AccessTokenError: If there was an issue requesting the access token.
            ConfigurationError: If no client authentication is configured.
            EnterpriseConnectError: If the client is configured for Enterprise Connect.

        Returns:
            A dictionary containing the token response from Auth0.
        """
        refresh_token = options.get("refresh_token")
        if not refresh_token:
            raise MissingRequiredArgumentError("refresh_token")

        try:
            # Use session domain if provided, otherwise fallback to static domain
            domain = options.get("domain") or self._domain

            # Fetch OIDC metadata from the correct domain
            metadata = await self._get_oidc_metadata_cached(domain)

            token_endpoint = self._resolve_token_endpoint(metadata)
            if not token_endpoint:
                raise ApiError("configuration_error",
                               "Token endpoint missing in OIDC metadata")

            # Prepare the token request parameters
            token_params = {
                "grant_type": "refresh_token",
                "refresh_token": refresh_token,
                "client_id": self._client_id,
            }

            audience = options.get("audience")
            if audience:
                token_params["audience"] = audience

            # Merge scope if present in options with any in the original authorization params
            merged_scope = self._merge_scope_with_defaults(
                request_scope=options.get("scope"),
                audience=audience
            )

            if merged_scope:
                token_params["scope"] = merged_scope

            issuer = metadata.get("issuer") or f"https://{domain}/"
            client_auth = self._apply_client_authentication(token_params, issuer)

            # Exchange the refresh token for an access token
            async with self._get_http_client() as client:
                response = await client.post(
                    token_endpoint,
                    data=token_params,
                    auth=client_auth
                )

                if response.status_code != 200:
                    error_data = response.json()
                    error_code = error_data.get("error", "refresh_token_error")

                    # Preserve mfa_required details for upstream handling
                    if error_code == "mfa_required":
                        error = ApiError(
                            error_code,
                            error_data.get("error_description", "MFA required")
                        )
                        error.mfa_token = error_data.get("mfa_token")
                        mfa_requirements_data = error_data.get("mfa_requirements")
                        error.mfa_requirements = None
                        if mfa_requirements_data:
                            error.mfa_requirements = MfaRequirements(**mfa_requirements_data)
                        raise error

                    raise ApiError(
                        error_code,
                        error_data.get("error_description",
                                       "Failed to exchange refresh token")
                    )

                token_response = response.json()

                # Add required fields if they are missing
                if "expires_in" in token_response and "expires_at" not in token_response:
                    token_response["expires_at"] = int(
                        time.time()) + token_response["expires_in"]

                if self._use_mtls:
                    self._warn_if_not_cert_bound(token_response)

                return token_response

        except Exception as e:
            if isinstance(e, (ApiError, ConfigurationError)):
                raise
            raise AccessTokenError(
                AccessTokenErrorCode.REFRESH_TOKEN_ERROR,
                "The access token has expired and there was an error while trying to refresh it.",
                e
            )

    def _merge_scope_with_defaults(
        self,
        request_scope: str | None,
        audience: str | None
    ) -> str | None:
        """Helper: Merges requested scopes with default authorization params."""
        audience = audience or self.DEFAULT_AUDIENCE_STATE_KEY
        default_scopes = ""
        if self._default_authorization_params and "scope" in self._default_authorization_params:
            auth_param_scope = self._default_authorization_params.get("scope")
            # For backwards compatibility, allow scope to be a single string
            # or dictionary by audience for MRRT
            if isinstance(auth_param_scope, dict) and audience in auth_param_scope:
                default_scopes = auth_param_scope[audience]
            elif isinstance(auth_param_scope, str):
                default_scopes = auth_param_scope

        default_scopes_list = default_scopes.split()
        request_scopes_list = (request_scope or "").split()

        merged_scopes = list(dict.fromkeys(default_scopes_list + request_scopes_list))
        return " ".join(merged_scopes) if merged_scopes else None

    def _find_matching_token_set(
        self,
        token_sets: list[dict[str, Any]],
        audience: str | None,
        scope: str | None
    ) -> dict[str, Any] | None:
        """Helper: Finds a token set matching the requested audience and scopes."""
        audience = audience or self.DEFAULT_AUDIENCE_STATE_KEY
        requested_scopes = set(scope.split()) if scope else set()
        matches: list[tuple[int, dict]] = []
        for token_set in token_sets:
            token_set_audience = token_set.get("audience")
            token_set_scopes = set(token_set.get("scope", "").split())
            if token_set_audience == audience and token_set_scopes == requested_scopes:
                # short-circuit if exact match
                return token_set
            if token_set_audience == audience and token_set_scopes.issuperset(requested_scopes):
                # consider stored tokens with more scopes than requested by number of scopes
                matches.append((len(token_set_scopes), token_set))

        # Return the token set with the smallest superset of scopes that matches the requested audience and scopes
        return min(matches, key=lambda t: t[0])[1] if matches else None

    # ============================================================================
    # BACKCHANNEL AUTHENTICATION (CIBA)
    # Client-Initiated Backchannel Authentication for decoupled authentication
    # flows where users authenticate on a separate device.
    # ============================================================================

    async def login_backchannel(
        self,
        options: dict[str, Any],
        store_options: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        """
        Logs in using Client-Initiated Backchannel Authentication.

        Note:
            Using Client-Initiated Backchannel Authentication requires the feature
            to be enabled in the Auth0 dashboard.

        See:
            https://auth0.com/docs/get-started/authentication-and-authorization-flow/client-initiated-backchannel-authentication-flow

        Args:
            options: Options used to configure the backchannel login process.
            store_options: Optional options used to pass to the Transaction and State Store.

        Returns:
            A dictionary containing the authorizationDetails (when RAR was used).

        Raises:
            EnterpriseConnectError: If the client is configured for Enterprise Connect.
        """
        token_endpoint_response = await self.backchannel_authentication({
            "binding_message": options.get("binding_message"),
            "login_hint": options.get("login_hint"),
            "authorization_params": options.get("authorization_params"),
        }, store_options=store_options)

        existing_state_data = await self._state_store.get(self._state_identifier, store_options)

        audience = self._default_authorization_params.get(
            "audience", self.DEFAULT_AUDIENCE_STATE_KEY)

        state_data = State.update_state_data(
            audience,
            existing_state_data,
            token_endpoint_response
        )

        # Store domain for MCD session
        domain = await self._resolve_current_domain(store_options)
        state_data["domain"] = domain

        await self._state_store.set(self._state_identifier, state_data, store_options)
        await self._clear_anonymous_session_after_login(store_options)

        result = {
            "authorization_details": token_endpoint_response.get("authorization_details")
        }
        return result

    async def backchannel_authentication(
        self,
        options: dict[str, Any],
        store_options: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        """
        Performs backchannel authentication with Auth0.

        This method starts a Client-Initiated Backchannel Authentication (CIBA) flow,
        which allows an application to request authentication from a user via a separate
        device or channel.

        Then polls the token endpoint until the user has authenticated or the request times out.

        Args:
            options (dict): Configuration options for backchannel authentication
                - login_hint (dict): Must contain a 'sub' field (e.g., {'sub': 'user_id'}).
                - binding_message (str, optional): Message to display to the user.
                - authorization_params (dict, optional): Additional authorization parameters.
                    - requested_expiry (int, optional): Requested expiry time in seconds, default is 30 secs.
                    - authorization_details (str, optional): JSON string for RAR.

        Returns:
            Token response data from the backchannel authentication

        Raises:
            ApiError: If the backchannel authentication fails
            EnterpriseConnectError: If the client is configured for Enterprise Connect.
        """
        backchannel_data = await self.initiate_backchannel_authentication(options, store_options=store_options)
        auth_req_id = backchannel_data.get("auth_req_id")
        expires_in = backchannel_data.get(
            "expires_in", 120)  # Default to 2 minutes
        interval = backchannel_data.get(
            "interval", 5)  # Default to 5 seconds

        # Calculate when to stop polling
        end_time = time.time() + expires_in

        # Poll until we get a response or timeout
        while time.time() < end_time:
            # Make token request
            try:
                token_response = await self.backchannel_authentication_grant(
                    auth_req_id,
                    store_options=store_options,
                )
                return token_response

            except Exception as e:
                if isinstance(e, PollingApiError):
                    if e.code == "authorization_pending":
                        # Wait for the specified interval before polling again
                        await asyncio.sleep(interval)
                        continue
                    if e.code == "slow_down":
                        # Wait for the specified interval before polling again
                        await asyncio.sleep(e.interval or interval)
                        continue
                raise ApiError(
                    "backchannel_error",
                    f"Backchannel authentication failed: {str(e) or 'Unknown error'}",
                    e
                )

        # If we get here, we've timed out
        raise ApiError(
            "timeout", "Backchannel authentication timed out")

    async def initiate_backchannel_authentication(
            self,
            options: dict[str, Any],
            store_options: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        """
        Start backchannel authentication with Auth0.

        This method starts a Client-Initiated Backchannel Authentication (CIBA) flow,
        which allows an application to request authentication from a user via a separate
        device or channel.

        Args:
            options (dict): Configuration options for backchannel authentication
                - login_hint (dict): Must contain a 'sub' field (e.g., {'sub': 'user_id'}).
                - binding_message (str, optional): Message to display to the user.
                - authorization_params (dict, optional): Additional authorization parameters.
                    - requested_expiry (int, optional): Requested expiry time in seconds, default is 30 secs.
                    - authorization_details (str, optional): JSON string for RAR.

        Returns:
            dict: Response data from the bc-authorize backchannel authentication
                - auth_req_id (str): The authentication request ID.
                - expires_in (int): Time in seconds until the request expires.
                - interval (int, optional): Polling interval in seconds.

        Raises:
            ApiError: If the backchannel authentication fails

        See:
            https://auth0.com/docs/get-started/authentication-and-authorization-flow/client-initiated-backchannel-authentication-flow
        """

        sub = options.get('login_hint', {}).get("sub")
        if not sub:
            raise MissingRequiredArgumentError(
                "login_hint.sub"
            )

        authorization_params = options.get('authorization_params')
        if authorization_params is not None and not isinstance(authorization_params, dict):
            raise ApiError(
                "invalid_argument",
                "authorization_params must be a dict"
            )

        if authorization_params:
            requested_expiry = authorization_params.get("requested_expiry")
            if requested_expiry is not None:
                if not isinstance(requested_expiry, int) or requested_expiry <= 0:
                    raise ApiError(
                        "invalid_argument",
                        "authorization_params.requested_expiry must be a positive integer"
                    )

        try:
            # Resolve domain
            domain = await self._resolve_current_domain(store_options)
            metadata = await self._get_oidc_metadata_cached(domain)

            # Get the issuer from metadata
            issuer = metadata.get(
                "issuer") or f"https://{domain}/"

            # Get backchannel authentication endpoint
            backchannel_endpoint = metadata.get(
                "backchannel_authentication_endpoint")
            if not backchannel_endpoint:
                raise ApiError(
                    "configuration_error",
                    "Backchannel authentication is not supported by the authorization server"
                )

            # Prepare login hint in the required format
            login_hint = json.dumps({
                "format": "iss_sub",
                "iss": issuer,
                "sub": sub
            })

            # The Request Parameters
            params = {
                "client_id": self._client_id,
                "scope": "openid profile email",  # DEFAULT_SCOPES
                "login_hint": login_hint,
            }

            # Add binding message if provided
            if options.get('binding_message'):
                params["binding_message"] = options.get('binding_message')

            # Add any additional authorization parameters
            if self._default_authorization_params:
                params.update(self._default_authorization_params)

            if authorization_params:
                params.update(authorization_params)

            client_auth = self._apply_client_authentication(params, issuer)

            # Make the backchannel authentication request
            async with self._get_http_client() as client:
                backchannel_response = await client.post(
                    backchannel_endpoint,
                    data=params,
                    auth=client_auth
                )

                if backchannel_response.status_code != 200:
                    error_data = backchannel_response.json()
                    raise ApiError(
                        error_data.get("error", "backchannel_error"),
                        error_data.get(
                            "error_description", "Backchannel authentication request failed")
                    )

                backchannel_data = backchannel_response.json()
                auth_req_id = backchannel_data.get("auth_req_id")

                if not auth_req_id:
                    raise ApiError(
                        "invalid_response",
                        "Missing auth_req_id in backchannel authentication response"
                    )

                return backchannel_data

        except Exception as e:
            if isinstance(e, (ApiError, ConfigurationError)):
                raise
            raise ApiError(
                "backchannel_error",
                f"Backchannel authentication failed: {str(e) or 'Unknown error'}",
                e
            )

    async def backchannel_authentication_grant(
        self,
        auth_req_id: str,
        store_options: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        """
        Retrieves a token by exchanging an auth_req_id.

        Args:
            auth_req_id (str): The authentication request ID obtained from bc-authorize
            store_options: Optional options used to pass to the Transaction and State Store.

        Raises:
            AccessTokenError: If there was an issue requesting the access token.
            ConfigurationError: If no client authentication is configured.

        Returns:
            A dictionary containing the token response from Auth0.
        """
        if not auth_req_id:
            raise MissingRequiredArgumentError("auth_req_id")

        try:
            # Resolve domain (supports MCD mode)
            domain = await self._resolve_current_domain(store_options)
            metadata = await self._get_oidc_metadata_cached(domain)

            token_endpoint = self._resolve_token_endpoint(metadata)
            if not token_endpoint:
                raise ApiError("configuration_error",
                               "Token endpoint missing in OIDC metadata")

            # Prepare the token request parameters
            token_params = {
                "grant_type": "urn:openid:params:grant-type:ciba",
                "auth_req_id": auth_req_id,
                "client_id": self._client_id,
            }

            issuer = metadata.get("issuer") or f"https://{domain}/"
            client_auth = self._apply_client_authentication(token_params, issuer)

            # Exchange the auth_req_id for an access token
            async with self._get_http_client() as client:
                response = await client.post(
                    token_endpoint,
                    data=token_params,
                    auth=client_auth
                )

                if response.status_code != 200:
                    error_data = response.json()
                    retry_after = response.headers.get("Retry-After")
                    interval = int(retry_after) if retry_after is not None else None
                    raise PollingApiError(
                        error_data.get("error", "auth_req_id_error"),
                        error_data.get("error_description",
                                       "Failed to exchange auth_req_id"),
                        interval
                    )

                try:
                    token_response = response.json()
                except json.JSONDecodeError:
                    raise ApiError(
                        "invalid_response",
                        "Failed to parse token response as JSON"
                    )

                # Add required fields if they are missing
                if "expires_in" in token_response and "expires_at" not in token_response:
                    token_response["expires_at"] = int(
                        time.time()) + token_response["expires_in"]

                return token_response

        except Exception as e:
            if isinstance(e, (ApiError, PollingApiError, ConfigurationError)):
                raise
            raise AccessTokenError(
                AccessTokenErrorCode.AUTH_REQ_ID_ERROR,
                "There was an error while trying to exchange the auth_req_id for an access token.",
                e
            )

    # ============================================================================
    # USER LINKING / UNLINKING
    # Methods for linking and unlinking external identity provider accounts
    # to a user's Auth0 profile.
    # ============================================================================

    async def start_link_user(
        self,
        options,
        store_options: dict[str, Any] | None = None
    ):
        """
        Starts the user linking process, and returns a URL to redirect the user-agent to.

        Args:
            options: Options used to configure the user linking process.
            store_options: Optional options used to pass to the Transaction and State Store.

        Returns:
            URL to redirect the user to for authentication.

        Raises:
            EnterpriseConnectError: If the client is configured for Enterprise Connect.
        """


        state_data = await self._state_store.get(self._state_identifier, store_options)

        if not state_data or not state_data.get("id_token"):
            raise StartLinkUserError(
                "Unable to start the user linking process without a logged in user. Ensure to login using the SDK before starting the user linking process."
            )

        # Resolve domain for MCD
        origin_domain = await self._resolve_current_domain(store_options)

        # In resolver mode, reject sessions with mismatched domain
        if self._domain_resolver:
            if hasattr(state_data, "dict") and callable(state_data.dict):
                state_data = state_data.dict()
            session_domain = self._get_session_domain(state_data)
            if not session_domain:
                raise StartLinkUserError(
                    "Session domain does not match the current domain."
                )
            if self._normalize_url(session_domain) != self._normalize_url(origin_domain):
                raise StartLinkUserError(
                    "Session domain does not match the current domain."
                )

        # Generate PKCE and state for security
        code_verifier = PKCE.generate_code_verifier()
        state = PKCE.generate_random_string(32)

        # Build the URL for user linking
        link_user_url = await self._build_link_user_url(
            connection=options.get("connection"),
            connection_scope=options.get("connectionScope"),
            id_token=state_data["id_token"],
            code_verifier=code_verifier,
            state=state,
            authorization_params=options.get("authorization_params"),
            domain=origin_domain
        )

        # Store transaction data
        transaction_data = TransactionData(
            code_verifier=code_verifier,
            app_state=options.get("app_state"),
            domain=origin_domain,
        )

        await self._transaction_store.set(
            f"{self._transaction_identifier}:{state}",
            transaction_data,
            options=store_options
        )

        return link_user_url

    async def complete_link_user(
        self,
        url: str,
        store_options: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        """
        Completes the user linking process.

        Args:
            url: The URL from which the query params should be extracted
            store_options: Optional options for the stores

        Returns:
            Dictionary containing the original app state

        Raises:
            EnterpriseConnectError: If the client is configured for Enterprise Connect.
        """
        # We can reuse the interactive login completion since the flow is similar
        result = await self.complete_interactive_login(url, store_options)

        # Return just the app state as specified
        return {
            "app_state": result.get("app_state")
        }

    async def start_unlink_user(
        self,
        options,
        store_options: dict[str, Any] | None = None
    ):
        """
        Starts the user unlinking process, and returns a URL to redirect the user-agent to.

        Args:
            options: Options used to configure the user unlinking process.
            store_options: Optional options used to pass to the Transaction and State Store.

        Returns:
            URL to redirect the user to for authentication.

        Raises:
            EnterpriseConnectError: If the client is configured for Enterprise Connect.
        """
        state_data = await self._state_store.get(self._state_identifier, store_options)

        if not state_data or not state_data.get("id_token"):
            raise StartLinkUserError(
                "Unable to start the user linking process without a logged in user. Ensure to login using the SDK before starting the user linking process."
            )

        # Resolve domain for MCD
        origin_domain = await self._resolve_current_domain(store_options)

        # In resolver mode, reject sessions with mismatched domain
        if self._domain_resolver:
            if hasattr(state_data, "dict") and callable(state_data.dict):
                state_data = state_data.dict()
            session_domain = self._get_session_domain(state_data)
            if not session_domain:
                raise StartLinkUserError(
                    "Session domain does not match the current domain."
                )
            if self._normalize_url(session_domain) != self._normalize_url(origin_domain):
                raise StartLinkUserError(
                    "Session domain does not match the current domain."
                )

        # Generate PKCE and state for security
        code_verifier = PKCE.generate_code_verifier()
        state = PKCE.generate_random_string(32)

        # Build the URL for user linking
        link_user_url = await self._build_unlink_user_url(
            connection=options.get("connection"),
            id_token=state_data["id_token"],
            code_verifier=code_verifier,
            state=state,
            authorization_params=options.get("authorization_params"),
            domain=origin_domain
        )

        # Store transaction data
        transaction_data = TransactionData(
            code_verifier=code_verifier,
            app_state=options.get("app_state"),
            domain=origin_domain,
        )

        await self._transaction_store.set(
            f"{self._transaction_identifier}:{state}",
            transaction_data,
            options=store_options
        )

        return link_user_url

    async def complete_unlink_user(
        self,
        url: str,
        store_options: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        """
        Completes the user unlinking process.

        Args:
            url: The URL from which the query params should be extracted
            store_options: Optional options for the stores

        Returns:
            Dictionary containing the original app state

        Raises:
            EnterpriseConnectError: If the client is configured for Enterprise Connect.
        """
        # We can reuse the interactive login completion since the flow is similar
        result = await self.complete_interactive_login(url, store_options)

        # Return just the app state as specified
        return {
            "app_state": result.get("app_state")
        }

    async def _build_link_user_url(
        self,
        connection: str,
        id_token: str,
        code_verifier: str,
        state: str,
        connection_scope: str | None = None,
        authorization_params: dict[str, Any] | None = None,
        domain: str | None = None
    ) -> str:
        """Build a URL for linking user accounts"""
        # Generate code challenge from verifier
        code_challenge = PKCE.generate_code_challenge(code_verifier)

        # Use provided domain or fall back to static domain
        resolved_domain = domain or self._domain
        metadata = await self._get_oidc_metadata_cached(resolved_domain)

        # Get authorization endpoint
        auth_endpoint = metadata.get("authorization_endpoint",
                                     f"https://{resolved_domain}/authorize")

        # Build params
        params = {
            "client_id": self._client_id,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
            "state": state,
            "requested_connection": connection,
            "requested_connection_scope": connection_scope,
            "response_type": "code",
            "id_token_hint": id_token,
            "scope": "openid link_account",
            "audience": "my-account"
        }

        # Add connection scope if provided
        if connection_scope:
            params["requested_connection_scope"] = connection_scope

        # Add any additional parameters
        if authorization_params:
            params.update(authorization_params)
        return URL.build_url(auth_endpoint, params)

    async def _build_unlink_user_url(
        self,
        connection: str,
        id_token: str,
        code_verifier: str,
        state: str,
        authorization_params: dict[str, Any] | None = None,
        domain: str | None = None
    ) -> str:
        """Build a URL for unlinking user accounts"""
        # Generate code challenge from verifier
        code_challenge = PKCE.generate_code_challenge(code_verifier)

        # Use provided domain or fall back to static domain
        resolved_domain = domain or self._domain
        metadata = await self._get_oidc_metadata_cached(resolved_domain)

        # Get authorization endpoint
        auth_endpoint = metadata.get("authorization_endpoint",
                                     f"https://{resolved_domain}/authorize")

        # Build params
        params = {
            "client_id": self._client_id,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
            "state": state,
            "requested_connection": connection,
            "response_type": "code",
            "id_token_hint": id_token,
            "scope": "openid unlink_account",
            "audience": "my-account"
        }
        # Add any additional parameters
        if authorization_params:
            params.update(authorization_params)

        return URL.build_url(auth_endpoint, params)

    # ============================================================================
    # FEDERATED CONNECTION TOKENS
    # Retrieves access tokens for federated identity provider connections
    # (e.g., Google, GitHub) using token exchange.
    # ============================================================================

    async def get_access_token_for_connection(
        self,
        options: dict[str, Any],
        store_options: dict[str, Any] | None = None
    ) -> str:
        """
        Retrieves an access token for a connection.

        This method attempts to obtain an access token for a specified connection.
        It first checks if a refresh token exists in the store.
        If no refresh token is found, it throws an `AccessTokenForConnectionError` indicating
        that the refresh token was not found.

        Args:
            options: Options for retrieving an access token for a connection.
            store_options: Optional options used to pass to the Transaction and State Store.

        Returns:
            The access token for the connection

        Raises:
            AccessTokenForConnectionError: If the access token was not found or
                there was an issue requesting the access token.
            EnterpriseConnectError: If the client is configured for Enterprise Connect.
        """


        state_data = await self._state_store.get(self._state_identifier, store_options)

        if state_data and hasattr(state_data, "dict") and callable(state_data.dict):
            state_data_dict = state_data.dict()
        else:
            state_data_dict = state_data or {}

        # In resolver mode, reject sessions with mismatched domain
        if self._domain_resolver:
            session_domain = self._get_session_domain(state_data_dict)
            if not session_domain:
                raise AccessTokenForConnectionError(
                    AccessTokenForConnectionErrorCode.MISSING_SESSION_DOMAIN,
                    "Session domain does not match the current domain."
                )
            current_domain = await self._resolve_current_domain(store_options)
            if self._normalize_url(session_domain) != self._normalize_url(current_domain):
                raise AccessTokenForConnectionError(
                    AccessTokenForConnectionErrorCode.DOMAIN_MISMATCH,
                    "Session domain does not match the current domain."
                )

        # Find existing connection token
        connection_token_set = None
        if state_data_dict and len(state_data_dict["connection_token_sets"]) > 0:
            for ts in state_data_dict.get("connection_token_sets"):
                if ts.get("connection") == options["connection"]:
                    connection_token_set = ts
                    break

        # If token is valid, return it
        if connection_token_set and connection_token_set.get("expires_at", 0) > time.time():
            return connection_token_set["access_token"]

        # Check for refresh token
        if not state_data_dict or not state_data_dict.get("refresh_token"):
            raise AccessTokenForConnectionError(
                AccessTokenForConnectionErrorCode.MISSING_REFRESH_TOKEN,
                "A refresh token was not found but is required to be able to retrieve an access token for a connection."
            )
        # Get new token for connection
        # Use session's domain for token exchange
        session_domain = state_data_dict.get("domain") or self._domain
        token_endpoint_response = await self.get_token_for_connection({
            "connection": options.get("connection"),
            "login_hint": options.get("login_hint"),
            "refresh_token": state_data_dict["refresh_token"],
            "domain": session_domain
        })

        # The session may have changed during the token exchange (another save, or a logout, on a
        # store that keeps sessions on the server), so build the update from a fresh read, not the
        # snapshot taken before it.
        current_state_data = await self._state_store.get(self._state_identifier, store_options)

        # The session is gone, so do not recreate it. The token is still returned.
        if not current_state_data:
            return token_endpoint_response["access_token"]

        if hasattr(current_state_data, "dict") and callable(current_state_data.dict):
            current_state_data_dict = current_state_data.dict()
        else:
            current_state_data_dict = current_state_data

        # A login can replace the session while the exchange runs. The token belongs to the user of
        # the first read, so it is not saved onto another session. The token is still returned.
        original_sid = (state_data_dict.get("internal") or {}).get("sid")
        current_sid = (current_state_data_dict.get("internal") or {}).get("sid")
        if current_sid != original_sid:
            return token_endpoint_response["access_token"]

        # Update state data with new token
        updated_state_data = State.update_state_data_for_connection_token_set(
            options, current_state_data_dict, token_endpoint_response)

        # Store updated state
        await self._state_store.set(self._state_identifier, updated_state_data, options=store_options)

        return token_endpoint_response["access_token"]

    async def get_token_for_connection(self, options: dict[str, Any]) -> dict[str, Any]:
        """
        Retrieves a token for a connection.

        Args:
            options: Options for retrieving an access token for a connection.
                Must include 'connection' and 'refresh_token' keys.
                May optionally include 'login_hint'.

        Raises:
            AccessTokenForConnectionError: If there was an issue requesting the access token.
            ConfigurationError: If no client authentication is configured.
            EnterpriseConnectError: If the client is configured for Enterprise Connect.

        Returns:
            Dictionary containing the token response with accessToken, expiresAt, and scope.
        """
        # Constants
        SUBJECT_TYPE_REFRESH_TOKEN = "urn:ietf:params:oauth:token-type:refresh_token"
        REQUESTED_TOKEN_TYPE_FEDERATED_CONNECTION_ACCESS_TOKEN = "http://auth0.com/oauth/token-type/federated-connection-access-token"
        GRANT_TYPE_FEDERATED_CONNECTION_ACCESS_TOKEN = "urn:auth0:params:oauth:grant-type:token-exchange:federated-connection-access-token"
        try:
            # Use session domain if provided, otherwise fallback to static domain
            domain = options.get("domain") or self._domain

            # Fetch OIDC metadata from the correct domain
            metadata = await self._get_oidc_metadata_cached(domain)

            token_endpoint = self._resolve_token_endpoint(metadata)
            if not token_endpoint:
                raise ApiError("configuration_error",
                               "Token endpoint missing in OIDC metadata")

            # Prepare parameters
            params = {
                "connection": options["connection"],
                "subject_token_type": SUBJECT_TYPE_REFRESH_TOKEN,
                "subject_token": options["refresh_token"],
                "requested_token_type": REQUESTED_TOKEN_TYPE_FEDERATED_CONNECTION_ACCESS_TOKEN,
                "grant_type": GRANT_TYPE_FEDERATED_CONNECTION_ACCESS_TOKEN,
                "client_id": self._client_id
            }

            # Add login_hint if provided
            if "login_hint" in options and options["login_hint"]:
                params["login_hint"] = options["login_hint"]

            issuer = metadata.get("issuer") or f"https://{domain}/"
            client_auth = self._apply_client_authentication(params, issuer)

            # Make the request
            async with self._get_http_client() as client:
                response = await client.post(
                    token_endpoint,
                    data=params,
                    auth=client_auth
                )

                if response.status_code != 200:
                    error_data = response.json() if response.headers.get(
                        "content-type") == "application/json" else {}
                    raise ApiError(
                        error_data.get("error", "connection_token_error"),
                        error_data.get(
                            "error_description", f"Failed to get token for connection: {response.status_code}")
                    )

                token_endpoint_response = response.json()

                return {
                    "access_token": token_endpoint_response.get("access_token"),
                    "expires_at": int(time.time()) + int(token_endpoint_response.get("expires_in", 3600)),
                    "scope": token_endpoint_response.get("scope", "")
                }

        except Exception as e:
            if isinstance(e, ConfigurationError):
                raise
            if isinstance(e, ApiError):
                raise AccessTokenForConnectionError(
                    AccessTokenForConnectionErrorCode.API_ERROR,
                    str(e)
                )
            raise AccessTokenForConnectionError(
                AccessTokenForConnectionErrorCode.FETCH_ERROR,
                "There was an error while trying to retrieve an access token for a connection.",
                e
            )

    # ============================================================================
    # CONNECTED ACCOUNTS
    # Methods for managing third-party account connections via the My Account API.
    # Includes initiating connections, completing flows, and CRUD operations.
    # ============================================================================

    async def start_connect_account(
        self,
        options: ConnectAccountOptions,
        store_options: dict = None
    ) -> str:
        """
        Initiates the connect account flow for linking a third-party account to the user's profile.

        This method generates PKCE parameters, creates a transaction and calls the My Account API
        to create a connect account request, returning /connect url containing a ticket.

        Args:
            options: Options for retrieving an access token for a connection.
            store_options: Optional options used to pass to the Transaction and State Store.

        Returns:
            The a connect URL containing a ticket to redirect the user to.

        Raises:
            EnterpriseConnectError: If the client is configured for Enterprise Connect.
        """
        # Use the default redirect_uri if none is specified
        redirect_uri = options.redirect_uri or self._redirect_uri
        # Ensure we have a redirect_uri
        if not redirect_uri:
            raise MissingRequiredArgumentError("redirect_uri")

        # Generate PKCE code verifier and challenge
        code_verifier = PKCE.generate_code_verifier()
        code_challenge = PKCE.generate_code_challenge(code_verifier)

        state= PKCE.generate_random_string(32)

        connect_request = ConnectAccountRequest(
            connection=options.connection,
            scopes=options.scopes,
            redirect_uri = redirect_uri,
            code_challenge=code_challenge,
            code_challenge_method="S256",
            state=state,
            authorization_params=options.authorization_params
        )

        access_token = await self.get_access_token(
            audience=self._my_account_client.audience,
            scope="create:me:connected_accounts",
            store_options=store_options
        )
        connect_response = await self._my_account_client.connect_account(
            access_token=access_token,
            request=connect_request
        )

        # Build the transaction data to store
        transaction_data = TransactionData(
            code_verifier=code_verifier,
            app_state=options.app_state,
            auth_session=connect_response.auth_session,
            redirect_uri=redirect_uri
        )

        # Store the transaction data
        await self._transaction_store.set(
            f"{self._transaction_identifier}:{state}",
            transaction_data,
            options=store_options
        )

        parsedUrl = urlparse(connect_response.connect_uri)
        query = urlencode({"ticket": connect_response.connect_params.ticket})
        return urlunparse((parsedUrl.scheme, parsedUrl.netloc, parsedUrl.path, parsedUrl.params, query, parsedUrl.fragment))

    async def complete_connect_account(
        self,
        url: str,
        store_options: dict = None
    ) -> CompleteConnectAccountResponse:
        """
        Handles the redirect callback to complete the connect account flow for linking a third-party
        account to the user's profile.

        This works similar to the redirect from the login flow except it verifies the `connect_code`
        with the My Account API rather than the `code` with the Authorization Server.

        Args:
            url: The full callback URL including query parameters
            store_options: Optional options used to pass to the Transaction and State Store.

        Returns:
            A response from the connect account flow.

        Raises:
            EnterpriseConnectError: If the client is configured for Enterprise Connect.
        """
        # Parse the URL to get query parameters
        parsed_url = urlparse(url)
        query_params = parse_qs(parsed_url.query)

        # Get state parameter from the URL
        state = query_params.get("state", [""])[0]
        if not state:
            raise MissingRequiredArgumentError("state")

        # Get the authorization code from the URL
        connect_code = query_params.get("connect_code", [""])[0]
        if not connect_code:
            raise MissingRequiredArgumentError("connect_code")

        # Retrieve the transaction data using the state
        transaction_identifier = f"{self._transaction_identifier}:{state}"
        transaction_data = await self._transaction_store.get(transaction_identifier, options=store_options)

        if not transaction_data:
            raise MissingTransactionError()

        access_token = await self.get_access_token(
            audience=self._my_account_client.audience,
            scope="create:me:connected_accounts",
            store_options=store_options
        )

        request = CompleteConnectAccountRequest(
            auth_session=transaction_data.auth_session,
            connect_code=connect_code,
            redirect_uri=transaction_data.redirect_uri,
            code_verifier=transaction_data.code_verifier
        )
        try:
            response = await self._my_account_client.complete_connect_account(
                access_token=access_token, request=request)
            if transaction_data.app_state is not None:
                response.app_state = transaction_data.app_state
        finally:
            # Clean up transaction data
            await self._transaction_store.delete(transaction_identifier, options=store_options)

        return response

    async def list_connected_accounts(
        self,
        connection: str | None = None,
        from_param: str | None = None,
        take: int | None = None,
        store_options: dict = None
    ) -> ListConnectedAccountsResponse:
        """
        Retrieves a list of connected accounts for the authenticated user.

        Args:
            connection (str | None, optional): Filter results to a specific connection. Defaults to None.
            from_param (str | None, optional): A pagination token indicating where to start retrieving results, obtained from a prior request. Defaults to None.
            take (int | None, optional): The maximum number of connections to retrieve. Defaults to None.
            store_options: Optional options used to pass to the Transaction and State Store.

        Returns:
            ListConnectedAccountsResponse: The response object containing the list of connected accounts.

        Raises:
            Auth0Error: If there is an error retrieving the access token.
            MyAccountApiError: If the My Account API returns an error response.
            EnterpriseConnectError: If the client is configured for Enterprise Connect.
        """
        if take is not None and (not isinstance(take, int) or take < 1):
            raise InvalidArgumentError("take", "The 'take' parameter must be a positive integer.")

        access_token = await self.get_access_token(
            audience=self._my_account_client.audience,
            scope="read:me:connected_accounts",
            store_options=store_options
        )
        return await self._my_account_client.list_connected_accounts(
            access_token=access_token, connection=connection, from_param=from_param, take=take)

    async def delete_connected_account(
        self,
        connected_account_id: str,
        store_options: dict = None
    ) -> None:
        """
        Deletes a connected account.

        Args:
            connected_account_id (str): The ID of the connected account to delete.
            store_options: Optional options used to pass to the Transaction and State Store.

        Raises:
            Auth0Error: If there is an error retrieving the access token.
            MyAccountApiError: If the My Account API returns an error response.
            EnterpriseConnectError: If the client is configured for Enterprise Connect.
        """
        if not connected_account_id:
            raise MissingRequiredArgumentError("connected_account_id")

        access_token = await self.get_access_token(
            audience=self._my_account_client.audience,
            scope="delete:me:connected_accounts",
            store_options=store_options
        )
        await self._my_account_client.delete_connected_account(
            access_token=access_token, connected_account_id=connected_account_id)

    async def list_connected_account_connections(
        self,
        from_param: str | None = None,
        take: int | None = None,
        store_options: dict = None
    ) -> ListConnectedAccountConnectionsResponse:
        """
        Retrieves a list of available connections that can be used connected accounts for the authenticated user.

        Args:
            from_param (str | None, optional): A pagination token indicating where to start retrieving results, obtained from a prior request. Defaults to None.
            take (int | None, optional): The maximum number of connections to retrieve. Defaults to None.
            store_options: Optional options used to pass to the Transaction and State Store.

        Returns:
            ListConnectedAccountConnectionsResponse: The response object containing the list of connected account connections.

        Raises:
            Auth0Error: If there is an error retrieving the access token.
            MyAccountApiError: If the My Account API returns an error response.
            EnterpriseConnectError: If the client is configured for Enterprise Connect.
        """
        if take is not None and (not isinstance(take, int) or take < 1):
            raise InvalidArgumentError("take", "The 'take' parameter must be a positive integer.")

        access_token = await self.get_access_token(
            audience=self._my_account_client.audience,
            scope="read:me:connected_accounts",
            store_options=store_options
        )
        return await self._my_account_client.list_connected_account_connections(
            access_token=access_token, from_param=from_param, take=take)

    # ============================================================================
    # CUSTOM TOKEN EXCHANGE (RFC 8693)
    # Exchanges external custom tokens for Auth0 tokens.
    # ============================================================================

    async def custom_token_exchange(
        self,
        options: CustomTokenExchangeOptions,
        store_options: dict[str, Any] | None = None
    ) -> TokenExchangeResponse:
        """
        Exchanges a custom token for Auth0 tokens using RFC 8693.

        This method implements the OAuth 2.0 Token Exchange specification,
        allowing you to exchange external custom tokens for Auth0 access tokens.

        Args:
            options: Configuration for the token exchange
            store_options: Optional options used to pass to the Transaction and State Store.

        Returns:
            TokenExchangeResponse containing access_token and metadata

        Raises:
            CustomTokenExchangeError: If token exchange fails
            MissingRequiredArgumentError: If required parameters are missing
            ConfigurationError: If no client authentication is configured

        Example:
            ```python
            response = await client.custom_token_exchange(
                CustomTokenExchangeOptions(
                    subject_token="custom-token-value",
                    subject_token_type="urn:acme:mcp-token",
                    audience="https://api.example.com",
                    scope="read:data write:data"
                )
            )
            print(response.access_token)
            ```

        See:
            https://datatracker.ietf.org/doc/html/rfc8693
        """
        try:
            if not isinstance(options, CustomTokenExchangeOptions):
                options = CustomTokenExchangeOptions(**options)

            if not options.subject_token.strip():
                raise CustomTokenExchangeError(
                    CustomTokenExchangeErrorCode.INVALID_TOKEN_FORMAT,
                    "subject_token cannot be empty or whitespace-only"
                )
            if not options.subject_token_type.strip():
                raise CustomTokenExchangeError(
                    CustomTokenExchangeErrorCode.INVALID_TOKEN_FORMAT,
                    "subject_token_type cannot be empty or whitespace-only"
                )
            if options.subject_token.strip().startswith("Bearer "):
                raise CustomTokenExchangeError(
                    CustomTokenExchangeErrorCode.INVALID_TOKEN_FORMAT,
                    "subject_token should not include 'Bearer ' prefix"
                )
            if options.actor_token is not None and not options.actor_token.strip():
                raise CustomTokenExchangeError(
                    CustomTokenExchangeErrorCode.INVALID_TOKEN_FORMAT,
                    "actor_token cannot be empty or whitespace-only"
                )
            if options.actor_token and options.actor_token.strip().startswith("Bearer "):
                raise CustomTokenExchangeError(
                    CustomTokenExchangeErrorCode.INVALID_TOKEN_FORMAT,
                    "actor_token should not include 'Bearer ' prefix"
                )
            if options.actor_token and not options.actor_token_type:
                raise CustomTokenExchangeError(
                    CustomTokenExchangeErrorCode.MISSING_ACTOR_TOKEN_TYPE,
                    "actor_token_type is required when actor_token is provided"
                )
            if options.actor_token_type and not options.actor_token:
                raise CustomTokenExchangeError(
                    CustomTokenExchangeErrorCode.MISSING_ACTOR_TOKEN,
                    "actor_token is required when actor_token_type is provided"
                )

            # Resolve domain
            domain = await self._resolve_current_domain(store_options)
            metadata = await self._get_oidc_metadata_cached(domain)

            token_endpoint = self._resolve_token_endpoint(metadata)
            if not token_endpoint:
                raise ApiError("configuration_error", "Token endpoint missing in OIDC metadata")

            # Prepare token exchange parameters per RFC 8693
            params = {
                "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
                "client_id": self._client_id,
                "subject_token": options.subject_token,
                "subject_token_type": options.subject_token_type,
            }

            # Add optional parameters
            if options.audience:
                params["audience"] = options.audience

            if options.scope:
                params["scope"] = options.scope

            if options.actor_token:
                params["actor_token"] = options.actor_token
                params["actor_token_type"] = options.actor_token_type

            if options.organization:
                params["organization"] = options.organization

            # Merge additional authorization params
            if options.authorization_params:
                # Prevent override of critical parameters
                forbidden_params = {
                    "grant_type", "client_id", "subject_token", "subject_token_type",
                    "client_assertion", "client_assertion_type",
                }
                for key, value in options.authorization_params.items():
                    if key not in forbidden_params:
                        params[key] = value

            issuer = metadata.get("issuer") or f"https://{domain}/"
            client_auth = self._apply_client_authentication(params, issuer)

            # Make the token exchange request
            async with self._get_http_client() as client:
                response = await client.post(
                    token_endpoint,
                    data=params,
                    auth=client_auth
                )

                if response.status_code != 200:
                    error_data = response.json() if response.headers.get(
                        "content-type", "").startswith("application/json") else {}
                    raise CustomTokenExchangeError(
                        error_data.get("error", CustomTokenExchangeErrorCode.TOKEN_EXCHANGE_FAILED),
                        error_data.get("error_description", f"Token exchange failed: {response.status_code}")
                    )

                try:
                    token_data = response.json()
                except json.JSONDecodeError:
                    raise CustomTokenExchangeError(
                        CustomTokenExchangeErrorCode.INVALID_RESPONSE,
                        "Failed to parse token response as JSON"
                    )

                token_response = TokenExchangeResponse(**token_data)

                # Surface the actor claim for delegation exchanges. Best-effort:
                # a decode/verify hiccup must not fail an exchange the token
                # endpoint already accepted, so act stays None on any failure.
                if options.actor_token and token_response.id_token:
                    try:
                        jwks = await self._get_jwks_cached(domain, metadata)
                        claims = await self._verify_and_decode_jwt(
                            token_response.id_token, jwks, audience=self._client_id
                        )
                        # Apply the same normalized issuer check the login path uses
                        # before trusting any claim from the token.
                        if self._normalize_url(claims.get("iss", "")) == self._normalize_url(metadata.get("issuer")):
                            token_response.act = claims.get("act")
                    except (jwt.InvalidTokenError, ValueError, KeyError):
                        # Malformed/absent act claim only; other failures propagate.
                        token_response.act = None

                return token_response

        except ValidationError as e:
            raise CustomTokenExchangeError(
                CustomTokenExchangeErrorCode.INVALID_TOKEN_FORMAT,
                f"Token validation failed: {str(e)}"
            )
        except Exception as e:
            if isinstance(e, (CustomTokenExchangeError, ApiError, ConfigurationError)):
                raise
            raise CustomTokenExchangeError(
                CustomTokenExchangeErrorCode.TOKEN_EXCHANGE_FAILED,
                f"Token exchange failed: {str(e)}",
                e
            )

    async def login_with_custom_token_exchange(
        self,
        options: LoginWithCustomTokenExchangeOptions,
        store_options: dict[str, Any] | None = None
    ) -> LoginWithCustomTokenExchangeResult:
        """
        Performs token exchange and establishes a user session.

        This method combines custom_token_exchange() with session management,
        exchanging a custom token for Auth0 tokens and storing the session state.

        Args:
            options: Configuration for token exchange and login
            store_options: Optional options for state store (e.g., request/response for cookies)

        Returns:
            LoginWithCustomTokenExchangeResult containing session state

        Raises:
            CustomTokenExchangeError: If token exchange fails
            ApiError: If session management fails
            EnterpriseConnectError: If the client is configured for Enterprise Connect.

        Example:
            ```python
            result = await client.login_with_custom_token_exchange(
                LoginWithCustomTokenExchangeOptions(
                    subject_token="custom-token-value",
                    subject_token_type="urn:acme:mcp-token",
                    audience="https://api.example.com"
                ),
                store_options={"request": request, "response": response}
            )
            print(result.state_data["user"])
            ```

        See:
            https://datatracker.ietf.org/doc/html/rfc8693
        """
        try:
            # Perform token exchange
            exchange_options = CustomTokenExchangeOptions(
                subject_token=options.subject_token,
                subject_token_type=options.subject_token_type,
                audience=options.audience,
                scope=options.scope,
                actor_token=options.actor_token,
                actor_token_type=options.actor_token_type,
                organization=options.organization,
                authorization_params=options.authorization_params
            )

            token_response = await self.custom_token_exchange(exchange_options, store_options=store_options)

            # Resolve domain and fetch metadata for verification
            domain = await self._resolve_current_domain(store_options)
            metadata = await self._get_oidc_metadata_cached(domain)

            # Extract user claims from ID token if present
            user_claims = None
            sid = PKCE.generate_random_string(32)  # Default sid

            if token_response.id_token:
                # Fetch JWKS and verify ID token signature
                jwks = await self._get_jwks_cached(domain, metadata)
                try:
                    claims = await self._verify_and_decode_jwt(
                        token_response.id_token, jwks, audience=self._client_id
                    )

                    # Validate issuer against resolved domain
                    origin_issuer = metadata.get("issuer")
                    token_issuer = claims.get("iss", "")
                    if self._normalize_url(token_issuer) != self._normalize_url(origin_issuer):
                        raise IssuerValidationError(
                            "ID token issuer mismatch. Ensure your Auth0 domain is configured correctly."
                        )

                    # UserClaims allows extra fields, so any act claim in the
                    # verified id_token is carried onto the session user here.
                    user_claims = UserClaims.parse_obj(claims)
                    # Extract sid from token if available
                    sid = claims.get("sid", sid)
                except ValueError as e:
                    raise ApiError("jwks_key_not_found", str(e))
                except jwt.InvalidSignatureError as e:
                    raise ApiError(
                        "invalid_signature",
                        f"ID token signature verification failed: {str(e)}",
                        e
                    )
                except jwt.InvalidAudienceError as e:
                    raise ApiError(
                        "invalid_audience",
                        f"ID token audience mismatch. Expected: {self._client_id}: {str(e)}",
                        e
                    )
                except jwt.ExpiredSignatureError as e:
                    raise ApiError(
                        "token_expired",
                        f"ID token has expired: {str(e)}",
                        e
                    )
                except jwt.InvalidTokenError as e:
                    raise ApiError(
                        "invalid_token",
                        f"ID token verification failed: {str(e)}",
                        e
                    )

            # Determine audience for token set
            audience = options.audience or self.DEFAULT_AUDIENCE_STATE_KEY

            # Build token set
            token_set = TokenSet(
                audience=audience,
                access_token=token_response.access_token,
                scope=token_response.scope or options.scope or "",
                expires_at=int(time.time()) + token_response.expires_in
            )

            # Construct state data
            state_data = StateData(
                user=user_claims,
                id_token=token_response.id_token,
                refresh_token=token_response.refresh_token,
                token_sets=[token_set],
                domain=domain,
                internal={
                    "sid": sid,
                    "created_at": int(time.time())
                }
            )

            # Store session
            await self._state_store.set(self._state_identifier, state_data, options=store_options)
            await self._clear_anonymous_session_after_login(store_options)

            # Build result
            result = LoginWithCustomTokenExchangeResult(
                state_data=state_data.dict()
            )

            return result

        except Exception as e:
            if isinstance(e, (CustomTokenExchangeError, ApiError, IssuerValidationError)):
                raise
            raise CustomTokenExchangeError(
                CustomTokenExchangeErrorCode.TOKEN_EXCHANGE_FAILED,
                f"Login with custom token exchange failed: {str(e)}",
                e
            )

    # ============================================================================
    # SESSION TRANSFER TOKEN (STT)
    # Impersonation via Session Transfer, built on Custom Token Exchange.
    # ============================================================================

    async def _is_id_token_usable(self, token: str, store_options: dict[str, Any] | None) -> bool:
        """
        Verifies the agent session's ID token (signature + expiry) before using it as an actor.

        Full verification against JWKS - the same path the login callback uses - so an expired
        or tampered token is rejected client-side rather than sent to the server as a dud.
        """
        if not token:
            return False
        domain = await self._resolve_current_domain(store_options)
        metadata = await self._get_oidc_metadata_cached(domain)
        jwks = await self._get_jwks_cached(domain, metadata)
        try:
            # aud is the client_id for a standard Auth0 ID token.
            await self._verify_and_decode_jwt(token, jwks, audience=self._client_id)
            return True
        except (jwt.PyJWTError, ValueError):
            # Only token-level failures mean "unusable"; infra errors (JWKS fetch, domain
            # resolution) propagate above rather than being masked as ACTOR_UNAVAILABLE.
            return False

    async def _resolve_actor_token(
        self,
        actor_token: str | None,
        actor_token_type: str | None,
        store_options: dict[str, Any] | None
    ) -> tuple[str, str]:
        """
        Resolves the (actor_token, actor_token_type) pair for a session transfer request.

        Raises:
            CustomTokenExchangeError(ACTOR_UNAVAILABLE): if no usable actor can be resolved.
        """
        # Explicit actor wins; a passed-but-blank value is a bug, not a fallback signal.
        if actor_token is not None:
            if not actor_token.strip():
                raise CustomTokenExchangeError(
                    CustomTokenExchangeErrorCode.INVALID_TOKEN_FORMAT,
                    "actor_token cannot be empty or whitespace-only"
                )
            return actor_token, (actor_token_type or ID_TOKEN_TYPE)

        # Otherwise source it from the agent's session ID token.
        state_data = await self._state_store.get(self._state_identifier, store_options)
        if state_data and hasattr(state_data, "dict") and callable(state_data.dict):
            state_data = state_data.dict()
        state_data = state_data or {}

        # In resolver mode, don't source the actor from a session on a different domain.
        if self._domain_resolver:
            session_domain = self._get_session_domain(state_data)
            current_domain = await self._resolve_current_domain(store_options)
            if not session_domain or self._normalize_url(session_domain) != self._normalize_url(current_domain):
                raise CustomTokenExchangeError(
                    CustomTokenExchangeErrorCode.ACTOR_UNAVAILABLE,
                    "No usable actor token: the agent session is on a different domain."
                )

        session_id_token = state_data.get("id_token")

        # Refresh a stale (or missing) ID token when the agent session has a refresh token.
        if not await self._is_id_token_usable(session_id_token, store_options) and state_data.get("refresh_token"):
            refresh_domain = self._get_session_domain(state_data) or await self._resolve_current_domain(store_options)
            try:
                refreshed = await self.get_token_by_refresh_token({
                    "refresh_token": state_data["refresh_token"],
                    "domain": refresh_domain,
                })
            except (ApiError, AccessTokenError):
                # A genuine refresh failure means no usable actor; unexpected errors propagate.
                refreshed = None
            if refreshed:
                updated_state_data = State.update_state_data(
                    self.DEFAULT_AUDIENCE_STATE_KEY, state_data, refreshed)
                await self._state_store.set(self._state_identifier, updated_state_data, options=store_options)
                session_id_token = refreshed.get("id_token") or session_id_token

        if await self._is_id_token_usable(session_id_token, store_options):
            return session_id_token, ID_TOKEN_TYPE

        raise CustomTokenExchangeError(
            CustomTokenExchangeErrorCode.ACTOR_UNAVAILABLE,
            "No usable actor token: pass actor_token or ensure the agent has a valid session."
        )

    async def request_session_transfer_token(
        self,
        subject_token: str,
        subject_token_type: str,
        actor_token: str | None = None,
        actor_token_type: str | None = None,
        scope: str | None = None,
        organization: str | None = None,
        store_options: dict[str, Any] | None = None
    ) -> SessionTransferTokenResult:
        """
        Requests a Session Transfer Token (STT) for impersonation via session transfer.

        Performs a custom token exchange against the session_transfer audience. The returned
        STT is opaque and single-use; hand it to build_session_transfer_redirect and do not
        decode or store it. The act claim is not on this result.

        Args:
            subject_token: Your proof of which customer to impersonate (validated by your Action)
            subject_token_type: The subject token type URI routing to your CTE Profile
            actor_token: The acting party's token; optional. Defaults to the agent session's ID token
            actor_token_type: Type URI of the actor token; defaults to the ID token URN
            scope: Space-delimited list of scopes (optional)
            organization: Organization identifier (optional)
            store_options: Optional options used to read the agent session and resolve the domain

        Returns:
            SessionTransferTokenResult containing the STT and its metadata

        Raises:
            CustomTokenExchangeError: If no actor can be resolved or the exchange fails
            InvalidArgumentError: If organization is provided but blank
            EnterpriseConnectError: If the client is configured for Enterprise Connect.
        """
        try:
            # Validate the subject up front - before any session read/refresh/network.
            if not subject_token or not subject_token.strip():
                raise CustomTokenExchangeError(
                    CustomTokenExchangeErrorCode.INVALID_TOKEN_FORMAT,
                    "subject_token cannot be empty or whitespace-only"
                )
            if not subject_token_type or not subject_token_type.strip():
                raise CustomTokenExchangeError(
                    CustomTokenExchangeErrorCode.INVALID_TOKEN_FORMAT,
                    "subject_token_type cannot be empty or whitespace-only"
                )

            if organization is not None and not organization.strip():
                raise InvalidArgumentError("organization", "organization must not be blank")

            actor_token, actor_token_type = await self._resolve_actor_token(
                actor_token, actor_token_type, store_options)

            # Build the session_transfer audience from the resolved request domain.
            domain = await self._resolve_current_domain(store_options)
            audience = f"urn:{domain}:session_transfer"

            options = CustomTokenExchangeOptions(
                subject_token=subject_token,
                subject_token_type=subject_token_type,
                audience=audience,
                scope=scope,
                actor_token=actor_token,
                actor_token_type=actor_token_type,
                organization=organization,
            )

            response = await self.custom_token_exchange(options, store_options)

            return SessionTransferTokenResult(
                session_transfer_token=response.access_token,
                # Return the server's value as-is; don't default to the STT URN, or a non-STT
                # response would be mislabelled as an STT.
                issued_token_type=response.issued_token_type or "",
                expires_in=response.expires_in,
                token_type=response.token_type,
                scope=response.scope,
            )
        except (CustomTokenExchangeError, InvalidArgumentError, ApiError):
            raise
        except Exception as e:
            raise CustomTokenExchangeError(
                CustomTokenExchangeErrorCode.TOKEN_EXCHANGE_FAILED,
                f"Session transfer token request failed: {str(e)}",
                e
            )

    def build_session_transfer_redirect(
        self,
        target_login_url: str,
        result: SessionTransferTokenResult,
        organization: str | None = None
    ) -> str:
        """
        Builds the redirect URL that hands the STT to the target app's login URL.

        target_login_url must be a trusted, app-controlled absolute https URL (http is allowed
        only for localhost/loopback) - the STT is a single-use credential and must not leak to an
        untrusted host.

        Args:
            target_login_url: The target app's login URL (absolute, https)
            result: The SessionTransferTokenResult from request_session_transfer_token
            organization: Organization identifier to forward (optional)

        Returns:
            A URL string with session_transfer_token (and organization) as query parameters

        Raises:
            MissingRequiredArgumentError: If target_login_url is missing or blank
            InvalidArgumentError: If target_login_url is not an absolute https URL, or organization is blank
            EnterpriseConnectError: If the client is configured for Enterprise Connect.
        """
        URL.validate_https_redirect_target(target_login_url, "target_login_url")

        params = {"session_transfer_token": result.session_transfer_token}
        if organization is not None:
            if not organization.strip():
                raise InvalidArgumentError("organization", "organization must not be blank")
            params["organization"] = organization

        return URL.build_url(target_login_url, params)

    # ============================================================================
    # MFA (Multi-Factor Authentication)
    # ============================================================================

    @property
    def mfa(self) -> MfaClient:
        """Access the MFA client for multi-factor authentication operations."""
        if self._enterprise_connect:
            raise EnterpriseConnectError(
                EnterpriseConnectErrorCode.NOT_SUPPORTED,
                "mfa is not supported in Enterprise Connect mode.",
            )
        return self._mfa_client

    # ============================================================================
    # PASSKEY AUTHENTICATION
    # ============================================================================

    async def passkey_signup_challenge(
        self,
        user_profile: PasskeyUserProfile | None = None,
        connection: str | None = None,
        organization: str | None = None,
        user_metadata: dict[str, Any] | None = None,
        store_options: dict[str, Any] | None = None,
        delivery_method: PasskeyDeliveryMethod | None = None,
        client_ip: str | None = None,
    ) -> PasskeySignupChallengeResponse:
        """
        Step 1 of 2: Initiate a passkey signup challenge (POST /passkey/register).

        Pass the returned authn_params_public_key to navigator.credentials.create(),
        then call signin_with_passkey() with the auth_session and credential result.

        Args:
            user_profile: Optional user profile data (email, name, username, etc.).
                          Use PasskeyUserProfile — supports extra fields for forward compatibility.
            connection: Auth0 database connection name (realm).
            organization: Auth0 organization ID or name.
            user_metadata: Optional custom metadata added at the root of the request body,
                           not nested inside user_profile (per Auth0 API spec).
            store_options: Optional options for domain resolution.
            delivery_method: Optional channel for the phone verification code, "text" or "voice".
            client_ip: Optional end user IP address, sent as the auth0-forwarded-for header.

        Returns:
            PasskeySignupChallengeResponse with auth_session, authn_params_public_key and,
            when the connection requires verification, verification_required.

        Raises:
            InvalidArgumentError: If delivery_method is set to a value other than "text" or "voice".
            PasskeyError: If the challenge request fails or the request is rate limited.
            EnterpriseConnectError: If the client is configured for Enterprise Connect.
        """
        if delivery_method is not None and delivery_method not in ("text", "voice"):
            raise InvalidArgumentError("delivery_method", "delivery_method must be 'text' or 'voice'")

        try:
            domain = await self._resolve_current_domain(store_options)

            resolved_org = organization or self._organization
            body: dict[str, Any] = {"client_id": self._client_id}
            if self._client_secret:
                body["client_secret"] = self._client_secret
            if user_profile:
                body["user_profile"] = user_profile.model_dump(exclude_none=True)
            if user_metadata:
                body["user_metadata"] = user_metadata
            if connection:
                body["realm"] = connection
            if resolved_org:
                body["organization"] = resolved_org
            if delivery_method:
                body["delivery_method"] = delivery_method

            async with self._get_http_client() as client:
                url = f"https://{domain}{self.PASSKEY_REGISTER_PATH}"
                headers = {FORWARDED_FOR_HEADER: client_ip} if client_ip else {}
                response = await client.post(url, json=body, headers=headers)

                if response.status_code != 200:
                    try:
                        error_data = response.json()
                    except (json.JSONDecodeError, ValueError):
                        error_data = None
                    if not isinstance(error_data, dict):
                        raise PasskeyError(
                            PasskeyErrorCode.CHALLENGE_FAILED,
                            f"Passkey signup challenge failed with status {response.status_code}",
                            **self._passkey_http_error_details(response),
                        )
                    raise PasskeyError(
                        error_data.get("error", PasskeyErrorCode.CHALLENGE_FAILED),
                        error_data.get("error_description", "Passkey signup challenge failed"),
                        **self._passkey_http_error_details(response),
                    )

                try:
                    data = response.json()
                except (json.JSONDecodeError, ValueError):
                    raise PasskeyError(
                        PasskeyErrorCode.INVALID_RESPONSE,
                        "Failed to parse passkey signup challenge response as JSON",
                    )

                return PasskeySignupChallengeResponse.model_validate(data)

        except Exception as e:
            if isinstance(e, (PasskeyError, MissingRequiredArgumentError, ValidationError)):
                raise
            raise PasskeyError(PasskeyErrorCode.CHALLENGE_FAILED, "Passkey signup challenge failed", e) from e

    async def passkey_login_challenge(
        self,
        username: str | None = None,
        connection: str | None = None,
        organization: str | None = None,
        store_options: dict[str, Any] | None = None,
        client_ip: str | None = None,
    ) -> PasskeyLoginChallengeResponse:
        """
        Step 1 of 2: Initiate a passkey login challenge (POST /passkey/challenge).

        Pass the returned authn_params_public_key to navigator.credentials.get(),
        then call signin_with_passkey() with the auth_session and credential result.

        Args:
            username: Deprecated and ignored. Auth0 rejects ``username`` on the
                passkey login challenge (the user is identified by the selected
                credential, not by a supplied username), so it is never forwarded.
                Retained for backward compatibility and will be removed in a future
                major release. Passing it emits a DeprecationWarning.
            connection: Auth0 database connection name (realm).
            organization: Auth0 organization ID or name.
            store_options: Optional options for domain resolution.
            client_ip: Optional end user IP address, sent as the auth0-forwarded-for header.

        Returns:
            PasskeyLoginChallengeResponse with auth_session and authn_params_public_key.

        Raises:
            PasskeyError: If the challenge request fails or the request is rate limited.
            EnterpriseConnectError: If the client is configured for Enterprise Connect.
        """
        if username is not None:
            warnings.warn(
                "The 'username' argument to passkey_login_challenge is ignored: Auth0 "
                "rejects 'username' on the passkey login challenge (the user is "
                "identified by the selected credential). It is retained for backward "
                "compatibility and will be removed in a future major release.",
                DeprecationWarning,
                stacklevel=2,
            )
        try:
            domain = await self._resolve_current_domain(store_options)

            resolved_org = organization or self._organization
            body: dict[str, Any] = {"client_id": self._client_id}
            if self._client_secret:
                body["client_secret"] = self._client_secret
            if connection:
                body["realm"] = connection
            if resolved_org:
                body["organization"] = resolved_org

            async with self._get_http_client() as client:
                url = f"https://{domain}{self.PASSKEY_CHALLENGE_PATH}"
                headers = {FORWARDED_FOR_HEADER: client_ip} if client_ip else {}
                response = await client.post(url, json=body, headers=headers)

                if response.status_code != 200:
                    try:
                        error_data = response.json()
                    except (json.JSONDecodeError, ValueError):
                        error_data = None
                    if not isinstance(error_data, dict):
                        raise PasskeyError(
                            PasskeyErrorCode.CHALLENGE_FAILED,
                            f"Passkey login challenge failed with status {response.status_code}",
                            **self._passkey_http_error_details(response),
                        )
                    raise PasskeyError(
                        error_data.get("error", PasskeyErrorCode.CHALLENGE_FAILED),
                        error_data.get("error_description", "Passkey login challenge failed"),
                        **self._passkey_http_error_details(response),
                    )

                try:
                    data = response.json()
                except (json.JSONDecodeError, ValueError):
                    raise PasskeyError(
                        PasskeyErrorCode.INVALID_RESPONSE,
                        "Failed to parse passkey login challenge response as JSON",
                    )

                return PasskeyLoginChallengeResponse.model_validate(data)

        except Exception as e:
            if isinstance(e, (PasskeyError, MissingRequiredArgumentError, ValidationError)):
                raise
            raise PasskeyError(PasskeyErrorCode.CHALLENGE_FAILED, "Passkey login challenge failed", e) from e

    @staticmethod
    def _passkey_http_error_details(response) -> dict:
        try:
            retry_after = int(response.headers.get("Retry-After"))
        except (TypeError, ValueError):
            retry_after = None  # missing, an HTTP date, or not a number
        if retry_after is not None and retry_after < 0:
            retry_after = None
        return {"status_code": response.status_code, "retry_after": retry_after}

    @staticmethod
    def _is_dpop_nonce_challenge(response) -> bool:
        try:
            data = response.json()
        except ValueError:
            return False
        return isinstance(data, dict) and data.get("error") in ("use_dpop_nonce", "invalid_dpop_proof")

    async def signin_with_passkey(
        self,
        auth_session: str,
        authn_response: PasskeyAuthResponse,
        store_options: dict[str, Any] | None = None,
        connection: str | None = None,
        organization: str | None = None,
        scope: str | None = None,
        audience: str | None = None,
        dpop_key: Optional["jwk.JWK"] = None,
        verification: dict[str, str | None] | None = None,
        client_ip: str | None = None,
    ) -> PasskeyLoginResult:
        """
        Completes passkey authentication by exchanging the WebAuthn assertion
        for tokens and establishing a server-side session.

        This is step 2 of 2: call passkey_signup_challenge or passkey_login_challenge
        first to obtain auth_session and the WebAuthn challenge options.

        Args:
            auth_session: Session credential from passkey_signup_challenge or passkey_login_challenge.
            authn_response: Serialized WebAuthn credential from navigator.credentials.create/get.
            store_options: Options passed to the state store (e.g., request/response for cookies).
                           Passed through to the store on every call.
            connection: Auth0 database connection name (realm).
            organization: Auth0 organization ID or name.
            scope: OAuth2 scope string.
            audience: Target API audience.
            dpop_key: Optional EC P-256 JWK for DPoP-bound token exchange. When provided,
                      attaches a DPoP proof header so Auth0 issues a DPoP-bound token
                      (token_type: DPoP). Required when the tenant mandates DPoP binding.
            verification: Optional signup codes keyed by "email" or "phone", not used for login.
            client_ip: Optional end user IP address, sent as the auth0-forwarded-for header.

        Returns:
            PasskeyLoginResult containing state_data with user claims and token sets,
            consistent with complete_interactive_login and login_with_custom_token_exchange.

        Raises:
            MissingRequiredArgumentError: If auth_session or authn_response is missing.
            ConfigurationError: If dpop_key is combined with use_mtls. DPoP and mTLS
                use incompatible token-binding mechanisms and cannot be used together.
            InvalidArgumentError: If verification has a key other than "email" or "phone",
                or a code that is not a string.
            PasskeyError: If token exchange or session creation fails, or the request is
                rate limited.
            MfaRequiredError: If the tenant requires step-up MFA after the passkey sign-in.
            ApiError: If the ID token fails signature, audience, expiry or JWKS validation.
            IssuerValidationError: If the ID token issuer does not match the tenant.
            OrganizationTokenValidationError: If an organization was requested but the
                token response included no ID token, or the ID token's org claim does
                not match.
            EnterpriseConnectError: If the client is configured for Enterprise Connect.
        """
        if not auth_session:
            raise MissingRequiredArgumentError("auth_session")
        if authn_response is None:
            raise MissingRequiredArgumentError("authn_response")
        if self._use_mtls and dpop_key is not None:
            raise ConfigurationError(
                "dpop_key cannot be combined with use_mtls. DPoP and mTLS bind tokens "
                "differently. DPoP would take precedence and the token would not be "
                "certificate-bound."
            )
        if verification is not None and not isinstance(verification, dict):
            raise InvalidArgumentError(
                "verification", "verification must be a dict keyed by 'email' or 'phone'"
            )
        verification_codes: dict[str, str] = {}
        for identifier, code in (verification or {}).items():
            if identifier not in self.PASSKEY_VERIFICATION_IDENTIFIERS:
                raise InvalidArgumentError(
                    "verification", "verification keys must be 'email' or 'phone'"
                )
            if code is not None and not isinstance(code, str):
                raise InvalidArgumentError(
                    "verification", f"the '{identifier}' verification code must be a string"
                )
            if code and code.strip():
                verification_codes[identifier] = code

        try:
            domain = await self._resolve_current_domain(store_options)
            metadata = await self._get_oidc_metadata_cached(domain)

            token_endpoint = self._resolve_token_endpoint(metadata)
            if not token_endpoint:
                raise PasskeyError(PasskeyErrorCode.TOKEN_EXCHANGE_FAILED, "Token endpoint missing in OIDC metadata")

            resolved_org = organization or self._organization
            body: dict[str, Any] = {
                "grant_type": self.GRANT_TYPE_PASSKEY,
                "client_id": self._client_id,
                "auth_session": auth_session,
                "authn_response": authn_response.model_dump(by_alias=True, exclude_none=True),
            }
            # Passkey signin allows public clients, so only authenticate when configured.
            if self._client_secret or self._client_assertion_signing_key:
                issuer = metadata.get("issuer") or f"https://{domain}/"
                self._apply_client_authentication(body, issuer, in_body=True)
            if connection:
                body["realm"] = connection
            if resolved_org:
                body["organization"] = resolved_org
            if scope:
                body["scope"] = scope
            if audience:
                body["audience"] = audience
            if verification_codes:
                body["verification"] = verification_codes

            async with self._get_http_client() as client:
                headers = {FORWARDED_FOR_HEADER: client_ip} if client_ip else {}
                if dpop_key is not None:
                    headers["DPoP"] = make_dpop_proof_for_token_endpoint(
                        dpop_key, "POST", token_endpoint
                    )
                response = await client.post(token_endpoint, json=body, headers=headers)

                # RFC 9449 nonce challenge: HTTP 400 or 401 with error use_dpop_nonce or
                # invalid_dpop_proof (expired proof) and DPoP-Nonce.
                if (
                    dpop_key is not None
                    and response.status_code in (400, 401)
                    and response.headers.get("DPoP-Nonce")
                    and self._is_dpop_nonce_challenge(response)
                ):
                    nonce = response.headers["DPoP-Nonce"]
                    headers["DPoP"] = make_dpop_proof_for_token_endpoint(
                        dpop_key, "POST", token_endpoint, nonce=nonce
                    )
                    response = await client.post(token_endpoint, json=body, headers=headers)

                if response.status_code != 200:
                    try:
                        error_data = response.json()
                    except (json.JSONDecodeError, ValueError):
                        error_data = None
                    if not isinstance(error_data, dict):
                        raise PasskeyError(
                            PasskeyErrorCode.TOKEN_EXCHANGE_FAILED,
                            f"Passkey token exchange failed with status {response.status_code}",
                            **self._passkey_http_error_details(response),
                        )
                    error_code = error_data.get("error", PasskeyErrorCode.TOKEN_EXCHANGE_FAILED)
                    if error_code == "mfa_required":
                        # Passkey grant persists the pending token here so the
                        # challenge/verify routes can retrieve it server-side.
                        # Returns only when no mfa_token is present.
                        await self._mfa_client._raise_mfa_required(
                            error_data,
                            audience=audience or self.DEFAULT_AUDIENCE_STATE_KEY,
                            scope=scope or "",
                            default_description="Multifactor authentication required",
                            store_pending=True,
                            store_options=store_options,
                        )
                    raise PasskeyError(
                        error_code,
                        error_data.get("error_description", "Passkey token exchange failed"),
                        auth_session=error_data.get("auth_session"),
                        verification_required=error_data.get("verification_required"),
                        **self._passkey_http_error_details(response),
                    )

                try:
                    token_data = response.json()
                except (json.JSONDecodeError, ValueError):
                    raise PasskeyError(
                        PasskeyErrorCode.INVALID_RESPONSE, "Failed to parse passkey token response as JSON"
                    )

                # Add required fields if they are missing
                if "expires_in" in token_data and "expires_at" not in token_data:
                    token_data["expires_at"] = int(time.time()) + token_data["expires_in"]

                token_response = PasskeyTokenResponse.model_validate(token_data)

                token_is_dpop = token_response.token_type.lower() == "dpop"
                if dpop_key is not None and not token_is_dpop:
                    raise PasskeyError(
                        PasskeyErrorCode.TOKEN_EXCHANGE_FAILED,
                        f"DPoP token binding failed: expected token_type 'DPoP', "
                        f"got '{token_response.token_type}'",
                    )
                if dpop_key is None and token_is_dpop:
                    # Server issued a DPoP-bound token but no proof key was
                    # supplied — we cannot prove possession on later calls, so
                    # storing it as Bearer would silently fail open. Reject.
                    raise PasskeyError(
                        PasskeyErrorCode.TOKEN_EXCHANGE_FAILED,
                        "Server returned a DPoP-bound token but no dpop_key was "
                        "provided; pass dpop_key to signin_with_passkey to bind it",
                    )

            if resolved_org and not token_response.id_token:
                raise OrganizationTokenValidationError(
                    "Organization was requested but the token response included no ID token; "
                    "cannot verify organization membership"
                )

            # Extract user claims from ID token if present
            user_claims = None
            sid = PKCE.generate_random_string(32)
            if token_response.id_token:
                jwks = await self._get_jwks_cached(domain, metadata)
                try:
                    claims = await self._verify_and_decode_jwt(
                        token_response.id_token, jwks, audience=self._client_id
                    )
                    origin_issuer = metadata.get("issuer")
                    if not origin_issuer:
                        raise IssuerValidationError(
                            "Issuer missing from OIDC metadata. Cannot validate ID token issuer."
                        )
                    token_issuer = claims.get("iss", "")
                    if self._normalize_url(token_issuer) != self._normalize_url(origin_issuer):
                        raise IssuerValidationError(
                            "ID token issuer mismatch. Ensure your Auth0 domain is configured correctly."
                        )
                    if resolved_org:
                        validate_org_claims(claims, resolved_org)
                    user_claims = UserClaims.model_validate(claims)
                    sid = claims.get("sid", sid)
                except ValueError as e:
                    raise ApiError("jwks_key_not_found", str(e))
                except jwt.InvalidSignatureError as e:
                    raise ApiError("invalid_signature", f"ID token signature verification failed: {str(e)}", e)
                except jwt.InvalidAudienceError as e:
                    raise ApiError("invalid_audience", f"ID token audience mismatch: {str(e)}", e)
                except jwt.ExpiredSignatureError as e:
                    raise ApiError("token_expired", f"ID token has expired: {str(e)}", e)
                except jwt.InvalidTokenError as e:
                    raise ApiError("invalid_token", f"ID token verification failed: {str(e)}", e)

            # Build token set and session state
            token_set = TokenSet(
                audience=audience or self.DEFAULT_AUDIENCE_STATE_KEY,
                access_token=token_response.access_token,
                scope=token_response.scope or scope or "",
                expires_at=token_response.expires_at,
            )
            state_data = StateData(
                user=user_claims,
                id_token=token_response.id_token,
                refresh_token=token_response.refresh_token,
                token_sets=[token_set],
                domain=domain,
                internal={"sid": sid, "created_at": int(time.time())},
            )

            await self._state_store.set(self._state_identifier, state_data, options=store_options)
            await self._clear_anonymous_session_after_login(store_options)

            return PasskeyLoginResult(state_data=state_data.model_dump())

        except Exception as e:
            if isinstance(e, (PasskeyError, MissingRequiredArgumentError, ValidationError, ApiError, IssuerValidationError, MfaRequiredError, OrganizationTokenValidationError)):
                raise
            raise PasskeyError(PasskeyErrorCode.TOKEN_EXCHANGE_FAILED, "Passkey sign-in failed", e) from e

    # ============================================================================
    # Passwordless (embedded login)
    # ============================================================================

    @property
    def passwordless(self) -> PasswordlessClient:
        """Access the passwordless client for embedded passwordless operations."""
        if self._enterprise_connect:
            raise EnterpriseConnectError(
                EnterpriseConnectErrorCode.NOT_SUPPORTED,
                "passwordless is not supported in Enterprise Connect mode.",
            )
        return self._passwordless_client

    # ============================================================================
    # Enterprise Connect (embedded login)
    # ============================================================================

    async def _is_federated_domain(
        self, email_domain: str, store_options: dict[str, Any] | None = None
    ) -> bool:
        """
        Resolve whether an email domain is Auth0-managed for enterprise SSO.

        A routing hint only, backed by WebFinger. Fails closed to False on any
        error or non-200/non-404 response. It is never an authorization decision
        - org membership is still enforced after the callback.

        Args:
            email_domain: The email domain to check (case-insensitive).
            store_options: Per-request store options threaded to domain resolution.

        Returns:
            True only when Auth0 reports the domain as a managed OIDC issuer.
        """
        if not email_domain or not email_domain.strip():
            return False
        email_domain = email_domain.strip().lower()
        domain = await self._resolve_current_domain(store_options)
        cache_key = f"{domain}:{email_domain}"
        now = time.time()

        cached = self._webfinger_cache.get(cache_key)
        if cached and cached["expires_at"] > now:
            return cached["value"]

        params = {
            "resource": f"urn:auth0:discovery:domain:{email_domain}",
            "rel": WEBFINGER_ISSUER_REL,
        }
        try:
            async with self._get_http_client(timeout=5.0) as client:
                response = await client.get(
                    f"https://{domain}/.well-known/webfinger", params=params
                )
        except httpx.HTTPError:
            return False

        if response.status_code == 429:
            warnings.warn(
                "WebFinger discovery was rate-limited; treating the domain as "
                "not federated for this request.",
                stacklevel=2,
            )

        if response.status_code == 200:
            self._cache_webfinger_result(cache_key, True, now + WEBFINGER_CACHE_TTL_FOUND)
            return True
        if response.status_code == 404:
            self._cache_webfinger_result(cache_key, False, now + WEBFINGER_CACHE_TTL_NOT_FOUND)
            return False
        return False

    def _cache_webfinger_result(self, key: str, value: bool, expires_at: float) -> None:
        """Store a discovery result under a bounded FIFO cache."""
        self._webfinger_cache[key] = {"value": value, "expires_at": expires_at}
        self._webfinger_cache.move_to_end(key)
        while len(self._webfinger_cache) > WEBFINGER_CACHE_MAX_ENTRIES:
            self._webfinger_cache.popitem(last=False)

    async def start_enterprise_login(
        self,
        options: StartEnterpriseLoginOptions,
        store_options: dict[str, Any] | None = None,
    ) -> str | None:
        """
        Begin an Enterprise Connect login from an email address.

        Runs WebFinger discovery on the email domain. When the domain is managed,
        builds an authorization URL with the email as `login_hint` so Auth0 can
        resolve the connection and organization. When it is not managed, returns
        None so the caller can fall back to its own login. A static client-level
        organization is never forwarded - Auth0 resolves it from the email.

        Args:
            options: Enterprise login options carrying the user's email.
            store_options: Per-request store options threaded through the flow.

        Returns:
            The authorization URL to redirect to, or None when the domain is not
            managed by Auth0.

        Raises:
            MissingRequiredArgumentError: If no email is provided.
            InvalidArgumentError: If the email is not a valid address.
        """
        if options is None or not getattr(options, "email", None):
            raise MissingRequiredArgumentError("email")
        email = options.email.strip()
        if "@" not in email or email.startswith("@") or email.endswith("@"):
            raise InvalidArgumentError("email", "A valid email address is required.")
        email_domain = email.rsplit("@", 1)[1].lower()

        if not await self._is_federated_domain(email_domain, store_options):
            return None

        auth_params = dict(options.authorization_params or {})
        auth_params["login_hint"] = email
        login_options = StartInteractiveLoginOptions(
            pushed_authorization_requests=options.pushed_authorization_requests,
            app_state=options.app_state,
            authorization_params=auth_params,
            organization=options.organization,
            invitation=options.invitation,
        )
        return await self.start_interactive_login(login_options, store_options)

    # ============================================================================
    # ANONYMOUS SESSIONS
    # ============================================================================

    @property
    def anonymous(self) -> AnonymousClient:
        """Access the anonymous sessions client for pre-login anon@ identity operations."""
        return self._anonymous_client


async def is_federated_domain(domain: str, email_domain: str, timeout: float = 5.0) -> bool:
    """
    Check whether an email domain is Auth0-managed for enterprise SSO via WebFinger.

    A stateless routing hint, not an authorization decision. Fails closed to False
    on any error or non-200/non-404 response. Prefer `ServerClient` in normal
    use, which caches results and resolves the domain per request. This standalone
    form is for callers that need a one-off check without a client instance.

    Args:
        domain: The Auth0 domain to query.
        email_domain: The email domain to check (case-insensitive).
        timeout: Per-request timeout in seconds.

    Returns:
        True only when Auth0 reports the domain as a managed OIDC issuer.
    """
    if not domain or not email_domain or not email_domain.strip():
        return False
    email_domain = email_domain.strip().lower()
    params = {
        "resource": f"urn:auth0:discovery:domain:{email_domain}",
        "rel": WEBFINGER_ISSUER_REL,
    }
    try:
        async with httpx.AsyncClient(
            headers=Telemetry.default().headers, timeout=timeout
        ) as client:
            response = await client.get(
                f"https://{domain}/.well-known/webfinger", params=params
            )
    except httpx.HTTPError:
        return False

    if response.status_code == 429:
        warnings.warn(
            "WebFinger discovery was rate-limited; treating the domain as not "
            "federated for this request.",
            stacklevel=2,
        )
    return response.status_code == 200
