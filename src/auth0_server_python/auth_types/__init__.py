"""
Type definitions for auth0-server-python SDK.
These Pydantic models provide type safety and validation for all SDK data structures.
"""

import re
import warnings
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

# Upper bound (Unix seconds) for a plausible session_expiry
SESSION_EXPIRY_MAX_PLAUSIBLE = 10_000_000_000

# Type aliases using Literal types. Used to validate caller-supplied input.
# Server-controlled response fields use plain str instead, so a new factor or
# challenge type (e.g. a future webauthn second factor) does not fail closed.
OobChannel = Literal["sms", "voice", "auth0", "email"]
ChallengeType = Literal["otp", "oob"]
EnrollmentType = Literal[
    "passkey", "email", "phone", "totp", "push-notification", "recovery-code", "password"
]
PreferredAuthMethod = Literal["sms", "voice"]
PasskeyDeliveryMethod = Literal["text", "voice"]

# Deprecated public aliases resolved lazily (PEP 562) so access emits a warning
# while imports keep working. Remove in a future release.
_DEPRECATED_ALIASES = {
    "AuthenticatorType": (
        Literal["otp", "oob", "recovery-code"],
        "AuthenticatorType is deprecated and will be removed in a future release. "
        "AuthenticatorResponse.authenticator_type is now typed `str`; use `str` directly.",
    ),
}


def __getattr__(name: str):
    entry = _DEPRECATED_ALIASES.get(name)
    if entry is not None:
        value, message = entry
        warnings.warn(message, DeprecationWarning, stacklevel=2)
        return value
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


class UserClaims(BaseModel):
    """
    User profile information as returned by Auth0.
    Contains standard OIDC claims about the authenticated user.
    """

    sub: str
    name: str | None = None
    nickname: str | None = None
    given_name: str | None = None
    family_name: str | None = None
    picture: str | None = None
    email: str | None = None
    email_verified: bool | None = None
    org_id: str | None = None
    org_name: str | None = None
    # IPSIE SL1 claim: upstream IdP-asserted RP session ceiling (Unix seconds).
    session_expiry: int | None = None

    class Config:
        extra = "allow"  # Allow additional fields not defined in the model

    @field_validator("session_expiry", mode="before")
    @classmethod
    def _sanitize_session_expiry(cls, value: Any) -> int | None:
        if isinstance(value, bool) or not isinstance(value, int):
            return None
        if value <= 0 or value >= SESSION_EXPIRY_MAX_PLAUSIBLE:
            return None
        return value


class TokenSet(BaseModel):
    """
    Represents a set of tokens issued by Auth0.
    Contains the access token and related metadata.
    """

    audience: str
    access_token: str
    scope: str | None = None
    expires_at: int


class ConnectionTokenSet(TokenSet):
    """
    Token set specific to a connection.
    Extends TokenSet with connection-specific information.
    """

    connection: str
    login_hint: str


class InternalStateData(BaseModel):
    """
    Internal data used for managing state.
    Not meant to be accessed directly by SDK users.
    """

    sid: str
    created_at: int
    # IPSIE session_expiry ceiling (Unix seconds), stamped at session creation
    # from the ID token's session_expiry claim. None when the upstream IdP did
    # not assert one — in which case existing session behavior is unchanged.
    session_expires_at: int | None = None


class SessionData(BaseModel):
    """
    Represents a user session with Auth0.
    Contains user information and tokens.
    """

    user: UserClaims | None = None
    id_token: str | None = None
    refresh_token: str | None = None
    token_sets: list[TokenSet] = Field(default_factory=list)
    connection_token_sets: list[ConnectionTokenSet] = Field(default_factory=list)
    domain: str | None = None

    class Config:
        extra = "allow"  # Allow additional fields not defined in the model


class StateData(SessionData):
    """
    Complete state data stored in the state store.
    Extends SessionData with internal management information.
    """

    internal: InternalStateData


class TransactionData(BaseModel):
    """
    Represents data for an in-progress authentication transaction.
    Used during the authorization code flow to correlate requests.
    """

    audience: str | None = None
    # Interactive login sets this for PKCE. The passwordless magic-link
    # transaction has no verifier (plain auth-code exchange), so it stays None.
    code_verifier: str | None = None
    app_state: Any | None = None
    auth_session: str | None = None
    redirect_uri: str | None = None
    domain: str | None = None
    organization: str | None = None

    class Config:
        extra = "allow"  # Allow additional fields not defined in the model


class LogoutTokenClaims(BaseModel):
    """
    Claims expected in a logout token.
    Used for backchannel logout processing.
    """

    sub: str
    sid: str
    iss: str | None = None


class EncryptedStoreOptions(BaseModel):
    """
    Options for encrypted stores.
    Contains the secret used for encryption.
    """

    secret: str


class ServerClientOptionsBase(BaseModel):
    """
    Base options for configuring the Auth0 server client.
    Contains core settings required for all clients.
    """

    domain: str
    client_id: str
    client_secret: str
    client_assertion_signing_key: str | None = None
    client_assertion_signing_alg: str | None = None
    authorization_params: dict[str, Any] | None = Field(default_factory=dict)
    transaction_identifier: str | None = "_a0_tx"
    state_identifier: str | None = "_a0_session"
    custom_fetch: Any | None = None  # Function type hint would be more complex
    organization: str | None = None


class ServerClientOptionsWithSecret(ServerClientOptionsBase):
    """
    Client options using a secret for encryption.
    Extends base options with secret and duration settings.
    """

    secret: str
    state_absolute_duration: int | None = 259200  # 3 days in seconds


class StartInteractiveLoginOptions(BaseModel):
    """
    Options for starting the interactive login process.
    Configures how the authorization request is constructed.
    """

    pushed_authorization_requests: bool | None = False
    app_state: Any | None = None
    authorization_params: dict[str, Any] | None = None
    organization: str | None = None
    invitation: str | None = None


class StartEnterpriseLoginOptions(StartInteractiveLoginOptions):
    """
    Options for starting an Enterprise Connect login.
    Adds the user's email, used for WebFinger discovery and as the login hint.
    """

    email: str


class LogoutOptions(BaseModel):
    """
    Options for logout operations.
    Configures how the logout request is constructed.
    """

    return_to: str | None = None
    federated: bool | None = False


class CreateAnonymousSessionOptions(BaseModel):
    """Options bundle for create_session(), carrying audience, scope, and metadata."""

    model_config = ConfigDict(extra="forbid")

    audience: str | None = None
    scope: str | None = None
    metadata: dict[str, Any] | None = None


class AuthorizationParameters(BaseModel):
    """
    Parameters used in authorization requests.
    Based on standard OAuth2/OIDC parameters.
    """

    scope: str | None = None
    audience: str | None = None
    redirect_uri: str | None = None
    # Auth0 Experiment Center (A/B testing) override params, applied to this request only.
    # Pass any of them to hint a specific experiment, variation, or segment instead of the
    # automatic assignment. These are optional override hints, not a strict contract.
    experiment_id: str | None = None
    variation_id: str | None = None
    segment_id: str | None = None

    class Config:
        extra = "allow"  # Allow additional OAuth parameters


class AuthorizationDetails(BaseModel):
    """
    Authorization details returned from Auth0.
    Used for Resource Access Rights (RAR).
    """

    type: str
    actions: list[str] | None = None
    locations: list[str] | None = None
    datatypes: list[str] | None = None
    identifier: str | None = None

    class Config:
        extra = "allow"  # Allow additional fields not defined in the model


class LoginBackchannelOptions(BaseModel):
    """
    Options for Client-Initiated Backchannel Authentication.
    """

    binding_message: str
    login_hint: dict[str, str]  # Should contain a 'sub' field
    authorization_params: dict[str, Any] | None = None

    class Config:
        extra = "allow"  # Allow additional fields not defined in the model


class LoginBackchannelResult(BaseModel):
    """
    Result from Client-Initiated Backchannel Authentication.
    """

    authorization_details: list[AuthorizationDetails] | None = None


class AccessTokenForConnectionOptions(BaseModel):
    """
    Options for retrieving an access token for a specific connection.
    """

    connection: str
    login_hint: str | None = None


class StartLinkUserOptions(BaseModel):
    connection: str
    connection_scope: str | None = None
    authorization_params: dict[str, Any] | None = None
    app_state: Any | None = None


# =============================================================================
# Multiple Custom Domain
# =============================================================================


class DomainResolverContext(BaseModel):
    """
    Context passed to domain resolver function for MCD support.

    Contains request information needed to determine the correct Auth0 domain
    based on the incoming request's hostname or headers.

    Attributes:
        request_url: The full request URL (e.g., "https://a.my-app.com/auth/login")
        request_headers: Dictionary of request headers (e.g., {"host": "a.my-app.com", "x-forwarded-host": "..."})

    Example:
        async def domain_resolver(context: DomainResolverContext) -> str:
            host = context.request_headers.get('host', '').split(':')[0]
            return DOMAIN_MAP.get(host, DEFAULT_DOMAIN)
    """

    request_url: str | None = None
    request_headers: dict[str, str] | None = None


# =============================================================================
# Custom Token Exchange Types
# =============================================================================


class CustomTokenExchangeOptions(BaseModel):
    """
    Options for custom token exchange (RFC 8693).

    Args:
        subject_token: The security token being exchanged
        subject_token_type: Identifier indicating the token format
        audience: Logical name of target service (optional)
        scope: Space-delimited list of scopes (optional)
        actor_token: Security token representing the acting party (optional)
        actor_token_type: Type of actor token (required if actor_token present)
        organization: Organization identifier for the token exchange (optional)
        authorization_params: Additional OAuth parameters (optional)
    """

    subject_token: str
    subject_token_type: str
    audience: str | None = None
    scope: str | None = None
    actor_token: str | None = None
    actor_token_type: str | None = None
    organization: str | None = None
    authorization_params: dict[str, Any] | None = None


class TokenExchangeResponse(BaseModel):
    """
    Response from token exchange operation.

    Attributes:
        access_token: The issued access token
        token_type: Token type (typically "Bearer")
        expires_in: Token lifetime in seconds
        scope: Granted scopes (if different from requested)
        issued_token_type: Format of issued token
        id_token: OpenID Connect ID token (optional)
        refresh_token: Refresh token (optional)
        act: Actor claim for delegation/impersonation exchanges (optional)
    """

    access_token: str
    token_type: str = "Bearer"
    expires_in: int
    scope: str | None = None
    issued_token_type: str | None = None
    id_token: str | None = None
    refresh_token: str | None = None
    act: dict[str, Any] | None = None


class LoginWithCustomTokenExchangeOptions(BaseModel):
    """
    Options for logging in via custom token exchange.

    Combines token exchange parameters with session management.
    """

    subject_token: str
    subject_token_type: str
    audience: str | None = None
    scope: str | None = None
    actor_token: str | None = None
    actor_token_type: str | None = None
    organization: str | None = None
    authorization_params: dict[str, Any] | None = None


class LoginWithCustomTokenExchangeResult(BaseModel):
    """
    Result from login with custom token exchange.

    Contains session data established after token exchange.
    """

    state_data: dict[str, Any]
    authorization_details: list[AuthorizationDetails] | None = None


class SessionTransferTokenResult(BaseModel):
    """
    Response from a session transfer token (STT) request.

    Attributes:
        session_transfer_token: The opaque, single-use session transfer token
        issued_token_type: Format of issued token (the session-transfer URN)
        expires_in: Token lifetime in seconds
        token_type: Token type as returned by the server (typically "N_A")
        scope: Granted scopes (if returned)
    """

    session_transfer_token: str
    issued_token_type: str
    expires_in: int
    token_type: str | None = None
    scope: str | None = None


# =============================================================================
# Connected Accounts Types
# =============================================================================


# BASE & SHARED
class ConnectedAccountBase(BaseModel):
    id: str
    connection: str
    access_type: str
    scopes: list[str]
    created_at: str
    expires_at: str | None = None


# ENTITIES (What exists)
class ConnectedAccount(ConnectedAccountBase):
    id: str
    connection: str
    access_type: str
    scopes: list[str]
    created_at: str
    expires_at: str | None = None


class ConnectedAccountConnection(BaseModel):
    name: str
    strategy: str
    scopes: list[str] | None = None


# Connect Operations (How to connect)


class ConnectAccountOptions(BaseModel):
    connection: str
    redirect_uri: str | None = None
    scopes: list[str] | None = None
    app_state: Any | None = None
    authorization_params: dict[str, Any] | None = None


class ConnectAccountRequest(BaseModel):
    connection: str
    scopes: list[str] | None = None
    redirect_uri: str | None = None
    state: str | None = None
    code_challenge: str | None = None
    code_challenge_method: str | None = "S256"
    authorization_params: dict[str, Any] | None = None


class ConnectParams(BaseModel):
    ticket: str


class ConnectAccountResponse(BaseModel):
    auth_session: str
    connect_uri: str
    connect_params: ConnectParams
    expires_in: int


class CompleteConnectAccountRequest(BaseModel):
    auth_session: str
    connect_code: str
    redirect_uri: str
    code_verifier: str | None = None


class CompleteConnectAccountResponse(ConnectedAccountBase):
    app_state: Any | None = None


# Manage operations
class ListConnectedAccountsResponse(BaseModel):
    accounts: list[ConnectedAccount]
    next: str | None = None


class ListConnectedAccountConnectionsResponse(BaseModel):
    connections: list[ConnectedAccountConnection]
    next: str | None = None


# =============================================================================
# MFA Types
# =============================================================================


class AuthenticatorResponse(BaseModel):
    """Represents an MFA authenticator enrolled by a user."""

    model_config = ConfigDict(extra="allow")
    id: str
    # Server-controlled value; kept as str so a new factor type (e.g. a future
    # webauthn second factor) does not fail closed when Auth0 adds it.
    authenticator_type: str
    active: bool
    name: str | None = None
    oob_channel: OobChannel | None = None
    type: str | None = None
    phone_number: str | None = None
    created_at: str | None = None
    last_auth: str | None = None


# Enrollment Options


class EnrollOtpOptions(BaseModel):
    """Options for enrolling an OTP authenticator."""

    authenticator_types: list[str]
    mfa_token: str


class EnrollOobOptions(BaseModel):
    """Options for enrolling an OOB authenticator (SMS, Voice, Push)."""

    authenticator_types: list[str]
    oob_channels: list[OobChannel]
    phone_number: str | None = None
    mfa_token: str


class EnrollEmailOptions(BaseModel):
    """Options for enrolling an email authenticator."""

    authenticator_types: list[str]
    oob_channels: list[OobChannel]
    email: str | None = None
    mfa_token: str


EnrollAuthenticatorOptions = EnrollOtpOptions | EnrollOobOptions | EnrollEmailOptions


# Enrollment Responses


class OtpEnrollmentResponse(BaseModel):
    """Response when enrolling an OTP authenticator."""

    authenticator_type: Literal["otp"]
    secret: str
    barcode_uri: str
    recovery_codes: list[str] | None = None
    id: str | None = None


class OobEnrollmentResponse(BaseModel):
    """Response when enrolling an OOB authenticator."""

    authenticator_type: Literal["oob"]
    oob_channel: OobChannel
    oob_code: str | None = None
    barcode_uri: str | None = None
    binding_method: str | None = None
    recovery_codes: list[str] | None = None
    id: str | None = None


EnrollmentResponse = OtpEnrollmentResponse | OobEnrollmentResponse


# Challenge Types


class ChallengeOptions(BaseModel):
    """Options for initiating an MFA challenge."""

    challenge_type: ChallengeType
    authenticator_id: str | None = None
    mfa_token: str


class ChallengeResponse(BaseModel):
    """Response from initiating an MFA challenge."""

    model_config = ConfigDict(extra="allow")
    # Server-controlled value; kept as str so a new challenge type does not fail
    # closed when Auth0 adds it.
    challenge_type: str
    oob_code: str | None = None
    binding_method: str | None = None
    expires_in: int | None = None


# List Options


class ListAuthenticatorsOptions(BaseModel):
    """Options for listing MFA authenticators."""

    mfa_token: str


# Verify Types


class VerifyOtpOptions(BaseModel):
    """Verify with OTP code."""

    mfa_token: str
    otp: str


class VerifyOobOptions(BaseModel):
    """Verify with OOB code + binding code."""

    mfa_token: str
    oob_code: str
    binding_code: str


class VerifyRecoveryCodeOptions(BaseModel):
    """Verify with recovery code."""

    mfa_token: str
    recovery_code: str


VerifyMfaOptions = VerifyOtpOptions | VerifyOobOptions | VerifyRecoveryCodeOptions


class MfaVerifyResponse(BaseModel):
    """Response from MFA verification."""

    model_config = ConfigDict(extra="allow")
    access_token: str
    token_type: str = "Bearer"
    expires_in: int
    id_token: str | None = None
    refresh_token: str | None = None
    scope: str | None = None
    audience: str | None = None
    recovery_code: str | None = None


# MFA Requirements


class MfaRequirement(BaseModel):
    """A single MFA requirement entry."""

    type: str


class MfaRequirements(BaseModel):
    """MFA requirements from an mfa_required error response."""

    enroll: list[MfaRequirement] | None = None
    challenge: list[MfaRequirement] | None = None


# MFA Token Context (for encrypted storage)


class MfaTokenContext(BaseModel):
    """Internal context stored inside encrypted mfa_token."""

    mfa_token: str
    audience: str
    scope: str
    mfa_requirements: MfaRequirements | None = None
    created_at: int


# =============================================================================
# Passkey & MyAccount Authentication Methods Types
# =============================================================================


class PasskeyLoginResult(BaseModel):
    """
    Result from signin_with_passkey.

    Contains the session data established after the webauthn token exchange.
    Mirrors LoginWithCustomTokenExchangeResult — passkey sign-in is a complete
    login ceremony and creates a server-side session like every other login path.
    """

    state_data: dict[str, Any]


class PasskeyRpInfo(BaseModel):
    """Relying party identity for a WebAuthn ceremony."""

    id: str
    name: str


class PasskeyUserInfo(BaseModel):
    """User identity for a WebAuthn registration."""

    model_config = ConfigDict(populate_by_name=True)
    id: str
    name: str
    display_name: str | None = Field(None, alias="displayName")


class PasskeyPubKeyCredParam(BaseModel):
    """Public key type and algorithm the relying party accepts."""

    type: str
    alg: int


class PasskeyAuthenticatorSelection(BaseModel):
    """Authenticator requirements for a WebAuthn registration."""

    model_config = ConfigDict(populate_by_name=True)
    resident_key: str | None = Field(None, alias="residentKey")
    user_verification: str | None = Field(None, alias="userVerification")


class PasskeyPublicKeyOptions(BaseModel):
    """WebAuthn public key options to pass to the browser credentials API."""

    model_config = ConfigDict(populate_by_name=True, extra="allow")
    challenge: str
    rp: PasskeyRpInfo | None = None
    rp_id: str | None = Field(None, alias="rpId")
    user: PasskeyUserInfo | None = None
    pub_key_cred_params: list[PasskeyPubKeyCredParam] | None = Field(
        None, alias="pubKeyCredParams"
    )
    authenticator_selection: PasskeyAuthenticatorSelection | None = Field(
        None, alias="authenticatorSelection"
    )
    timeout: int | None = None
    user_verification: str | None = Field(None, alias="userVerification")


class EnrollAuthenticationMethodRequest(BaseModel):
    type: EnrollmentType
    email: str | None = None
    phone_number: str | None = None
    preferred_authentication_method: PreferredAuthMethod | None = None
    identity_user_id: str | None = None  # OAS: IdentityAuthenticationMethodBase.identity_user_id
    connection: str | None = None


class EnrollmentChallengeResponse(BaseModel):
    model_config = ConfigDict(extra="allow")
    authentication_method_id: str
    auth_session: str
    authn_params_public_key: PasskeyPublicKeyOptions | None = None


class PasskeyAuthResponse(BaseModel):
    """WebAuthn credential returned by the browser, passed to signin_with_passkey."""

    model_config = ConfigDict(populate_by_name=True)
    id: str
    raw_id: str = Field(alias="rawId")
    type: str
    authenticator_attachment: str | None = Field(None, alias="authenticatorAttachment")
    response: dict[str, str]
    client_extension_results: dict[str, Any] | None = Field(None, alias="clientExtensionResults")


class VerifyAuthenticationMethodRequest(BaseModel):
    auth_session: str
    authn_response: PasskeyAuthResponse | None = None
    otp_code: str | None = None
    recovery_code: str | None = None
    password: str | None = None


class AuthenticationMethod(BaseModel):
    model_config = ConfigDict(extra="allow")

    id: str
    type: str
    created_at: str
    confirmed: bool | None = None
    usage: list[str] | None = None
    identity_user_id: str | None = None
    credential_device_type: str | None = None
    credential_backed_up: bool | None = None
    key_id: str | None = None
    public_key: str | None = None
    transports: list[str] | None = None
    user_agent: str | None = None
    user_handle: str | None = None
    aaguid: str | None = None
    relying_party_id: str | None = None
    phone_number: str | None = None
    preferred_authentication_method: str | None = None
    email: str | None = None
    name: str | None = None
    last_password_reset: str | None = None


class UpdateAuthenticationMethodRequest(BaseModel):
    name: str | None = None
    preferred_authentication_method: str | None = None


class ListAuthenticationMethodsResponse(BaseModel):
    authentication_methods: list[AuthenticationMethod]


class Factor(BaseModel):
    model_config = ConfigDict(extra="allow")
    type: str
    usage: list[str] | None = None


class GetFactorsResponse(BaseModel):
    factors: list[Factor]


class PasskeyUserProfile(BaseModel):
    """User profile attributes sent with a passkey signup challenge."""

    model_config = ConfigDict(extra="allow")
    email: str | None = None
    name: str | None = None
    username: str | None = None
    phone_number: str | None = None
    given_name: str | None = None
    family_name: str | None = None
    nickname: str | None = None
    picture: str | None = None


class _PasskeyChallengeResponseBase(BaseModel):
    model_config = ConfigDict(hide_input_in_errors=True)
    auth_session: str = Field(repr=False)
    authn_params_public_key: PasskeyPublicKeyOptions


class PasskeySignupChallengeResponse(_PasskeyChallengeResponseBase):
    """Signup challenge, with verification_required set when the user must enter codes first. auth_session is hidden from repr and str."""

    verification_required: list[str] | None = None


class PasskeyLoginChallengeResponse(_PasskeyChallengeResponseBase):
    """Login challenge with the auth_session and WebAuthn options for the browser. auth_session is hidden from repr and str."""


class PasskeyTokenResponse(BaseModel):
    """Token endpoint response for the passkey grant."""

    model_config = ConfigDict(extra="allow", hide_input_in_errors=True)
    access_token: str
    token_type: str = "Bearer"
    expires_in: int
    expires_at: int
    scope: str | None = None
    id_token: str | None = None
    refresh_token: str | None = None


# =============================================================================
# Anonymous Session Types
# =============================================================================


class AnonymousSession(BaseModel):
    """Public result of create_session() and the renewal ladder."""

    access_token: str
    expires_at: int
    session_expires_at: int | None = None
    metadata: dict[str, Any] | None = None
    sub: str | None = None
    scope: str | None = None


class AnonymousSessionData(BaseModel):
    """Identity and metadata fields returned by AnonymousClient.get_session(), with no session_token."""

    sub: str | None = None
    metadata: dict[str, Any] | None = None
    created_at: int
    session_expires_at: int | None = None
    domain: str | None = None


class AnonymousTokenResponse(BaseModel):
    """Raw response from POST /anonymous/token."""

    access_token: str
    token_type: str = "Bearer"
    expires_in: int
    session_expires_in: int | None = None
    session_token: str | None = None
    scope: str | None = None


class AnonymousCreateTokenResponse(AnonymousTokenResponse):
    """Raw response from POST /anonymous/token on the create path."""

    session_token: str


class AnonymousTransferTokenResponse(BaseModel):
    """Raw response from POST /anonymous/token on the transfer-ticket path."""

    model_config = ConfigDict(extra="ignore")
    anon_transfer_token: str
    token_type: str | None = None
    expires_in: int | None = None


class AnonymousTokenSetEntry(BaseModel):
    """One cached access token for a specific audience/scope pair."""

    model_config = ConfigDict(extra="forbid")

    access_token: str
    expires_at: int
    audience: str | None = None
    scope: str | None = None
    granted_scope: str | None = None


class AnonymousSessionContext(BaseModel):
    """Internal context stored inside the encrypted anonymous session record, rejecting extra fields so a tampered payload raises on decrypt."""

    model_config = ConfigDict(extra="forbid")

    session_token: str
    token_sets: list[AnonymousTokenSetEntry] = Field(default_factory=list)
    session_expires_at: int | None = None
    metadata: dict[str, Any] | None = None
    created_at: int
    domain: str | None = None
    sub: str | None = None


# =============================================================================
# Passwordless Types
# =============================================================================

# Passwordless connection strategies (Legacy Passwordless connections).
PasswordlessConnection = Literal["email", "sms"]

# authParams keys the SDK owns and MUST NOT let a caller override for the
# magic-link flow. A caller-controlled redirect_uri/state would allow the
# emailed code+state to be redirected to an attacker (authorization-code
# interception). The PKCE/nonce/response_type keys are reserved (not set by
# the SDK for magic link, but never caller-overridable either).
PASSWORDLESS_RESERVED_AUTH_PARAMS = frozenset(
    {
        "client_id",
        "client_secret",
        "redirect_uri",
        "response_type",
        "state",
        "nonce",
        "code_challenge",
        "code_challenge_method",
    }
)

# Caller-supplied authParams keys the SDK will forward. This is an allowlist, so
# a key outside it is rejected and a future security-relevant authorize
# parameter cannot pass through silently on an SDK upgrade. Extend deliberately
# as new safe passthrough params are needed.
PASSWORDLESS_ALLOWED_AUTH_PARAMS = frozenset(
    {
        "audience",
        "login_hint",
        "ui_locales",
        "screen_hint",
        "prompt",
        "max_age",
        "acr_values",
        "scope",
    }
)

# Minimal BCP 47 language tag: primary subtag plus optional subtags.
_BCP47_LANGUAGE_RE = r"^[A-Za-z]{2,3}(-[A-Za-z0-9]{1,8})*$"
# E.164 phone number: '+' followed by up to 15 digits, first digit non-zero.
_E164_RE = re.compile(r"^\+[1-9]\d{1,14}$")


class _StartPasswordlessBase(BaseModel):
    """Shared options for starting a passwordless flow."""

    model_config = ConfigDict(extra="forbid")

    # BCP 47 tag (e.g. "fr", "en-US"). Forwarded as x-request-language to
    # localise the email/SMS template.
    language: str | None = None
    auth_params: dict[str, Any] | None = None
    captcha: str | None = None
    client_ip: str | None = None

    @field_validator("language")
    @classmethod
    def _validate_language(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if not re.match(_BCP47_LANGUAGE_RE, value):
            raise ValueError("language must be a valid BCP 47 tag (e.g. 'fr', 'en-US')")
        return value


class StartPasswordlessEmailOptions(_StartPasswordlessBase):
    """Options for starting an email passwordless flow (OTP code or magic link)."""

    connection: Literal["email"] = "email"
    email: str
    # "code" sends an email OTP. "link" sends a magic link.
    send: Literal["code", "link"] = "code"


class StartPasswordlessSmsOptions(_StartPasswordlessBase):
    """Options for starting an SMS passwordless (OTP) flow."""

    connection: Literal["sms"] = "sms"
    # E.164 format, e.g. "+14155550100".
    phone_number: str

    @field_validator("phone_number")
    @classmethod
    def _validate_phone_number(cls, value: str) -> str:
        if not _E164_RE.match(value):
            raise ValueError("phone_number must be in E.164 format (e.g. '+14155550100')")
        return value


StartPasswordlessOptions = StartPasswordlessEmailOptions | StartPasswordlessSmsOptions


class VerifyPasswordlessOtpOptions(BaseModel):
    """
    Options for verifying a passwordless OTP and establishing a session.

    Exactly one of ``email`` / ``phone_number`` must be provided and must
    match ``connection`` (email -> email, sms -> phone_number).
    """

    model_config = ConfigDict(extra="forbid")

    connection: PasswordlessConnection
    verification_code: str
    email: str | None = None
    phone_number: str | None = None
    scope: str | None = None
    audience: str | None = None
    client_ip: str | None = None

    @field_validator("phone_number")
    @classmethod
    def _validate_phone_number(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if not _E164_RE.match(value):
            raise ValueError("phone_number must be in E.164 format (e.g. '+14155550100')")
        return value

    @model_validator(mode="after")
    def _validate_identifier(self) -> "VerifyPasswordlessOtpOptions":
        if self.connection == "email":
            if not self.email:
                raise ValueError("email is required when connection='email'")
            if self.phone_number:
                raise ValueError("phone_number must not be set when connection='email'")
        else:  # sms
            if not self.phone_number:
                raise ValueError("phone_number is required when connection='sms'")
            if self.email:
                raise ValueError("email must not be set when connection='sms'")
        return self

    @property
    def username(self) -> str:
        """The Auth0 `username` value for the OTP grant (email or phone)."""
        return self.email if self.connection == "email" else self.phone_number


class PasswordlessStartResult(BaseModel):
    """Success payload from POST /passwordless/start."""

    id: str | None = Field(default=None, alias="_id")

    class Config:
        extra = "allow"
        populate_by_name = True
