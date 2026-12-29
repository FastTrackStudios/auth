//! Transport-agnostic auth commands.

use crate::config::CaptchaFlow;
use auth_proto::AuthSessionBundle;
use chrono::{DateTime, Utc};
use serde_json::Value;
use std::{future::Future, pin::Pin};
use uuid::Uuid;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreateEmailPasswordUser {
    pub email: String,
    pub password: String,
    pub name: Option<String>,
    pub username: Option<String>,
    pub image: Option<String>,
    pub metadata_json: Option<String>,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignInAnonymous {
    pub metadata_json: Option<String>,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignInUsername {
    pub username: String,
    pub password: String,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateUsername {
    pub session_token: String,
    pub username: String,
    pub display_username: Option<String>,
}

/// Set the session owner's display name / avatar.
///
/// `None` leaves a field untouched; `Some("")` clears it — a
/// distinction federated callers depend on, since "not mentioned" and
/// "deliberately cleared" must not become the same write.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateProfile {
    pub session_token: String,
    pub name: Option<String>,
    pub image: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkAnonymousEmailPassword {
    pub session_token: String,
    pub email: String,
    pub password: String,
    pub name: Option<String>,
    pub username: Option<String>,
    pub image: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CleanupAnonymousUsers {
    pub session_token: String,
    pub older_than_seconds: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CleanupAnonymousUsersResult {
    pub deleted: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreateSession {
    pub user_id: Uuid,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
    pub impersonated_by: Option<Uuid>,
    pub active_organization_id: Option<Uuid>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CurrentSession {
    pub token: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustomSessionBundle<T> {
    pub user: auth_proto::AuthUser,
    pub session: auth_proto::AuthSession,
    pub token: String,
    pub custom: T,
}

impl<T> CustomSessionBundle<T> {
    pub fn from_session_bundle(bundle: AuthSessionBundle, custom: T) -> Self {
        Self {
            user: bundle.user,
            session: bundle.session,
            token: bundle.token,
            custom,
        }
    }
}

pub trait CustomSessionEnricher: Send + Sync {
    type Output: Clone + Send + Sync + 'static;

    fn enrich_session<'a>(
        &'a self,
        bundle: &'a AuthSessionBundle,
    ) -> Pin<Box<dyn Future<Output = Result<Self::Output, auth_proto::AuthFlowError>> + Send + 'a>>;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignOut {
    pub token: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefreshSession {
    pub token: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListSessions {
    pub session_token: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevokeSession {
    pub session_token: String,
    pub session_id: Uuid,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevokeOtherSessions {
    pub session_token: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChangePassword {
    pub session_token: String,
    pub current_password: String,
    pub new_password: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestPasswordReset {
    pub email: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompletePasswordReset {
    pub email: String,
    pub token: String,
    pub new_password: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestEmailVerification {
    pub user_id: Uuid,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyEmail {
    /// Whoever opened the link, signed in to that account.
    pub session_token: String,
    pub user_id: Uuid,
    pub token: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SendEmailOtp {
    pub email: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyEmailOtp {
    pub email: String,
    pub otp: String,
    pub create_session: bool,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SendPhoneNumberOtp {
    pub phone_number: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyPhoneNumberOtp {
    pub phone_number: String,
    pub otp: String,
    pub create_session: bool,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdatePhoneNumber {
    pub session_token: String,
    pub phone_number: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PhoneNumberVerification {
    pub user: auth_proto::AuthUser,
    pub session: Option<auth_proto::AuthSession>,
    pub token: Option<String>,
    pub phone_number: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreateSiweNonce;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifySiweMessage {
    pub message: String,
    pub signature: String,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckPasswordBreach {
    pub password: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PasswordBreachCheck {
    pub breached: bool,
    pub count: u64,
    pub prefix: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdditionalFieldType {
    String,
    Number,
    Boolean,
    Json,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdditionalFieldSpec {
    pub name: &'static str,
    pub field_type: AdditionalFieldType,
    pub required: bool,
    pub input: bool,
    pub returned: bool,
    pub default_json: Option<&'static str>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AdditionalFieldsConfig {
    pub user: Vec<AdditionalFieldSpec>,
    pub session: Vec<AdditionalFieldSpec>,
    pub account: Vec<AdditionalFieldSpec>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdditionalFieldsView {
    pub fields: Value,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdditionalFieldsSchema {
    pub user: Vec<AdditionalFieldSpec>,
    pub session: Vec<AdditionalFieldSpec>,
    pub account: Vec<AdditionalFieldSpec>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorizeMcpRequest {
    pub session_token: Option<String>,
    pub authorization_header: Option<String>,
    pub organization_id: Option<Uuid>,
    pub resource: Option<String>,
    pub action: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct McpAuthorization {
    pub allowed: bool,
    pub user_id: Uuid,
    pub session_id: Option<Uuid>,
    pub api_key_id: Option<Uuid>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkSiweAddress {
    pub session_token: String,
    pub message: String,
    pub signature: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EmailOtpVerification {
    pub user: auth_proto::AuthUser,
    pub session: Option<auth_proto::AuthSession>,
    pub token: Option<String>,
    /// Nobody is signed in yet: the ticket for [`crate::first_proof`]'s
    /// question.
    pub asked: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SendMagicLink {
    pub email: String,
    pub callback_url: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MagicLinkToken {
    pub identifier: String,
    pub token: String,
    pub url: String,
    pub callback_url: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyMagicLink {
    pub email: String,
    pub token: String,
    pub callback_url: Option<String>,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MagicLinkVerification {
    pub user: auth_proto::AuthUser,
    pub session: Option<auth_proto::AuthSession>,
    pub token: Option<String>,
    pub redirect_url: String,
    /// As [`EmailOtpVerification::asked`].
    pub asked: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssueJwt {
    pub session_token: String,
    pub audience: Option<String>,
    pub expires_in_seconds: Option<i64>,
    pub claims_json: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyJwt {
    pub token: String,
    pub audience: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JwtToken {
    pub token: String,
    pub key_id: String,
    pub expires_at: DateTime<Utc>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JwtVerification {
    pub claims: JwtClaims,
}

/// A session JWT's claims.
///
/// On the wire the registered claims and every
/// `extra` claim sit side by side at the top level (`client_id`,
/// `token_use`, `orgs`, …), as any JWT library expects. Tokens signed
/// before `EdDSA` nested the extras under one `extra` claim; they still
/// read, into the same [`Self::extra`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JwtClaims {
    pub iss: String,
    pub aud: String,
    pub sub: String,
    pub sid: String,
    pub iat: i64,
    pub exp: i64,
    pub extra: Option<serde_json::Value>,
}

/// The claims [`JwtClaims`] owns, which an `extra` claim can never set
/// (`extra` is the old nesting, `nbf`/`jti` the registered claims it
/// does not set).
pub const REGISTERED_JWT_CLAIMS: &[&str] = &[
    "iss", "aud", "sub", "sid", "iat", "exp", "nbf", "jti", "extra",
];

impl serde::Serialize for JwtClaims {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut map = serializer.serialize_map(None)?;
        map.serialize_entry("iss", &self.iss)?;
        map.serialize_entry("aud", &self.aud)?;
        map.serialize_entry("sub", &self.sub)?;
        map.serialize_entry("sid", &self.sid)?;
        map.serialize_entry("iat", &self.iat)?;
        map.serialize_entry("exp", &self.exp)?;
        match &self.extra {
            Some(serde_json::Value::Object(extra)) => {
                for (name, value) in extra {
                    if !REGISTERED_JWT_CLAIMS.contains(&name.as_str()) {
                        map.serialize_entry(name, value)?;
                    }
                }
            }
            // Not an object: it has no names to flatten, so it keeps the
            // old nesting.
            Some(other) => map.serialize_entry("extra", other)?,
            None => {}
        }
        map.end()
    }
}

impl<'de> serde::Deserialize<'de> for JwtClaims {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error;
        let mut claims = serde_json::Map::<String, serde_json::Value>::deserialize(deserializer)?;
        let mut text = |name: &'static str| match claims.remove(name) {
            Some(serde_json::Value::String(value)) => Ok(value),
            _ => Err(D::Error::custom(format!("`{name}` must be a string"))),
        };
        let (iss, aud, sub, sid) = (text("iss")?, text("aud")?, text("sub")?, text("sid")?);
        let mut number = |name: &'static str| {
            claims
                .remove(name)
                .and_then(|value| value.as_i64())
                .ok_or_else(|| D::Error::custom(format!("`{name}` must be an integer")))
        };
        let (iat, exp) = (number("iat")?, number("exp")?);
        let nested = claims.remove("extra").filter(|value| !value.is_null());
        let extra = if claims.is_empty() {
            nested
        } else {
            Some(serde_json::Value::Object(claims))
        };
        Ok(Self {
            iss,
            aud,
            sub,
            sid,
            iat,
            exp,
            extra,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JwtKeySet {
    pub keys: Vec<JwtKeyDescriptor>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JwtKeyDescriptor {
    pub kid: String,
    pub alg: String,
    /// Whether it signs now. A listed key that does not is a successor
    /// published ahead of use, or a retired one kept for its tokens.
    pub active: bool,
    /// The public JWK (`EdDSA` keys only; a shared-secret key has none
    /// it may show).
    pub public_jwk: Option<serde_json::Value>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OidcDiscovery {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub userinfo_endpoint: String,
    pub jwks_uri: String,
    pub registration_endpoint: String,
    pub revocation_endpoint: String,
    pub scopes_supported: Vec<String>,
    pub response_types_supported: Vec<String>,
    pub grant_types_supported: Vec<String>,
    pub token_endpoint_auth_methods_supported: Vec<String>,
    pub id_token_signing_alg_values_supported: Vec<String>,
    pub code_challenge_methods_supported: Vec<String>,
    pub claims_supported: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegisterOidcClient {
    pub redirect_uris: Vec<String>,
    pub client_name: Option<String>,
    pub scope: Option<String>,
    pub token_endpoint_auth_method: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OidcClientRegistration {
    pub client_id: String,
    pub client_secret: Option<String>,
    pub client_name: String,
    pub redirect_uris: Vec<String>,
    pub scope: String,
    pub token_endpoint_auth_method: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorizeOidc {
    pub session_token: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub response_type: String,
    pub scope: Option<String>,
    pub state: Option<String>,
    pub nonce: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub prompt: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OidcAuthorization {
    pub redirect_uri: String,
    pub code: String,
    pub state: Option<String>,
    pub scope: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExchangeOidcToken {
    pub grant_type: String,
    pub code: Option<String>,
    pub redirect_uri: Option<String>,
    pub client_id: String,
    pub client_secret: Option<String>,
    pub code_verifier: Option<String>,
    pub refresh_token: Option<String>,
}

/// RFC 7009 token revocation: `token` (a refresh token or an access
/// token) issued to `client_id`; its whole grant ends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevokeOidcToken {
    pub token: String,
    pub client_id: String,
    pub client_secret: Option<String>,
}

/// RFC 8693's grant type: an access token traded for another token.
pub const TOKEN_EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
/// RFC 8693's name for an OAuth access token, the subject traded.
pub const ACCESS_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:access_token";
/// What is asked for in its place: an issuer session token, what the
/// issuer's vox services authenticate.
pub const SESSION_TOKEN_TYPE: &str = "urn:fasttrackstudio:params:oauth:token-type:session";
/// How long after its issue an access token may still be traded, seconds:
/// a client trades the one it was just given, at once.
pub const EXCHANGE_WINDOW_SECONDS: i64 = 300;

/// A first-party app's fresh access token traded for an issuer session.
///
/// At `/oauth2/token` with [`TOKEN_EXCHANGE`]: allowed only for a client
/// with `issue_sessions`, for a token issued to that client within
/// [`EXCHANGE_WINDOW_SECONDS`], once per token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExchangeForSession {
    pub client_id: String,
    pub client_secret: Option<String>,
    pub subject_token: String,
    pub subject_token_type: String,
    pub requested_token_type: String,
    /// The app, as the session's user agent says it.
    pub user_agent: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OidcTokenResponse {
    pub access_token: String,
    pub id_token: String,
    pub refresh_token: Option<String>,
    pub token_type: String,
    pub expires_in: i64,
    pub scope: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GetOidcUserInfo {
    pub access_token: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OidcUserInfo {
    pub sub: String,
    pub email: Option<String>,
    pub email_verified: Option<bool>,
    pub name: Option<String>,
    pub picture: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChangeEmail {
    pub session_token: String,
    pub new_email: String,
}

/// Move an account onto a different address, keeping its user id.
///
/// Identified by `user_id`, not a session: the usual reason to migrate an
/// address is that the person cannot sign in with the old one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MigrateUserEmail {
    pub user_id: uuid::Uuid,
    pub new_email: String,
    /// The operator performing it. `None` records the change as
    /// self-service.
    pub changed_by: Option<uuid::Uuid>,
    /// Free text for the trail — worth filling in for bulk migrations, so
    /// the record explains itself months later.
    pub reason: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeleteUser {
    pub session_token: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerificationToken {
    pub identifier: String,
    pub token: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListAccounts {
    pub session_token: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkOAuthAccount {
    pub session_token: String,
    pub provider_id: String,
    pub account_id: String,
    pub access_token_ciphertext: Option<String>,
    pub refresh_token_ciphertext: Option<String>,
    pub id_token_ciphertext: Option<String>,
    pub scope: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnlinkOAuthAccount {
    pub session_token: String,
    pub provider_id: String,
    pub account_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BeginOAuthAuthorization {
    pub provider_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyOAuthState {
    pub provider_id: String,
    pub state: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignInOAuthAccount {
    pub provider_id: String,
    pub account_id: String,
    pub email: Option<String>,
    pub email_verified: bool,
    pub name: Option<String>,
    pub image: Option<String>,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GetOAuthAccessToken {
    pub session_token: String,
    pub provider_id: String,
    pub account_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefreshOAuthToken {
    pub session_token: String,
    pub provider_id: String,
    pub account_id: String,
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub id_token: Option<String>,
    pub access_token_expires_at: Option<DateTime<Utc>>,
    pub refresh_token_expires_at: Option<DateTime<Utc>>,
    pub scope: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OAuthAccessToken {
    pub access_token: Option<String>,
    pub access_token_expires_at: Option<DateTime<Utc>>,
    pub scope: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OAuthProviderDescriptor {
    pub id: &'static str,
    pub auth_url: &'static str,
    pub token_url: &'static str,
    pub user_info_url: &'static str,
    pub scopes: &'static [&'static str],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BeginOAuthProxyAuthorization {
    pub provider_id: String,
    pub callback_url: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OAuthProxyAuthorization {
    pub provider_id: String,
    pub state: String,
    pub production_callback_url: String,
    pub proxy_callback_url: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForwardOAuthProxyCallback {
    pub provider_id: String,
    pub state: String,
    pub callback_url: String,
    pub profile_json: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OAuthProxyForwarding {
    pub redirect_url: String,
    pub encrypted_profile: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsumeOAuthProxyCallback {
    pub callback_url: String,
    pub encrypted_profile: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OAuthProxyProfile {
    pub provider_id: String,
    pub state: String,
    pub callback_url: String,
    pub profile_json: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OAuthProxyMetadata {
    pub current_url: String,
    pub production_url: String,
    pub proxy_callback_url: String,
    pub should_proxy: bool,
    pub providers: Vec<OAuthProviderDescriptor>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OneTapCallback {
    pub id_token: String,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OneTapVerification {
    pub user: auth_proto::AuthUser,
    pub session: auth_proto::AuthSession,
    pub token: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GenerateOneTimeToken {
    pub session_token: String,
    pub expires_in_seconds: Option<i64>,
    pub scope: Option<String>,
    pub metadata_json: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OneTimeToken {
    pub token: String,
    pub expires_at: DateTime<Utc>,
    pub scope: Option<String>,
    pub metadata_json: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyOneTimeToken {
    pub token: String,
    pub scope: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OneTimeTokenVerification {
    pub user: auth_proto::AuthUser,
    pub session: auth_proto::AuthSession,
    pub token: String,
    pub scope: Option<String>,
    pub metadata_json: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevokeOneTimeToken {
    pub token: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListDeviceSessions {
    pub session_tokens: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceSession {
    pub user: auth_proto::AuthUser,
    pub session: auth_proto::AuthSession,
    pub token: String,
    pub active: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceSessions {
    pub sessions: Vec<DeviceSession>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetActiveDeviceSession {
    pub current_session_token: Option<String>,
    pub session_token: String,
    pub session_tokens: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveDeviceSession {
    pub user: auth_proto::AuthUser,
    pub session: auth_proto::AuthSession,
    pub token: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevokeDeviceSession {
    pub current_session_token: Option<String>,
    pub session_token: String,
    pub session_tokens: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevokeDeviceSessionResult {
    pub revoked: bool,
    pub next_active: Option<ActiveDeviceSession>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GetLastLoginMethod {
    pub session_token: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClearLastLoginMethod {
    pub session_token: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LastLoginMethod {
    pub method: Option<String>,
    pub cookie_name: String,
    pub max_age_seconds: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LastLoginMethodCookieConfig {
    pub name: String,
    pub max_age_seconds: i64,
    pub http_only: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreateApiKey {
    pub session_token: String,
    pub name: Option<String>,
    pub expires_at: Option<DateTime<Utc>>,
    pub permissions_json: Option<String>,
    pub rate_limit_time_window: Option<i64>,
    pub rate_limit_max: Option<i64>,
    pub metadata_json: Option<String>,
}

/// An API key to make for an account, by the program the engine runs in.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NewApiKey {
    pub name: Option<String>,
    pub expires_at: Option<DateTime<Utc>>,
    pub permissions_json: Option<String>,
    pub rate_limit_time_window: Option<i64>,
    pub rate_limit_max: Option<i64>,
    pub metadata_json: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListApiKeys {
    pub session_token: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GetApiKey {
    pub session_token: String,
    pub api_key_id: Uuid,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateApiKey {
    pub session_token: String,
    pub api_key_id: Uuid,
    pub name: Option<String>,
    pub enabled: Option<bool>,
    pub expires_at: Option<DateTime<Utc>>,
    pub permissions_json: Option<String>,
    pub rate_limit_time_window: Option<i64>,
    pub rate_limit_max: Option<i64>,
    pub metadata_json: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeleteApiKey {
    pub session_token: String,
    pub api_key_id: Uuid,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthenticateApiKey {
    pub key: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyApiKey {
    pub key: String,
    pub permission: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorizeApiKey {
    pub key: String,
    pub permission: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevokeApiKey {
    pub session_token: String,
    pub api_key_id: Uuid,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApiKeyBundle {
    pub api_key: auth_proto::AuthApiKey,
    pub user: auth_proto::AuthUser,
    pub key: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthenticateBearerToken {
    pub authorization_header: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BearerTokenBundle {
    pub user: auth_proto::AuthUser,
    pub token: String,
    pub strategy: BearerTokenStrategy,
    pub session: Option<auth_proto::AuthSession>,
    pub api_key: Option<auth_proto::AuthApiKey>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BearerTokenStrategy {
    Session,
    ApiKey,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyCaptcha {
    pub flow: CaptchaFlow,
    pub token: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaptchaVerification {
    pub flow: CaptchaFlow,
    pub verified: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreateOrganization {
    pub session_token: String,
    pub name: String,
    pub slug: String,
    pub logo: Option<String>,
    pub metadata_json: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrganizationBundle {
    pub organization: auth_proto::AuthOrganization,
    pub membership: auth_proto::AuthMember,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetActiveOrganization {
    pub session_token: String,
    pub organization_id: Uuid,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequireOrganizationRole {
    pub session_token: String,
    pub organization_id: Uuid,
    pub allowed_roles: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorizeOrganizationAction {
    pub session_token: String,
    pub organization_id: Uuid,
    pub resource: String,
    pub action: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreateOrganizationRole {
    pub session_token: String,
    pub organization_id: Uuid,
    pub role: String,
    pub permissions_json: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateOrganizationRole {
    pub session_token: String,
    pub organization_id: Uuid,
    pub role: String,
    pub permissions_json: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeleteOrganizationRole {
    pub session_token: String,
    pub organization_id: Uuid,
    pub role: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListOrganizationRoles {
    pub session_token: String,
    pub organization_id: Uuid,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetMemberRole {
    pub session_token: String,
    pub organization_id: Uuid,
    pub user_id: Uuid,
    pub role: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreateInvitation {
    pub session_token: String,
    pub organization_id: Uuid,
    pub email: String,
    pub role: String,
    pub expires_at: DateTime<Utc>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvitationToken {
    pub invitation: auth_proto::AuthInvitation,
    pub token: String,
}

/// An organization together with the caller's membership in it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListOrganizations {
    pub session_token: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GetOrganization {
    pub session_token: String,
    pub organization_id: Uuid,
}

/// Every field optional: absent means "leave it alone".
///
/// `logo` and `metadata_json` are doubly optional because they are
/// themselves nullable — `Some(None)` clears one, `None` leaves it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UpdateOrganization {
    pub session_token: String,
    pub organization_id: Uuid,
    pub name: Option<String>,
    pub slug: Option<String>,
    pub logo: Option<Option<String>>,
    pub metadata_json: Option<Option<String>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeleteOrganization {
    pub session_token: String,
    pub organization_id: Uuid,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListMembers {
    pub session_token: String,
    pub organization_id: Uuid,
}

/// A membership with the person attached.
///
/// A member list that shows user ids is not a member list. The user is
/// resolved server-side so no caller has to fan out over the ids.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrganizationMember {
    pub member: auth_proto::AuthMember,
    pub user: auth_proto::AuthUser,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoveMember {
    pub session_token: String,
    pub organization_id: Uuid,
    pub user_id: Uuid,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeaveOrganization {
    pub session_token: String,
    pub organization_id: Uuid,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListInvitations {
    pub session_token: String,
    pub organization_id: Uuid,
}

/// Invitations addressed to the caller, across every organization.
///
/// No organization field on purpose: the scope is the person, not a
/// room they have not joined yet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListMyInvitations {
    pub session_token: String,
}

/// Accept an invitation addressed to you, proven by your address
/// rather than by the emailed token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimInvitation {
    pub session_token: String,
    pub invitation_id: Uuid,
}

/// Decline an invitation addressed to you, proven as [`ClaimInvitation`] is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeclineInvitation {
    pub session_token: String,
    pub invitation_id: Uuid,
}

/// Let another account act wherever the caller can, up to `max_role`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkAgent {
    pub session_token: String,
    pub agent_email: String,
    pub max_role: String,
}

/// Withdraw a link the caller owns.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnlinkAgent {
    pub session_token: String,
    pub link_id: Uuid,
}

/// The agents the caller has linked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListAgents {
    pub session_token: String,
}

/// A link together with who it names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkedAgent {
    pub link: auth_proto::AuthAgentLink,
    pub agent_email: Option<String>,
    pub agent_name: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CancelInvitation {
    pub session_token: String,
    pub invitation_id: Uuid,
}

#[derive(Clone, Debug, PartialEq, Eq)]
/// Decline an invitation.
///
/// No session: the token *is* the credential, and somebody deciding
/// not to join should not have to make an account in order to say so.
pub struct RejectInvitation {
    pub invitation_id: Uuid,
    pub token: String,
}

/// Read an invitation without being signed in.
///
/// Deliberately unauthenticated: somebody following a mailed link has
/// no session yet, and asking them to sign in before telling them what
/// they are signing in *for* is how invitations go unaccepted. The
/// token is the credential, and the preview says nothing that the
/// person holding the link does not already have.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreviewInvitation {
    pub invitation_id: Uuid,
    pub token: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvitationPreview {
    pub invitation_id: Uuid,
    pub organization_name: String,
    pub organization_slug: String,
    pub email: String,
    pub role: String,
    pub expires_at: DateTime<Utc>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreateInviteLink {
    pub session_token: String,
    pub organization_id: Uuid,
    pub role: String,
    pub label: Option<String>,
    pub expires_at: Option<DateTime<Utc>>,
    pub max_uses: Option<i32>,
}

/// The link, and the one time its token is ever legible.
///
/// Only the hash is stored, so this is the single moment the plaintext
/// exists outside the URL bar of whoever is handed it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InviteLinkToken {
    pub link: auth_proto::AuthInviteLink,
    pub token: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListInviteLinks {
    pub session_token: String,
    pub organization_id: Uuid,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevokeInviteLink {
    pub session_token: String,
    pub link_id: Uuid,
}

/// See where a link leads, without being signed in. Same reasoning as
/// [`PreviewInvitation`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreviewInviteLink {
    pub token: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InviteLinkPreview {
    pub organization_name: String,
    pub organization_slug: String,
    pub role: String,
    pub uses_remaining: Option<i32>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedeemInviteLink {
    pub session_token: String,
    pub token: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreateTeam {
    pub session_token: String,
    pub organization_id: Uuid,
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateTeam {
    pub session_token: String,
    pub organization_id: Uuid,
    pub team_id: Uuid,
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeleteTeam {
    pub session_token: String,
    pub organization_id: Uuid,
    pub team_id: Uuid,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListTeams {
    pub session_token: String,
    pub organization_id: Uuid,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddTeamMember {
    pub session_token: String,
    pub organization_id: Uuid,
    pub team_id: Uuid,
    pub user_id: Uuid,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoveTeamMember {
    pub session_token: String,
    pub organization_id: Uuid,
    pub team_id: Uuid,
    pub user_id: Uuid,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListTeamMembers {
    pub session_token: String,
    pub organization_id: Uuid,
    pub team_id: Uuid,
}

/// Start registering a passkey for the signed-in person.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BeginPasskeyRegistration {
    pub session_token: String,
}

/// Finish registering, with what the browser produced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompletePasskeyRegistration {
    pub session_token: String,
    /// The handle from [`PasskeyChallenge`].
    pub handle: String,
    /// A label for the credential, so a list of them is readable.
    pub name: String,
    /// `navigator.credentials.create()`'s result, JSON-serialised by
    /// the browser. Parsed and *verified* here — the fields that used
    /// to be passed in individually (`credential_id`, `public_key`,
    /// `counter`, …) are read out of the verified attestation instead
    /// of taken on trust.
    pub credential_json: String,
}

/// Start a passkey sign-in.
///
/// Takes nothing. The ceremony is *discoverable*: the browser offers
/// whichever passkeys it holds for this site and the server learns who
/// it is from the signed response. Naming a credential or an address up
/// front would make this an account-enumeration oracle, and it was
/// exactly that shape — `begin(credential_id)` with no session — that
/// let the old bypass fetch a challenge for somebody else.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BeginPasskeyAuthentication {
    /// Whose passkeys to offer, when the person typed an address.
    ///
    /// `None` runs a *discoverable* ceremony: the browser offers
    /// whatever it holds for this site and the server learns who it is
    /// from the signed response. That is the better sign-in — one
    /// button, no typing — but it needs an authenticator that made a
    /// resident key, which not all do.
    ///
    /// `Some(email)` narrows the ceremony to that person's credentials.
    /// An address with no account, or no passkeys, still gets a
    /// perfectly ordinary discoverable challenge back: answering
    /// differently would turn this into a way to ask whether an account
    /// exists.
    pub email: Option<String>,
}

/// Finish a passkey sign-in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompletePasskeyAuthentication {
    /// The handle from [`PasskeyChallenge`].
    pub handle: String,
    /// `navigator.credentials.get()`'s result, JSON-serialised.
    pub credential_json: String,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
}

/// A challenge to hand to the browser, and the handle that will let the
/// server find the matching state again.
///
/// `options_json` goes straight into `navigator.credentials`. The
/// ceremony state itself never leaves the server — it is what the
/// answer is checked against, so a client that could edit it could
/// check its own homework.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PasskeyChallenge {
    pub options_json: String,
    pub handle: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListPasskeys {
    pub session_token: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeletePasskey {
    pub session_token: String,
    pub credential_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreateDeviceAuthorization {
    pub client_id: String,
    pub scope: Option<String>,
    pub expires_in_seconds: Option<i64>,
    pub interval_seconds: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceAuthorization {
    pub device_code: String,
    pub user_code: String,
    pub verification_uri: String,
    pub verification_uri_complete: String,
    pub expires_in_seconds: i64,
    pub interval_seconds: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyDeviceCode {
    pub user_code: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceCodeVerification {
    pub user_code: String,
    pub client_id: String,
    pub scope: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApproveDeviceCode {
    pub session_token: String,
    pub user_code: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DenyDeviceCode {
    pub user_code: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PollDeviceToken {
    pub device_code: String,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcceptInvitation {
    pub session_token: String,
    pub invitation_id: Uuid,
    pub token: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StartTwoFactorSetup {
    pub session_token: String,
    pub secret_ciphertext: String,
    pub backup_codes: Vec<String>,
}

/// Start enrolling in two-factor, letting the engine mint the secret.
///
/// [`StartTwoFactorSetup`] takes a secret and backup codes the *caller*
/// generated, which means every consumer has to know how to produce a
/// valid base32 TOTP secret and a set of codes — and its
/// `secret_ciphertext` field is a plaintext secret that the flow then
/// encrypts, which reads like the opposite of what it is. This does
/// that work once, here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BeginTwoFactorEnrollment {
    pub session_token: String,
    /// Shown as the account name in the authenticator app. The person's
    /// address, usually — it is what tells two entries apart.
    pub account_label: String,
    /// Shown as the issuer. Your product's name.
    pub issuer: String,
}

/// Everything that must be shown to the person exactly once.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TwoFactorEnrollment {
    /// The base32 secret, for typing in by hand when a camera is not an
    /// option.
    pub secret: String,
    /// `otpauth://totp/...` — what a QR code encodes.
    pub otpauth_url: String,
    /// Single-use codes for when the phone is lost. Stored only as
    /// hashes, so this is the one moment they are legible.
    pub backup_codes: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfirmTwoFactor {
    pub session_token: String,
    pub code: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyTwoFactor {
    pub session_token: String,
    pub code: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisableTwoFactor {
    pub session_token: String,
    pub code: String,
}

/// Confirm the session belongs to a server administrator.
///
/// The gate for operations that are not any one flow — taking a
/// database snapshot, most of all. `require_admin` is internal to the
/// engine; this is the same check, offered to a host that has its own
/// privileged endpoint to guard.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorizeAdmin {
    pub session_token: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListUsers {
    pub session_token: String,
    pub offset: usize,
    pub limit: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListUsersResult {
    pub users: Vec<auth_proto::AuthUser>,
    pub total: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminCreateUser {
    pub session_token: String,
    pub email: String,
    pub password: Option<String>,
    pub name: Option<String>,
    pub role: Option<String>,
    pub metadata_json: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetUserRole {
    pub session_token: String,
    pub user_id: Uuid,
    pub role: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminSetUserPassword {
    pub session_token: String,
    pub user_id: Uuid,
    pub new_password: String,
}

/// Turn the second factor of somebody who lost it off.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminDisableTwoFactor {
    pub session_token: String,
    pub user_id: Uuid,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BanUser {
    pub session_token: String,
    pub user_id: Uuid,
    pub reason: Option<String>,
    pub expires_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnbanUser {
    pub session_token: String,
    pub user_id: Uuid,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevokeUserSessions {
    pub session_token: String,
    pub user_id: Uuid,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListUserSessions {
    pub session_token: String,
    pub user_id: Uuid,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevokeUserSession {
    pub session_token: String,
    pub user_id: Uuid,
    pub session_id: Uuid,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImpersonateUser {
    pub session_token: String,
    pub user_id: Uuid,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StopImpersonating {
    pub session_token: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoveUser {
    pub session_token: String,
    pub user_id: Uuid,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminHasPermission {
    pub session_token: String,
    pub organization_id: Uuid,
    pub resource: String,
    pub action: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HasPermissionResult {
    pub allowed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthAuditEvent {
    pub actor_id: Uuid,
    pub target_id: Option<Uuid>,
    pub action: String,
    pub created_at: DateTime<Utc>,
}
