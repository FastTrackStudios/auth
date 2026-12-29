use crate::ArchitectAuth;

#[derive(Clone, Debug)]
pub struct ArchitectAuthConfig {
    pub secret: String,
    pub base_url: String,
    pub session_ttl_seconds: i64,
    pub email_password_enabled: bool,
    pub require_email_verification: bool,
    pub oauth_signup_enabled: bool,
    pub oauth_token_storage_enabled: bool,
    pub passkey_rp_id: String,
    pub passkey_allowed_origins: Vec<String>,
    /// The name an operating system shows when it asks to create or use
    /// a passkey — your product's name. Falls back to the relying-party
    /// id, which is a domain and reads like one.
    pub passkey_rp_name: Option<String>,
    pub captcha: CaptchaConfig,
    pub sms: SmsConfig,
    pub jwt: JwtConfig,
    pub oidc: OidcProviderConfig,
    pub oauth_proxy: OAuthProxyConfig,
    pub one_tap: OneTapConfig,
    pub siwe: SiweConfig,
    pub breached_passwords: BreachedPasswordConfig,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaptchaConfig {
    pub provider: CaptchaProvider,
    pub protected_flows: Vec<CaptchaFlow>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CaptchaProvider {
    Disabled,
    Bypass,
    Test { valid_token: String },
    FailClosed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SmsConfig {
    pub provider: SmsProvider,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SmsProvider {
    Disabled,
    Test,
    FailClosed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaptchaFlow {
    SignUp,
    PasswordReset,
    EmailOtp,
    MagicLink,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JwtConfig {
    pub issuer: String,
    pub audience: String,
    /// The `kid` of the shared-secret (HS256) key tokens used to be signed
    /// with. Nothing is signed with it any more (tokens are `EdDSA`,
    /// [`crate::signing_keys`]); it names the key old tokens verify with.
    pub active_key_id: String,
    /// The shared-secret keys tokens signed before `EdDSA` verify with,
    /// while [`Self::accept_hs256`].
    pub keys: Vec<JwtSigningKey>,
    /// Whether tokens signed HS256 (before the switch to `EdDSA`) still
    /// verify. On until every such token has expired (the longest a token
    /// lives is a session), then off, then the keys go.
    pub accept_hs256: bool,
    /// When `EdDSA` keys are made, sign, and leave the key set.
    pub rotation: crate::signing_keys::RotationPolicy,
    /// How long a device statement lasts.
    pub device_statement_ttl_seconds: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JwtSigningKey {
    pub id: String,
    pub secret: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OidcProviderConfig {
    pub issuer: String,
    pub code_ttl_seconds: i64,
    pub access_token_ttl_seconds: i64,
    pub refresh_token_ttl_seconds: i64,
    pub require_pkce: bool,
    pub allow_dynamic_client_registration: bool,
    pub clients: Vec<OidcClientConfig>,
    /// Scopes the provider grants beyond the OIDC standard set
    /// (`openid profile email offline_access`). A deployment adds its own
    /// capability scopes here — `forge:github`, say — and a client may
    /// then list them in [`OidcClientConfig::scopes`]. Anything not in
    /// either set is refused at `/oauth2/authorize`.
    pub extra_scopes: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OidcClientConfig {
    pub client_id: String,
    pub client_secret: Option<String>,
    pub name: String,
    pub redirect_uris: Vec<String>,
    pub scopes: Vec<String>,
    pub public_client: bool,
    /// Skip the consent screen. A convenience only: it grants nothing
    /// (see [`Self::first_party`]).
    pub skip_consent: bool,
    /// The issuer's own app (the Architect web app): its OIDC access
    /// tokens are taken in place of a session at `whoami`, listing and
    /// creating organizations, listing members, inviting (by address or
    /// link), removing a member, and accepting, claiming or joining by
    /// link, and nowhere else (`r[auth.jwt.first-party-access]`). Default
    /// `false`; set it only on a client the issuer's operator ships.
    pub first_party: bool,
    /// Its refresh tokens are single use (RFC 9700 4.14.2): each refresh
    /// answers the next one, the old one presented again within a few
    /// seconds answers the same next one, and later revokes the sign-in.
    /// Takes effect on a public client only. Default `false`: a client
    /// that treats any refused refresh as a sign-out (Task's `task`)
    /// keeps reusable refresh tokens.
    pub rotate_refresh_tokens: bool,
    pub disabled: bool,
    /// A first-party native app may trade an access token it was just
    /// issued for an issuer session (`/oauth2/token`, grant type
    /// [`crate::TOKEN_EXCHANGE`]): what its vox calls (organizations,
    /// devices, an org's node) authenticate. Off for every other client.
    pub issue_sessions: bool,
    /// The apps whose devices this client's access tokens may put on an
    /// account (`r[auth.app-devices.introduce]`): `["session"]` on the
    /// client Session signs in with. Read on a first-party client only;
    /// default none.
    pub device_apps: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OAuthProxyConfig {
    pub current_url: String,
    pub production_url: String,
    pub callback_path: String,
    pub max_age_seconds: i64,
    pub allowed_redirect_origins: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OneTapConfig {
    pub client_id: String,
    pub issuer: String,
    pub disable_signup: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SiweConfig {
    pub domain: String,
    pub signup_enabled: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BreachedPasswordConfig {
    pub provider: BreachedPasswordProvider,
    pub failure_policy: BreachedPasswordFailurePolicy,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BreachedPasswordProvider {
    Disabled,
    Test { breached_passwords: Vec<String> },
    Unavailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BreachedPasswordFailurePolicy {
    Allow,
    Deny,
}

pub struct ArchitectAuthBuilder<S> {
    storage: S,
    secret: Option<String>,
    base_url: Option<String>,
    session_ttl_seconds: i64,
    email_password_enabled: bool,
    require_email_verification: bool,
    oauth_signup_enabled: bool,
    oauth_token_storage_enabled: bool,
    passkey_rp_id: Option<String>,
    passkey_allowed_origins: Vec<String>,
    passkey_rp_name: Option<String>,
    captcha: CaptchaConfig,
    sms: SmsConfig,
    jwt_issuer: Option<String>,
    jwt_audience: Option<String>,
    jwt_active_key_id: Option<String>,
    jwt_keys: Vec<JwtSigningKey>,
    jwt_accept_hs256: bool,
    jwt_rotation: Option<crate::signing_keys::RotationPolicy>,
    jwt_device_statement_ttl_seconds: i64,
    oidc_issuer: Option<String>,
    oidc_code_ttl_seconds: i64,
    oidc_access_token_ttl_seconds: i64,
    oidc_refresh_token_ttl_seconds: i64,
    oidc_require_pkce: bool,
    oidc_allow_dynamic_client_registration: bool,
    oidc_clients: Vec<OidcClientConfig>,
    oidc_extra_scopes: Vec<String>,
    oauth_proxy_current_url: Option<String>,
    oauth_proxy_production_url: Option<String>,
    oauth_proxy_callback_path: String,
    oauth_proxy_max_age_seconds: i64,
    oauth_proxy_allowed_redirect_origins: Vec<String>,
    one_tap_client_id: Option<String>,
    one_tap_issuer: String,
    one_tap_disable_signup: bool,
    siwe_domain: Option<String>,
    siwe_signup_enabled: bool,
    breached_passwords: BreachedPasswordConfig,
}

impl<S> ArchitectAuthBuilder<S> {
    pub fn new(storage: S) -> Self {
        Self {
            storage,
            secret: None,
            base_url: None,
            session_ttl_seconds: 60 * 60 * 24 * 7,
            email_password_enabled: true,
            require_email_verification: false,
            oauth_signup_enabled: false,
            oauth_token_storage_enabled: false,
            passkey_rp_id: None,
            passkey_allowed_origins: Vec::new(),
            passkey_rp_name: None,
            captcha: CaptchaConfig {
                provider: CaptchaProvider::Disabled,
                protected_flows: Vec::new(),
            },
            sms: SmsConfig {
                provider: SmsProvider::Disabled,
            },
            jwt_issuer: None,
            jwt_audience: None,
            jwt_active_key_id: None,
            jwt_keys: Vec::new(),
            jwt_accept_hs256: true,
            jwt_rotation: None,
            jwt_device_statement_ttl_seconds: crate::signing_keys::DEVICE_STATEMENT_TTL_SECONDS,
            oidc_issuer: None,
            oidc_code_ttl_seconds: 600,
            oidc_access_token_ttl_seconds: 3600,
            oidc_refresh_token_ttl_seconds: 60 * 60 * 24 * 7,
            oidc_require_pkce: true,
            oidc_allow_dynamic_client_registration: false,
            oidc_clients: Vec::new(),
            oidc_extra_scopes: Vec::new(),
            oauth_proxy_current_url: None,
            oauth_proxy_production_url: None,
            oauth_proxy_callback_path: "/auth/oauth-proxy-callback".into(),
            oauth_proxy_max_age_seconds: 60,
            oauth_proxy_allowed_redirect_origins: Vec::new(),
            one_tap_client_id: None,
            one_tap_issuer: "https://accounts.google.com".into(),
            one_tap_disable_signup: false,
            siwe_domain: None,
            siwe_signup_enabled: true,
            breached_passwords: BreachedPasswordConfig {
                provider: BreachedPasswordProvider::Disabled,
                failure_policy: BreachedPasswordFailurePolicy::Deny,
            },
        }
    }

    pub fn storage<T>(self, storage: T) -> ArchitectAuthBuilder<T> {
        ArchitectAuthBuilder {
            storage,
            secret: self.secret,
            base_url: self.base_url,
            session_ttl_seconds: self.session_ttl_seconds,
            email_password_enabled: self.email_password_enabled,
            require_email_verification: self.require_email_verification,
            oauth_signup_enabled: self.oauth_signup_enabled,
            oauth_token_storage_enabled: self.oauth_token_storage_enabled,
            passkey_rp_id: self.passkey_rp_id,
            passkey_allowed_origins: self.passkey_allowed_origins,
            passkey_rp_name: self.passkey_rp_name,
            captcha: self.captcha,
            sms: self.sms,
            jwt_issuer: self.jwt_issuer,
            jwt_audience: self.jwt_audience,
            jwt_active_key_id: self.jwt_active_key_id,
            jwt_keys: self.jwt_keys,
            jwt_accept_hs256: self.jwt_accept_hs256,
            jwt_rotation: self.jwt_rotation,
            jwt_device_statement_ttl_seconds: self.jwt_device_statement_ttl_seconds,
            oidc_issuer: self.oidc_issuer,
            oidc_code_ttl_seconds: self.oidc_code_ttl_seconds,
            oidc_access_token_ttl_seconds: self.oidc_access_token_ttl_seconds,
            oidc_refresh_token_ttl_seconds: self.oidc_refresh_token_ttl_seconds,
            oidc_require_pkce: self.oidc_require_pkce,
            oidc_allow_dynamic_client_registration: self.oidc_allow_dynamic_client_registration,
            oidc_clients: self.oidc_clients,
            oidc_extra_scopes: self.oidc_extra_scopes,
            oauth_proxy_current_url: self.oauth_proxy_current_url,
            oauth_proxy_production_url: self.oauth_proxy_production_url,
            oauth_proxy_callback_path: self.oauth_proxy_callback_path,
            oauth_proxy_max_age_seconds: self.oauth_proxy_max_age_seconds,
            oauth_proxy_allowed_redirect_origins: self.oauth_proxy_allowed_redirect_origins,
            one_tap_client_id: self.one_tap_client_id,
            one_tap_issuer: self.one_tap_issuer,
            one_tap_disable_signup: self.one_tap_disable_signup,
            siwe_domain: self.siwe_domain,
            siwe_signup_enabled: self.siwe_signup_enabled,
            breached_passwords: self.breached_passwords,
        }
    }

    #[must_use]
    pub fn secret(mut self, secret: impl Into<String>) -> Self {
        self.secret = Some(secret.into());
        self
    }

    #[must_use]
    pub fn base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = Some(base_url.into());
        self
    }

    #[must_use]
    pub const fn session_ttl_seconds(mut self, seconds: i64) -> Self {
        self.session_ttl_seconds = seconds;
        self
    }

    #[must_use]
    pub const fn email_password_enabled(mut self, enabled: bool) -> Self {
        self.email_password_enabled = enabled;
        self
    }

    #[must_use]
    pub const fn require_email_verification(mut self, required: bool) -> Self {
        self.require_email_verification = required;
        self
    }

    #[must_use]
    pub const fn oauth_signup_enabled(mut self, enabled: bool) -> Self {
        self.oauth_signup_enabled = enabled;
        self
    }

    // r[impl auth.oauth.token-encryption]
    #[must_use]
    pub const fn oauth_token_storage_enabled(mut self, enabled: bool) -> Self {
        self.oauth_token_storage_enabled = enabled;
        self
    }

    #[must_use]
    pub fn passkey_rp_id(mut self, rp_id: impl Into<String>) -> Self {
        self.passkey_rp_id = Some(rp_id.into());
        self
    }

    /// The name an operating system shows when asking to create or use
    /// a passkey.
    #[must_use]
    pub fn passkey_rp_name(mut self, name: impl Into<String>) -> Self {
        self.passkey_rp_name = Some(name.into());
        self
    }

    /// Where a browser may use passkeys from; each call adds one. The base
    /// URL when there is none.
    #[must_use]
    pub fn passkey_allowed_origin(mut self, origin: impl Into<String>) -> Self {
        self.passkey_allowed_origins.push(origin.into());
        self
    }

    #[must_use]
    pub fn captcha_provider(mut self, provider: CaptchaProvider) -> Self {
        self.captcha.provider = provider;
        self
    }

    #[must_use]
    pub fn captcha_test_token(mut self, token: impl Into<String>) -> Self {
        self.captcha.provider = CaptchaProvider::Test {
            valid_token: token.into(),
        };
        self
    }

    #[must_use]
    pub fn captcha_bypass(mut self) -> Self {
        self.captcha.provider = CaptchaProvider::Bypass;
        self
    }

    #[must_use]
    pub fn captcha_protected_flow(mut self, flow: CaptchaFlow) -> Self {
        if !self.captcha.protected_flows.contains(&flow) {
            self.captcha.protected_flows.push(flow);
        }
        self
    }

    #[must_use]
    pub const fn sms_provider(mut self, provider: SmsProvider) -> Self {
        self.sms.provider = provider;
        self
    }

    #[must_use]
    pub const fn sms_test_provider(mut self) -> Self {
        self.sms.provider = SmsProvider::Test;
        self
    }

    #[must_use]
    pub fn siwe_domain(mut self, domain: impl Into<String>) -> Self {
        self.siwe_domain = Some(domain.into());
        self
    }

    #[must_use]
    pub const fn siwe_signup_enabled(mut self, enabled: bool) -> Self {
        self.siwe_signup_enabled = enabled;
        self
    }

    #[must_use]
    pub fn breached_password_provider(mut self, provider: BreachedPasswordProvider) -> Self {
        self.breached_passwords.provider = provider;
        self
    }

    #[must_use]
    pub const fn breached_password_failure_policy(
        mut self,
        policy: BreachedPasswordFailurePolicy,
    ) -> Self {
        self.breached_passwords.failure_policy = policy;
        self
    }

    #[must_use]
    pub fn jwt_issuer(mut self, issuer: impl Into<String>) -> Self {
        self.jwt_issuer = Some(issuer.into());
        self
    }

    #[must_use]
    pub fn jwt_audience(mut self, audience: impl Into<String>) -> Self {
        self.jwt_audience = Some(audience.into());
        self
    }

    #[must_use]
    pub fn jwt_signing_key(mut self, id: impl Into<String>, secret: impl Into<String>) -> Self {
        let id = id.into();
        self.jwt_active_key_id = Some(id.clone());
        self.jwt_keys.push(JwtSigningKey {
            id,
            secret: secret.into(),
        });
        self
    }

    /// How long an OIDC access token (and id token) lives (default an
    /// hour).
    #[must_use]
    pub const fn oidc_access_token_ttl_seconds(mut self, seconds: i64) -> Self {
        self.oidc_access_token_ttl_seconds = seconds;
        self
    }

    /// Whether tokens signed HS256 before the switch to `EdDSA` still
    /// verify (default `true`).
    #[must_use]
    pub const fn jwt_accept_hs256(mut self, accept: bool) -> Self {
        self.jwt_accept_hs256 = accept;
        self
    }

    /// When `EdDSA` keys rotate (default
    /// [`crate::signing_keys::RotationPolicy::for_session_ttl`]).
    #[must_use]
    pub const fn jwt_rotation(mut self, policy: crate::signing_keys::RotationPolicy) -> Self {
        self.jwt_rotation = Some(policy);
        self
    }

    /// How long a device statement lasts (default a day).
    #[must_use]
    pub const fn jwt_device_statement_ttl_seconds(mut self, seconds: i64) -> Self {
        self.jwt_device_statement_ttl_seconds = seconds;
        self
    }

    #[must_use]
    pub fn jwt_fallback_key(mut self, id: impl Into<String>, secret: impl Into<String>) -> Self {
        self.jwt_keys.push(JwtSigningKey {
            id: id.into(),
            secret: secret.into(),
        });
        self
    }

    #[must_use]
    pub fn oidc_issuer(mut self, issuer: impl Into<String>) -> Self {
        self.oidc_issuer = Some(issuer.into());
        self
    }

    #[must_use]
    pub const fn oidc_allow_dynamic_client_registration(mut self, enabled: bool) -> Self {
        self.oidc_allow_dynamic_client_registration = enabled;
        self
    }

    #[must_use]
    pub const fn oidc_require_pkce(mut self, required: bool) -> Self {
        self.oidc_require_pkce = required;
        self
    }

    #[must_use]
    pub fn oidc_client(mut self, client: OidcClientConfig) -> Self {
        self.oidc_clients.push(client);
        self
    }

    /// Accept a non-standard scope at the authorization endpoint and
    /// advertise it in discovery. Idempotent.
    #[must_use]
    pub fn oidc_extra_scope(mut self, scope: impl Into<String>) -> Self {
        let scope = scope.into();
        if !self.oidc_extra_scopes.contains(&scope) {
            self.oidc_extra_scopes.push(scope);
        }
        self
    }

    #[must_use]
    pub fn oauth_proxy_current_url(mut self, url: impl Into<String>) -> Self {
        self.oauth_proxy_current_url = Some(url.into());
        self
    }

    #[must_use]
    pub fn oauth_proxy_production_url(mut self, url: impl Into<String>) -> Self {
        self.oauth_proxy_production_url = Some(url.into());
        self
    }

    #[must_use]
    pub fn oauth_proxy_allowed_redirect_origin(mut self, origin: impl Into<String>) -> Self {
        self.oauth_proxy_allowed_redirect_origins
            .push(origin.into());
        self
    }

    #[must_use]
    pub fn one_tap_client_id(mut self, client_id: impl Into<String>) -> Self {
        self.one_tap_client_id = Some(client_id.into());
        self
    }

    #[must_use]
    pub const fn one_tap_disable_signup(mut self, disabled: bool) -> Self {
        self.one_tap_disable_signup = disabled;
        self
    }

    pub fn build(self) -> Result<ArchitectAuth<S>, ConfigError> {
        let secret = self.secret.ok_or(ConfigError::MissingSecret)?;
        // r[impl auth.core.secret-minimum]
        if secret.len() < 32 {
            return Err(ConfigError::SecretTooShort);
        }

        let jwt_active_key_id = self.jwt_active_key_id.unwrap_or_else(|| "primary".into());
        let mut jwt_keys = self.jwt_keys;
        if !jwt_keys.iter().any(|key| key.id == jwt_active_key_id) {
            jwt_keys.push(JwtSigningKey {
                id: jwt_active_key_id.clone(),
                secret: secret.clone(),
            });
        }

        let jwt_audience = self.jwt_audience.unwrap_or_else(|| "architect-auth".into());
        // A client named like the JWT audience would get id tokens that
        // verify as access tokens (an id token's audience is its client).
        if let Some(client) = self
            .oidc_clients
            .iter()
            .find(|client| client.client_id == jwt_audience)
        {
            return Err(ConfigError::ClientIsJwtAudience(client.client_id.clone()));
        }

        let base_url = self
            .base_url
            .unwrap_or_else(|| "http://localhost:3000".into());
        let oidc_issuer = self.oidc_issuer.unwrap_or_else(|| base_url.clone());
        let oauth_proxy_current_url = self
            .oauth_proxy_current_url
            .unwrap_or_else(|| base_url.clone());
        let oauth_proxy_production_url = self
            .oauth_proxy_production_url
            .unwrap_or_else(|| base_url.clone());
        let mut passkey_allowed_origins = self.passkey_allowed_origins;
        if passkey_allowed_origins.is_empty() {
            passkey_allowed_origins.push(base_url.clone());
        }
        let mut oauth_proxy_allowed_redirect_origins = self.oauth_proxy_allowed_redirect_origins;
        if oauth_proxy_allowed_redirect_origins.is_empty() {
            oauth_proxy_allowed_redirect_origins.push(oauth_proxy_current_url.clone());
        }

        Ok(ArchitectAuth {
            config: ArchitectAuthConfig {
                secret,
                base_url,
                session_ttl_seconds: self.session_ttl_seconds,
                email_password_enabled: self.email_password_enabled,
                require_email_verification: self.require_email_verification,
                oauth_signup_enabled: self.oauth_signup_enabled,
                oauth_token_storage_enabled: self.oauth_token_storage_enabled,
                passkey_rp_id: self.passkey_rp_id.unwrap_or_else(|| "localhost".into()),
                passkey_allowed_origins,
                passkey_rp_name: self.passkey_rp_name,
                captcha: self.captcha,
                sms: self.sms,
                jwt: JwtConfig {
                    issuer: self.jwt_issuer.unwrap_or_else(|| "architect-auth".into()),
                    audience: jwt_audience,
                    active_key_id: jwt_active_key_id,
                    keys: jwt_keys,
                    accept_hs256: self.jwt_accept_hs256,
                    rotation: self.jwt_rotation.unwrap_or_else(|| {
                        crate::signing_keys::RotationPolicy::for_session_ttl(
                            self.session_ttl_seconds,
                        )
                    }),
                    device_statement_ttl_seconds: self.jwt_device_statement_ttl_seconds,
                },
                oidc: OidcProviderConfig {
                    issuer: oidc_issuer,
                    code_ttl_seconds: self.oidc_code_ttl_seconds,
                    access_token_ttl_seconds: self.oidc_access_token_ttl_seconds,
                    refresh_token_ttl_seconds: self.oidc_refresh_token_ttl_seconds,
                    require_pkce: self.oidc_require_pkce,
                    allow_dynamic_client_registration: self.oidc_allow_dynamic_client_registration,
                    clients: self.oidc_clients,
                    extra_scopes: self.oidc_extra_scopes,
                },
                oauth_proxy: OAuthProxyConfig {
                    current_url: oauth_proxy_current_url,
                    production_url: oauth_proxy_production_url,
                    callback_path: self.oauth_proxy_callback_path,
                    max_age_seconds: self.oauth_proxy_max_age_seconds,
                    allowed_redirect_origins: oauth_proxy_allowed_redirect_origins,
                },
                one_tap: OneTapConfig {
                    client_id: self
                        .one_tap_client_id
                        .unwrap_or_else(|| "google-client".into()),
                    issuer: self.one_tap_issuer,
                    disable_signup: self.one_tap_disable_signup,
                },
                siwe: SiweConfig {
                    domain: self.siwe_domain.unwrap_or_else(|| "localhost".into()),
                    signup_enabled: self.siwe_signup_enabled,
                },
                breached_passwords: self.breached_passwords,
            },
            storage: self.storage,
            key_cache: crate::signing_keys::KeyRingCache::default(),
        })
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("auth secret is required")]
    MissingSecret,
    #[error("auth secret must be at least 32 bytes")]
    SecretTooShort,
    #[error(
        "OIDC client `{0}` has the JWT audience as its id: its id tokens would pass for access tokens"
    )]
    ClientIsJwtAudience(String),
}
