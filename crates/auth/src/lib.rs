//! Runtime facade for architect-auth.

pub use auth_proto::*;

// r[impl auth.core.feature-flags]
// r[verify auth.core.feature-flags]
#[cfg(feature = "backend-db")]
pub mod backend_db {
    pub use auth_db::*;

    mod app_devices;
    mod held;
    mod set_up;
    mod storage;

    pub use storage::AuthSeaOrmStorage;
}

pub mod app_devices;
pub mod commands;
pub mod config;
pub mod confirm;
pub mod crypto;
pub mod devices;
pub mod expiry;
pub mod first_proof;
pub mod flows;
pub mod guesses;
pub mod percent;
pub mod plugins;
pub mod signing_keys;
pub mod storage;
pub mod test_utils;
pub mod transport;
#[cfg(feature = "axum")]
pub mod vox_host;

pub use commands::{
    ACCESS_TOKEN_TYPE, AcceptInvitation, ActiveDeviceSession, AddTeamMember, AdditionalFieldSpec,
    AdditionalFieldType, AdditionalFieldsConfig, AdditionalFieldsSchema, AdditionalFieldsView,
    AdminCreateUser, AdminDisableTwoFactor, AdminHasPermission, AdminSetUserPassword, ApiKeyBundle,
    ApproveDeviceCode, AuthAuditEvent, AuthenticateApiKey, AuthenticateBearerToken, AuthorizeAdmin,
    AuthorizeApiKey, AuthorizeMcpRequest, AuthorizeOidc, AuthorizeOrganizationAction, BanUser,
    BearerTokenBundle, BearerTokenStrategy, BeginOAuthAuthorization, BeginOAuthProxyAuthorization,
    BeginPasskeyAuthentication, BeginPasskeyRegistration, BeginTwoFactorEnrollment,
    CancelInvitation, CaptchaVerification, ChangeEmail, ChangePassword, CheckPasswordBreach,
    ClaimInvitation, CleanupAnonymousUsers, CleanupAnonymousUsersResult, ClearLastLoginMethod,
    CompletePasskeyAuthentication, CompletePasskeyRegistration, CompletePasswordReset,
    ConfirmTwoFactor, ConsumeOAuthProxyCallback, CreateApiKey, CreateDeviceAuthorization,
    CreateEmailPasswordUser, CreateInvitation, CreateInviteLink, CreateOrganization,
    CreateOrganizationRole, CreateSession, CreateSiweNonce, CreateTeam, CurrentSession,
    CustomSessionBundle, CustomSessionEnricher, DeclineInvitation, DeleteApiKey,
    DeleteOrganization, DeleteOrganizationRole, DeletePasskey, DeleteTeam, DeleteUser,
    DenyDeviceCode, DeviceAuthorization, DeviceCodeVerification, DeviceSession, DeviceSessions,
    DisableTwoFactor, EXCHANGE_WINDOW_SECONDS, EmailOtpVerification, ExchangeForSession,
    ExchangeOidcToken, ForwardOAuthProxyCallback, GenerateOneTimeToken, GetApiKey,
    GetLastLoginMethod, GetOAuthAccessToken, GetOidcUserInfo, GetOrganization, HasPermissionResult,
    ImpersonateUser, InvitationPreview, InvitationToken, InviteLinkPreview, InviteLinkToken,
    IssueJwt, JwtClaims, JwtKeyDescriptor, JwtKeySet, JwtToken, JwtVerification, LastLoginMethod,
    LastLoginMethodCookieConfig, LeaveOrganization, LinkAgent, LinkAnonymousEmailPassword,
    LinkOAuthAccount, LinkSiweAddress, LinkedAgent, ListAccounts, ListAgents, ListApiKeys,
    ListDeviceSessions, ListInvitations, ListInviteLinks, ListMembers, ListMyInvitations,
    ListOrganizationRoles, ListOrganizations, ListPasskeys, ListSessions, ListTeamMembers,
    ListTeams, ListUserSessions, ListUsers, ListUsersResult, MagicLinkToken, MagicLinkVerification,
    McpAuthorization, MigrateUserEmail, NewApiKey, OAuthAccessToken, OAuthProviderDescriptor,
    OAuthProxyAuthorization, OAuthProxyForwarding, OAuthProxyMetadata, OAuthProxyProfile,
    OidcAuthorization, OidcClientRegistration, OidcDiscovery, OidcTokenResponse, OidcUserInfo,
    OneTapCallback, OneTapVerification, OneTimeToken, OneTimeTokenVerification, OrganizationBundle,
    OrganizationMember, PasskeyChallenge, PasswordBreachCheck, PhoneNumberVerification,
    PollDeviceToken, PreviewInvitation, PreviewInviteLink, RedeemInviteLink, RefreshOAuthToken,
    RefreshSession, RegisterOidcClient, RejectInvitation, RemoveMember, RemoveTeamMember,
    RemoveUser, RequestEmailVerification, RequestPasswordReset, RequireOrganizationRole,
    RevokeApiKey, RevokeDeviceSession, RevokeDeviceSessionResult, RevokeInviteLink,
    RevokeOidcToken, RevokeOneTimeToken, RevokeOtherSessions, RevokeSession, RevokeUserSession,
    RevokeUserSessions, SESSION_TOKEN_TYPE, SendEmailOtp, SendMagicLink, SendPhoneNumberOtp,
    SetActiveDeviceSession, SetActiveOrganization, SetMemberRole, SetUserRole, SignInAnonymous,
    SignInOAuthAccount, SignInUsername, SignOut, StartTwoFactorSetup, StopImpersonating,
    TOKEN_EXCHANGE, TwoFactorEnrollment, UnbanUser, UnlinkAgent, UnlinkOAuthAccount, UpdateApiKey,
    UpdateOrganization, UpdateOrganizationRole, UpdatePhoneNumber, UpdateProfile, UpdateTeam,
    UpdateUsername, VerificationToken, VerifyApiKey, VerifyCaptcha, VerifyDeviceCode, VerifyEmail,
    VerifyEmailOtp, VerifyJwt, VerifyMagicLink, VerifyOAuthState, VerifyOneTimeToken,
    VerifyPhoneNumberOtp, VerifySiweMessage, VerifyTwoFactor,
};
pub use config::{
    ArchitectAuthBuilder, ArchitectAuthConfig, BreachedPasswordConfig,
    BreachedPasswordFailurePolicy, BreachedPasswordProvider, CaptchaConfig, CaptchaFlow,
    CaptchaProvider, JwtConfig, JwtSigningKey, OAuthProxyConfig, OidcClientConfig,
    OidcProviderConfig, OneTapConfig, SiweConfig, SmsConfig, SmsProvider,
};
pub use plugins::{
    ACCOUNT_MANAGEMENT_PLUGIN, ADDITIONAL_FIELDS_PLUGIN, ADMIN_PLUGIN, AUTH_PLUGIN_DESCRIPTORS,
    AUTH_PLUGIN_STORAGE_REQUIREMENTS, AuthPluginDescriptor, AuthPluginStorageRequirement,
    BEARER_PLUGIN, CAPTCHA_PLUGIN, CUSTOM_SESSION_PLUGIN, DEVICE_AUTHORIZATION_PLUGIN,
    EMAIL_OTP_PLUGIN, EMAIL_PASSWORD_PLUGIN, EMAIL_VERIFICATION_PLUGIN, HAVEIBEENPWNED_PLUGIN,
    JWT_PLUGIN, LAST_LOGIN_METHOD_PLUGIN, MAGIC_LINK_PLUGIN, MCP_PLUGIN, MULTI_SESSION_PLUGIN,
    OAUTH_PROXY_PLUGIN, OIDC_PROVIDER_PLUGIN, ONE_TAP_PLUGIN, ONE_TIME_TOKEN_PLUGIN,
    OPEN_API_PLUGIN, ORGANIZATION_PLUGIN, PASSKEY_PLUGIN, PASSWORD_MANAGEMENT_PLUGIN,
    PHONE_NUMBER_PLUGIN, SESSION_MANAGEMENT_PLUGIN, SIWE_PLUGIN, TWO_FACTOR_PLUGIN,
    USER_MANAGEMENT_PLUGIN, USERNAME_PLUGIN, auth_plugin_descriptor, auth_plugin_descriptors,
    auth_plugin_storage_requirement, auth_plugin_storage_requirements,
};
pub use storage::{AuthStorage, AuthStorageCapabilities, AuthStorageClock};
pub use transport::{
    AuthCommandDescriptor, AuthCookieConfig, AuthErrorTaxonomyEntry, AuthHookContext,
    AuthHookOutcome, AuthRouteDescriptor, AuthVoxErrorStatus, CustomSessionTransport,
    PublicAuthError, SameSitePolicy, auth_command_descriptors, auth_error_taxonomy,
    auth_openapi_document, auth_route_descriptors, map_auth_error, map_auth_error_to_vox_status,
};

#[derive(Clone)]
pub struct ArchitectAuth<S> {
    pub config: ArchitectAuthConfig,
    pub storage: S,
    /// The signing key ring last read from `storage`.
    pub(crate) key_cache: signing_keys::KeyRingCache,
}

impl ArchitectAuth<()> {
    #[must_use]
    pub fn builder() -> ArchitectAuthBuilder<()> {
        ArchitectAuthBuilder::new(())
    }
}
