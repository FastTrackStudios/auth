//! Runtime storage boundary for auth flows.

use async_trait::async_trait;
use auth_proto::{
    AuthAccount, AuthAccountCreate, AuthAccountOrg, AuthAgentLink, AuthAgentLinkCreate, AuthApiKey,
    AuthApiKeyCreate, AuthDevice, AuthFlowError, AuthInvitation, AuthInvitationCreate,
    AuthInviteLink, AuthInviteLinkCreate, AuthMember, AuthMemberCreate, AuthOrganization,
    AuthOrganizationCreate, AuthOrganizationRole, AuthOrganizationRoleCreate, AuthPasskey,
    AuthPasskeyCeremony, AuthPasskeyCeremonyCreate, AuthPasskeyCreate, AuthSession,
    AuthSessionCreate, AuthTeam, AuthTeamCreate, AuthTeamMember, AuthTeamMemberCreate,
    AuthTwoFactor, AuthTwoFactorCreate, AuthUser, AuthUserCreate, AuthVerification,
    AuthVerificationCreate, email_change::AuthEmailChange,
};
use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::first_proof::{SetUpBefore, WaysIn};

// r[impl auth.storage.clock]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthStorageClock {
    RuntimeUtc,
    BackendGeneratedUtc,
}

// r[impl auth.storage.backend-parity]
// r[impl auth.storage.transactions]
// r[impl auth.storage.clock]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthStorageCapabilities {
    pub backend: &'static str,
    pub transactions: bool,
    pub clock: AuthStorageClock,
}

impl AuthStorageCapabilities {
    #[must_use]
    pub const fn runtime_owned(backend: &'static str) -> Self {
        Self {
            backend,
            transactions: false,
            clock: AuthStorageClock::RuntimeUtc,
        }
    }

    #[must_use]
    pub const fn transactional(backend: &'static str, clock: AuthStorageClock) -> Self {
        Self {
            backend,
            transactions: true,
            clock,
        }
    }
}

/// On whose word a way into an account is made ([`AuthStorage::set_up`]).
#[derive(Clone, Debug)]
pub enum By {
    /// The person signed in with this session, which must stand.
    Session(Uuid),
    /// Whoever holds `email`: the account's address, and proven.
    Address { user_id: Uuid, email: String },
    /// An admin, or whoever runs the server, for the account of this id. The
    /// caller has asked who they are.
    Operator(Uuid),
}

/// What is made or changed of how to get into an account
/// ([`AuthStorage::set_up`]).
#[derive(Clone, Debug)]
pub enum SetUp {
    LinkedAccount(AuthAccountCreate),
    /// Another password, by its hash. It ends every session of the account,
    /// and withdraws the device codes it approved.
    Password {
        hash: String,
        /// The one it was changed with. `None`: whatever there is.
        instead_of: Option<String>,
    },
    Passkey(AuthPasskeyCreate),
    ApiKey(AuthApiKeyCreate),
    /// An API key of the account goes on differently.
    ApiKeyChange(Uuid, ApiKeyChange),
    Agent(AuthAgentLinkCreate),
    /// A second factor that isn't asked for yet, instead of one begun before.
    SecondFactor(AuthTwoFactorCreate),
    /// And now it is, if it is still this one.
    SecondFactorOn(Uuid),
    /// There is none, and none is asked for.
    SecondFactorOff,
    /// Another address, not proven.
    Address(String),
    /// The address, if it is still this one, is proven.
    AddressProven(String),
    Phone {
        number: String,
        proven: bool,
    },
    /// One of the person's computers, and the organization they share if they
    /// have none yet.
    Computer(AuthDevice, Option<AuthAccountOrg>),
    /// A yes to the device whose code this is the record of.
    DeviceCode(AuthVerificationCreate),
    /// A guest becomes a person with an address and a password. It ends the
    /// guest's sessions.
    Person(NewPerson),
}

/// What changes of an API key: what is there.
#[derive(Clone, Debug, Default)]
pub struct ApiKeyChange {
    pub name: Option<String>,
    pub enabled: Option<bool>,
    pub expires_at: Option<DateTime<Utc>>,
    pub permissions_json: Option<String>,
    pub rate_limit_time_window: Option<i64>,
    pub rate_limit_max: Option<i64>,
    pub metadata_json: Option<String>,
}

/// Who a guest turns out to be.
#[derive(Clone, Debug)]
pub struct NewPerson {
    pub email: String,
    pub password_hash: String,
    pub name: Option<String>,
    pub username: Option<String>,
    pub display_username: Option<String>,
    pub image: Option<String>,
}

impl SetUp {
    /// Whether the account `user` can have it as it is.
    ///
    /// A second factor and an address nobody has proven never go together:
    /// they would keep whoever holds the address out of it.
    // r[impl auth.twofactor.proven-address]
    pub(crate) fn allowed(&self, user: &AuthUser) -> Result<(), AuthFlowError> {
        let why = match self {
            Self::SecondFactor(_) if user.two_factor_enabled => {
                "two-factor is on already: turn it off first"
            }
            Self::SecondFactor(_) | Self::SecondFactorOn(_) if user.email.is_none() => {
                "two-factor needs an email address on the account, and this one has none"
            }
            Self::SecondFactor(_) | Self::SecondFactorOn(_) if !user.email_verified => {
                "confirm your email address on your profile page first"
            }
            Self::Address(_) | Self::Person(_) if user.two_factor_enabled => {
                "turn off two-factor first, and on again once the new address is confirmed"
            }
            _ => return Ok(()),
        };
        Err(AuthFlowError::InvalidInput(why.into()))
    }
}

/// What somebody signed in with.
#[derive(Clone, Debug)]
pub enum WayUsed {
    /// The password, by its hash.
    Password(String),
    LinkedAccount {
        provider_id: String,
        account_id: String,
    },
    /// The passkey's credential id.
    Passkey(String),
    Phone(String),
    /// A code or a link sent to this address.
    Address(String),
}

/// Why there is to be a session ([`AuthStorage::create_session`]). It must
/// still be so in the moment the session is made.
#[derive(Clone, Debug)]
pub enum Because {
    /// Its person came in this way, which is the account's.
    Way(WayUsed),
    /// Its person is signed in with `session`, which stands, and traded a
    /// token of sign-in `sign_in` for another one. It is of the same login.
    SignedIn { session: Uuid, sign_in: String },
    /// Its person said yes to the device whose code this is the identifier
    /// of. That is used up.
    DeviceCode(String),
    /// An admin, signed in with this session, looks at the account as its
    /// person.
    Admin(Uuid),
    /// A guest, who has just come: nothing is set up, and nobody signed in.
    Guest,
}

/// What becomes of what was set up in an account before its address was proven
/// ([`AuthStorage::prove_address`]).
#[derive(Clone, Debug)]
pub enum Earlier {
    /// Nobody has said: the address is proven only if there is none.
    Unasked,
    /// It stays, says who knows the password with this hash.
    Keep(String),
    Remove,
}

/// A new password, with a link mailed to `email`
/// ([`AuthStorage::reset_password`]).
#[derive(Clone, Debug)]
pub struct PasswordReset {
    pub user_id: Uuid,
    pub email: String,
    /// The link's record, which is used up.
    pub link: Uuid,
    pub password_hash: String,
    pub before: Option<SetUpBefore>,
}

#[async_trait]
pub trait AuthStorage: Clone + Send + Sync + 'static {
    // r[impl auth.storage.backend-parity]
    // r[impl auth.storage.transactions]
    // r[impl auth.storage.clock]
    fn capabilities(&self) -> AuthStorageCapabilities {
        AuthStorageCapabilities::runtime_owned("custom")
    }

    // r[impl auth.core.server-authoritative]
    async fn create_user(&self, input: AuthUserCreate) -> Result<AuthUser, AuthFlowError>;

    /// A new account and the first way into it, in one step.
    // r[impl auth.storage.transactions]
    async fn create_user_with(
        &self,
        user: AuthUserCreate,
        way: AuthAccountCreate,
    ) -> Result<AuthUser, AuthFlowError>;

    /// The same, signed in.
    // r[impl auth.storage.transactions]
    async fn create_user_account_session(
        &self,
        user_input: AuthUserCreate,
        account_input: AuthAccountCreate,
        session_input: AuthSessionCreate,
    ) -> Result<(AuthUser, AuthSession), AuthFlowError>;

    async fn record_audit_event(&self, event: crate::AuthAuditEvent) -> Result<(), AuthFlowError>;

    async fn find_user_by_email(
        &self,
        canonical_email: &str,
    ) -> Result<Option<AuthUser>, AuthFlowError>;

    async fn find_user_by_username(
        &self,
        canonical_username: &str,
    ) -> Result<Option<AuthUser>, AuthFlowError>;

    async fn find_user_by_id(&self, user_id: uuid::Uuid)
    -> Result<Option<AuthUser>, AuthFlowError>;

    async fn list_users(
        &self,
        offset: usize,
        limit: usize,
    ) -> Result<(Vec<AuthUser>, usize), AuthFlowError>;

    async fn update_user_role(
        &self,
        user_id: uuid::Uuid,
        role: Option<String>,
    ) -> Result<AuthUser, AuthFlowError>;

    async fn update_user_ban(
        &self,
        user_id: uuid::Uuid,
        banned: bool,
        ban_reason: Option<String>,
        ban_expires: Option<chrono::DateTime<chrono::Utc>>,
    ) -> Result<AuthUser, AuthFlowError>;

    /// Append an entry to the account's email trail. Called by every path
    /// that changes an address, so the history is complete rather than
    /// best-effort — see `auth_proto::email_change`.
    async fn record_email_change(
        &self,
        user_id: uuid::Uuid,
        previous_email: Option<String>,
        new_email: String,
        changed_by: Option<uuid::Uuid>,
        reason: Option<String>,
    ) -> Result<AuthEmailChange, AuthFlowError>;

    /// Every address this account has held, oldest first.
    async fn list_email_history(
        &self,
        user_id: uuid::Uuid,
    ) -> Result<Vec<AuthEmailChange>, AuthFlowError>;

    /// The account that once held `email`, if any — the reverse lookup
    /// ("who was old@example.com?"). Most recent change wins when an
    /// address has been used more than once.
    async fn find_user_id_by_previous_email(
        &self,
        email: &str,
    ) -> Result<Option<uuid::Uuid>, AuthFlowError>;

    async fn update_user_profile(
        &self,
        user_id: uuid::Uuid,
        name: Option<String>,
        username: Option<String>,
        display_username: Option<String>,
        image: Option<String>,
    ) -> Result<AuthUser, AuthFlowError>;

    /// `key` of the account's metadata is `value` from now on, or isn't there.
    /// What else is in it stays as it is at that moment.
    async fn set_user_metadata(
        &self,
        user_id: uuid::Uuid,
        key: &str,
        value: Option<serde_json::Value>,
    ) -> Result<AuthUser, AuthFlowError>;

    /// `what` is made or changed of how to get into an account, on the word of
    /// `by`. Nothing else does that to an account that is there, but
    /// [`Self::create_session`], [`Self::renew_session`],
    /// [`Self::finish_sign_in`], [`Self::prove_address`] and
    /// [`Self::reset_password`].
    ///
    /// In all of them the account's row is held from the look at who asks to
    /// the end, so they take turns with each other and with what ends sessions
    /// or removes what was set up: `SessionExpired`, and nothing is done, when
    /// the session is over.
    async fn set_up(&self, by: By, what: SetUp) -> Result<(), AuthFlowError>;

    /// The ways into the account that there are.
    async fn ways_in(&self, user_id: Uuid) -> Result<WaysIn, AuthFlowError>;

    async fn find_account_by_provider_account(
        &self,
        provider_id: &str,
        account_id: &str,
    ) -> Result<Option<AuthAccount>, AuthFlowError>;

    async fn find_password_account_by_user_id(
        &self,
        user_id: uuid::Uuid,
    ) -> Result<Option<AuthAccount>, AuthFlowError>;

    async fn list_accounts_by_user_id(
        &self,
        user_id: uuid::Uuid,
    ) -> Result<Vec<AuthAccount>, AuthFlowError>;

    async fn delete_user_by_id(&self, user_id: uuid::Uuid) -> Result<(), AuthFlowError>;

    async fn delete_account_by_provider_account(
        &self,
        provider_id: &str,
        account_id: &str,
    ) -> Result<(), AuthFlowError>;

    #[allow(clippy::too_many_arguments)]
    async fn update_oauth_account_tokens(
        &self,
        provider_id: &str,
        account_id: &str,
        access_token_ciphertext: Option<String>,
        refresh_token_ciphertext: Option<String>,
        id_token_ciphertext: Option<String>,
        access_token_expires_at: Option<DateTime<Utc>>,
        refresh_token_expires_at: Option<DateTime<Utc>>,
        scope: Option<String>,
    ) -> Result<AuthAccount, AuthFlowError>;

    /// A session for `why`, which must hold: `InvalidCredentials` when it
    /// doesn't any more (`SessionExpired` for the session of an admin or of
    /// the same person), `PermissionDenied` for a banned person, unless an
    /// admin looks at their account.
    async fn create_session(
        &self,
        input: AuthSessionCreate,
        why: Because,
    ) -> Result<AuthSession, AuthFlowError>;

    async fn find_session_by_token_hash(
        &self,
        token_hash: &str,
    ) -> Result<Option<AuthSession>, AuthFlowError>;

    async fn find_session_by_id(
        &self,
        id: uuid::Uuid,
    ) -> Result<Option<AuthSession>, AuthFlowError>;

    async fn list_sessions_by_user_id(
        &self,
        user_id: uuid::Uuid,
    ) -> Result<Vec<AuthSession>, AuthFlowError>;

    // Each of the four `deactivate_…` ends sessions for good, and in the
    // same step the app devices they introduced (`auth_proto::app_device`).
    // The two that end an account's also withdraw the device codes it
    // approved and nobody has used yet, and take turns with `set_up` and what
    // it names: one that comes after them finds its session ended.

    async fn deactivate_session_by_token_hash(&self, token_hash: &str)
    -> Result<(), AuthFlowError>;

    /// Whether it was still on.
    async fn deactivate_session_by_id(&self, session_id: uuid::Uuid)
    -> Result<bool, AuthFlowError>;

    /// `new` takes the place of the session `from`: its login's record and
    /// the app devices it introduced are the new one's now. In one step, which
    /// also writes `again`: what answers `from`'s token when it is presented
    /// once more. `None`: `from` was over already.
    async fn renew_session(
        &self,
        from: uuid::Uuid,
        new: AuthSessionCreate,
        again: AuthVerificationCreate,
    ) -> Result<Option<AuthSession>, AuthFlowError>;

    /// Record that a person logged in, and with which session.
    async fn record_login(&self, login: auth_proto::AuthLogin) -> Result<(), AuthFlowError>;

    /// The login a session is of. `None`: unknown, so an old one.
    async fn find_login(
        &self,
        session_id: uuid::Uuid,
    ) -> Result<Option<auth_proto::AuthLogin>, AuthFlowError>;

    /// Turn on a sign-in that waits for its second factor
    /// ([`AuthSession::awaits_second_factor`]). One that was ended stays so:
    /// `SessionExpired`.
    async fn finish_sign_in(&self, token_hash: &str) -> Result<(), AuthFlowError>;

    async fn deactivate_sessions_by_user_id(
        &self,
        user_id: uuid::Uuid,
    ) -> Result<(), AuthFlowError>;

    async fn deactivate_other_sessions_by_user_id(
        &self,
        user_id: uuid::Uuid,
        except_session_id: uuid::Uuid,
    ) -> Result<(), AuthFlowError>;

    async fn create_verification(
        &self,
        input: AuthVerificationCreate,
    ) -> Result<AuthVerification, AuthFlowError>;

    async fn find_verification(
        &self,
        identifier: &str,
        value_hash: &str,
    ) -> Result<Option<AuthVerification>, AuthFlowError>;

    async fn find_latest_verification_by_identifier(
        &self,
        identifier: &str,
    ) -> Result<Option<AuthVerification>, AuthFlowError>;

    async fn delete_verification(&self, id: uuid::Uuid) -> Result<(), AuthFlowError>;

    /// The values of the verifications of `identifier` that are good at
    /// `now`, one for each.
    async fn list_verification_values(
        &self,
        identifier: &str,
        now: DateTime<Utc>,
    ) -> Result<Vec<String>, AuthFlowError>;

    /// Deletes every verification of `identifier` with this value.
    async fn delete_verifications(
        &self,
        identifier: &str,
        value_hash: &str,
    ) -> Result<(), AuthFlowError>;

    /// Deletes every verification that expired at or before `now`; how
    /// many. An expired verification is refused wherever it is read, so
    /// dropping it changes no answer.
    async fn delete_expired_verifications(&self, now: DateTime<Utc>) -> Result<u64, AuthFlowError>;

    /// Replaces verification `id`'s value with `new_value_hash` only if
    /// it is still `expected_value_hash`, atomically: of callers racing
    /// with the same expected value, exactly one gets `true`. `false` when
    /// the value changed or the record is gone. Single-use tokens (a
    /// rotating OIDC refresh token) are consumed with it.
    async fn swap_verification_value(
        &self,
        id: uuid::Uuid,
        expected_value_hash: &str,
        new_value_hash: &str,
    ) -> Result<bool, AuthFlowError>;

    /// The holder of the address `email` proves it, and what was set up while
    /// it wasn't proven stays or goes as `earlier` says, in one step. What
    /// goes is every session and app device, the password, the linked
    /// accounts, passkeys, API keys and agents, a phone number, a second
    /// factor that was begun, the person's computers and the mark of the
    /// organization those share (not the organization). An account whose
    /// address is another or proven, or with a second factor that is on, is
    /// left alone: `false`.
    async fn prove_address(
        &self,
        user_id: uuid::Uuid,
        email: &str,
        earlier: Earlier,
    ) -> Result<bool, AuthFlowError>;

    /// The account has another password, whether it had one or not, every
    /// session of it is over, and what else was set up before its address was
    /// proven stays or goes as was said, in one step. Not asked, with
    /// something there: it stays, and the address isn't proven.
    /// `InvalidCredentials` when the link is used or the address is another.
    async fn reset_password(&self, reset: PasswordReset) -> Result<(), AuthFlowError>;

    async fn find_api_key_by_hash(
        &self,
        key_hash: &str,
    ) -> Result<Option<AuthApiKey>, AuthFlowError>;

    async fn find_api_key_by_id(&self, id: uuid::Uuid)
    -> Result<Option<AuthApiKey>, AuthFlowError>;

    async fn list_api_keys_by_user_id(
        &self,
        user_id: uuid::Uuid,
    ) -> Result<Vec<AuthApiKey>, AuthFlowError>;

    async fn delete_api_key(&self, id: uuid::Uuid) -> Result<(), AuthFlowError>;

    async fn update_api_key_usage(
        &self,
        id: uuid::Uuid,
        request_count: Option<i64>,
        remaining: Option<i64>,
    ) -> Result<(), AuthFlowError>;

    async fn disable_api_key(&self, id: uuid::Uuid) -> Result<(), AuthFlowError>;

    async fn find_passkey_by_credential_id(
        &self,
        credential_id: &str,
    ) -> Result<Option<AuthPasskey>, AuthFlowError>;

    async fn list_passkeys_by_user_id(
        &self,
        user_id: uuid::Uuid,
    ) -> Result<Vec<AuthPasskey>, AuthFlowError>;

    async fn update_passkey_counter(
        &self,
        credential_id: &str,
        counter: i64,
    ) -> Result<AuthPasskey, AuthFlowError>;

    async fn delete_passkey_by_credential_id(
        &self,
        credential_id: &str,
    ) -> Result<(), AuthFlowError>;

    async fn create_organization(
        &self,
        input: AuthOrganizationCreate,
    ) -> Result<AuthOrganization, AuthFlowError>;

    // r[impl auth.storage.transactions]
    async fn create_organization_with_owner(
        &self,
        organization_input: AuthOrganizationCreate,
        owner_user_id: uuid::Uuid,
    ) -> Result<(AuthOrganization, AuthMember), AuthFlowError> {
        let organization = self.create_organization(organization_input).await?;
        let member = self
            .create_member(AuthMemberCreate {
                organization_id: organization.id,
                user_id: owner_user_id,
                role: "owner".into(),
            })
            .await?;
        Ok((organization, member))
    }

    async fn find_organization_by_slug(
        &self,
        slug: &str,
    ) -> Result<Option<AuthOrganization>, AuthFlowError>;

    async fn find_organization_by_id(
        &self,
        id: uuid::Uuid,
    ) -> Result<Option<AuthOrganization>, AuthFlowError>;

    /// Every organization `user_id` belongs to, paired with the
    /// membership that puts them there.
    ///
    /// Returned together because every caller needs both: a switcher
    /// shows the name and the role, and fetching the memberships and
    /// then the organizations one at a time is the N+1 this avoids.
    async fn list_organizations_for_user(
        &self,
        user_id: uuid::Uuid,
    ) -> Result<Vec<(AuthOrganization, AuthMember)>, AuthFlowError>;

    async fn update_organization(
        &self,
        id: uuid::Uuid,
        name: Option<String>,
        slug: Option<String>,
        logo: Option<Option<String>>,
        metadata_json: Option<Option<String>>,
    ) -> Result<AuthOrganization, AuthFlowError>;

    /// Delete the organization and everything that hangs off it.
    ///
    /// r[impl auth.storage.transactions]
    ///
    /// Memberships, teams, team memberships, roles, invitations and
    /// invite links all reference the organization and none of them
    /// mean anything without it. Leaving them behind would leave live
    /// invite links pointing at an organization that no longer exists.
    async fn delete_organization(&self, id: uuid::Uuid) -> Result<(), AuthFlowError>;

    async fn delete_member(
        &self,
        organization_id: uuid::Uuid,
        user_id: uuid::Uuid,
    ) -> Result<(), AuthFlowError>;

    async fn create_member(&self, input: AuthMemberCreate) -> Result<AuthMember, AuthFlowError>;

    // ── Linked agents ─────────────────────────────────────────────

    async fn list_agent_links_for_owner(
        &self,
        owner_user_id: uuid::Uuid,
    ) -> Result<Vec<AuthAgentLink>, AuthFlowError>;

    async fn list_agent_links_for_agent(
        &self,
        agent_user_id: uuid::Uuid,
    ) -> Result<Vec<AuthAgentLink>, AuthFlowError>;

    /// Remove a link the owner holds. `false` when there was none.
    async fn delete_agent_link(
        &self,
        id: uuid::Uuid,
        owner_user_id: uuid::Uuid,
    ) -> Result<bool, AuthFlowError>;

    // ── An account's devices (`auth_proto::device`) ───────────────

    async fn find_device(
        &self,
        id: uuid::Uuid,
    ) -> Result<Option<auth_proto::AuthDevice>, AuthFlowError>;

    /// The account's devices, oldest first.
    async fn list_devices_for_user(
        &self,
        user_id: uuid::Uuid,
    ) -> Result<Vec<auth_proto::AuthDevice>, AuthFlowError>;

    /// Remove a device the account holds. `false` when there was none.
    async fn delete_device(
        &self,
        id: uuid::Uuid,
        user_id: uuid::Uuid,
    ) -> Result<bool, AuthFlowError>;

    // ── An app's own devices (`auth_proto::app_device`) ───────────

    /// Every row of the key: the account it is on, and those it was on.
    async fn list_app_devices_by_key(
        &self,
        app: &str,
        key: &str,
    ) -> Result<Vec<auth_proto::AuthAppDevice>, AuthFlowError>;

    /// That a login has introduced this key to the app. `false`: it has
    /// introduced another, whatever became of that one since.
    async fn claim_app_introduction(
        &self,
        introduction: auth_proto::AuthAppIntroduction,
    ) -> Result<bool, AuthFlowError>;

    /// The device on its account by a login made at `login_at`, and its key
    /// off any other. `false`, all found out in one step with the writing:
    /// its session is over, its key was taken off this account since the
    /// login, or its proof isn't later than the key's last.
    async fn put_app_device(
        &self,
        device: auth_proto::AuthAppDevice,
        login_at: chrono::DateTime<chrono::Utc>,
    ) -> Result<bool, AuthFlowError>;

    /// The device of row `id` has proved itself at `at`: seen now. `false`:
    /// it proved itself then or later before, or is off that account. One
    /// conditional write, so a proof counts once however many servers are
    /// asked, and for the account it was checked against.
    async fn prove_app_device(&self, id: uuid::Uuid, at: i64) -> Result<bool, AuthFlowError>;

    /// The devices of `app` that are on the account, oldest first.
    async fn list_app_devices_for_user(
        &self,
        user_id: uuid::Uuid,
        app: &str,
    ) -> Result<Vec<auth_proto::AuthAppDevice>, AuthFlowError>;

    /// Every device that is on an account.
    async fn list_app_devices(&self) -> Result<Vec<auth_proto::AuthAppDevice>, AuthFlowError>;

    /// The key is off the account from now on. The row stays, to say so.
    async fn end_app_device(
        &self,
        user_id: uuid::Uuid,
        app: &str,
        key: &str,
    ) -> Result<(), AuthFlowError>;

    /// `device` is off the account, if its session and its sign-in are still
    /// those it says. `false`: they aren't, or it was off already.
    async fn end_app_device_of_session(
        &self,
        device: &auth_proto::AuthAppDevice,
    ) -> Result<bool, AuthFlowError>;

    /// The devices sign-in `sign_in` introduced are off their account, and
    /// `mark`, if given, says that it is revoked: in one step.
    async fn revoke_sign_in(
        &self,
        sign_in: &str,
        mark: Option<AuthVerificationCreate>,
    ) -> Result<(), AuthFlowError>;

    async fn find_account_org(
        &self,
        user_id: uuid::Uuid,
    ) -> Result<Option<auth_proto::AuthAccountOrg>, AuthFlowError>;

    async fn find_member(
        &self,
        organization_id: uuid::Uuid,
        user_id: uuid::Uuid,
    ) -> Result<Option<AuthMember>, AuthFlowError>;

    async fn list_members_by_organization(
        &self,
        organization_id: uuid::Uuid,
    ) -> Result<Vec<AuthMember>, AuthFlowError>;

    async fn update_member_role(
        &self,
        organization_id: uuid::Uuid,
        user_id: uuid::Uuid,
        role: String,
    ) -> Result<AuthMember, AuthFlowError>;

    async fn create_organization_role(
        &self,
        input: AuthOrganizationRoleCreate,
    ) -> Result<AuthOrganizationRole, AuthFlowError>;

    async fn find_organization_role(
        &self,
        organization_id: uuid::Uuid,
        role: &str,
    ) -> Result<Option<AuthOrganizationRole>, AuthFlowError>;

    async fn list_organization_roles(
        &self,
        organization_id: uuid::Uuid,
    ) -> Result<Vec<AuthOrganizationRole>, AuthFlowError>;

    async fn update_organization_role(
        &self,
        organization_id: uuid::Uuid,
        role: &str,
        permissions_json: String,
    ) -> Result<AuthOrganizationRole, AuthFlowError>;

    async fn delete_organization_role(
        &self,
        organization_id: uuid::Uuid,
        role: &str,
    ) -> Result<(), AuthFlowError>;

    async fn create_team(&self, input: AuthTeamCreate) -> Result<AuthTeam, AuthFlowError>;

    async fn find_team_by_id(&self, id: uuid::Uuid) -> Result<Option<AuthTeam>, AuthFlowError>;

    async fn list_teams_by_organization(
        &self,
        organization_id: uuid::Uuid,
    ) -> Result<Vec<AuthTeam>, AuthFlowError>;

    async fn update_team_name(
        &self,
        id: uuid::Uuid,
        name: String,
    ) -> Result<AuthTeam, AuthFlowError>;

    async fn delete_team(&self, id: uuid::Uuid) -> Result<(), AuthFlowError>;

    async fn create_team_member(
        &self,
        input: AuthTeamMemberCreate,
    ) -> Result<AuthTeamMember, AuthFlowError>;

    async fn find_team_member(
        &self,
        team_id: uuid::Uuid,
        user_id: uuid::Uuid,
    ) -> Result<Option<AuthTeamMember>, AuthFlowError>;

    async fn list_team_members(
        &self,
        team_id: uuid::Uuid,
    ) -> Result<Vec<AuthTeamMember>, AuthFlowError>;

    async fn delete_team_member(
        &self,
        team_id: uuid::Uuid,
        user_id: uuid::Uuid,
    ) -> Result<(), AuthFlowError>;

    async fn update_session_active_organization(
        &self,
        token_hash: &str,
        organization_id: Option<uuid::Uuid>,
    ) -> Result<(), AuthFlowError>;

    async fn create_invitation(
        &self,
        input: AuthInvitationCreate,
    ) -> Result<AuthInvitation, AuthFlowError>;

    async fn find_invitation_by_id(
        &self,
        id: uuid::Uuid,
    ) -> Result<Option<AuthInvitation>, AuthFlowError>;

    async fn update_invitation_status(
        &self,
        id: uuid::Uuid,
        status: String,
    ) -> Result<(), AuthFlowError>;

    // r[impl auth.storage.transactions]
    async fn accept_invitation_membership(
        &self,
        member_input: AuthMemberCreate,
        invitation_id: uuid::Uuid,
        accepted_status: String,
        verification_id: uuid::Uuid,
    ) -> Result<(), AuthFlowError> {
        self.create_member(member_input).await?;
        self.update_invitation_status(invitation_id, accepted_status)
            .await?;
        self.delete_verification(verification_id).await
    }

    async fn list_invitations_by_organization(
        &self,
        organization_id: uuid::Uuid,
    ) -> Result<Vec<AuthInvitation>, AuthFlowError>;

    /// Every pending invitation sent to one address, across all orgs.
    ///
    /// The other direction from
    /// [`Self::list_invitations_by_organization`], and the one the
    /// invited person needs. That one answers "who have we invited
    /// here"; this answers "what have I been invited to". Without it an
    /// invitation is reachable only through the link it was mailed in,
    /// so a lost link is a lost invitation and an account page has no
    /// way to show that anything is waiting.
    async fn list_pending_invitations_for_email(
        &self,
        email: &str,
    ) -> Result<Vec<AuthInvitation>, AuthFlowError>;

    /// A pending invitation already sent to this address, if any.
    ///
    /// Inviting the same person twice is not harmful, but it produces
    /// two links where one is expected and a member list that reads as
    /// though somebody is being pestered.
    async fn find_pending_invitation(
        &self,
        organization_id: uuid::Uuid,
        email: &str,
    ) -> Result<Option<AuthInvitation>, AuthFlowError>;

    async fn create_invite_link(
        &self,
        input: AuthInviteLinkCreate,
    ) -> Result<AuthInviteLink, AuthFlowError>;

    async fn find_invite_link_by_id(
        &self,
        id: uuid::Uuid,
    ) -> Result<Option<AuthInviteLink>, AuthFlowError>;

    /// Look a link up by the hash of the token in the URL.
    ///
    /// The lookup key is the hash, never the token, so the plaintext
    /// never has to be stored to be found again.
    async fn find_invite_link_by_token_hash(
        &self,
        token_hash: &str,
    ) -> Result<Option<AuthInviteLink>, AuthFlowError>;

    async fn list_invite_links_by_organization(
        &self,
        organization_id: uuid::Uuid,
    ) -> Result<Vec<AuthInviteLink>, AuthFlowError>;

    async fn revoke_invite_link(
        &self,
        id: uuid::Uuid,
        revoked_at: DateTime<Utc>,
    ) -> Result<(), AuthFlowError>;

    /// Join through a link: count the use and create the membership.
    ///
    /// r[impl auth.storage.transactions]
    ///
    /// One unit of work. Split in two, a crash between them either
    /// admits someone without spending a use — so a "max 1" link
    /// admits the whole channel — or spends one without admitting
    /// anybody. The default below is the non-transactional fallback for
    /// backends that cannot do better; the `SeaORM` backend overrides it.
    async fn redeem_invite_link(
        &self,
        link_id: uuid::Uuid,
        member_input: AuthMemberCreate,
    ) -> Result<AuthMember, AuthFlowError> {
        let member = self.create_member(member_input).await?;
        self.increment_invite_link_uses(link_id).await?;
        Ok(member)
    }

    async fn increment_invite_link_uses(&self, id: uuid::Uuid) -> Result<(), AuthFlowError>;

    async fn create_passkey_ceremony(
        &self,
        input: AuthPasskeyCeremonyCreate,
    ) -> Result<AuthPasskeyCeremony, AuthFlowError>;

    async fn find_passkey_ceremony_by_handle_hash(
        &self,
        handle_hash: &str,
    ) -> Result<Option<AuthPasskeyCeremony>, AuthFlowError>;

    /// Remove a ceremony, whether or not it succeeded.
    ///
    /// Single-use: a completed challenge that stayed redeemable would
    /// let one captured assertion be replayed.
    async fn delete_passkey_ceremony(&self, id: uuid::Uuid) -> Result<(), AuthFlowError>;

    /// Update a passkey's stored credential after a sign-in.
    ///
    /// The signature counter and the backup state both move, and a
    /// counter that goes backwards is how a cloned authenticator is
    /// noticed — so the stored copy has to keep up.
    async fn update_passkey_credential(
        &self,
        credential_id: &str,
        public_key: String,
        counter: i64,
        backed_up: bool,
    ) -> Result<AuthPasskey, AuthFlowError>;

    async fn find_two_factor_by_user_id(
        &self,
        user_id: uuid::Uuid,
    ) -> Result<Option<AuthTwoFactor>, AuthFlowError>;

    /// The backup codes of the second factor `id` are `left` now, if they
    /// were `had`; false: they were changed in between, and nothing is done.
    async fn take_two_factor_backup_code(
        &self,
        id: uuid::Uuid,
        had: &str,
        left: Option<String>,
    ) -> Result<bool, AuthFlowError>;

    /// Count one failed second-factor attempt, discarding any older
    /// than `window_start`.
    ///
    /// Windowed because the counter used to be monotonic: six wrong
    /// codes locked an account permanently, recoverable only by an
    /// operator editing the database by hand. A limit that never
    /// expires is a lockout, not a rate limit.
    ///
    /// However many come at once, each has a number of its own.
    async fn increment_two_factor_attempts(
        &self,
        user_id: uuid::Uuid,
        window_start: DateTime<Utc>,
    ) -> Result<i64, AuthFlowError>;

    async fn reset_two_factor_attempts(&self, user_id: uuid::Uuid) -> Result<(), AuthFlowError>;
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::panic,
    clippy::float_cmp,
    clippy::string_slice,
    clippy::significant_drop_tightening,
    clippy::too_many_lines
)]
mod tests {
    use super::{AuthStorageCapabilities, AuthStorageClock};

    // r[verify auth.storage.backend-parity]
    // r[verify auth.storage.transactions]
    // r[verify auth.storage.clock]
    #[test]
    fn storage_capabilities_describe_backend_parity_contract() {
        let memory = AuthStorageCapabilities::runtime_owned("memory");
        assert_eq!(memory.backend, "memory");
        assert!(!memory.transactions);
        assert_eq!(memory.clock, AuthStorageClock::RuntimeUtc);

        let db = AuthStorageCapabilities::transactional(
            "sea-orm-sqlite",
            AuthStorageClock::BackendGeneratedUtc,
        );
        assert_eq!(db.backend, "sea-orm-sqlite");
        assert!(db.transactions);
        assert_eq!(db.clock, AuthStorageClock::BackendGeneratedUtc);
    }
}
