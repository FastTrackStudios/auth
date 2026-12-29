//! The first time somebody shows that they hold an account's address.
//!
//! An account is made with an address before anybody has shown that it is
//! theirs. So what was set up in it until then can be the doing of whoever
//! reads the address's mail, or of somebody else, and only they can say. Whoever
//! comes in by mail is asked, and nothing changes before they answered: nothing
//! is dropped, and the address isn't proven.
//!
//! Who comes in by what was set up (the password, a passkey, a linked account)
//! isn't asked anything: they prove the address with
//! [`ArchitectAuth::confirm_address`], and all of it stays.

use auth_proto::{AuthFlowError, AuthUser, AuthVerificationCreate};
use chrono::Utc;
use uuid::Uuid;

use crate::crypto::{generate_token, hash_token};
use crate::flows::last_login_method::record_last_login_method;
use crate::storage::WayUsed;
use crate::{ArchitectAuth, AuthSessionBundle, AuthStorage};

/// How long the question can be answered.
const ASKED_FOR_SECONDS: i64 = 15 * 60;

const PASSWORD_PROVIDER: &str = "credential";

/// The ways into an account, apart from its address's mail.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WaysIn {
    pub password: bool,
    /// The providers of the linked accounts.
    pub linked: Vec<String>,
    pub passkeys: usize,
    pub phone: bool,
    pub api_keys: usize,
    pub agents: usize,
    /// One that was begun, or is on.
    pub second_factor: bool,
    /// The person's computers ([`crate::devices`]).
    pub computers: usize,
    /// The name of the organization those share.
    pub shared_org: Option<String>,
    /// Where it is signed in.
    pub sessions: usize,
}

impl WaysIn {
    /// Those a new password doesn't replace, and a reset doesn't end.
    #[must_use]
    pub fn beside_password(self) -> Self {
        Self {
            password: false,
            sessions: 0,
            ..self
        }
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// What to do with what was set up before the address was proven.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetUpBefore {
    Keep,
    Remove,
}

/// Somebody holds the address: who they are, or what to ask them first.
pub(crate) enum Holder {
    Known(AuthUser),
    /// The ticket their answer comes with.
    Asked(String),
}

impl<S> ArchitectAuth<S>
where
    S: AuthStorage,
{
    /// The holder of the address of `user` came in by mail.
    // r[impl auth.verify.first-proof]
    pub(crate) async fn holder(&self, user: AuthUser) -> Result<Holder, AuthFlowError> {
        // A second factor is asked for after this, and says enough.
        if user.email_verified || user.two_factor_enabled {
            return Ok(Holder::Known(user));
        }
        let email = address(&user)?;
        if self.ways_in(user.id).await?.is_empty() {
            self.storage.mark_email_verified(user.id, &email).await?;
            return self.user(user.id).await.map(Holder::Known);
        }
        let token = generate_token().map_err(|err| AuthFlowError::Internal(err.to_string()))?;
        self.storage
            .create_verification(AuthVerificationCreate {
                identifier: identifier(user.id),
                value_hash: self.ticket_hash(&token, &email),
                expires_at: crate::expiry::expires_in(ASKED_FOR_SECONDS),
            })
            .await?;
        Ok(Holder::Asked(format!("{}.{token}", user.id)))
    }

    /// What the holder of `ticket` is asked about: the address, and what was
    /// set up in its account.
    ///
    /// # Errors
    ///
    /// `InvalidCredentials` when it is too old, or answered.
    pub async fn set_up_before(&self, ticket: &str) -> Result<(String, WaysIn), AuthFlowError> {
        let (user, _) = self.asked(ticket).await?;
        Ok((address(&user)?, self.ways_in(user.id).await?))
    }

    /// "I set it up", with the account's `password`: signed in, the address
    /// proven, and all of it stays.
    ///
    /// # Errors
    ///
    /// `InvalidCredentials` when the ticket or the password isn't right.
    pub async fn keep_set_up(
        &self,
        ticket: &str,
        password: &str,
        ip_address: Option<String>,
        user_agent: Option<String>,
    ) -> Result<AuthSessionBundle, AuthFlowError> {
        let (user, asked) = self.asked(ticket).await?;
        let password_hash = self.require_password(&user, password).await?;
        self.storage
            .mark_email_verified(user.id, &address(&user)?)
            .await?;
        let bundle = self.let_in(user.id, asked, ip_address, user_agent).await?;
        self.still_the_way(bundle, WayUsed::Password(password_hash))
            .await
    }

    /// "I didn't, remove it": signed in, the address proven, and what was set
    /// up before is gone ([`AuthStorage::prove_address`]).
    ///
    /// # Errors
    ///
    /// `InvalidCredentials` when the ticket isn't right.
    pub async fn remove_set_up(
        &self,
        ticket: &str,
        ip_address: Option<String>,
        user_agent: Option<String>,
    ) -> Result<AuthSessionBundle, AuthFlowError> {
        let (user, asked) = self.asked(ticket).await?;
        let removed = self
            .storage
            .prove_address(user.id, &address(&user)?, false)
            .await?;
        // Answered elsewhere just now.
        if !removed {
            return Err(AuthFlowError::InvalidCredentials);
        }
        self.let_in(user.id, asked, ip_address, user_agent).await
    }

    /// The other half of a password reset: what the mailed link says of what
    /// else was set up.
    pub(crate) async fn prove_by_reset(
        &self,
        user: &AuthUser,
        before: Option<SetUpBefore>,
    ) -> Result<(), AuthFlowError> {
        if user.email_verified || user.two_factor_enabled {
            return Ok(());
        }
        let email = address(user)?;
        let nothing = self.ways_in(user.id).await?.beside_password().is_empty();
        match before {
            Some(SetUpBefore::Remove) => {
                self.storage.prove_address(user.id, &email, true).await?;
                Ok(())
            }
            Some(SetUpBefore::Keep) => self.storage.mark_email_verified(user.id, &email).await,
            None if nothing => self.storage.mark_email_verified(user.id, &email).await,
            None => Ok(()),
        }
    }

    pub(crate) async fn ways_in(&self, user_id: Uuid) -> Result<WaysIn, AuthFlowError> {
        let now = Utc::now();
        let user = self.user(user_id).await?;
        let mut linked: Vec<_> = self
            .storage
            .list_accounts_by_user_id(user_id)
            .await?
            .into_iter()
            .map(|account| account.provider_id)
            .collect();
        let all = linked.len();
        linked.retain(|provider| provider != PASSWORD_PROVIDER);
        let sessions = self.storage.list_sessions_by_user_id(user_id).await?;
        let signed_in = sessions
            .iter()
            .filter(|session| session.active && session.expires_at > now);
        Ok(WaysIn {
            password: linked.len() < all,
            linked,
            passkeys: self.storage.list_passkeys_by_user_id(user_id).await?.len(),
            phone: crate::flows::phone_number::user_phone_number_verified(&user)?,
            api_keys: self.storage.list_api_keys_by_user_id(user_id).await?.len(),
            agents: self
                .storage
                .list_agent_links_for_owner(user_id)
                .await?
                .len(),
            second_factor: self
                .storage
                .find_two_factor_by_user_id(user_id)
                .await?
                .is_some(),
            computers: self.storage.list_devices_for_user(user_id).await?.len(),
            shared_org: self
                .storage
                .find_account_org(user_id)
                .await?
                .map(|org| org.display_name),
            sessions: signed_in.count(),
        })
    }

    /// Whom `ticket` was given to, and its record.
    async fn asked(&self, ticket: &str) -> Result<(AuthUser, Uuid), AuthFlowError> {
        let refused = AuthFlowError::InvalidCredentials;
        let (user_id, token) = ticket.split_once('.').ok_or_else(|| refused.clone())?;
        let user_id = Uuid::parse_str(user_id).map_err(|_| refused.clone())?;
        let user = self.user(user_id).await?;
        // The answer was given, with another ticket perhaps.
        if user.email_verified {
            return Err(refused);
        }
        let hash = self.ticket_hash(token, &address(&user)?);
        let asked = self
            .storage
            .find_verification(&identifier(user_id), &hash)
            .await?
            .filter(|asked| asked.expires_at > Utc::now())
            .ok_or(refused)?;
        Ok((user, asked.id))
    }

    /// Signed in, with the question answered.
    async fn let_in(
        &self,
        user_id: Uuid,
        asked: Uuid,
        ip_address: Option<String>,
        user_agent: Option<String>,
    ) -> Result<AuthSessionBundle, AuthFlowError> {
        self.storage.delete_verification(asked).await?;
        let user = self.user(user_id).await?;
        let owes_a_factor = user.two_factor_enabled;
        let bundle = self
            .issue_login(user, ip_address, user_agent, !owes_a_factor)
            .await?;
        record_last_login_method(self, bundle, "email-otp").await
    }

    async fn user(&self, id: Uuid) -> Result<AuthUser, AuthFlowError> {
        self.storage
            .find_user_by_id(id)
            .await?
            .ok_or(AuthFlowError::InvalidCredentials)
    }

    /// Bound to the address: once it is changed, the ticket is void.
    fn ticket_hash(&self, token: &str, email: &str) -> String {
        hash_token(&self.config.secret, &format!("{token} {email}"))
    }
}

fn address(user: &AuthUser) -> Result<String, AuthFlowError> {
    user.email.clone().ok_or(AuthFlowError::InvalidCredentials)
}

fn identifier(user_id: Uuid) -> String {
    format!("set-up-before:{user_id}")
}
