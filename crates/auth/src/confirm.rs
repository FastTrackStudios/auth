//! "Is it still you?": a session confirmed within the last few minutes.
//!
//! Being signed in is enough to use an account. It is not enough to add or
//! change a way into it, which outlives the session (a way to sign in, an API
//! key, an agent, a second factor): that asks for the password again, or, from
//! an account without one, for a code sent to its address. The calls that need
//! it say so with
//! [`AuthFlowError::VerificationRequired`].

use auth_proto::{AuthFlowError, AuthUser, AuthVerificationCreate};
use chrono::Utc;
use uuid::Uuid;

use crate::crypto::{hash_token, verify_password};
use crate::guesses::{PASSWORDS, signs_in_as};
use crate::storage::{By, SetUp};
use crate::{ArchitectAuth, AuthStorage, CurrentSession, VerifyEmailOtp};

/// How long a confirmation is good for.
const GOOD_FOR_SECONDS: i64 = 10 * 60;

/// What an account confirms with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfirmWith {
    Password,
    /// A code sent to this address, the account's own.
    CodeTo(String),
    /// It has neither (a guest): it can't.
    Nothing,
}

impl<S> ArchitectAuth<S>
where
    S: AuthStorage,
{
    /// What the person signed in with `session_token` confirms with.
    pub async fn confirm_with(&self, session_token: &str) -> Result<ConfirmWith, AuthFlowError> {
        let user = self.session_caller(session_token).await?;
        let password = self.storage.find_password_account_by_user_id(user.id);
        Ok(match (password.await?, user.email) {
            (Some(_), _) => ConfirmWith::Password,
            (None, Some(email)) => ConfirmWith::CodeTo(email),
            (None, None) => ConfirmWith::Nothing,
        })
    }

    /// Confirm this one session with `answer`: the password, or the code.
    ///
    /// # Errors
    ///
    /// `InvalidCredentials` when it isn't right, or there is nothing to
    /// confirm with.
    pub async fn confirm_session(
        &self,
        session_token: &str,
        answer: &str,
    ) -> Result<(), AuthFlowError> {
        let bundle = self
            .current_session(CurrentSession {
                token: session_token.to_owned(),
            })
            .await?;
        match self.confirm_with(session_token).await? {
            ConfirmWith::Password => {
                self.require_password(&bundle.user, answer).await?;
            }
            ConfirmWith::CodeTo(_) => self.confirm_address(session_token, answer).await?,
            ConfirmWith::Nothing => return Err(AuthFlowError::InvalidCredentials),
        }
        self.storage
            .create_verification(AuthVerificationCreate {
                identifier: confirmed_identifier(bundle.session.id),
                value_hash: hash_token(&self.config.secret, session_token),
                expires_at: crate::expiry::expires_in(GOOD_FOR_SECONDS),
            })
            .await
            .map(|_| ())
    }

    /// Refuse an `answer` that isn't the password of `user`, and count it.
    /// What is kept of the password, for [`WayUsed::Password`](crate::storage::WayUsed).
    pub(crate) async fn require_password(
        &self,
        user: &AuthUser,
        answer: &str,
    ) -> Result<String, AuthFlowError> {
        let refused = AuthFlowError::InvalidCredentials;
        let account = self.storage.find_password_account_by_user_id(user.id);
        let hash = account
            .await?
            .and_then(|account| account.password_hash)
            .ok_or_else(|| refused.clone())?;
        let guess = self.count_try(&PASSWORDS, &signs_in_as(user)).await?;
        if !verify_password(answer, &hash).map_err(|_| refused.clone())? {
            return Err(refused);
        }
        self.forgive(guess).await?;
        Ok(hash)
    }

    // r[impl auth.verify.by-code]
    /// Prove the account's address with a `code` sent to it. Whoever does is
    /// signed in to the account and reads its mail, so nothing in it is
    /// anybody else's: all of it stays.
    ///
    /// # Errors
    ///
    /// `InvalidCredentials` when the code isn't right, or there is no
    /// address.
    pub async fn confirm_address(
        &self,
        session_token: &str,
        code: &str,
    ) -> Result<(), AuthFlowError> {
        let token = session_token.to_owned();
        let signed_in = self.current_session(CurrentSession { token }).await?;
        let (user, session) = (signed_in.user, signed_in.session.id);
        let email = user.email.ok_or(AuthFlowError::InvalidCredentials)?;
        let proven = self.verify_email_otp(VerifyEmailOtp {
            email: email.clone(),
            otp: code.trim().to_uppercase(),
            create_session: false,
            ip_address: None,
            user_agent: None,
        });
        if proven.await?.user.id != user.id {
            return Err(AuthFlowError::InvalidCredentials);
        }
        self.storage
            .set_up(By::Session(session), SetUp::AddressProven(email))
            .await
    }

    // r[impl auth.sessions.confirmed]
    /// Refuse a session that wasn't confirmed lately.
    ///
    /// # Errors
    ///
    /// `VerificationRequired` when it wasn't; the session's own refusal when
    /// it isn't valid.
    pub async fn require_confirmed(&self, session_token: &str) -> Result<(), AuthFlowError> {
        let bundle = self
            .current_session(CurrentSession {
                token: session_token.to_owned(),
            })
            .await?;
        let confirmed = self
            .storage
            .find_latest_verification_by_identifier(&confirmed_identifier(bundle.session.id))
            .await?;
        match confirmed {
            Some(confirmed) if confirmed.expires_at > Utc::now() => Ok(()),
            _ => Err(AuthFlowError::VerificationRequired),
        }
    }
}

fn confirmed_identifier(session_id: Uuid) -> String {
    format!("session-confirmed:{session_id}")
}
