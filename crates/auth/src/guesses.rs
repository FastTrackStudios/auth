//! How often somebody may guess.
//!
//! A password or a mailed code can be guessed at, so wrong tries are counted:
//! for one account from one network, for one account from anywhere, and for
//! one network at any account. The first is small and stops a guesser without
//! shutting the account's own person out; the others are wide, for a guesser
//! with many networks and for one with many accounts.
//!
//! A try is written down BEFORE it is checked and struck out if it was right.
//! So however many come at once, no more are checked than the limit says. Each
//! is two records among the verifications, which expire with the limit's time
//! ([`ArchitectAuth::delete_expired`] clears them); one that is refused
//! leaves none. They hold no address and no name, only their hashes.
//!
//! An account that doesn't exist is counted by what was typed like one that
//! does, so that a refusal says nothing about it. Where the server doesn't
//! say what network a call came from, only the account is counted.

use std::net::{IpAddr, Ipv6Addr};

use auth_proto::{AuthFlowError, AuthUser, AuthVerificationCreate};
use chrono::Utc;

use crate::crypto::hash_token;
use crate::flows::{email_password::normalize_email, username::normalize_username};
use crate::{ArchitectAuth, AuthStorage};

/// How many tries, in how many seconds.
#[derive(Debug)]
pub(crate) struct Limit {
    what: &'static str,
    seconds: i64,
    /// For one account from one network.
    here: usize,
    /// For one account from anywhere.
    account: usize,
    /// From one network, at any account.
    network: usize,
}

/// Wrong passwords.
pub(crate) const PASSWORDS: Limit = Limit {
    what: "password",
    seconds: 15 * 60,
    here: 10,
    account: 50,
    network: 100,
};

/// Wrong mailed (or texted) codes, in the time one lives. A new code starts
/// the count of the network that asked for it again.
pub(crate) const CODES: Limit = Limit {
    what: "code",
    seconds: 5 * 60,
    here: 5,
    account: 50,
    network: 100,
};

/// Codes sent. Not counted for an account from anywhere: a stranger could
/// use that up, and its person would get none.
pub(crate) const SENT_CODES: Limit = Limit {
    what: "sent-code",
    seconds: 60 * 60,
    here: 5,
    account: usize::MAX,
    network: 30,
};

/// One count's record of a try: (identifier, value).
type Record = (String, String);

/// A try at an account, by where it is counted: with its network, if that is
/// known, and with the account.
#[derive(Debug)]
pub(crate) struct Try {
    network: Option<Record>,
    account: Record,
}

impl Limit {
    /// Whether one network may have made `tries` (the account of each), the
    /// last of them at `account`.
    fn fits_network(&self, tries: &[String], account: &str) -> bool {
        let here = tries.iter().filter(|at| *at == account).count();
        tries.len() <= self.network && here <= self.here
    }

    /// Whether there may have been `tries` at one account.
    const fn fits_account(&self, tries: &[String]) -> bool {
        tries.len() <= self.account
    }
}

impl<S> ArchitectAuth<S>
where
    S: AuthStorage,
{
    // r[impl auth.security.guesses]
    /// Count a try at `account`, as what was typed names it.
    ///
    /// # Errors
    ///
    /// `PermissionDenied` when there were too many.
    pub(crate) async fn count_try(
        &self,
        limit: &Limit,
        account: &str,
    ) -> Result<Try, AuthFlowError> {
        let made = self.name_try(limit, account);
        // The network first, and the account only if that let it through: a
        // flood from one network never fills the account's own count.
        let counted = if let Some(record) = &made.network {
            let fits = |tries: &[String]| limit.fits_network(tries, &record.1);
            Some(self.count_one(limit, record, fits).await?)
        } else {
            None
        };
        let fits = |tries: &[String]| limit.fits_account(tries);
        let of_account = self.count_one(limit, &made.account, fits).await;
        if let (Err(_), Some(id)) = (&of_account, counted) {
            self.storage.delete_verification(id).await?;
        }
        of_account.map(|_| made)
    }

    /// Write `record` down if as many as there are with it fit.
    async fn count_one(
        &self,
        limit: &Limit,
        record: &Record,
        fits: impl Fn(&[String]) -> bool + Send + Sync,
    ) -> Result<uuid::Uuid, AuthFlowError> {
        // Looked at first, so that a flood of refused tries writes nothing.
        if !fits(&self.with_one_more(record).await?) {
            return Err(AuthFlowError::PermissionDenied);
        }
        let (identifier, value_hash) = record.clone();
        let written = self.storage.create_verification(AuthVerificationCreate {
            identifier,
            value_hash,
            expires_at: crate::expiry::expires_in(limit.seconds),
        });
        let id = written.await?.id;
        // Again now that it is written: those that came at the same moment
        // all saw room above.
        let tries = self.storage.list_verification_values(&record.0, Utc::now());
        if fits(&tries.await?) {
            return Ok(id);
        }
        self.storage.delete_verification(id).await?;
        Err(AuthFlowError::PermissionDenied)
    }

    /// The tries counted with `record`, and it.
    async fn with_one_more(&self, record: &Record) -> Result<Vec<String>, AuthFlowError> {
        let (identifier, value) = record;
        let tries = self
            .storage
            .list_verification_values(identifier, Utc::now());
        let mut tries = tries.await?;
        tries.push(value.clone());
        Ok(tries)
    }

    /// It was right: this network's tries at this account count no more.
    pub(crate) async fn forgive(&self, made: Try) -> Result<(), AuthFlowError> {
        for (identifier, value) in made.network.into_iter().chain([made.account]) {
            self.storage
                .delete_verifications(&identifier, &value)
                .await?;
        }
        Ok(())
    }

    /// This network's tries at this account count no more.
    pub(crate) async fn start_again(
        &self,
        limit: &Limit,
        account: &str,
    ) -> Result<(), AuthFlowError> {
        self.forgive(self.name_try(limit, account)).await
    }

    /// Whether a password may be tried at `account` from here, for a page to
    /// say why it wasn't.
    pub async fn may_try_password(&self, account: &str) -> bool {
        let name = if account.contains('@') {
            normalize_email(account)
        } else {
            normalize_username(account)
        };
        let Ok(name) = name else { return true };
        let made = self.name_try(&PASSWORDS, &name);
        if let Some(record) = &made.network
            && let Ok(tries) = self.with_one_more(record).await
            && !PASSWORDS.fits_network(&tries, &record.1)
        {
            return false;
        }
        let tries = self.with_one_more(&made.account).await;
        tries.is_ok_and(|tries| PASSWORDS.fits_account(&tries))
    }

    /// Delete the verifications that have expired: tries, codes, links,
    /// tokens. How many. For the server to call now and then.
    pub async fn delete_expired(&self) -> Result<u64, AuthFlowError> {
        self.storage.delete_expired_verifications(Utc::now()).await
    }

    fn name_try(&self, limit: &Limit, account: &str) -> Try {
        let hashed = |of: &str, name: &str| {
            hash_token(&self.config.secret, &format!("{}:{of}:{name}", limit.what))
        };
        let account = hashed("account", account);
        let network = caller().map(|address| hashed("network", &network_of(address)));
        let identifier = |of: &str, key: &str| format!("tries:{}:{of}:{key}", limit.what);
        Try {
            network: network
                .as_ref()
                .map(|network| (identifier("network", network), account.clone())),
            account: (identifier("account", &account), network.unwrap_or_default()),
        }
    }
}

/// What an account's own person types to sign in with the password, which
/// its tries are counted by.
pub(crate) fn signs_in_as(user: &AuthUser) -> String {
    let name = user.email.clone().or_else(|| user.username.clone());
    name.unwrap_or_else(|| user.id.to_string())
}

/// What is counted as one network: an IPv4 address, or the /64 a line is
/// given in IPv6.
fn network_of(address: IpAddr) -> String {
    match address.to_canonical() {
        IpAddr::V4(address) => address.to_string(),
        IpAddr::V6(address) => {
            let [a, b, c, d, ..] = address.segments();
            format!("{}/64", Ipv6Addr::new(a, b, c, d, 0, 0, 0, 0))
        }
    }
}

#[cfg(feature = "axum")]
tokio::task_local! {
    static CALLER: Option<IpAddr>;
}

/// Run `call` as one that came from `address`: where the server saw it come
/// from, never what the caller wrote in its request.
#[cfg(feature = "axum")]
pub async fn called_from<F: Future>(address: Option<IpAddr>, call: F) -> F::Output {
    CALLER.scope(address, call).await
}

/// Where the call being answered came from, if the server said.
#[cfg(feature = "axum")]
#[must_use]
pub fn caller() -> Option<IpAddr> {
    CALLER.try_with(|address| *address).ok().flatten()
}

#[cfg(not(feature = "axum"))]
const fn caller() -> Option<IpAddr> {
    None
}

/// The address a request came from, by the LAST entry of `x-forwarded-for`:
/// the one the proxy in front of this server wrote. Those before it are what
/// the caller said.
#[cfg(feature = "axum")]
#[must_use]
pub fn address_of(headers: &axum::http::HeaderMap) -> Option<IpAddr> {
    let last = headers.get_all("x-forwarded-for").iter().next_back()?;
    last.to_str().ok()?.rsplit(',').next()?.trim().parse().ok()
}
