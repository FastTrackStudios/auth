//! An app's own devices on an account.
//!
//! [`crate::device`] keeps one row a computer, with the one endpoint every
//! app there shares (the node of the account's org). An app whose installs
//! find each other by a key of their own (Session: a song on one computer,
//! opened from another) keeps a row of its own here, so neither writes over
//! the other's.
//!
//! - A key is **introduced** by a person signing in: with a token of a login
//!   that is minutes old, and by the key's own signature.
//! - From then on the device asks by its key's signature alone
//!   ([`DeviceProof`]): it stays on the account after the login has run out,
//!   until it is removed, signed out, or the login is ended by its person.
//!
//! Kept is a name, a platform, a key, a relay and times; never content.

use chrono::{DateTime, Utc};
use uuid::Uuid;

/// One install of `app`, on the account `user_id`, or one that was.
///
/// A row is never taken away while its account is there: that a device was
/// removed, or its login ended, is kept as `ended_at`, so nothing that is
/// cleaned up later can bring it back.
#[auth_macros::entity(table_name = "auth_app_devices")]
#[derive(Eq)]
pub struct AuthAppDevice {
    #[entity(primary_key, auto_increment = false, on_create = Uuid::new_v4())]
    pub id: Uuid,
    pub user_id: Uuid,
    /// Which app's install it is: `session`.
    pub app: String,
    /// Its Ed25519 public key, 64 lowercase hex digits. One row an account;
    /// on one account at a time.
    pub key: String,
    pub name: String,
    /// `ios`, `macos`, `linux`, `web`, …
    pub platform: String,
    pub relay_url: Option<String>,
    /// The session of the login that introduced it, or the one that session
    /// was refreshed into.
    pub session_id: Uuid,
    /// When that session runs out by itself. Gone before then, it was taken
    /// away.
    pub login_ends_at: DateTime<Utc>,
    /// The sign-in (OIDC grant) that introduced it, if it was one.
    pub sign_in: Option<String>,
    /// When its last proof was made (ms since the epoch): none made then or
    /// earlier is taken again.
    pub proved_at: i64,
    #[entity(exclude(create, update), on_create = Utc::now())]
    pub created_at: DateTime<Utc>,
    #[entity(exclude(create, update), on_create = Utc::now(), on_update = Utc::now())]
    pub last_seen_at: DateTime<Utc>,
    /// Since when it is off the account, for good: only a login made later
    /// puts its key on again.
    pub ended_at: Option<DateTime<Utc>>,
}

#[cfg(feature = "server")]
pub use __auth_app_device_storage::{ActiveModel, Column, Entity, Model, Relation};

impl AuthAppDevice {
    /// Whether it was taken off the account `user_id` at `login_at` or
    /// later: a login made then doesn't put it back.
    #[must_use]
    pub fn taken_off_since(&self, user_id: Uuid, login_at: DateTime<Utc>) -> bool {
        self.user_id == user_id && self.ended_at.is_some_and(|ended| ended >= login_at)
    }
}

pub mod login {
    use chrono::{DateTime, Utc};
    use uuid::Uuid;

    /// That a person showed who they are: with a password, a passkey, a
    /// provider, or a code or link sent to them.
    ///
    /// Kept beside the session it made, and beside every session that one is
    /// refreshed into or traded for, always with the time it happened. A
    /// session without one is of unknown age: old.
    #[auth_macros::entity(table_name = "auth_logins")]
    #[derive(Eq)]
    pub struct AuthLogin {
        #[entity(primary_key, auto_increment = false, on_create = Uuid::new_v4())]
        pub session_id: Uuid,
        /// The same in every session of one login.
        pub login_id: Uuid,
        pub user_id: Uuid,
        /// The sign-in (OIDC grant) whose token the session was traded for.
        pub sign_in: Option<String>,
        #[entity(exclude(create, update), on_create = Utc::now())]
        pub at: DateTime<Utc>,
    }

    #[cfg(feature = "server")]
    pub use __auth_login_storage::{ActiveModel, Column, Entity, Model, Relation};
}

pub mod introduction {
    use chrono::{DateTime, Utc};
    use uuid::Uuid;

    /// Which key a login has introduced to an app: the only one it may, also
    /// after that key was removed.
    #[auth_macros::entity(table_name = "auth_app_introductions")]
    #[derive(Eq)]
    pub struct AuthAppIntroduction {
        #[entity(primary_key, auto_increment = false, on_create = Uuid::new_v4())]
        pub id: Uuid,
        pub app: String,
        pub login_id: Uuid,
        pub user_id: Uuid,
        pub key: String,
        #[entity(exclude(create, update), on_create = Utc::now())]
        pub at: DateTime<Utc>,
    }

    #[cfg(feature = "server")]
    pub use __auth_app_introduction_storage::{ActiveModel, Column, Entity, Model, Relation};
}

pub use introduction::AuthAppIntroduction;
pub use login::AuthLogin;

/// That a device's key asked for exactly this, once.
#[derive(facet::Facet, Clone, Debug, PartialEq)]
#[cfg_attr(feature = "fake", derive(fake::Dummy))]
#[derive(Eq)]
pub struct DeviceProof {
    /// Which app's install asks.
    pub app: String,
    /// Its Ed25519 public key, 64 hex digits.
    pub key: String,
    /// When, ms since the epoch: later than any proof of this key before it.
    pub at: i64,
    /// The key's signature of [`signed_text`], 128 hex digits.
    pub signature: String,
}

/// The calls a [`DeviceProof`] is made for. A proof for one is no proof for
/// another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProvedCall {
    Introduce,
    List,
    Remove,
}

impl ProvedCall {
    #[must_use]
    pub const fn path(self) -> &'static str {
        match self {
            Self::Introduce => "/auth/devices/app/introduce",
            Self::List => "/auth/devices/app/list",
            Self::Remove => "/auth/devices/app/remove",
        }
    }
}

/// What a device's key signs for one call.
///
/// Lines of text that name what this is, the server, the call, who asks,
/// when, and what it is asked with (`with`). `issuer` is the server's,
/// without a slash at its end.
///
/// `None`: something in it has a control character, so its lines could be
/// read in two ways.
///
/// The first line keeps it apart from everything else such a key signs: a
/// TLS 1.3 handshake's text begins with 64 spaces, a signed DNS packet is
/// bencoded, a relay's challenge is hashed bytes.
#[must_use]
pub fn signed_text(
    issuer: &str,
    call: ProvedCall,
    proof: (&str, &str, i64),
    with: &[&str],
) -> Option<String> {
    let (app, key, at) = proof;
    let at = at.to_string();
    let issuer = issuer.trim_end_matches('/');
    let mut lines = vec![
        "fts-auth device proof 1",
        issuer,
        call.path(),
        app,
        key,
        &at,
    ];
    lines.extend(with);
    let clean = |line: &&str| !line.chars().any(char::is_control);
    lines.iter().all(clean).then(|| lines.join("\n"))
}

/// What a device says of itself when it is introduced.
#[derive(facet::Facet, Clone, Debug, PartialEq)]
#[cfg_attr(feature = "fake", derive(fake::Dummy))]
#[derive(Eq)]
pub struct AppDeviceIntroduction {
    pub name: String,
    pub platform: String,
    /// The relay it is reachable through.
    pub relay_url: Option<String>,
}

impl AppDeviceIntroduction {
    /// What its proof is signed with ([`signed_text`]).
    #[must_use]
    pub fn signed_with(&self) -> [&str; 3] {
        [
            &self.name,
            &self.platform,
            self.relay_url.as_deref().unwrap_or(""),
        ]
    }
}

/// One of the account's devices, as another of them sees it.
#[derive(facet::Facet, Clone, Debug, PartialEq)]
#[cfg_attr(feature = "fake", derive(fake::Dummy))]
#[derive(Eq)]
pub struct AppDevice {
    pub key: String,
    pub name: String,
    pub platform: String,
    pub relay_url: Option<String>,
    pub added_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
}

impl From<AuthAppDevice> for AppDevice {
    fn from(d: AuthAppDevice) -> Self {
        Self {
            key: d.key,
            name: d.name,
            platform: d.platform,
            relay_url: d.relay_url,
            added_at: d.created_at,
            last_seen_at: d.last_seen_at,
        }
    }
}

/// Every device of one app on the account, the asking one included, oldest
/// first.
#[derive(facet::Facet, Clone, Debug, PartialEq)]
#[cfg_attr(feature = "fake", derive(fake::Dummy))]
#[derive(Eq)]
pub struct AppDevices {
    /// The account.
    pub account: Uuid,
    pub devices: Vec<AppDevice>,
}
