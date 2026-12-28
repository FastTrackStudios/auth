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

/// One install of `app`, on the account `user_id`.
#[auth_macros::entity(table_name = "auth_app_devices")]
#[derive(Eq)]
pub struct AuthAppDevice {
    #[entity(primary_key, auto_increment = false, on_create = Uuid::new_v4())]
    pub id: Uuid,
    pub user_id: Uuid,
    /// Which app's install it is: `session`.
    pub app: String,
    /// Its Ed25519 public key, 64 lowercase hex digits. One row a key and
    /// app, whichever account it is on.
    pub key: String,
    pub name: String,
    /// `ios`, `macos`, `linux`, `web`, …
    pub platform: String,
    pub relay_url: Option<String>,
    /// The login that introduced it. One login introduces one key an app.
    pub session_id: Uuid,
    /// The sign-in (OIDC grant) that introduced it, if it was one.
    pub sign_in: Option<String>,
    /// When its last proof was made (ms since the epoch): none made then or
    /// earlier is taken again.
    pub proved_at: i64,
    #[entity(exclude(create, update), on_create = Utc::now())]
    pub created_at: DateTime<Utc>,
    #[entity(exclude(create, update), on_create = Utc::now(), on_update = Utc::now())]
    pub last_seen_at: DateTime<Utc>,
}

#[cfg(feature = "server")]
pub use __auth_app_device_storage::{ActiveModel, Column, Entity, Model, Relation};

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
