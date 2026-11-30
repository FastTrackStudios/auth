//! The issuer's public-key signing keys: Ed25519 (`EdDSA`), published in
//! the JWKS so anyone holding the key set can verify a token offline.
//!
//! # Where the keys live
//!
//! In the issuer's own database, as ONE verification record
//! ([`RING_IDENTIFIER`]) holding the whole key ring as JSON, sealed with
//! the server secret (`AUTH_SECRET`, [`crate::crypto::encrypt_secret`]).
//! The database is what already holds every piece of durable state and
//! what infra backs up; the seal means a database dump alone does not
//! carry a usable signing key. Nothing new to provision: the first start
//! generates the first key.
//!
//! # Rotation
//!
//! [`KeyRing::maintain`], run whenever the ring is read for signing:
//!
//! - a key signs for [`RotationPolicy::signs_for_seconds`];
//! - its successor is generated and **listed** (in the JWKS)
//!   [`RotationPolicy::published_ahead_seconds`] before it starts signing,
//!   so every verifier that refreshes its key set in that window already
//!   has it when the first token signed with it arrives;
//! - a key that stopped signing stays listed for
//!   [`RotationPolicy::listed_after_seconds`] (the longest a token it
//!   signed can live), then is dropped.
//!
//! The ring is changed with one conditional write
//! ([`AuthStorage::swap_verification_value`]), so two instances rotating at
//! once agree on one ring.

use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use auth_proto::{AuthFlowError, AuthVerification, AuthVerificationCreate};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, encode};
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::crypto::{decrypt_secret, encrypt_secret};
use crate::{ArchitectAuth, AuthStorage};

/// The one algorithm the issuer signs with.
pub const SIGNING_ALG: &str = "EdDSA";

/// The verification record holding the sealed key ring.
pub(crate) const RING_IDENTIFIER: &str = "jwt-signing-keys:v1";

/// How long a read ring is reused before the database is asked again. A
/// successor is listed a day before it signs, so a ring this stale never
/// misses a key that signs; a token naming an unknown `kid` reloads at once.
const CACHE_FOR: Duration = Duration::from_secs(60);

/// A token naming a `kid` the cached ring lacks re-reads the ring, but
/// not more often than this: random `kid`s cost no database read each.
const RELOAD_AT_MOST_EVERY: Duration = Duration::from_secs(5);

/// Attempts at the conditional write before giving up (each one re-reads).
const WRITE_ATTEMPTS: usize = 4;

/// The record outlives any deployment; it is replaced in place, never
/// expired. A hundred years, saturating.
const RECORD_LIFETIME_SECONDS: i64 = 100 * 365 * 24 * 60 * 60;

const DAY: i64 = 24 * 60 * 60;

/// When keys are made, start and stop signing, and leave the key set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RotationPolicy {
    /// How long one key signs. Default 30 days.
    pub signs_for_seconds: i64,
    /// How long before it signs a new key is listed. Default 1 day.
    pub published_ahead_seconds: i64,
    /// How long a key stays listed after it stopped signing: the longest a
    /// token it signed can live. Default: the session lifetime (no token
    /// outlives its session) plus an hour.
    pub listed_after_seconds: i64,
}

impl RotationPolicy {
    /// The default policy for sessions that live `session_ttl_seconds`.
    #[must_use]
    pub const fn for_session_ttl(session_ttl_seconds: i64) -> Self {
        Self {
            signs_for_seconds: 30 * DAY,
            published_ahead_seconds: DAY,
            listed_after_seconds: session_ttl_seconds.saturating_add(60 * 60),
        }
    }
}

/// One signing key, as stored (sealed) in the ring.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct StoredKey {
    /// The RFC 7638 thumbprint of its public JWK.
    pub kid: String,
    pub created_at: i64,
    /// Unix seconds it starts signing.
    pub signs_from: i64,
    /// Unix seconds it stops signing: its successor's `signs_from`.
    #[serde(default)]
    pub signs_until: Option<i64>,
    /// Unix seconds it leaves the key set.
    #[serde(default)]
    pub listed_until: Option<i64>,
    /// The public key, base64url (32 bytes): the JWK's `x`.
    pub x: String,
    /// The PKCS#8 private key, base64url. Never logged, never published.
    pkcs8: String,
}

impl std::fmt::Debug for StoredKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredKey")
            .field("kid", &self.kid)
            .field("signs_from", &self.signs_from)
            .field("signs_until", &self.signs_until)
            .field("listed_until", &self.listed_until)
            .field("x", &self.x)
            .finish_non_exhaustive()
    }
}

impl StoredKey {
    /// A new Ed25519 key that signs from `signs_from`.
    pub fn generate(now: i64, signs_from: i64) -> Result<Self, AuthFlowError> {
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(|_| AuthFlowError::Internal("could not generate a signing key".into()))?;
        let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
            .map_err(|_| AuthFlowError::Internal("generated signing key unreadable".into()))?;
        let x = URL_SAFE_NO_PAD.encode(pair.public_key().as_ref());
        Ok(Self {
            kid: thumbprint(&x),
            created_at: now,
            signs_from,
            signs_until: None,
            listed_until: None,
            x,
            pkcs8: URL_SAFE_NO_PAD.encode(pkcs8.as_ref()),
        })
    }

    fn encoding_key(&self) -> Result<EncodingKey, AuthFlowError> {
        let der = URL_SAFE_NO_PAD
            .decode(&self.pkcs8)
            .map_err(|_| AuthFlowError::Internal("stored signing key unreadable".into()))?;
        Ok(EncodingKey::from_ed_der(&der))
    }

    pub(crate) fn decoding_key(&self) -> Result<DecodingKey, AuthFlowError> {
        DecodingKey::from_ed_components(&self.x)
            .map_err(|_| AuthFlowError::Internal("stored public key unreadable".into()))
    }

    fn signs_at(&self, now: i64) -> bool {
        self.signs_from <= now && self.signs_until.is_none_or(|until| now < until)
    }

    fn listed_at(&self, now: i64) -> bool {
        self.listed_until.is_none_or(|until| now < until)
    }

    /// Its public JWK (RFC 8037), as the JWKS lists it.
    pub fn public_jwk(&self) -> serde_json::Value {
        serde_json::json!({
            "kty": "OKP",
            "crv": "Ed25519",
            "x": self.x,
            "kid": self.kid,
            "alg": SIGNING_ALG,
            "use": "sig",
        })
    }
}

/// The RFC 7638 JWK thumbprint of an Ed25519 public key `x`: the `kid`.
fn thumbprint(x: &str) -> String {
    // Members in lexicographic order, no whitespace (RFC 7638 §3.2).
    let canonical = format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{x}"}}"#);
    URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes()))
}

/// Every signing key the issuer has: the one signing, its successor once
/// listed, and the retired ones still listed.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct KeyRing {
    pub keys: Vec<StoredKey>,
}

impl KeyRing {
    /// The key that signs at `now`.
    pub fn signer(&self, now: i64) -> Option<&StoredKey> {
        self.keys
            .iter()
            .filter(|key| key.signs_at(now))
            .max_by_key(|key| key.signs_from)
    }

    /// The listed key named `kid`.
    pub fn listed(&self, kid: &str, now: i64) -> Option<&StoredKey> {
        self.keys
            .iter()
            .find(|key| key.kid == kid && key.listed_at(now))
    }

    /// The keys the JWKS lists at `now`, oldest first.
    pub fn published(&self, now: i64) -> impl Iterator<Item = &StoredKey> {
        self.keys.iter().filter(move |key| key.listed_at(now))
    }

    /// Whether [`Self::maintain`] would change anything at `now`.
    pub fn needs_maintenance(&self, now: i64, policy: &RotationPolicy) -> bool {
        let mut probe = self.clone();
        // A probe never generates: "a key would be made" is the answer.
        probe
            .maintain_with(now, policy, &mut |_, _| {
                Err(AuthFlowError::Internal(String::new()))
            })
            .unwrap_or(true)
    }

    /// Brings the ring up to date at `now` under `policy`: drops what is
    /// no longer listed, makes the first key, lists the successor ahead of
    /// time, and dates the keys it supersedes. Whether anything changed.
    pub fn maintain(&mut self, now: i64, policy: &RotationPolicy) -> Result<bool, AuthFlowError> {
        self.maintain_with(now, policy, &mut StoredKey::generate)
    }

    fn maintain_with(
        &mut self,
        now: i64,
        policy: &RotationPolicy,
        generate: &mut dyn FnMut(i64, i64) -> Result<StoredKey, AuthFlowError>,
    ) -> Result<bool, AuthFlowError> {
        let before = self.keys.clone();
        self.keys.retain(|key| key.listed_at(now));
        self.keys.sort_by_key(|key| key.signs_from);

        match self.keys.last() {
            // The first start: nobody has a key set to miss it from.
            None => self.keys.push(generate(now, now)?),
            // The newest key signs already and is due a successor.
            Some(newest) if newest.signs_from <= now => {
                let natural_end = newest.signs_from.saturating_add(policy.signs_for_seconds);
                if now >= natural_end.saturating_sub(policy.published_ahead_seconds) {
                    let signs_from =
                        natural_end.max(now.saturating_add(policy.published_ahead_seconds));
                    self.keys.push(generate(now, signs_from)?);
                }
            }
            // Its successor is listed and waiting.
            Some(_) => {}
        }

        // Each key stops signing where the next one starts.
        let starts: Vec<i64> = self.keys.iter().skip(1).map(|key| key.signs_from).collect();
        for (key, successor_from) in self.keys.iter_mut().zip(starts) {
            if key.signs_until != Some(successor_from) {
                key.signs_until = Some(successor_from);
                key.listed_until = Some(successor_from.saturating_add(policy.listed_after_seconds));
            }
        }
        if let Some(newest) = self.keys.last_mut() {
            newest.signs_until = None;
            newest.listed_until = None;
        }
        Ok(self.keys != before)
    }
}

/// The last ring read, and when: shared by every clone of an
/// [`ArchitectAuth`].
#[derive(Clone, Debug, Default)]
pub struct KeyRingCache(Arc<RwLock<Option<(Instant, KeyRing)>>>);

impl KeyRingCache {
    fn fresh(&self) -> Option<KeyRing> {
        let cached = self.0.read().ok()?.clone();
        let (read_at, ring) = cached?;
        (read_at.elapsed() < CACHE_FOR).then_some(ring)
    }

    /// Whether the cached ring was read less than `within` ago.
    fn read_within(&self, within: Duration) -> bool {
        self.0
            .read()
            .ok()
            .and_then(|guard| {
                guard
                    .as_ref()
                    .map(|(read_at, _)| read_at.elapsed() < within)
            })
            .unwrap_or(false)
    }

    fn store(&self, ring: &KeyRing) {
        if let Ok(mut guard) = self.0.write() {
            *guard = Some((Instant::now(), ring.clone()));
        }
    }
}

/// The JWKS's keys: `(kid, public jwk)`, oldest first, and the `kid`
/// that signs now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublishedKeys {
    pub keys: Vec<(String, serde_json::Value)>,
    pub signing: Option<String>,
}

/// A token signed with the issuer's current key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedToken {
    pub token: String,
    pub kid: String,
}

/// What a device statement says (drive#183): the account vouches that
/// `cnf.jwk` is one of its devices, with the account's orgs.
pub const DEVICE_STATEMENT_AUDIENCE: &str = "fts-device";
/// The `typ` header of a device statement.
pub const DEVICE_STATEMENT_TYP: &str = "device-statement+jwt";
/// How long a device statement lasts by default.
pub const DEVICE_STATEMENT_TTL_SECONDS: i64 = DAY;

/// A device statement, signed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceStatement {
    pub statement: String,
    pub kid: String,
    pub expires_at: DateTime<Utc>,
}

/// A device's Ed25519 public key (an iroh node id): 64 hex characters or
/// 43 base64url ones, as the JWK's `x`.
pub fn device_key_x(public_key: &str) -> Result<String, AuthFlowError> {
    let public_key = public_key.trim();
    let bytes = if public_key.len() == 64 {
        hex::decode(public_key).ok()
    } else {
        URL_SAFE_NO_PAD
            .decode(public_key.trim_end_matches('='))
            .ok()
    };
    match bytes {
        Some(bytes) if bytes.len() == 32 => Ok(URL_SAFE_NO_PAD.encode(bytes)),
        _ => Err(AuthFlowError::InvalidInput(
            "public_key must be an Ed25519 public key: 32 bytes as hex or base64url".into(),
        )),
    }
}

fn unix_now() -> i64 {
    Utc::now().timestamp()
}

impl<S> ArchitectAuth<S>
where
    S: AuthStorage,
{
    /// The key ring, up to date: from the cache unless `reload` or stale
    /// or due maintenance; maintained and written back when it changed.
    pub(crate) async fn key_ring(&self, reload: bool) -> Result<KeyRing, AuthFlowError> {
        let now = unix_now();
        if !reload
            && let Some(ring) = self.key_cache.fresh()
            && !ring.needs_maintenance(now, &self.config.jwt.rotation)
        {
            return Ok(ring);
        }
        let ring = self.maintained_ring(now).await?;
        self.key_cache.store(&ring);
        Ok(ring)
    }

    async fn maintained_ring(&self, now: i64) -> Result<KeyRing, AuthFlowError> {
        for _ in 0..WRITE_ATTEMPTS {
            let stored = self.read_ring().await?;
            let (record, mut ring) = match stored {
                Some((record, ring)) => (Some(record), ring),
                None => (None, KeyRing::default()),
            };
            if !ring.maintain(now, &self.config.jwt.rotation)? {
                return Ok(ring);
            }
            let sealed = self.seal_ring(&ring)?;
            match record {
                Some(record) => {
                    if self
                        .storage
                        .swap_verification_value(record.id, &record.value_hash, &sealed)
                        .await?
                    {
                        return Ok(ring);
                    }
                    // Another instance changed it first: read theirs.
                }
                None => {
                    self.storage
                        .create_verification(AuthVerificationCreate {
                            identifier: RING_IDENTIFIER.into(),
                            value_hash: sealed,
                            expires_at: crate::expiry::expires_in(RECORD_LIFETIME_SECONDS),
                        })
                        .await?;
                    // Two first starts at once: the latest record is the
                    // ring; read it back rather than trust ours.
                }
            }
        }
        Err(AuthFlowError::Internal(
            "the signing key ring kept changing under us".into(),
        ))
    }

    async fn read_ring(&self) -> Result<Option<(AuthVerification, KeyRing)>, AuthFlowError> {
        let Some(record) = self
            .storage
            .find_latest_verification_by_identifier(RING_IDENTIFIER)
            .await?
        else {
            return Ok(None);
        };
        // Unreadable means the server secret changed or the row was
        // damaged. Fail closed: a fresh ring would silently drop every key
        // relying parties hold.
        let json = decrypt_secret(&self.config.secret, &record.value_hash).map_err(|_| {
            AuthFlowError::Internal("the signing key ring does not open with this secret".into())
        })?;
        let ring = serde_json::from_str(&json)
            .map_err(|_| AuthFlowError::Internal("the signing key ring is malformed".into()))?;
        Ok(Some((record, ring)))
    }

    fn seal_ring(&self, ring: &KeyRing) -> Result<String, AuthFlowError> {
        let json =
            serde_json::to_string(ring).map_err(|err| AuthFlowError::Internal(err.to_string()))?;
        encrypt_secret(&self.config.secret, &json)
            .map_err(|err| AuthFlowError::Internal(err.to_string()))
    }

    /// Signs `claims` with the key that signs now (`EdDSA`, its `kid` in
    /// the header, `typ` as given or `JWT`).
    pub(crate) async fn sign_with_current_key<T: Serialize + Sync>(
        &self,
        typ: Option<&str>,
        claims: &T,
    ) -> Result<SignedToken, AuthFlowError> {
        let ring = self.key_ring(false).await?;
        let key = ring
            .signer(unix_now())
            .ok_or_else(|| AuthFlowError::Internal("no signing key in force".into()))?;
        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some(key.kid.clone());
        if let Some(typ) = typ {
            header.typ = Some(typ.to_owned());
        }
        let token = encode(&header, claims, &key.encoding_key()?)
            .map_err(|err| AuthFlowError::Internal(err.to_string()))?;
        Ok(SignedToken {
            token,
            kid: key.kid.clone(),
        })
    }

    /// The listed key `kid`, re-reading the ring if it is not in the
    /// cached one (a successor another instance just listed) and that was
    /// read more than [`RELOAD_AT_MOST_EVERY`] ago.
    pub(crate) async fn listed_key(&self, kid: &str) -> Result<Option<StoredKey>, AuthFlowError> {
        let now = unix_now();
        if let Some(key) = self.key_ring(false).await?.listed(kid, now) {
            return Ok(Some(key.clone()));
        }
        if self.key_cache.read_within(RELOAD_AT_MOST_EVERY) {
            return Ok(None);
        }
        Ok(self.key_ring(true).await?.listed(kid, now).cloned())
    }

    /// The public keys of the JWKS, oldest first, as `(kid, jwk)`, and
    /// the `kid` that signs.
    pub async fn published_keys(&self) -> Result<PublishedKeys, AuthFlowError> {
        let now = unix_now();
        let ring = self.key_ring(false).await?;
        Ok(PublishedKeys {
            keys: ring
                .published(now)
                .map(|key| (key.kid.clone(), key.public_jwk()))
                .collect(),
            signing: ring.signer(now).map(|key| key.kid.clone()),
        })
    }

    /// A device statement (drive#183): the account behind `token` (a
    /// session, or a first-party app's access token, as for listing
    /// organizations) vouches for device key `public_key`, with every org
    /// it is in and its role there. Signed like an access token, for an
    /// audience no access token has ([`DEVICE_STATEMENT_AUDIENCE`]), so
    /// neither passes for the other.
    // r[impl auth.jwt.device-statement]
    pub async fn issue_device_statement(
        &self,
        token: &str,
        public_key: &str,
    ) -> Result<DeviceStatement, AuthFlowError> {
        let x = device_key_x(public_key)?;
        let user = self.organization_caller(token).await?;
        let orgs = self.org_claims(user.id).await?;
        let now = Utc::now();
        let expires_at = crate::expiry::after(now, self.config.jwt.device_statement_ttl_seconds);
        let claims = serde_json::json!({
            "iss": self.config.jwt.issuer,
            "aud": DEVICE_STATEMENT_AUDIENCE,
            "sub": user.id.to_string(),
            "iat": now.timestamp(),
            "exp": expires_at.timestamp(),
            "token_use": "device",
            "orgs": orgs,
            "cnf": { "jwk": { "kty": "OKP", "crv": "Ed25519", "x": x } },
        });
        let signed = self
            .sign_with_current_key(Some(DEVICE_STATEMENT_TYP), &claims)
            .await?;
        Ok(DeviceStatement {
            statement: signed.token,
            kid: signed.kid,
            expires_at,
        })
    }

    /// The `orgs` claim of `user_id`: `[{id, slug, role}]`, exactly the
    /// organizations (and roles) `organization/list` answers for them.
    pub(crate) async fn org_claims(
        &self,
        user_id: uuid::Uuid,
    ) -> Result<Vec<serde_json::Value>, AuthFlowError> {
        Ok(self
            .organizations_of(user_id)
            .await?
            .into_iter()
            .map(|bundle| {
                serde_json::json!({
                    "id": bundle.organization.id.to_string(),
                    "slug": bundle.organization.slug,
                    "role": bundle.membership.role,
                })
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const POLICY: RotationPolicy = RotationPolicy {
        signs_for_seconds: 30 * DAY,
        published_ahead_seconds: DAY,
        listed_after_seconds: 31 * DAY,
    };

    fn fake(counter: &mut u32) -> impl FnMut(i64, i64) -> Result<StoredKey, AuthFlowError> + '_ {
        move |now, signs_from| {
            *counter = counter.saturating_add(1);
            let mut key = StoredKey::generate(now, signs_from)?;
            key.kid = format!("k{counter}");
            Ok(key)
        }
    }

    #[test]
    fn the_first_key_signs_at_once() {
        let mut ring = KeyRing::default();
        let mut n = 0;
        assert!(
            ring.maintain_with(1_000, &POLICY, &mut fake(&mut n))
                .unwrap()
        );
        assert_eq!(ring.signer(1_000).unwrap().kid, "k1");
        assert!(
            !ring
                .maintain_with(1_001, &POLICY, &mut fake(&mut n))
                .unwrap()
        );
    }

    #[test]
    fn a_successor_is_listed_before_it_signs_and_the_old_key_stays_listed() {
        let t0 = 1_000_000;
        let mut ring = KeyRing::default();
        let mut n = 0;
        ring.maintain_with(t0, &POLICY, &mut fake(&mut n)).unwrap();

        // A day before the end of k1's month: k2 is made, listed, not signing.
        let t1 = t0 + 29 * DAY;
        assert!(ring.maintain_with(t1, &POLICY, &mut fake(&mut n)).unwrap());
        assert_eq!(ring.signer(t1).unwrap().kid, "k1");
        let listed: Vec<_> = ring.published(t1).map(|k| k.kid.clone()).collect();
        assert_eq!(listed, ["k1", "k2"]);
        assert!(ring.listed("k2", t1).is_some());

        // Nothing more to do until k2's start…
        assert!(
            !ring
                .maintain_with(t1 + 3600, &POLICY, &mut fake(&mut n))
                .unwrap()
        );
        // …when it signs, and k1 is still listed for the tokens it signed.
        let t2 = t0 + 30 * DAY;
        assert!(!ring.maintain_with(t2, &POLICY, &mut fake(&mut n)).unwrap());
        assert_eq!(ring.signer(t2).unwrap().kid, "k2");
        assert!(ring.listed("k1", t2 + 30 * DAY).is_some());

        // Past k1's last token: dropped (k3 has been listed by then).
        let t3 = t2 + 31 * DAY;
        ring.maintain_with(t3, &POLICY, &mut fake(&mut n)).unwrap();
        assert!(ring.listed("k1", t3).is_none());
        assert!(ring.keys.iter().all(|k| k.kid != "k1"));
        assert_eq!(ring.signer(t3).unwrap().kid, "k2");
    }

    #[test]
    fn after_downtime_the_successor_is_still_published_a_day_ahead() {
        let t0 = 1_000_000;
        let mut ring = KeyRing::default();
        let mut n = 0;
        ring.maintain_with(t0, &POLICY, &mut fake(&mut n)).unwrap();
        // Off for three months: k1 keeps signing until k2 has been listed a day.
        let back = t0 + 90 * DAY;
        ring.maintain_with(back, &POLICY, &mut fake(&mut n))
            .unwrap();
        assert_eq!(ring.signer(back).unwrap().kid, "k1");
        assert_eq!(ring.signer(back + DAY).unwrap().kid, "k2");
    }

    #[test]
    fn a_probe_reports_due_maintenance_without_making_keys() {
        let mut ring = KeyRing::default();
        assert!(ring.needs_maintenance(0, &POLICY));
        ring.maintain(0, &POLICY).unwrap();
        assert!(!ring.needs_maintenance(1, &POLICY));
        assert!(ring.needs_maintenance(29 * DAY, &POLICY));
    }

    #[test]
    fn kid_is_the_rfc7638_thumbprint() {
        // RFC 8037 appendix A.3's key and thumbprint.
        assert_eq!(
            thumbprint("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"),
            "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"
        );
    }

    #[test]
    fn the_private_key_is_never_in_debug_output() {
        let key = StoredKey::generate(0, 0).unwrap();
        assert!(!format!("{key:?}").contains(&key.pkcs8));
    }

    #[test]
    fn device_keys_are_32_bytes_of_hex_or_base64url() {
        let hex_key = "ab".repeat(32);
        let x = device_key_x(&hex_key).unwrap();
        assert_eq!(URL_SAFE_NO_PAD.decode(&x).unwrap(), vec![0xab; 32]);
        assert_eq!(device_key_x(&x).unwrap(), x);
        assert!(device_key_x("abcd").is_err());
        assert!(device_key_x(&"zz".repeat(32)).is_err());
    }
}
