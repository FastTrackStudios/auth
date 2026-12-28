//! The engine behind an app's own devices on an account
//! ([`auth_proto::app_device`] says what they are).
//!
//! A key gets on the account once, by a person who has just logged in, and
//! afterwards speaks for itself: every call carries a proof the key signed
//! for that call, on this server, at a time later than its last one.

use auth_proto::app_device::{ProvedCall, signed_text};
use auth_proto::{
    AppDevice, AppDeviceIntroduction, AppDevices, AuthAppDevice, AuthFlowError, AuthSession,
    DeviceProof,
};
use chrono::Utc;
use uuid::Uuid;

use crate::devices::{clean_name, clean_platform, clean_relay};
use crate::{ArchitectAuth, AuthStorage};

/// How far a proof's time may be from the server's: a request's way here,
/// and a clock that is a little off.
pub const PROOF_WINDOW_MS: i64 = 2 * 60 * 1000;
/// How old the login may be that introduces a key: a token that was taken
/// from somewhere puts nothing on the account later.
pub const LOGIN_WINDOW_SECONDS: i64 = 10 * 60;
const APP_MAX: usize = 32;
const PUBLIC_KEY_BYTES: usize = 32;

fn invalid(what: &str) -> AuthFlowError {
    AuthFlowError::InvalidInput(what.to_owned())
}

/// The login behind a token, and which sign-in of it the token is of.
struct Login {
    session: AuthSession,
    sign_in: Option<String>,
}

impl<S> ArchitectAuth<S>
where
    S: AuthStorage,
{
    /// Put a device's key on the account behind `token`, or refresh what is
    /// said of it. A key that is on another account moves: whoever holds it
    /// has signed in as somebody else.
    ///
    /// # Errors
    ///
    /// `VerificationRequired`: the login is too old, or has introduced
    /// another key of the app: the person logs in again.
    // r[impl auth.app-devices.introduce]
    pub async fn introduce_app_device(
        &self,
        token: &str,
        device: AppDeviceIntroduction,
        proof: DeviceProof,
    ) -> Result<AppDevices, AuthFlowError> {
        let login = self.login_behind(token).await?;
        self.check_proof(ProvedCall::Introduce, &proof, &device.signed_with())?;
        let age = Utc::now().signed_duration_since(login.session.created_at);
        if age.num_seconds() > LOGIN_WINDOW_SECONDS {
            return Err(AuthFlowError::VerificationRequired);
        }
        let name = clean_name(&device.name)?;
        let platform = clean_platform(&device.platform)?;
        let relay_url = clean_relay(device.relay_url)?;
        let held = self.storage.find_app_device(&proof.app, &proof.key).await?;
        if held.as_ref().is_some_and(|held| held.proved_at >= proof.at) {
            return Err(used());
        }
        let user_id = login.session.user_id;
        let now = Utc::now();
        let since = held
            .filter(|held| held.user_id == user_id)
            .map_or(now, |held| held.created_at);
        let put = self
            .storage
            .put_app_device(AuthAppDevice {
                id: Uuid::new_v4(),
                user_id,
                app: proof.app.clone(),
                key: proof.key,
                name,
                platform,
                relay_url,
                session_id: login.session.id,
                sign_in: login.sign_in,
                proved_at: proof.at,
                created_at: since,
                last_seen_at: now,
            })
            .await?;
        if !put {
            return Err(AuthFlowError::VerificationRequired);
        }
        self.app_devices_of(user_id, &proof.app).await
    }

    /// The devices of the app on the account of the device that asks.
    ///
    /// # Errors
    ///
    /// `PermissionDenied`: it is on no account (any more).
    // r[impl auth.app-devices.list]
    pub async fn list_app_devices(&self, proof: DeviceProof) -> Result<AppDevices, AuthFlowError> {
        let device = self.proved(ProvedCall::List, &proof, &[]).await?;
        self.app_devices_of(device.user_id, &device.app).await
    }

    /// Take the device whose key is `key` off the account of the device
    /// that asks, and answer with those left. One that is gone already is
    /// no error.
    ///
    /// # Errors
    ///
    /// `PermissionDenied`: the asking one is on no account.
    // r[impl auth.app-devices.remove]
    pub async fn remove_app_device(
        &self,
        key: &str,
        proof: DeviceProof,
    ) -> Result<AppDevices, AuthFlowError> {
        let device = self.proved(ProvedCall::Remove, &proof, &[key]).await?;
        self.storage
            .delete_app_device(device.user_id, &device.app, key)
            .await?;
        self.app_devices_of(device.user_id, &device.app).await
    }

    /// The device that made `proof` for `call`: on an account, its login not
    /// ended, and the proof used up.
    async fn proved(
        &self,
        call: ProvedCall,
        proof: &DeviceProof,
        with: &[&str],
    ) -> Result<AuthAppDevice, AuthFlowError> {
        self.check_proof(call, proof, with)?;
        let device = self
            .storage
            .find_app_device(&proof.app, &proof.key)
            .await?
            .ok_or(AuthFlowError::PermissionDenied)?;
        let ended = self.ended_logins(device.user_id).await?;
        if !self.stands(&device, &ended).await? {
            return Err(AuthFlowError::PermissionDenied);
        }
        let first_use = self
            .storage
            .prove_app_device(&proof.app, &proof.key, proof.at)
            .await?;
        if first_use { Ok(device) } else { Err(used()) }
    }

    /// Whether `proof` is its key's, for `call` on this server, made now.
    // r[impl auth.app-devices.proof]
    fn check_proof(
        &self,
        call: ProvedCall,
        proof: &DeviceProof,
        with: &[&str],
    ) -> Result<(), AuthFlowError> {
        let app_ok = (1..=APP_MAX).contains(&proof.app.len())
            && proof
                .app
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !app_ok {
            return Err(invalid("app is a short word: session"));
        }
        // One way to write a key, or one device would have two rows.
        let key = hex::decode(&proof.key)
            .ok()
            .filter(|key| key.len() == PUBLIC_KEY_BYTES && hex::encode(key) == proof.key)
            .ok_or_else(|| invalid("key is an Ed25519 public key: 64 lowercase hex digits"))?;
        let off = proof.at.abs_diff(Utc::now().timestamp_millis());
        if off > PROOF_WINDOW_MS.unsigned_abs() {
            return Err(invalid(
                "the proof is of another time: this device's clock is wrong",
            ));
        }
        let said = (proof.app.as_str(), proof.key.as_str(), proof.at);
        let text = signed_text(&self.config.jwt.issuer, call, said, with)
            .ok_or_else(|| invalid("a proof's text has no control characters"))?;
        let signature =
            hex::decode(&proof.signature).map_err(|_| AuthFlowError::InvalidCredentials)?;
        ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, key)
            .verify(text.as_bytes(), &signature)
            .map_err(|_| AuthFlowError::InvalidCredentials)
    }

    /// The login behind a session token, or behind a first-party app's
    /// access token (as [`Self::organization_caller`] takes them).
    async fn login_behind(&self, token: &str) -> Result<Login, AuthFlowError> {
        let refused = match self
            .current_session(crate::CurrentSession {
                token: token.to_owned(),
            })
            .await
        {
            Ok(bundle) => {
                return Ok(Login {
                    session: bundle.session,
                    sign_in: None,
                });
            }
            Err(refused) => refused,
        };
        if token.split('.').filter(|part| !part.is_empty()).count() != 3 {
            return Err(refused);
        }
        let user = self.access_token_caller(token).await?;
        // Verified by the line above; read again for what it doesn't say.
        let claims = self
            .verify_jwt(crate::VerifyJwt {
                token: token.to_owned(),
                audience: None,
            })
            .await?
            .claims;
        let session_id: Uuid = claims
            .sid
            .parse()
            .map_err(|_| AuthFlowError::InvalidCredentials)?;
        let session = self
            .storage
            .list_sessions_by_user_id(user.id)
            .await?
            .into_iter()
            .find(|session| session.id == session_id && session.active)
            .ok_or(AuthFlowError::InvalidCredentials)?;
        let sign_in = claims
            .extra
            .as_ref()
            .and_then(|extra| extra.get("grant"))
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        Ok(Login { session, sign_in })
    }

    /// The account's logins its person ended (signed out, ended from the
    /// account page, a changed password). One that ran out isn't.
    async fn ended_logins(&self, user_id: Uuid) -> Result<Vec<Uuid>, AuthFlowError> {
        Ok(self
            .storage
            .list_sessions_by_user_id(user_id)
            .await?
            .into_iter()
            .filter(|session| !session.active)
            .map(|session| session.id)
            .collect())
    }

    /// Whether what introduced `device` still stands.
    // r[impl auth.app-devices.ended]
    async fn stands(&self, device: &AuthAppDevice, ended: &[Uuid]) -> Result<bool, AuthFlowError> {
        if ended.contains(&device.session_id) {
            return Ok(false);
        }
        match &device.sign_in {
            Some(sign_in) => self.oidc_grant_live(sign_in).await,
            None => Ok(true),
        }
    }

    async fn app_devices_of(&self, user_id: Uuid, app: &str) -> Result<AppDevices, AuthFlowError> {
        let ended = self.ended_logins(user_id).await?;
        let mut devices = Vec::new();
        for device in self.storage.list_app_devices_for_user(user_id, app).await? {
            if self.stands(&device, &ended).await? {
                devices.push(AppDevice::from(device));
            }
        }
        Ok(AppDevices {
            account: user_id,
            devices,
        })
    }
}

fn used() -> AuthFlowError {
    invalid("the proof is no later than this device's last one")
}
