//! The engine behind an app's own devices on an account
//! ([`auth_proto::app_device`] says what they are).
//!
//! A key gets on the account once, by a person who has just logged in, and
//! afterwards speaks for itself: every call carries a proof the key signed
//! for that call, on this server, at a time later than its last one.
//!
//! What takes a device off is written on its row, in the same step as the
//! session's or the sign-in's ending (`AuthStorage`). The checks made when
//! one asks are there for a server of before, which knows of no devices:
//! what they find is written as well ([`ArchitectAuth::settle_app_devices`]).

use auth_proto::app_device::{ProvedCall, signed_text};
use auth_proto::{
    AppDevice, AppDeviceIntroduction, AppDevices, AuthAppDevice, AuthAppIntroduction,
    AuthFlowError, AuthLogin, AuthSession, DeviceProof,
};
use chrono::Utc;
use uuid::Uuid;

use crate::devices::{clean_name, clean_platform, clean_relay};
use crate::{ArchitectAuth, AuthStorage};

/// How far a proof's time may be from the server's: a request's way here,
/// and a clock that is a little off.
pub const PROOF_WINDOW_MS: i64 = 2 * 60 * 1000;
/// How long after a person logged in that login may introduce a key: a token
/// that was taken from somewhere puts nothing on the account later, whatever
/// it is refreshed into or traded for.
pub const LOGIN_WINDOW_SECONDS: i64 = 10 * 60;
const APP_MAX: usize = 32;
const PUBLIC_KEY_BYTES: usize = 32;

fn invalid(what: &str) -> AuthFlowError {
    AuthFlowError::InvalidInput(what.to_owned())
}

/// What a token is of: a session, and which sign-in of it, if one.
struct Behind {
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
        let Behind { session, sign_in } = self.behind(token).await?;
        self.check_proof(ProvedCall::Introduce, &proof, &device.signed_with())?;
        let login = self.fresh_login(&session).await?;
        let name = clean_name(&device.name)?;
        let platform = clean_platform(&device.platform)?;
        let relay_url = clean_relay(device.relay_url)?;
        let DeviceProof { app, key, at, .. } = proof;
        let user_id = session.user_id;
        let rows = self.storage.list_app_devices_by_key(&app, &key).await?;
        if rows.iter().any(|row| row.proved_at >= at) {
            return Err(used());
        }
        let removed = rows
            .iter()
            .any(|row| row.taken_off_since(user_id, login.at));
        let now = Utc::now();
        let introduction = AuthAppIntroduction {
            id: Uuid::new_v4(),
            app: app.clone(),
            login_id: login.login_id,
            user_id,
            key: key.clone(),
            at: now,
        };
        if removed || !self.storage.claim_app_introduction(introduction).await? {
            return Err(AuthFlowError::VerificationRequired);
        }
        let since = rows
            .iter()
            .find(|row| row.user_id == user_id && row.ended_at.is_none())
            .map_or(now, |row| row.created_at);
        let device = AuthAppDevice {
            id: Uuid::new_v4(),
            user_id,
            app,
            key,
            name,
            platform,
            relay_url,
            session_id: session.id,
            login_ends_at: session.expires_at,
            sign_in: sign_in.or(login.sign_in),
            proved_at: at,
            created_at: since,
            last_seen_at: now,
            ended_at: None,
        };
        let put = self.storage.put_app_device(device.clone(), login.at);
        // The sign-in revoked just now: its devices were ended before this
        // one was there.
        if !put.await? || !self.stands(&device).await? {
            return Err(AuthFlowError::VerificationRequired);
        }
        self.app_devices_of(user_id, &device.app).await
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
            .end_app_device(device.user_id, &device.app, key)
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
            .list_app_devices_by_key(&proof.app, &proof.key)
            .await?
            .into_iter()
            .find(|row| row.ended_at.is_none())
            .ok_or(AuthFlowError::PermissionDenied)?;
        if !self.stands(&device).await? {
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

    /// The login a session is of: a person's own, minutes old. The time is
    /// that of the login itself, not of the session or a token.
    async fn fresh_login(&self, session: &AuthSession) -> Result<AuthLogin, AuthFlowError> {
        let login = self.storage.find_login(session.id).await?;
        login
            .filter(|_| session.impersonated_by.is_none())
            .filter(|login| {
                let age = Utc::now().signed_duration_since(login.at);
                (0..=LOGIN_WINDOW_SECONDS).contains(&age.num_seconds())
            })
            .ok_or(AuthFlowError::VerificationRequired)
    }

    /// What is behind a session token, or behind a first-party app's access
    /// token (as [`Self::organization_caller`] takes them).
    async fn behind(&self, token: &str) -> Result<Behind, AuthFlowError> {
        let refused = match self
            .current_session(crate::CurrentSession {
                token: token.to_owned(),
            })
            .await
        {
            Ok(bundle) => {
                return Ok(Behind {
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
        Ok(Behind { session, sign_in })
    }

    /// Whether what introduced `device` still stands. If not, the device is
    /// off for good.
    // r[impl auth.app-devices.ended]
    async fn stands(&self, device: &AuthAppDevice) -> Result<bool, AuthFlowError> {
        let sign_in = match &device.sign_in {
            Some(sign_in) => self.oidc_grant_live(sign_in).await?,
            None => true,
        };
        let stands = sign_in && self.session_stands(device).await?;
        if !stands {
            self.storage
                .end_app_device(device.user_id, &device.app, &device.key)
                .await?;
        }
        Ok(stands)
    }

    /// Whether the session that introduced `device` was not ended. One that
    /// ran out may be gone; one that is gone before that was taken away.
    async fn session_stands(&self, device: &AuthAppDevice) -> Result<bool, AuthFlowError> {
        if self
            .storage
            .find_user_by_id(device.user_id)
            .await?
            .is_none()
        {
            return Ok(false);
        }
        let sessions = self
            .storage
            .list_sessions_by_user_id(device.user_id)
            .await?;
        Ok(sessions
            .iter()
            .find(|session| session.id == device.session_id)
            .map_or_else(
                || device.login_ends_at <= Utc::now(),
                |session| session.active,
            ))
    }

    async fn app_devices_of(&self, user_id: Uuid, app: &str) -> Result<AppDevices, AuthFlowError> {
        let mut devices = Vec::new();
        for device in self.storage.list_app_devices_for_user(user_id, app).await? {
            if self.stands(&device).await? {
                devices.push(AppDevice::from(device));
            }
        }
        Ok(AppDevices {
            account: user_id,
            devices,
        })
    }

    // r[impl auth.app-devices.settle]
    /// Write down what a server that knows nothing of these devices ended
    /// while it ran on this database: before its traces are cleaned up.
    ///
    /// # Errors
    ///
    /// The storage's.
    pub async fn settle_app_devices(&self) -> Result<(), AuthFlowError> {
        for device in self.storage.list_app_devices().await? {
            self.stands(&device).await?;
        }
        Ok(())
    }
}

fn used() -> AuthFlowError {
    invalid("the proof is no later than this device's last one")
}
