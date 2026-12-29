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
/// How many of an app's devices are on one account at most.
pub const DEVICES_MAX: usize = 50;
const APP_MAX: usize = 32;
const PUBLIC_KEY_BYTES: usize = 32;

fn invalid(what: &str) -> AuthFlowError {
    AuthFlowError::InvalidInput(what.to_owned())
}

/// What an app's access token is of: a session, and which sign-in of it.
struct Behind {
    session: AuthSession,
    sign_in: String,
}

impl<S> ArchitectAuth<S>
where
    S: AuthStorage,
{
    /// Put a device's key on the account behind `token`, an access token of
    /// the client the app signs in with, or refresh what is said of it. A key
    /// that is on another account moves: whoever holds it has signed in as
    /// somebody else.
    ///
    /// # Errors
    ///
    /// `PermissionDenied`: the account's address isn't proven yet, so nobody
    /// knows whose account it is.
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
        self.check_proof(ProvedCall::Introduce, &proof, &device.signed_with())?;
        let Behind { session, sign_in } = self.behind(token, &proof.app).await?;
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
        let on = self.storage.list_app_devices_for_user(user_id, &app);
        let others = on.await?.iter().filter(|row| row.key != key).count();
        if others >= DEVICES_MAX {
            return Err(invalid(
                "this account has as many of the app's devices as it may: remove one first",
            ));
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
            sign_in: Some(sign_in),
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
        let first_use = self.storage.prove_app_device(device.id, proof.at).await?;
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

    /// What is behind `token`: an access token of a first-party client that
    /// introduces devices of `app`. A session's own token doesn't do: it is
    /// every app's.
    async fn behind(&self, token: &str, app: &str) -> Result<Behind, AuthFlowError> {
        let user = self.access_token_caller(token).await?;
        // r[impl auth.app-devices.address]
        if !user.email_verified {
            return Err(AuthFlowError::PermissionDenied);
        }
        // Verified by the line above; read again for what it doesn't say.
        let claims = self
            .verify_jwt(crate::VerifyJwt {
                token: token.to_owned(),
                audience: None,
            })
            .await?
            .claims;
        let said = |name: &str| {
            let extra = claims.extra.as_ref()?;
            extra.get(name)?.as_str()
        };
        let its_client = said("client_id").is_some_and(|id| self.introduces(id, app));
        let sign_in = said("grant").filter(|_| its_client);
        let sign_in = sign_in.ok_or(AuthFlowError::InvalidCredentials)?.to_owned();
        let session_id = claims
            .sid
            .parse()
            .map_err(|_| AuthFlowError::InvalidCredentials)?;
        let session = self
            .storage
            .find_session_by_id(session_id)
            .await?
            .filter(|session| session.user_id == user.id && session.active)
            .ok_or(AuthFlowError::InvalidCredentials)?;
        Ok(Behind { session, sign_in })
    }

    // r[impl auth.app-devices.apps]
    /// Whether the client `id` puts devices of `app` on accounts.
    fn introduces(&self, id: &str, app: &str) -> bool {
        let clients = &self.config.oidc.clients;
        let client = clients.iter().find(|client| client.client_id == id);
        client.is_some_and(|client| client.device_apps.iter().any(|its| its == app))
    }

    /// Whether what introduced `device` still stands. If not, the device is
    /// off for good.
    // r[impl auth.app-devices.ended]
    async fn stands(&self, device: &AuthAppDevice) -> Result<bool, AuthFlowError> {
        let mut device = device.clone();
        loop {
            let sign_in = match &device.sign_in {
                Some(sign_in) => self.oidc_grant_live(sign_in).await?,
                None => true,
            };
            if sign_in && self.session_stands(&device).await? {
                return Ok(true);
            }
            if self.storage.end_app_device_of_session(&device).await? {
                return Ok(false);
            }
            // Something else happened to it since it was read: its session
            // was renewed, say, and it is the new one's now.
            let rows = self
                .storage
                .list_app_devices_by_key(&device.app, &device.key);
            let now = rows
                .await?
                .into_iter()
                .find(|row| row.user_id == device.user_id && row.ended_at.is_none());
            match now {
                Some(now) => device = now,
                None => return Ok(false),
            }
        }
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
        let session = self.storage.find_session_by_id(device.session_id).await?;
        Ok(session.map_or_else(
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
