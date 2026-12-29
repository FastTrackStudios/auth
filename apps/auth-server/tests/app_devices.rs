//! An app's own devices on an account (`auth_proto::app_device`), over the
//! HTTP an app speaks: introduced by a fresh login and the key's own proof,
//! asking by the key alone from then on, and off the account when removed or
//! when the login that introduced them is ended. The JSON is written out
//! here: installed apps send exactly this.
//!
//! On in-memory `SQLite`, or with `AUTH_TEST_POSTGRES_URL` on Postgres (see
//! `postgres.rs`), where the same moment is the same moment.

// An integration-test crate: an `unwrap()` here IS the assertion (see
// `http_surface.rs`).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use std::sync::atomic::{AtomicI64, AtomicU32, Ordering};
use std::time::{Duration, Instant};

use architect_auth::db::{AuthSeaOrmStorage, Migrator};
use architect_auth::{
    AdminSetUserPassword, ApproveDeviceCode, BanUser, BeginTwoFactorEnrollment,
    CompletePasswordReset, CreateDeviceAuthorization, CurrentSession, ImpersonateUser,
    OidcClientConfig, PollDeviceToken, RemoveUser, RequestPasswordReset, SendEmailOtp,
    SendMagicLink, SignInAnonymous, UnbanUser, VerifyEmailOtp, VerifyMagicLink, VerifyTwoFactor,
};
use auth_client::oidc::{self, Pkce};
use auth_server::{ServerConfig, server};
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use ring::signature::{Ed25519KeyPair, KeyPair as _};
use sea_orm::{ConnectionTrait, Database, DatabaseConnection, DbBackend, Statement};
use sea_orm_migration::MigratorTrait as _;
use serde_json::{Value, json};
use tower::ServiceExt;

const ISSUER: &str = "https://auth.example.test";
const REDIRECT: &str = "http://127.0.0.1/auth/callback";

type Engine = architect_auth::ArchitectAuth<AuthSeaOrmStorage>;

struct Server {
    app: axum::Router,
    auth: Engine,
    db: DatabaseConnection,
}

fn client(id: &str, first_party: bool) -> OidcClientConfig {
    OidcClientConfig {
        client_id: id.into(),
        client_secret: None,
        name: id.into(),
        redirect_uris: vec![REDIRECT.into()],
        scopes: vec!["openid".into(), "email".into(), "profile".into()],
        public_client: true,
        skip_consent: true,
        first_party,
        rotate_refresh_tokens: false,
        disabled: false,
        issue_sessions: false,
        device_apps: Vec::new(),
    }
}

async fn server_on(db: DatabaseConnection) -> Server {
    Migrator::up(&db, None).await.expect("migrate");
    let config = ServerConfig {
        bind_addr: "127.0.0.1:0".into(),
        base_url: ISSUER.into(),
        session_ttl_seconds: 3600,
        oidc_clients: vec![
            OidcClientConfig {
                device_apps: vec!["session".into()],
                ..client("apps", true)
            },
            client("elsewhere", false),
            OidcClientConfig {
                issue_sessions: true,
                ..client("suite", true)
            },
        ],
        ..ServerConfig::local()
    };
    let auth = server::build_engine(&config, AuthSeaOrmStorage::new(db.clone())).expect("engine");
    let app = server::app_router(&config, auth.clone()).expect("router builds");
    Server { app, auth, db }
}

/// A server on a database of its own: Postgres where the tests are given
/// one, else `SQLite` in memory.
async fn server() -> Server {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let Ok(url) = std::env::var("AUTH_TEST_POSTGRES_URL") else {
        let mut options = sea_orm::ConnectOptions::new("sqlite::memory:");
        options.max_connections(1);
        return server_on(Database::connect(options).await.expect("sqlite")).await;
    };
    let name = format!("app_devices_{}", NEXT.fetch_add(1, Ordering::Relaxed));
    let db = Database::connect(&url).await.expect("postgres");
    let backend = db.get_database_backend();
    for sql in [
        format!("drop database if exists {name}"),
        format!("create database {name}"),
    ] {
        db.execute(Statement::from_string(backend, sql))
            .await
            .expect("a scratch database");
    }
    let (prefix, _) = url.rsplit_once('/').unwrap();
    let db = Database::connect(format!("{prefix}/{name}")).await;
    server_on(db.expect("the scratch database")).await
}

/// A login: its session token, and its OIDC access token.
struct Login {
    session: String,
    access: String,
}

impl Server {
    async fn send(&self, request: Request<Body>) -> (StatusCode, Value, String) {
        let response = self.app.clone().oneshot(request).await.expect("request");
        let status = response.status();
        let location = response
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_owned();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, body, location)
    }

    async fn post(&self, path: &str, bearer: Option<&str>, body: Value) -> (StatusCode, Value) {
        let mut request = Request::post(path).header(header::CONTENT_TYPE, "application/json");
        if let Some(token) = bearer {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let request = request.body(Body::from(body.to_string())).unwrap();
        let (status, body, _) = self.send(request).await;
        (status, body)
    }

    async fn authorize(&self, session: &str, client_id: &str, more: &str) -> (StatusCode, String) {
        let pkce = Pkce::from_entropy([7; 32], [9; 16]);
        let url = oidc::authorize_url("", client_id, REDIRECT, &pkce, oidc::DEFAULT_SCOPE);
        let request = Request::get(format!("{url}{more}"))
            .header(header::COOKIE, format!("architect-auth.session={session}"))
            .body(Body::empty())
            .unwrap();
        let (status, _, location) = self.send(request).await;
        (status, location)
    }

    async fn access_token(&self, session: &str, client_id: &str) -> String {
        let (status, location) = self.authorize(session, client_id, "").await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        let code = location
            .split(['?', '&'])
            .find_map(|kv| kv.strip_prefix("code="))
            .unwrap_or_else(|| panic!("no code in {location}"));
        let pkce = Pkce::from_entropy([7; 32], [9; 16]);
        let request = Request::post(oidc::TOKEN_PATH)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(oidc::token_request_body(
                client_id, REDIRECT, code, &pkce,
            )))
            .unwrap();
        let (status, body, _) = self.send(request).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["access_token"].as_str().unwrap().to_owned()
    }

    /// `email` signs up (`up`), and shows the address is theirs, or in.
    async fn login(&self, email: &str, up: bool) -> Login {
        let login = self.unproven_login(email, up).await;
        if up {
            self.sql(&format!(
                "update auth_users set email_verified = true where lower(email) = '{}'",
                email.to_lowercase()
            ))
            .await;
        }
        login
    }

    async fn unproven_login(&self, email: &str, up: bool) -> Login {
        let path = if up {
            "/auth/sign-up/email"
        } else {
            "/auth/sign-in/email"
        };
        let input = json!({"input": {"email": email, "password": "correct horse battery staple"}});
        let (status, body) = self.post(path, None, input).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let session = body["token"].as_str().unwrap().to_owned();
        let access = self.access_token(&session, "apps").await;
        Login { session, access }
    }

    async fn introduce(&self, token: &str, device: &Device) -> (StatusCode, Value) {
        let (name, platform) = (device.name, "linux");
        let relay = "https://relay.example.test";
        let proof = device.proof("introduce", &[name, platform, relay]);
        let body = json!({
            "device": {"name": name, "platform": platform, "relay_url": relay},
            "proof": proof,
        });
        self.post("/auth/devices/app/introduce", Some(token), body)
            .await
    }

    async fn list(&self, device: &Device) -> (StatusCode, Value) {
        let body = json!({"proof": device.proof("list", &[])});
        self.post("/auth/devices/app/list", None, body).await
    }

    async fn remove(&self, by: &Device, gone: &Device) -> (StatusCode, Value) {
        let body = json!({"key": gone.key(), "proof": by.proof("remove", &[&gone.key()])});
        self.post("/auth/devices/app/remove", None, body).await
    }

    async fn sql(&self, sql: &str) {
        assert!(self.changed(sql).await > 0, "{sql} changed nothing");
    }

    /// As the operator sets it.
    async fn set_password(&self, password: &str) {
        let me = self.auth.find_user_by_email("me@example.test").await;
        let id = me.unwrap().unwrap().id;
        let set = self.auth.set_user_password_local_trusted(id, password);
        set.await.unwrap();
    }

    async fn changed(&self, sql: &str) -> u64 {
        let backend = self.db.get_database_backend();
        let done = Statement::from_string(backend, sql.to_owned());
        self.db.execute(done).await.unwrap().rows_affected()
    }

    /// Copies of the device with `key`, each with a key of its own, until the
    /// account has `count`.
    async fn fill_up_to(&self, count: usize, key: &str) {
        for n in 1..count {
            let id = match self.db.get_database_backend() {
                DbBackend::Postgres => format!("'{}'", uuid::Uuid::new_v4()),
                _ => format!("x'{}'", uuid::Uuid::new_v4().simple()),
            };
            let columns = "user_id, app, name, platform, relay_url, session_id, login_ends_at, \
                           sign_in, proved_at, created_at, last_seen_at, ended_at";
            self.sql(&format!(
                "insert into auth_app_devices (id, key, {columns}) \
                 select {id}, '{n:064}', {columns} from auth_app_devices where key = '{key}'"
            ))
            .await;
        }
    }
}

impl Server {
    /// The logins so far were made `minutes` ago.
    async fn age_logins(&self, minutes: i64) {
        let then = (chrono::Utc::now() - chrono::Duration::minutes(minutes)).to_rfc3339();
        self.sql(&format!("update auth_sessions set created_at = '{then}'"))
            .await;
        self.sql(&format!("update auth_logins set at = '{then}'"))
            .await;
    }

    /// A session of its own, for a fresh token of `session`'s, as an app
    /// with sessions of its own trades for one.
    async fn trade(&self, session: &str) -> String {
        let (status, answer) = self.asks_to_trade(session).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        answer["access_token"].as_str().unwrap().to_owned()
    }

    async fn asks_to_trade(&self, session: &str) -> (StatusCode, Value) {
        let token = self.access_token(session, "suite").await;
        let body = format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=suite\
             &subject_token={token}\
             &subject_token_type=urn:ietf:params:oauth:token-type:access_token\
             &requested_token_type={}",
            architect_auth::SESSION_TOKEN_TYPE
        );
        let request = Request::post(oidc::TOKEN_PATH)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(body))
            .unwrap();
        let (status, answer, _) = self.send(request).await;
        (status, answer)
    }

    /// The session of an admin who is signed in as `person`.
    async fn posing_as(&self, person: &Login) -> String {
        let admin = self.login("admin@example.test", true).await;
        self.sql("update auth_users set role = 'admin' where email = 'admin@example.test'")
            .await;
        let token = person.session.clone();
        let user = self.auth.current_session(CurrentSession { token }).await;
        let posing = self.auth.impersonate_user(ImpersonateUser {
            session_token: admin.session,
            user_id: user.unwrap().user.id,
            ip_address: None,
            user_agent: None,
        });
        posing.await.unwrap().token
    }

    async fn refresh(&self, session: &str) -> String {
        let body = json!({"token": session});
        let (status, answer) = self.post("/auth/refresh", None, body).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        answer["token"].as_str().unwrap().to_owned()
    }

    async fn sign_out(&self, session: &str) {
        let body = json!({"token": session});
        let (status, answer) = self.post("/auth/sign-out", None, body).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
    }

    async fn revoke(&self, token: &str) {
        let request = Request::post("/oauth2/revoke")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(format!("token={token}&client_id=apps")))
            .unwrap();
        assert_eq!(self.send(request).await.0, StatusCode::OK);
    }

    /// That the app, signed in with `session`, puts no device on the account.
    async fn introduces_nothing(&self, session: &str, seed: u8, whose: &str) {
        let token = self.access_token(session, "apps").await;
        let (status, answer) = self.introduce(&token, &Device::new("Theirs", seed)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{whose}: {answer}");
        assert_eq!(answer["code"], "verification_required", "{whose}: {answer}");
    }
}

struct Device {
    name: &'static str,
    key: Ed25519KeyPair,
}

/// Later than any before it, as a device's proofs are.
fn at() -> i64 {
    static LAST: AtomicI64 = AtomicI64::new(0);
    let now = chrono::Utc::now().timestamp_millis();
    let last = LAST
        .try_update(Ordering::SeqCst, Ordering::SeqCst, |last| {
            Some(now.max(last + 1))
        })
        .unwrap();
    now.max(last + 1)
}

impl Device {
    fn new(name: &'static str, seed: u8) -> Self {
        let key = Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap();
        Self { name, key }
    }

    fn key(&self) -> String {
        hex::encode(self.key.public_key())
    }

    fn proof(&self, call: &str, with: &[&str]) -> Value {
        self.proof_for(ISSUER, call, at(), with)
    }

    fn proof_for(&self, issuer: &str, call: &str, at: i64, with: &[&str]) -> Value {
        let mut text = format!(
            "fts-auth device proof 1\n{issuer}\n/auth/devices/app/{call}\nsession\n{}\n{at}",
            self.key()
        );
        for more in with {
            text.push('\n');
            text.push_str(more);
        }
        let signature = hex::encode(self.key.sign(text.as_bytes()));
        json!({"app": "session", "key": self.key(), "at": at, "signature": signature})
    }
}

fn names(answer: &Value) -> Vec<&str> {
    answer["devices"]
        .as_array()
        .unwrap_or_else(|| panic!("no devices in {answer}"))
        .iter()
        .map(|device| device["name"].as_str().unwrap())
        .collect()
}

#[tokio::test]
async fn an_accounts_devices_see_each_other_until_one_is_removed() {
    let server = server().await;
    let (desk, laptop) = (Device::new("Desk", 1), Device::new("Laptop", 2));
    let (stranger, nobody) = (Device::new("Stranger", 3), Device::new("Nobody", 4));
    let first = server.login("me@example.test", true).await;
    let second = server.login("me@example.test", false).await;
    let other = server.login("other@example.test", true).await;

    let (status, answer) = server.introduce(&first.access, &desk).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(names(&answer), ["Desk"]);
    let (status, answer) = server.introduce(&second.access, &laptop).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(names(&answer), ["Desk", "Laptop"]);
    let (_, theirs) = server.introduce(&other.access, &stranger).await;
    assert_eq!(names(&theirs), ["Stranger"]);
    assert_ne!(theirs["account"], answer["account"]);

    let (status, answer) = server.list(&desk).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(names(&answer), ["Desk", "Laptop"]);
    let listed = &answer["devices"][1];
    assert_eq!(listed["key"], laptop.key());
    assert_eq!(listed["platform"], "linux");
    assert_eq!(listed["relay_url"], "https://relay.example.test");
    assert!(listed["added_at"].is_string() && listed["last_seen_at"].is_string());
    assert_eq!(server.list(&nobody).await.0, StatusCode::FORBIDDEN);

    // Another account's can't be removed, and says nothing about it.
    assert_eq!(server.remove(&desk, &stranger).await.0, StatusCode::OK);
    assert_eq!(server.list(&stranger).await.0, StatusCode::OK);

    let (status, answer) = server.remove(&desk, &laptop).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(names(&answer), ["Desk"]);
    assert_eq!(server.list(&laptop).await.0, StatusCode::FORBIDDEN);
    // Itself: signing out.
    let (_, answer) = server.remove(&desk, &desk).await;
    assert!(names(&answer).is_empty());
    assert_eq!(server.list(&desk).await.0, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn only_a_fresh_login_introduces_a_key_and_only_one() {
    let server = server().await;
    let (desk, second) = (Device::new("Desk", 1), Device::new("Second", 2));
    let login = server.login("me@example.test", true).await;
    assert_eq!(
        server.introduce(&login.access, &desk).await.0,
        StatusCode::OK
    );
    // The same key again: what it says of itself now.
    assert_eq!(
        server.introduce(&login.access, &desk).await.0,
        StatusCode::OK
    );
    // Another key by the same login: with its token, or a later one of it.
    let later = server.access_token(&login.session, "apps").await;
    for token in [&login.access, &later] {
        let (status, answer) = server.introduce(token, &second).await;
        assert_ne!(status, StatusCode::OK, "{answer}");
        assert_eq!(answer["code"], "verification_required", "{answer}");
    }

    // A login of eleven minutes ago introduces nothing, whatever token of it
    // is made now.
    let login = server.login("me@example.test", false).await;
    server.age_logins(11).await;
    let fresh_token = server.access_token(&login.session, "apps").await;
    for token in [&login.access, &fresh_token] {
        let (_, answer) = server.introduce(token, &second).await;
        assert_eq!(answer["code"], "verification_required", "{answer}");
    }
    assert_eq!(names(&server.list(&desk).await.1), ["Desk"]);
}

#[tokio::test]
async fn another_apps_token_introduces_nothing() {
    let server = server().await;
    let login = server.login("me@example.test", true).await;
    let theirs = server.access_token(&login.session, "elsewhere").await;
    // The issuer's own as well, but not the one this app signs in with. And a
    // session's own token is every app's.
    let suite = server.access_token(&login.session, "suite").await;
    for token in [&theirs, &suite, &login.session, "nonsense", ""] {
        let (status, answer) = server.introduce(token, &Device::new("Desk", 1)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{answer}");
    }
}

#[tokio::test]
async fn a_proof_is_good_once_for_its_call_on_its_server_and_now() {
    let server = server().await;
    let (desk, laptop) = (Device::new("Desk", 1), Device::new("Laptop", 2));
    let login = server.login("me@example.test", true).await;
    server.introduce(&login.access, &desk).await;
    let login = server.login("me@example.test", false).await;
    server.introduce(&login.access, &laptop).await;

    let list = "/auth/devices/app/list";
    let ask = |proof: Value| server.post(list, None, json!({"proof": proof}));
    let good = desk.proof("list", &[]);
    assert_eq!(ask(good.clone()).await.0, StatusCode::OK);
    assert_eq!(ask(good).await.0, StatusCode::BAD_REQUEST, "a second use");

    let now = at();
    let minutes = |n: i64| now + n * 60_000;
    let mut borrowed = laptop.proof("list", &[]);
    borrowed["key"] = desk.key().into();
    let mut shouted = desk.proof("list", &[]);
    shouted["key"] = desk.key().to_uppercase().into();
    for (what, proof, status) in [
        ("another key's", borrowed, StatusCode::UNAUTHORIZED),
        ("a key written otherwise", shouted, StatusCode::BAD_REQUEST),
        (
            "another call's",
            desk.proof("remove", &[]),
            StatusCode::UNAUTHORIZED,
        ),
        (
            "another server's",
            desk.proof_for("https://else.example.test", "list", at(), &[]),
            StatusCode::UNAUTHORIZED,
        ),
        (
            "one of long ago",
            desk.proof_for(ISSUER, "list", minutes(-3), &[]),
            StatusCode::BAD_REQUEST,
        ),
        (
            "one of later",
            desk.proof_for(ISSUER, "list", minutes(3), &[]),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let (got, answer) = ask(proof).await;
        assert_eq!(got, status, "{what}: {answer}");
    }

    // What it's asked with is in it: another key to remove, another name.
    let proof = desk.proof("remove", &[&desk.key()]);
    let body = json!({"key": laptop.key(), "proof": proof});
    let (status, _) = server.post("/auth/devices/app/remove", None, body).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let proof = desk.proof("introduce", &["Desk", "linux", ""]);
    let body = json!({
        "device": {"name": "Not the desk", "platform": "linux", "relay_url": null},
        "proof": proof,
    });
    let (status, _) = server
        .post("/auth/devices/app/introduce", Some(&login.access), body)
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(names(&server.list(&desk).await.1), ["Desk", "Laptop"]);
}

#[tokio::test]
async fn a_login_its_person_ends_takes_its_device_off_and_one_that_ran_out_does_not() {
    let server = server().await;
    let devices = [
        Device::new("Signed out", 1),
        Device::new("Revoked", 2),
        Device::new("Stays", 3),
    ];
    let mut logins = Vec::new();
    for (n, device) in devices.iter().enumerate() {
        let login = server.login("me@example.test", n == 0).await;
        assert_eq!(
            server.introduce(&login.access, device).await.0,
            StatusCode::OK
        );
        logins.push(login);
    }
    let [out, revoked, stays] = &devices;

    let body = json!({"token": logins[0].session});
    let (status, answer) = server.post("/auth/sign-out", None, body).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let request = Request::post("/oauth2/revoke")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "token={}&client_id=apps",
            logins[1].access
        )))
        .unwrap();
    assert_eq!(server.send(request).await.0, StatusCode::OK);
    assert_eq!(server.list(out).await.0, StatusCode::FORBIDDEN);
    assert_eq!(server.list(revoked).await.0, StatusCode::FORBIDDEN);
    assert_eq!(names(&server.list(stays).await.1), ["Stays"]);

    let past = (chrono::Utc::now() - chrono::Duration::days(1)).to_rfc3339();
    server
        .sql(&format!("update auth_sessions set expires_at = '{past}'"))
        .await;
    assert_eq!(names(&server.list(stays).await.1), ["Stays"]);
}

#[tokio::test]
async fn a_device_that_signs_in_as_somebody_else_moves_to_their_account() {
    let server = server().await;
    let device = Device::new("Desk", 1);
    let mine = server.login("me@example.test", true).await;
    let theirs = server.login("other@example.test", true).await;
    server.introduce(&mine.access, &device).await;
    let (_, answer) = server.introduce(&theirs.access, &device).await;
    assert_eq!(names(&answer), ["Desk"]);
    let (_, now) = server.list(&device).await;
    assert_eq!(now["account"], answer["account"]);
}

// r[verify auth.oidc.prompt-login]
#[tokio::test]
async fn prompt_login_shows_the_form_to_one_who_is_signed_in_and_nothing_else_changes() {
    let server = server().await;
    let login = server.login("me@example.test", true).await;

    // Without it: straight back with a code, as ever; and with other prompts.
    for more in ["", "&prompt=none", "&prompt=select_account"] {
        let (status, location) = server.authorize(&login.session, "apps", more).await;
        assert_eq!(status, StatusCode::SEE_OTHER, "{more}");
        assert!(
            location.starts_with(REDIRECT) && location.contains("code="),
            "{more}: {location}"
        );
    }

    for more in ["&prompt=login", "&prompt=login%20consent"] {
        let (status, location) = server.authorize(&login.session, "apps", more).await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        let form = url::Url::parse(ISSUER).unwrap().join(&location).unwrap();
        assert_eq!(form.path(), "/login");
        let (_, back) = form.query_pairs().find(|(k, _)| k == "return_to").unwrap();
        assert!(back.starts_with("/oauth2/authorize?"), "{back}");
        assert!(back.contains("code_challenge=") && back.contains("state="));
        assert!(!back.contains("login"), "it would ask for ever: {back}");
        // The form is there though they are signed in, and after it the
        // request goes on.
        let cookie = format!("architect-auth.session={}", login.session);
        let get = |path: &str| {
            Request::get(path)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap()
        };
        assert_eq!(server.send(get(&location)).await.0, StatusCode::OK);
        let (_, _, location) = server.send(get(&back)).await;
        assert!(location.contains("code="), "{location}");
    }
}

/// What a revoked sign-in and an ended session leave behind is cleaned up in
/// time. That they ended is not.
#[tokio::test]
async fn a_device_whose_login_ended_stays_off_when_all_trace_of_the_login_is_gone() {
    let server = server().await;
    let (out, revoked, stays) = (
        Device::new("Signed out", 1),
        Device::new("Revoked", 2),
        Device::new("Stays", 3),
    );
    let first = server.login("me@example.test", true).await;
    let second = server.login("me@example.test", false).await;
    let third = server.login("me@example.test", false).await;
    for (login, device) in [(&first, &out), (&second, &revoked), (&third, &stays)] {
        let (status, answer) = server.introduce(&login.access, device).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
    }
    server.sign_out(&first.session).await;
    server.revoke(&second.access).await;

    // Nobody asked between the ending and the cleaning up.
    server.sql("delete from auth_verifications").await;
    server
        .sql("delete from auth_sessions where not active")
        .await;
    for device in [&out, &revoked] {
        assert_eq!(
            server.list(device).await.0,
            StatusCode::FORBIDDEN,
            "{}",
            device.name
        );
    }
    assert_eq!(names(&server.list(&stays).await.1), ["Stays"]);
}

/// A login's record that is gone before the login has run out was taken
/// away: nobody can say it still stands.
#[tokio::test]
async fn a_device_whose_logins_record_is_missing_is_off_unless_it_ran_out() {
    let server = server().await;
    let (gone, ran_out) = (Device::new("Gone", 1), Device::new("Ran out", 2));
    for (n, device) in [&gone, &ran_out].into_iter().enumerate() {
        let login = server.login("me@example.test", n == 0).await;
        server.introduce(&login.access, device).await;
    }
    let past = (chrono::Utc::now() - chrono::Duration::days(1)).to_rfc3339();
    server
        .sql(&format!(
            "update auth_app_devices set login_ends_at = '{past}' where name = 'Ran out'"
        ))
        .await;
    server.sql("delete from auth_sessions").await;
    assert_eq!(server.list(&gone).await.0, StatusCode::FORBIDDEN);
    assert_eq!(names(&server.list(&ran_out).await.1), ["Ran out"]);
}

/// A token of an old login makes new sessions and new tokens, and none of
/// them is a login.
#[tokio::test]
async fn an_old_login_is_not_made_new_by_what_a_token_of_it_buys() {
    let server = server().await;
    let login = server.login("me@example.test", true).await;
    server.age_logins(11).await;

    let traded = server.trade(&login.session).await;
    server
        .introduces_nothing(&traded, 1, "a session traded for a token")
        .await;

    let refreshed = server.refresh(&login.session).await;
    server
        .introduces_nothing(&refreshed, 1, "a refreshed session")
        .await;
    let again = server.refresh(&refreshed).await;
    server
        .introduces_nothing(&again, 1, "one refreshed again")
        .await;
}

#[tokio::test]
async fn one_login_introduces_one_key_however_many_sessions_it_becomes() {
    let server = server().await;
    let desk = Device::new("Desk", 1);
    let login = server.login("me@example.test", true).await;
    server.introduce(&login.access, &desk).await;
    let traded = server.trade(&login.session).await;
    let refreshed = server.refresh(&login.session).await;
    for (token, whose) in [(&traded, "traded"), (&refreshed, "refreshed")] {
        server.introduces_nothing(token, 2, whose).await;
    }
    // The key it did introduce, it may again.
    let token = server.access_token(&refreshed, "apps").await;
    assert_eq!(server.introduce(&token, &desk).await.0, StatusCode::OK);
}

#[tokio::test]
async fn a_session_that_is_refreshed_keeps_its_device_until_the_new_one_ends() {
    let server = server().await;
    let desk = Device::new("Desk", 1);
    let login = server.login("me@example.test", true).await;
    server.introduce(&login.access, &desk).await;

    let refreshed = server.refresh(&login.session).await;
    let refreshed = server.refresh(&refreshed).await;
    assert_eq!(names(&server.list(&desk).await.1), ["Desk"]);
    // The app's own copy of the login, signed out, ends nothing else.
    let traded = server.trade(&refreshed).await;
    server.sign_out(&traded).await;
    assert_eq!(names(&server.list(&desk).await.1), ["Desk"]);

    server.sign_out(&refreshed).await;
    assert_eq!(server.list(&desk).await.0, StatusCode::FORBIDDEN);
}

/// Sessions somebody has without having shown who they are.
/// The list looks at every device's session, and one is renewed meanwhile.
// r[verify auth.app-devices.ended]
#[tokio::test]
async fn a_device_stays_on_while_its_session_is_renewed_and_others_ask() {
    let server = std::sync::Arc::new(server().await);
    let first = server.login("me@example.test", true).await;
    let second = server.login("me@example.test", false).await;
    for (login, device) in [
        (&first, Device::new("Desk", 1)),
        (&second, Device::new("Laptop", 2)),
    ] {
        let (status, why) = server.introduce(&login.access, &device).await;
        assert_eq!(status, StatusCode::OK, "{why}");
    }
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let looks: Vec<_> = (0..4)
        .map(|_| {
            let (auth, stop) = (server.auth.clone(), stop.clone());
            tokio::spawn(async move {
                while !stop.load(Ordering::Relaxed) {
                    auth.settle_app_devices().await.unwrap();
                }
            })
        })
        .collect();
    let mut held = second.session;
    for n in 0..60 {
        held = server.refresh(&held).await;
        let on = "update auth_app_devices set name = name where ended_at is null";
        assert_eq!(server.changed(on).await, 2, "after renewal {n}");
    }
    stop.store(true, Ordering::Relaxed);
    for look in looks {
        look.await.unwrap();
    }
}

// r[verify auth.app-devices.address]
#[tokio::test]
async fn an_account_without_an_address_has_no_devices() {
    let server = server().await;
    let login = server.login("me@example.test", true).await;
    server
        .sql("update auth_users set email = null, email_verified = false")
        .await;
    let desk = Device::new("Desk", 1);
    let (status, _) = server.introduce(&login.access, &desk).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

// r[verify auth.oidc.own-session]
#[tokio::test]
async fn a_session_is_traded_for_in_the_persons_own() {
    let server = server().await;
    let person = server.login("me@example.test", true).await;
    let posing = server.posing_as(&person).await;
    let (status, answer) = server.asks_to_trade(&posing).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");
    assert_eq!(answer["error"], "permission_denied", "{answer}");
    let (status, _) = server.asks_to_trade(&server.refresh(&posing).await).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    server.trade(&person.session).await;
}

#[tokio::test]
async fn a_session_that_is_no_login_introduces_nothing() {
    let server = server().await;
    let person = server.login("me@example.test", true).await;
    let posing = server.posing_as(&person).await;
    server
        .introduces_nothing(&posing, 1, "an admin as somebody")
        .await;

    let anonymous = server.auth.sign_in_anonymous(SignInAnonymous {
        metadata_json: None,
        ip_address: None,
        user_agent: None,
    });
    // It has no address, which is refused before its login is looked at.
    let token = server
        .access_token(&anonymous.await.unwrap().token, "apps")
        .await;
    let (status, answer) = server.introduce(&token, &Device::new("Theirs", 1)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");
    assert_eq!(answer["code"], "permission_denied", "{answer}");

    // Approved with a session, which may be a taken one.
    let code = server
        .auth
        .create_device_authorization(CreateDeviceAuthorization {
            client_id: "apps".into(),
            scope: None,
            expires_in_seconds: None,
            interval_seconds: Some(0),
        })
        .await
        .unwrap();
    server
        .auth
        .approve_device_code(ApproveDeviceCode {
            session_token: person.session.clone(),
            user_code: code.user_code,
        })
        .await
        .unwrap();
    let by_code = server.auth.poll_device_token(PollDeviceToken {
        device_code: code.device_code,
        ip_address: None,
        user_agent: None,
    });
    server
        .introduces_nothing(&by_code.await.unwrap().token, 1, "a device code's")
        .await;
}

#[tokio::test]
async fn a_login_that_owes_its_second_factor_introduces_nothing_until_it_is_paid() {
    let server = server().await;
    let first = server.login("me@example.test", true).await;
    let confirmed = server
        .auth
        .confirm_session(&first.session, "correct horse battery staple");
    confirmed.await.unwrap();
    let enrolled = server
        .auth
        .begin_two_factor_enrollment(BeginTwoFactorEnrollment {
            session_token: first.session.clone(),
            account_label: "me".into(),
            issuer: "test".into(),
        })
        .await
        .unwrap();
    server
        .sql("update auth_users set two_factor_enabled = true")
        .await;
    let input =
        json!({"input": {"email": "me@example.test", "password": "correct horse battery staple"}});
    let (_, answer) = server.post("/auth/sign-in/email", None, input).await;
    let pending = answer["token"].as_str().unwrap().to_owned();
    let desk = Device::new("Desk", 1);
    // It gets no token for the app, but is asked for the factor.
    let (_, location) = server.authorize(&pending, "apps", "").await;
    assert!(!location.contains("code="), "{location}");

    server
        .auth
        .verify_two_factor(VerifyTwoFactor {
            session_token: pending.clone(),
            code: enrolled.backup_codes[0].clone(),
        })
        .await
        .unwrap();
    let token = server.access_token(&pending, "apps").await;
    let (status, answer) = server.introduce(&token, &desk).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
}

#[tokio::test]
async fn a_removed_device_comes_back_only_by_a_login_made_after_its_removal() {
    let server = server().await;
    let (desk, laptop) = (Device::new("Desk", 1), Device::new("Laptop", 2));
    let first = server.login("me@example.test", true).await;
    let second = server.login("me@example.test", false).await;
    // Made before the removal, and not used yet.
    let waiting = server.login("me@example.test", false).await;
    server.introduce(&first.access, &desk).await;
    server.introduce(&second.access, &laptop).await;
    server.remove(&desk, &laptop).await;

    for (login, whose) in [(&second, "the login it came by"), (&waiting, "one before")] {
        let (status, answer) = server.introduce(&login.access, &laptop).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{whose}: {answer}");
        assert_eq!(answer["code"], "verification_required", "{whose}");
    }
    server
        .introduces_nothing(&second.session, 3, "another key by its login")
        .await;
    // Not by way of somebody else's account either.
    let other = server.login("other@example.test", true).await;
    assert_eq!(
        server.introduce(&other.access, &laptop).await.0,
        StatusCode::OK
    );
    let (status, answer) = server.introduce(&waiting.access, &laptop).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");

    let after = server.login("me@example.test", false).await;
    let (status, answer) = server.introduce(&after.access, &laptop).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(names(&server.list(&desk).await.1), ["Desk", "Laptop"]);
}

#[tokio::test]
async fn the_devices_of_a_person_who_is_gone_or_shut_out_are_off_for_good() {
    let server = server().await;
    let devices = [Device::new("Banned", 1), Device::new("Deleted", 2)];
    let admin = server.login("admin@example.test", true).await;
    server
        .sql("update auth_users set role = 'admin' where email = 'admin@example.test'")
        .await;
    let mut ids = Vec::new();
    for device in &devices {
        let login = server
            .login(&format!("{}@example.test", device.name), true)
            .await;
        server.introduce(&login.access, device).await;
        let session = CurrentSession {
            token: login.session,
        };
        ids.push(server.auth.current_session(session).await.unwrap().user.id);
    }
    let ban = BanUser {
        session_token: admin.session.clone(),
        user_id: ids[0],
        reason: None,
        expires_at: None,
    };
    server.auth.ban_user(ban).await.unwrap();
    let unban = UnbanUser {
        session_token: admin.session.clone(),
        user_id: ids[0],
    };
    server.auth.unban_user(unban).await.unwrap();
    let delete = RemoveUser {
        session_token: admin.session,
        user_id: ids[1],
    };
    server.auth.remove_user(delete).await.unwrap();
    for device in &devices {
        assert_eq!(
            server.list(device).await.0,
            StatusCode::FORBIDDEN,
            "{}",
            device.name
        );
    }
}

/// A server of before ends logins and knows of no devices. Its traces are
/// read when the newer one starts again, before they are cleaned up.
#[tokio::test]
async fn what_an_older_server_ended_is_settled_when_the_newer_one_starts() {
    let server = server().await;
    let [out, revoked, stays] =
        [("Out", 1), ("Revoked", 2), ("Stays", 3)].map(|(name, seed)| Device::new(name, seed));
    let mut sessions = Vec::new();
    for (n, device) in [&out, &revoked, &stays].into_iter().enumerate() {
        let login = server.login("me@example.test", n == 0).await;
        server.introduce(&login.access, device).await;
        if n == 1 {
            server.revoke(&login.access).await;
        }
        sessions.push(login.session);
    }
    // As the older one leaves them: the sign-in's mark and the session's
    // state, and nothing on the devices.
    let bundle = server.auth.current_session(CurrentSession {
        token: sessions[0].clone(),
    });
    let id = bundle.await.unwrap().session.id;
    server
        .sql("update auth_app_devices set ended_at = null")
        .await;
    server
        .sql(&match server.db.get_database_backend() {
            DbBackend::Sqlite => {
                format!(
                    "update auth_sessions set active = false where id = x'{}'",
                    id.simple()
                )
            }
            _ => format!("update auth_sessions set active = false where id = '{id}'"),
        })
        .await;

    server.auth.settle_app_devices().await.unwrap();
    server.sql("delete from auth_verifications").await;
    server
        .sql("delete from auth_sessions where not active")
        .await;
    for device in [&out, &revoked] {
        let (status, answer) = server.list(device).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");
    }
    assert_eq!(server.list(&stays).await.0, StatusCode::OK);
}

/// Whichever of the two is first, the device is off afterwards. The ending
/// starts a little later each round, so that it falls between any two steps
/// of the introduction.
#[tokio::test]
async fn a_device_introduced_as_its_login_ends_is_off() {
    let server = server().await;
    let mut left_on = Vec::new();
    for round in 0..20_u8 {
        let login = server.login("me@example.test", round == 0).await;
        let device = Device::new("Desk", round);
        let ending = async {
            let start = Instant::now();
            while start.elapsed() < Duration::from_micros(300) * u32::from(round / 2) {
                tokio::task::yield_now().await;
            }
            if round % 2 == 0 {
                server.sign_out(&login.session).await;
            } else {
                server.revoke(&login.access).await;
            }
        };
        tokio::join!(server.introduce(&login.access, &device), ending);
        let cleaned = match round % 2 {
            0 => "delete from auth_sessions where not active",
            _ => "delete from auth_verifications",
        };
        server.sql(cleaned).await;
        if server.list(&device).await.0 != StatusCode::FORBIDDEN {
            left_on.push(round);
        }
    }
    assert!(left_on.is_empty(), "still on in rounds {left_on:?}");
}

#[tokio::test]
async fn two_keys_of_one_login_at_the_same_moment_are_one_device() {
    let server = server().await;
    let login = server.login("me@example.test", true).await;
    let devices: Vec<_> = (0..6).map(|seed| Device::new("Desk", seed)).collect();
    let introduced = devices
        .iter()
        .map(|device| server.introduce(&login.access, device));
    let answers = futures::future::join_all(introduced).await;
    let on = answers
        .iter()
        .filter(|(status, _)| *status == StatusCode::OK);
    assert_eq!(on.count(), 1, "{answers:?}");
}

/// However the password is set anew, what the one before signed in is out.
#[tokio::test]
async fn a_password_set_anew_ends_every_device_and_session() {
    const NEW: &str = "another long battery staple 91";
    for way in ["by a mailed link", "by an administrator", "by the operator"] {
        let server = server().await;
        let login = server.login("me@example.test", true).await;
        let device = Device::new("Desk", 1);
        server.introduce(&login.access, &device).await;
        let email = "me@example.test".to_owned();
        match way {
            "by a mailed link" => {
                let asked = RequestPasswordReset {
                    email: email.clone(),
                };
                let link = server.auth.request_password_reset(asked).await.unwrap();
                let reset = CompletePasswordReset {
                    email,
                    token: link.token,
                    new_password: NEW.into(),
                };
                server.auth.complete_password_reset(reset).await.unwrap();
            }
            "by an administrator" => {
                let admin = server.login("admin@example.test", true).await;
                server
                    .sql("update auth_users set role = 'admin' where email = 'admin@example.test'")
                    .await;
                let session = CurrentSession {
                    token: login.session.clone(),
                };
                let user_id = server.auth.current_session(session).await.unwrap().user.id;
                let set = AdminSetUserPassword {
                    session_token: admin.session,
                    user_id,
                    new_password: NEW.into(),
                };
                server.auth.admin_set_user_password(set).await.unwrap();
            }
            _ => server.set_password(NEW).await,
        }
        assert_eq!(server.list(&device).await.0, StatusCode::FORBIDDEN, "{way}");
        let token = login.session;
        let session = server.auth.current_session(CurrentSession { token }).await;
        assert!(session.is_err(), "{way}");
    }
}

/// Anybody can sign up with an address that isn't theirs.
// r[verify auth.app-devices.address]
#[tokio::test]
async fn an_account_whose_address_nobody_proved_has_no_devices() {
    let server = server().await;
    let login = server.unproven_login("me@example.test", true).await;
    let desk = Device::new("Desk", 1);
    let (status, answer) = server.introduce(&login.access, &desk).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");
    assert_eq!(answer["code"], "permission_denied", "{answer}");
    server
        .sql("update auth_users set email_verified = true")
        .await;
    // With the same login, once it is.
    let (status, answer) = server.introduce(&login.access, &desk).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
}

/// Not only at the password form.
#[tokio::test]
async fn somebody_shut_out_signs_in_by_no_way() {
    let server = server().await;
    server.login("me@example.test", true).await;
    server.sql("update auth_users set banned = true").await;
    let email = "me@example.test".to_owned();
    let input = json!({"input": {"email": email, "password": "correct horse battery staple"}});
    let (status, _) = server.post("/auth/sign-in/email", None, input).await;
    assert_ne!(status, StatusCode::OK, "with the password");

    let send = SendEmailOtp {
        email: email.clone(),
    };
    let code = server.auth.send_email_otp(send).await.unwrap().token;
    let by_code = server.auth.verify_email_otp(VerifyEmailOtp {
        email: email.clone(),
        otp: code,
        create_session: true,
        ip_address: None,
        user_agent: None,
    });
    assert!(by_code.await.is_err(), "with a code");

    let send = SendMagicLink {
        email: email.clone(),
        callback_url: None,
    };
    let link = server.auth.send_magic_link(send).await.unwrap().token;
    let by_link = server.auth.verify_magic_link(VerifyMagicLink {
        email,
        token: link,
        callback_url: None,
        ip_address: None,
        user_agent: None,
    });
    assert!(by_link.await.is_err(), "with a link");
}

// r[verify auth.app-devices.apps]
#[tokio::test]
async fn an_account_has_devices_of_known_apps_and_not_without_end() {
    let server = server().await;
    let login = server.login("me@example.test", true).await;
    let desk = Device::new("Desk", 1);
    let mut proof = desk.proof("introduce", &["Desk", "linux", ""]);
    proof["app"] = json!("another-app");
    let text = format!(
        "fts-auth device proof 1\n{ISSUER}\n/auth/devices/app/introduce\nanother-app\n{}\n{}\nDesk\nlinux\n",
        desk.key(),
        proof["at"],
    );
    proof["signature"] = json!(hex::encode(desk.key.sign(text.as_bytes())));
    let device = json!({"name": "Desk", "platform": "linux", "relay_url": null});
    let body = json!({"device": device, "proof": proof});
    let path = "/auth/devices/app/introduce";
    let (status, answer) = server.post(path, Some(&login.access), body).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{answer}");

    server.introduce(&login.access, &desk).await;
    server.fill_up_to(50, &desk.key()).await;
    let login = server.login("me@example.test", false).await;
    let (status, answer) = server
        .introduce(&login.access, &Device::new("One more", 2))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{answer}");
    // One that is there already says how it is now.
    let login = server.login("me@example.test", false).await;
    let (status, answer) = server.introduce(&login.access, &desk).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(names(&answer).len(), 50);
}

/// Two windows of one browser refresh at once, and one of them signs out.
#[tokio::test]
async fn a_session_refreshed_twice_at_once_has_one_successor() {
    let server = server().await;
    for round in 0..12_u8 {
        let login = server.login("me@example.test", round == 0).await;
        let device = Device::new("Desk", round);
        server.introduce(&login.access, &device).await;
        let refresh = || server.post("/auth/refresh", None, json!({"token": login.session}));
        let (one, other) = tokio::join!(refresh(), refresh());
        for (status, answer) in [&one, &other] {
            assert_eq!(*status, StatusCode::OK, "{answer}");
        }
        assert_eq!(one.1["token"], other.1["token"]);
        server.sign_out(one.1["token"].as_str().unwrap()).await;
        assert_eq!(server.list(&device).await.0, StatusCode::FORBIDDEN);
    }
}

#[tokio::test]
async fn a_key_two_accounts_claim_at_once_is_on_one_of_them() {
    let server = server().await;
    for round in 0..12_u8 {
        let one = server.login("one@example.test", round == 0).await;
        let other = server.login("other@example.test", round == 0).await;
        let device = Device::new("Desk", round);
        let both = tokio::join!(
            server.introduce(&one.access, &device),
            server.introduce(&other.access, &device)
        );
        for (status, answer) in <[_; 2]>::from(both) {
            let told = [
                StatusCode::OK,
                StatusCode::BAD_REQUEST,
                StatusCode::FORBIDDEN,
            ];
            assert!(told.contains(&status), "{status} {answer}");
        }
        let on = format!(
            "update auth_app_devices set name = 'Seen' where ended_at is null and key = '{}'",
            device.key()
        );
        assert_eq!(server.changed(&on).await, 1, "round {round}");
    }
}

/// Whoever holds a session refreshes it as fast as they can while its person
/// changes the password: none of what they get outlives the change.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refresh_on_its_way_ends_with_the_password_it_came_by() {
    let server = std::sync::Arc::new(server().await);
    let password = |round: u8| format!("correct horse battery staple {round}");
    server.login("me@example.test", true).await;
    server.set_password(&password(0)).await;
    for round in 0..8_u8 {
        let input = json!({"input": {"email": "me@example.test", "password": password(round)}});
        let (_, answer) = server.post("/auth/sign-in/email", None, input).await;
        let mut held = answer["token"].as_str().unwrap().to_owned();
        let body = json!({"input": {"session_token": held, "current_password": password(round),
            "new_password": password(round + 1)}});
        let changing = std::sync::Arc::clone(&server);
        let changing = tokio::spawn(async move {
            let path = "/auth/change-password";
            changing.post(path, None, body).await.0
        });
        while !changing.is_finished() {
            let refreshed = server.post("/auth/refresh", None, json!({"token": held}));
            let (StatusCode::OK, answer) = refreshed.await else {
                break;
            };
            held = answer["token"].as_str().unwrap().to_owned();
        }
        let changed = changing.await.unwrap();
        let session = server.auth.current_session(CurrentSession { token: held });
        let stands = session.await.is_ok();
        // Refreshed before the change was made, the change is refused.
        assert_eq!(
            stands,
            changed != StatusCode::OK,
            "round {round}: {changed}"
        );
        if stands {
            server.set_password(&password(round + 1)).await;
        }
    }
}
