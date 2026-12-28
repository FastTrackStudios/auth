//! An app's own devices on an account (`auth_proto::app_device`), over the
//! HTTP an app speaks: introduced by a fresh login and the key's own proof,
//! asking by the key alone from then on, and off the account when removed or
//! when the login that introduced them is ended. The JSON is written out
//! here: installed apps send exactly this.
//!
//! On in-memory `SQLite`, and the first on Postgres too with
//! `AUTH_TEST_POSTGRES_URL` (see `postgres.rs`).

// An integration-test crate: an `unwrap()` here IS the assertion (see
// `http_surface.rs`).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use std::sync::atomic::{AtomicI64, Ordering};

use architect_auth::OidcClientConfig;
use architect_auth::db::{self, AuthSeaOrmStorage};
use auth_client::oidc::{self, Pkce};
use auth_server::{ServerConfig, server};
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use ring::signature::{Ed25519KeyPair, KeyPair as _};
use sea_orm::{ConnectionTrait, Database, DatabaseConnection, Statement};
use serde_json::{Value, json};
use tower::ServiceExt;

const ISSUER: &str = "https://auth.example.test";
const REDIRECT: &str = "http://127.0.0.1/auth/callback";

struct Server {
    app: axum::Router,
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
    }
}

async fn server_on(db: DatabaseConnection) -> Server {
    db::migrate(&db).await.expect("migrate");
    let config = ServerConfig {
        bind_addr: "127.0.0.1:0".into(),
        base_url: ISSUER.into(),
        session_ttl_seconds: 3600,
        oidc_clients: vec![client("apps", true), client("elsewhere", false)],
        ..ServerConfig::local()
    };
    let auth = server::build_engine(&config, AuthSeaOrmStorage::new(db.clone())).expect("engine");
    let app = server::app_router(&config, auth).expect("router builds");
    Server { app, db }
}

async fn server() -> Server {
    // One connection: an in-memory database lives in one.
    let mut options = sea_orm::ConnectOptions::new("sqlite::memory:");
    options.max_connections(1);
    server_on(Database::connect(options).await.expect("sqlite")).await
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

    /// `email` signs up (`up`) or in.
    async fn login(&self, email: &str, up: bool) -> Login {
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
        let backend = self.db.get_database_backend();
        let done = self
            .db
            .execute(Statement::from_string(backend, sql.to_owned()))
            .await
            .unwrap();
        assert!(done.rows_affected() > 0, "{sql} changed nothing");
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

async fn two_devices_meet_and_one_is_removed(server: &Server) {
    let (desk, laptop) = (Device::new("Desk", 1), Device::new("Laptop", 2));
    let (stranger, nobody) = (Device::new("Stranger", 3), Device::new("Nobody", 4));
    let first = server.login("me@example.test", true).await;
    let second = server.login("me@example.test", false).await;
    let other = server.login("other@example.test", true).await;

    let (status, answer) = server.introduce(&first.access, &desk).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(names(&answer), ["Desk"]);
    // A session's token does as well as an app's.
    let (status, answer) = server.introduce(&second.session, &laptop).await;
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
async fn an_accounts_devices_see_each_other_until_one_is_removed() {
    two_devices_meet_and_one_is_removed(&server().await).await;
}

#[tokio::test]
async fn and_on_postgres() {
    let Ok(url) = std::env::var("AUTH_TEST_POSTGRES_URL") else {
        eprintln!("skipped: AUTH_TEST_POSTGRES_URL is unset");
        return;
    };
    let db = Database::connect(&url).await.expect("postgres");
    let backend = db.get_database_backend();
    for sql in [
        "drop database if exists app_devices",
        "create database app_devices",
    ] {
        db.execute(Statement::from_string(backend, sql))
            .await
            .expect("a scratch database");
    }
    let (prefix, _) = url.rsplit_once('/').unwrap();
    let db = Database::connect(format!("{prefix}/app_devices"))
        .await
        .expect("the scratch database");
    two_devices_meet_and_one_is_removed(&server_on(db).await).await;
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
    for token in [&login.access, &login.session, &later] {
        let (status, answer) = server.introduce(token, &second).await;
        assert_ne!(status, StatusCode::OK, "{answer}");
        assert_eq!(answer["code"], "verification_required", "{answer}");
    }

    // A login of eleven minutes ago introduces nothing, whatever token of it
    // is made now.
    let login = server.login("me@example.test", false).await;
    let long_ago = (chrono::Utc::now() - chrono::Duration::minutes(11)).to_rfc3339();
    server
        .sql(&format!(
            "update auth_sessions set created_at = '{long_ago}'"
        ))
        .await;
    let fresh_token = server.access_token(&login.session, "apps").await;
    for token in [&login.access, &login.session, &fresh_token] {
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
    for token in [theirs.as_str(), "nonsense", ""] {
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
