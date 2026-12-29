//! Renewing a sign-in twice: two windows at the same moment, or an app whose
//! answer was lost on the way and that asks again. Nobody is signed out by it,
//! and a session that was ended stays ended.
//!
//! The requests are those the apps send: `/auth/refresh` (Drive's agent), the
//! same call over vox (the Architect app), and `/oauth2/token` (Keyflow, Task,
//! Drive's pages, Session).
//!
//! On in-memory `SQLite`, or with `AUTH_TEST_POSTGRES_URL` on Postgres.

// An integration-test crate: an `unwrap()` here IS the assertion (see
// `http_surface.rs`).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use std::sync::atomic::{AtomicU32, Ordering};

use architect_auth::db::{AuthSeaOrmStorage, Migrator};
use architect_auth::proto::AuthFlowError;
use architect_auth::{OidcClientConfig, RefreshSession, SignOut};
use auth_client::oidc::{self, Pkce};
use auth_server::{ServerConfig, server};
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use sea_orm::{ConnectionTrait, Database, DatabaseConnection, Statement};
use sea_orm_migration::MigratorTrait as _;
use serde_json::{Value, json};
use tower::ServiceExt;

const PASSWORD: &str = "correct horse battery staple";
const EMAIL: &str = "me@example.test";
const REDIRECT: &str = "http://127.0.0.1/auth/callback";

struct Server {
    app: axum::Router,
    auth: architect_auth::ArchitectAuth<AuthSeaOrmStorage>,
    db: DatabaseConnection,
}

async fn database() -> DatabaseConnection {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let Ok(url) = std::env::var("AUTH_TEST_POSTGRES_URL") else {
        let mut options = sea_orm::ConnectOptions::new("sqlite::memory:");
        options.max_connections(1);
        return Database::connect(options).await.unwrap();
    };
    let next = NEXT.fetch_add(1, Ordering::Relaxed);
    let name = format!("renew{}_{next}", std::process::id());
    let db = Database::connect(&url).await.unwrap();
    for sql in [
        format!("drop database if exists {name}"),
        format!("create database {name}"),
    ] {
        let sql = Statement::from_string(db.get_database_backend(), sql);
        db.execute(sql).await.unwrap();
    }
    let (prefix, _) = url.rsplit_once('/').unwrap();
    Database::connect(format!("{prefix}/{name}")).await.unwrap()
}

async fn server() -> Server {
    let db = database().await;
    Migrator::up(&db, None).await.unwrap();
    let config = ServerConfig {
        bind_addr: "127.0.0.1:0".into(),
        base_url: "https://auth.example.test".into(),
        session_ttl_seconds: 3600,
        // As the apps' clients are deployed: public, and not rotating.
        oidc_clients: vec![OidcClientConfig {
            client_id: "app".into(),
            client_secret: None,
            name: "app".into(),
            redirect_uris: vec![REDIRECT.into()],
            scopes: vec!["openid".into(), "email".into(), "offline_access".into()],
            public_client: true,
            skip_consent: true,
            first_party: false,
            rotate_refresh_tokens: false,
            disabled: false,
            issue_sessions: false,
            device_apps: Vec::new(),
        }],
        ..ServerConfig::local()
    };
    let auth = server::build_engine(&config, AuthSeaOrmStorage::new(db.clone())).unwrap();
    let app = server::app_router(&config, auth.clone()).unwrap();
    Server { app, auth, db }
}

impl Server {
    async fn send(&self, request: Request<Body>) -> (StatusCode, Value, String) {
        let (head, body) = self
            .app
            .clone()
            .oneshot(request)
            .await
            .unwrap()
            .into_parts();
        let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
        let location = head.headers.get(header::LOCATION);
        let location = location.map_or("", |at| at.to_str().unwrap()).to_owned();
        let body = serde_json::from_slice(&body).unwrap_or(Value::Null);
        (head.status, body, location)
    }

    async fn post(&self, path: &str, body: Value) -> (StatusCode, Value) {
        let request = Request::post(path)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let (status, body, _) = self.send(request).await;
        (status, body)
    }

    async fn login(&self, up: bool) -> String {
        let path = if up { "sign-up" } else { "sign-in" };
        let input = json!({"input": {"email": EMAIL, "password": PASSWORD}});
        let (status, answer) = self.post(&format!("/auth/{path}/email"), input).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        token(&answer)
    }

    /// As Drive's agent renews.
    async fn renew(&self, token: &str) -> (StatusCode, Value) {
        self.post("/auth/refresh", json!({"token": token})).await
    }

    async fn holds(&self, token: &str) -> bool {
        let answer = self.post("/auth/session", json!({"token": token})).await;
        answer.0 == StatusCode::OK
    }

    async fn is_over(&self, token: &str) {
        let (status, answer) = self.renew(token).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{answer}");
        assert_eq!(answer["code"], "session_expired");
    }

    async fn sql(&self, sql: String) {
        let sql = Statement::from_string(self.db.get_database_backend(), sql);
        assert!(self.db.execute(sql).await.unwrap().rows_affected() > 0);
    }

    /// The renewals so far were made `seconds` ago.
    async fn later(&self, seconds: i64) {
        let left = chrono::Utc::now() + chrono::Duration::seconds(2 * 60 - seconds);
        self.sql(format!(
            "update auth_verifications set expires_at = '{}' where identifier like 'session-renewed:%'",
            left.to_rfc3339()
        ))
        .await;
    }
}

fn token(answer: &Value) -> String {
    answer["token"].as_str().unwrap().to_owned()
}

// r[verify auth.sessions.refresh-repeat]
#[tokio::test]
async fn an_agent_whose_answer_was_lost_asks_again_and_stays_signed_in() {
    let server = server().await;
    let kept = server.login(true).await;
    let (_, lost) = server.renew(&kept).await;
    // It waited 20 seconds, and asks again a minute later.
    server.later(80).await;
    let (status, _) = server.renew(&kept).await;
    assert_eq!(status, StatusCode::OK);
    let (status, answer) = server.renew(&kept).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(token(&answer), token(&lost), "one session, however often");
    assert!(server.holds(&token(&answer)).await);
    assert!(!server.holds(&kept).await, "the old one opens nothing");
    // The next renewal is its own.
    let (status, next) = server.renew(&token(&answer)).await;
    assert_eq!(status, StatusCode::OK, "{next}");
    assert_ne!(token(&next), token(&answer));
}

// r[verify auth.sessions.refresh-repeat]
#[tokio::test]
async fn two_windows_of_an_app_that_renew_at_once_hold_the_same_session() {
    let server = server().await;
    let mut kept = server.login(true).await;
    for _ in 0..12 {
        // The Architect app asks over vox, which is this.
        let renew = || {
            server.auth.refresh_session(RefreshSession {
                token: kept.clone(),
            })
        };
        let (one, other) = tokio::join!(renew(), renew());
        let (one, other) = (one.unwrap(), other.unwrap());
        assert_eq!(one.token, other.token);
        assert!(server.holds(&one.token).await);
        kept = one.token;
    }
}

// r[verify auth.sessions.refresh-repeat]
#[tokio::test]
async fn a_renewal_asked_for_again_too_late_is_refused() {
    let server = server().await;
    let kept = server.login(true).await;
    server.renew(&kept).await;
    server.later(2 * 60 + 1).await;
    server.is_over(&kept).await;
}

// r[verify auth.sessions.refresh-repeat]
// r[verify auth.sessions.signout-renewed]
#[tokio::test]
async fn a_session_that_was_ended_doesnt_come_back() {
    let server = server().await;
    // Ended before it was renewed at all.
    let kept = server.login(true).await;
    let sign_out = async |token: String| server.auth.sign_out(SignOut { token }).await.unwrap();
    sign_out(kept.clone()).await;
    server.is_over(&kept).await;

    // Renewed, and the new one signed out.
    let kept = server.login(false).await;
    let new = token(&server.renew(&kept).await.1);
    sign_out(new).await;
    server.is_over(&kept).await;

    // Renewed twice, the answers lost, and signed out with the one it kept.
    let kept = server.login(false).await;
    let new = token(&server.renew(&kept).await.1);
    let newer = token(&server.renew(&new).await.1);
    let elsewhere = server.login(false).await;
    sign_out(kept.clone()).await;
    for over in [&kept, &new, &newer] {
        assert!(!server.holds(over).await);
        server.is_over(over).await;
    }
    assert!(server.holds(&elsewhere).await, "another sign-in stays");

    // Renewed, and every session ended by a new password.
    let kept = server.login(false).await;
    let new = token(&server.renew(&kept).await.1);
    let input = json!({"input": {
        "session_token": server.login(false).await,
        "current_password": PASSWORD,
        "new_password": "another long battery staple 91",
    }});
    let (status, answer) = server.post("/auth/change-password", input).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert!(!server.holds(&new).await);
    server.is_over(&kept).await;
}

// r[verify auth.sessions.refresh-repeat]
#[tokio::test]
async fn a_banned_person_gets_no_answer_again_either() {
    let server = server().await;
    let kept = server.login(true).await;
    server.renew(&kept).await;
    server
        .sql("update auth_users set banned = true".into())
        .await;
    let again = server
        .auth
        .refresh_session(RefreshSession { token: kept })
        .await;
    assert_eq!(again.unwrap_err(), AuthFlowError::PermissionDenied);
}

/// Keyflow, Task, Drive's pages and Session: their refresh token isn't spent.
#[tokio::test]
async fn an_apps_refresh_token_answers_a_lost_answer_and_two_tabs() {
    let server = server().await;
    let session = server.login(true).await;
    let pkce = Pkce::from_entropy([7; 32], [9; 16]);
    let scope = "openid email offline_access";
    let request = Request::get(oidc::authorize_url("", "app", REDIRECT, &pkce, scope))
        .header(header::COOKIE, format!("architect-auth.session={session}"))
        .body(Body::empty())
        .unwrap();
    let (_, _, location) = server.send(request).await;
    let code = location
        .split(['?', '&'])
        .find_map(|kv| kv.strip_prefix("code="));
    let ask = async |form: String| {
        let request = Request::post(oidc::TOKEN_PATH)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(form))
            .unwrap();
        let (status, answer, _) = server.send(request).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        answer
    };
    let form = oidc::token_request_body("app", REDIRECT, code.expect(&location), &pkce);
    let first = ask(form).await;
    let kept = first["refresh_token"].as_str().unwrap();
    let renew = || {
        ask(format!(
            "grant_type=refresh_token&refresh_token={kept}&client_id=app"
        ))
    };
    // Lost on the way; then two tabs at once; then the tab that lost.
    renew().await;
    let (one, other) = tokio::join!(renew(), renew());
    for answer in [&one, &other, &renew().await] {
        assert!(
            answer["access_token"]
                .as_str()
                .is_some_and(|new| !new.is_empty())
        );
    }
}
