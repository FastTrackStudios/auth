//! How often a password or a mailed code may be guessed, over the server's
//! own calls and pages (`architect_auth::guesses`).
//!
//! On in-memory `SQLite`, or with `AUTH_TEST_POSTGRES_URL` on Postgres.

// An integration-test crate: an `unwrap()` here IS the assertion (see
// `http_surface.rs`).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use architect_auth::db::{AuthSeaOrmStorage, Migrator};
use architect_auth::proto::{AuthFlowError, AuthServiceClient, SignInEmailPassword};
use auth_server::config::SocialProviderConfig;
use auth_server::oauth::SocialState;
use auth_server::social::HttpProviderClient;
use auth_server::{ServerConfig, server};
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use sea_orm::{ConnectionTrait, Database, DatabaseConnection, Statement};
use sea_orm_migration::MigratorTrait as _;
use serde_json::json;
use tower::ServiceExt;

const PASSWORD: &str = "correct horse battery staple";
const WRONG: &str = "correct horse battery stable";
/// Two networks, and the person's own (addresses for documentation).
const HERE: &str = "203.0.113.7";
const THERE: &str = "198.51.100.20";
const HOME: &str = "192.0.2.44";

type Engine = architect_auth::ArchitectAuth<AuthSeaOrmStorage>;

/// Every sign-in code mailed: to whom, and the code.
#[derive(Clone, Default)]
struct Outbox(Arc<Mutex<Vec<(String, String)>>>);

#[async_trait::async_trait]
impl auth_ui::mailer::LoginMailer for Outbox {
    async fn send_magic_link(&self, _: &str, _: &str) {}
    async fn send_login_code(&self, to: &str, code: &str) {
        self.0.lock().unwrap().push((to.into(), code.into()));
    }

    async fn send_second_factor_off(&self, _: &str) {}
}

#[derive(Clone)]
struct Server {
    app: axum::Router,
    auth: Engine,
    db: DatabaseConnection,
    mail: Outbox,
}

async fn database() -> DatabaseConnection {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let Ok(url) = std::env::var("AUTH_TEST_POSTGRES_URL") else {
        let mut options = sea_orm::ConnectOptions::new("sqlite::memory:");
        options.max_connections(1);
        return Database::connect(options).await.unwrap();
    };
    let next = NEXT.fetch_add(1, Ordering::Relaxed);
    let name = format!("guess{}_{next}", std::process::id());
    let db = Database::connect(&url).await.unwrap();
    for sql in [
        format!("drop database if exists {name}"),
        format!("create database {name}"),
    ] {
        db.execute(Statement::from_string(db.get_database_backend(), sql))
            .await
            .unwrap();
    }
    let (prefix, _) = url.rsplit_once('/').unwrap();
    Database::connect(format!("{prefix}/{name}")).await.unwrap()
}

async fn server() -> Server {
    let db = database().await;
    Migrator::up(&db, None).await.unwrap();
    let mut config = ServerConfig {
        bind_addr: "127.0.0.1:0".into(),
        base_url: "http://localhost:8080".into(),
        session_ttl_seconds: 3600,
        ..ServerConfig::local()
    };
    config.social.github = Some(SocialProviderConfig {
        client_id: "github".into(),
        client_secret: "made-up".into(),
        scopes: Vec::new(),
    });
    let auth = server::build_engine(&config, AuthSeaOrmStorage::new(db.clone())).unwrap();
    let mail = Outbox::default();
    let app = server::app_router_with_senders(
        &config,
        auth.clone(),
        Arc::new(SocialState {
            config: config.social.clone(),
            client: Arc::new(HttpProviderClient::new().unwrap()),
            base_url: config.base_url.clone(),
            allowed_return_origins: Vec::new(),
        }),
        Some(Arc::new(mail.clone())),
        None,
    );
    Server {
        app,
        auth,
        db,
        mail,
    }
}

impl Server {
    /// What a request from `from` (as the proxy says) is answered: the
    /// status, where it is sent, the session it was given, the body.
    async fn ask(
        &self,
        from: &str,
        kind: &str,
        path: &str,
        session: &str,
        body: String,
    ) -> (StatusCode, String, String, String) {
        let request = Request::post(path)
            .header("x-forwarded-for", from)
            .header(header::CONTENT_TYPE, kind)
            .header(header::COOKIE, format!("architect-auth.session={session}"))
            .header(header::AUTHORIZATION, format!("Bearer {session}"))
            .body(Body::from(body))
            .unwrap();
        let answer = self.app.clone().oneshot(request).await.unwrap();
        let (answer, body) = answer.into_parts();
        let of = |name: header::HeaderName| {
            let value = answer.headers.get(name);
            value.map_or("", |value| value.to_str().unwrap()).to_owned()
        };
        let (status, to) = (answer.status, of(header::LOCATION));
        let cookie = of(header::SET_COOKIE);
        let session = cookie.strip_prefix("architect-auth.session=").unwrap_or("");
        let session = session.split(';').next().unwrap_or_default().to_owned();
        let body = axum::body::to_bytes(body, usize::MAX).await;
        let body = String::from_utf8(body.unwrap().to_vec()).unwrap();
        (status, to, session, body)
    }

    async fn call(&self, from: &str, path: &str, session: &str, body: serde_json::Value) -> u16 {
        let kind = "application/json";
        let answer = self.ask(from, kind, path, session, body.to_string()).await;
        answer.0.as_u16()
    }

    async fn page(&self, from: &str, path: &str, session: &str, body: &str) -> (String, String) {
        let kind = "application/x-www-form-urlencoded";
        let answer = self.ask(from, kind, path, session, body.into()).await;
        (answer.1, answer.2)
    }

    async fn sign_up(&self, email: &str) {
        let body = json!({"input": {"email": email, "password": PASSWORD, "name": null,
            "username": null, "image": null, "metadata_json": null, "ip_address": null,
            "user_agent": null}});
        assert_eq!(self.call(HOME, "/auth/sign-up/email", "", body).await, 200);
        // Their address is proven: a code asks them nothing more.
        let proven = "update auth_users set email_verified = true";
        self.db.execute_unprepared(proven).await.unwrap();
    }

    /// Sign in over the service's call, which has a place for an address.
    async fn sign_in(&self, from: &str, email: &str, password: &str) -> u16 {
        let body = json!({"input": {"email": email, "password": password,
            "ip_address": uuid::Uuid::new_v4().to_string(), "user_agent": null}});
        self.call(from, "/auth/sign-in/email", "", body).await
    }

    async fn many(&self, from: &str, email: &str, password: &str, times: usize) -> Vec<u16> {
        let mut answers = Vec::new();
        for _ in 0..times {
            answers.push(self.sign_in(from, email, password).await);
        }
        answers
    }

    async fn send_code(&self, from: &str, email: &str) -> Option<String> {
        let before = self.mail.0.lock().unwrap().len();
        self.page(from, "/login/code", "", &format!("email={email}"))
            .await;
        let mail = self.mail.0.lock().unwrap();
        mail.get(before).map(|(_, code)| code.clone())
    }

    /// Whether `code` signs in from `from`.
    async fn by_code(&self, from: &str, email: &str, code: &str) -> bool {
        let body = format!("email={email}&code={code}");
        let answer = self.page(from, "/login/code/verify", "", &body).await;
        !answer.1.is_empty()
    }

    async fn sql(&self, sql: &str) {
        let backend = self.db.get_database_backend();
        let done = self.db.execute(Statement::from_string(backend, sql)).await;
        done.unwrap();
    }

    async fn tries_written(&self) -> i64 {
        let sql = "select count(*) as n from auth_verifications where identifier like 'tries:%'";
        let backend = self.db.get_database_backend();
        let row = self.db.query_one(Statement::from_string(backend, sql));
        row.await.unwrap().unwrap().try_get("", "n").unwrap()
    }
}

fn refused(answers: &[u16]) -> usize {
    answers.iter().filter(|answer| **answer == 403).count()
}

// r[verify auth.security.guesses]
#[tokio::test]
async fn ten_wrong_passwords_from_one_network_and_it_is_refused_there_only() {
    let server = server().await;
    server.sign_up("ada@example.test").await;
    let mut expected = vec![401; 10];
    expected.extend([403, 403]);
    let answers = server.many(HERE, "ada@example.test", WRONG, 12).await;
    assert_eq!(answers, expected);
    // The right one too, or a guesser would know it was.
    assert_eq!(
        server.sign_in(HERE, "ada@example.test", PASSWORD).await,
        403
    );
    // An account that isn't there is answered the same.
    let nobody = server.many(HERE, "nobody@example.test", WRONG, 12).await;
    assert_eq!(nobody, expected);
    // Its person comes from somewhere else; so does another at this address.
    assert_eq!(
        server.sign_in(HOME, "ada@example.test", PASSWORD).await,
        200
    );
    server.sign_up("grace@example.test").await;
    assert_eq!(
        server.sign_in(HERE, "grace@example.test", PASSWORD).await,
        200
    );
}

// r[verify auth.security.guesses]
#[tokio::test]
async fn a_right_password_starts_the_count_again_for_that_account_only() {
    let server = server().await;
    server.sign_up("ada@example.test").await;
    server.sign_up("own@example.test").await;
    for _ in 0..3 {
        let answers = server.many(HERE, "ada@example.test", WRONG, 9).await;
        assert_eq!(refused(&answers), 0);
        assert_eq!(
            server.sign_in(HERE, "ada@example.test", PASSWORD).await,
            200
        );
    }
    assert_eq!(server.tries_written().await, 0);
    // Signing in to an account of one's own buys no more tries at another.
    server.many(HERE, "ada@example.test", WRONG, 10).await;
    assert_eq!(
        server.sign_in(HERE, "own@example.test", PASSWORD).await,
        200
    );
    assert_eq!(server.sign_in(HERE, "ada@example.test", WRONG).await, 403);
}

// r[verify auth.security.guesses]
#[tokio::test]
async fn many_at_once_are_no_more_than_one_after_the_other() {
    let server = server().await;
    server.sign_up("ada@example.test").await;
    let mut asked = tokio::task::JoinSet::new();
    for _ in 0..200 {
        let server = server.clone();
        asked.spawn(async move { server.sign_in(HERE, "ada@example.test", WRONG).await });
    }
    // Its person, meanwhile, from home.
    let right = server.many(HOME, "ada@example.test", PASSWORD, 5).await;
    assert_eq!(right, [200; 5]);
    let answers = asked.join_all().await;
    let checked = answers.iter().filter(|answer| **answer == 401).count();
    let rows = server.tries_written().await;
    println!(
        "200 at once: {checked} checked, {} refused, {rows} rows left",
        refused(&answers)
    );
    assert!(checked <= 10, "{checked} passwords were checked");
    assert_eq!(checked + refused(&answers), 200);
    assert_eq!(rows, i64::try_from(checked * 2).unwrap());
}

// r[verify auth.security.guesses]
#[tokio::test]
async fn the_network_is_what_the_proxy_wrote_and_a_line_is_one_in_ipv6() {
    let server = server().await;
    server.sign_up("ada@example.test").await;
    let mut answers = Vec::new();
    for n in 0..12 {
        // What the caller put in front of it changes nothing.
        let from = format!("10.0.0.{n}, 172.16.0.{n}, {HERE}");
        answers.push(server.sign_in(&from, "ada@example.test", WRONG).await);
    }
    assert_eq!(refused(&answers), 2, "{answers:?}");

    server.sign_up("grace@example.test").await;
    let mut answers = Vec::new();
    for n in 0..12 {
        let from = format!("2001:db8:1:2:{n}::{n}");
        answers.push(server.sign_in(&from, "grace@example.test", WRONG).await);
    }
    assert_eq!(refused(&answers), 2, "{answers:?}");
    let next = "2001:db8:1:3::1";
    assert_eq!(
        server.sign_in(next, "grace@example.test", PASSWORD).await,
        200
    );
}

// r[verify auth.security.guesses]
#[tokio::test]
async fn an_account_and_a_network_have_a_limit_of_their_own() {
    let server = server().await;
    server.sign_up("ada@example.test").await;
    let mut answers = Vec::new();
    for n in 0..52 {
        let from = format!("198.51.100.{n}");
        answers.push(server.sign_in(&from, "ada@example.test", WRONG).await);
    }
    assert_eq!(refused(&answers), 2, "from many networks");
    // A code is still sent, and signs in.
    let code = server.send_code(HOME, "ada@example.test").await.unwrap();
    assert!(server.by_code(HOME, "ada@example.test", &code).await);

    let mut answers = Vec::new();
    for n in 0..102 {
        let email = format!("person{n}@example.test");
        answers.push(server.sign_in(HERE, &email, WRONG).await);
    }
    assert_eq!(refused(&answers), 2, "at many accounts");
}

// r[verify auth.security.guesses]
#[tokio::test]
async fn it_ends_by_itself_and_leaves_nothing() {
    let server = server().await;
    server.sign_up("ada@example.test").await;
    server.many(HERE, "ada@example.test", WRONG, 11).await;
    assert_eq!(server.tries_written().await, 20);
    server
        .sql("update auth_verifications set expires_at = '2001-01-01 00:00:00+00:00'")
        .await;
    assert_eq!(
        server.sign_in(HERE, "ada@example.test", PASSWORD).await,
        200
    );
    // More than are deleted at once, and one that is still good.
    let backend = server.db.get_database_backend();
    for n in 0..450 {
        let day = if n == 0 { "2999-01-01" } else { "2001-01-01" };
        let id = uuid::Uuid::new_v4();
        let row = Statement::from_sql_and_values(
            backend,
            match backend {
                sea_orm::DbBackend::Postgres => {
                    "insert into auth_verifications (id, identifier, value_hash, expires_at, created_at, updated_at) values ($1, $2, '', $3::timestamptz, now(), now())"
                }
                _ => {
                    "insert into auth_verifications (id, identifier, value_hash, expires_at, created_at, updated_at) values ($1, $2, '', $3, '2001-01-01 00:00:00+00:00', '2001-01-01 00:00:00+00:00')"
                }
            },
            [
                id.into(),
                format!("tries:made-up:{n}").into(),
                format!("{day} 00:00:00+00:00").into(),
            ],
        );
        server.db.execute(row).await.unwrap();
    }
    assert!(server.auth.delete_expired().await.unwrap() >= 449);
    assert_eq!(server.tries_written().await, 1);
}

// r[verify auth.security.guesses]
#[tokio::test]
async fn the_pages_say_so_and_confirming_is_counted_with_signing_in() {
    let server = server().await;
    server.sign_up("ada@example.test").await;
    let form = "application/x-www-form-urlencoded";
    let login = |password: &str| {
        let body = format!("email=ada%40example.test&password={password}");
        server.ask(HERE, form, "/login", "", body)
    };
    let right = PASSWORD.replace(' ', "+");
    let session = login(&right).await.2;
    assert!(!session.is_empty());
    for _ in 0..5 {
        assert!(login("wrong").await.3.contains("is incorrect"));
    }
    for _ in 0..5 {
        let sent = server
            .page(HERE, "/account/confirm", &session, "password=wrong")
            .await;
        assert!(sent.0.contains("isn"), "{}", sent.0);
    }
    assert!(login(&right).await.3.contains("Too many wrong tries"));
    let body = format!("password={right}");
    let sent = server.page(HERE, "/account/confirm", &session, &body).await;
    assert!(sent.0.contains("Too%20many"), "{}", sent.0);
    let change = json!({"input": {"session_token": session, "current_password": PASSWORD,
        "new_password": "another battery staple"}});
    let changed = server.call(HERE, "/auth/change-password", &session, change);
    assert_eq!(changed.await, 403);
}

// r[verify auth.security.guesses]
#[tokio::test]
async fn five_wrong_codes_and_it_is_void_for_that_network() {
    let server = server().await;
    server.sign_up("ada@example.test").await;
    let code = server.send_code(HOME, "ada@example.test").await.unwrap();
    for _ in 0..5 {
        assert!(!server.by_code(HERE, "ada@example.test", "WRONG1").await);
    }
    assert!(!server.by_code(HERE, "ada@example.test", &code).await);
    // Not for the person it was sent to.
    assert!(server.by_code(HOME, "ada@example.test", &code).await);

    // A new one can be tried where the last couldn't.
    server
        .sql("update auth_verifications set created_at = '2001-01-01 00:00:00+00:00'")
        .await;
    let code = server.send_code(HERE, "ada@example.test").await.unwrap();
    assert!(server.by_code(HERE, "ada@example.test", &code).await);
}

// r[verify auth.security.guesses]
#[tokio::test]
async fn a_stranger_asking_for_codes_uses_up_only_their_own() {
    let server = server().await;
    server.sign_up("ada@example.test").await;
    let a_minute_later = "update auth_verifications set created_at = '2001-01-01 00:00:00+00:00'";
    let mut sent = 0;
    for _ in 0..7 {
        let code = server.send_code(THERE, "ada@example.test").await;
        sent += usize::from(code.is_some());
        server.sql(a_minute_later).await;
    }
    assert_eq!(sent, 5);
    let code = server.send_code(HOME, "ada@example.test").await;
    assert!(
        server
            .by_code(HOME, "ada@example.test", &code.unwrap())
            .await
    );
}

// r[verify auth.security.guesses]
#[tokio::test]
async fn a_vox_connection_is_counted_by_where_it_came_from() {
    let server = server().await;
    server.sign_up("ada@example.test").await;
    let attempt = async |from: &str, password: &str| {
        let router = server::vox_router(server.auth.clone()).for_caller(from.parse().ok());
        let connected = architect_auth::vox_host::local::establish(&router).await;
        let (client, _serving): (AuthServiceClient, _) = connected.unwrap();
        let input = SignInEmailPassword {
            email: "ada@example.test".into(),
            password: password.into(),
            ip_address: None,
            user_agent: None,
        };
        auth_proto::AuthService::sign_in_email_password(&client, input)
            .await
            .map(|_| ())
    };
    for _ in 0..10 {
        let answer = attempt(HERE, WRONG).await;
        assert_eq!(answer, Err(AuthFlowError::InvalidCredentials));
    }
    let answer = attempt(HERE, PASSWORD).await;
    assert_eq!(answer, Err(AuthFlowError::PermissionDenied));
    assert_eq!(attempt(HOME, PASSWORD).await, Ok(()));
    // One count, whichever way in.
    assert_eq!(
        server.sign_in(HERE, "ada@example.test", PASSWORD).await,
        403
    );
}
