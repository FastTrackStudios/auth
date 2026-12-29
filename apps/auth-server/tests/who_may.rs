//! Which calls need more than being signed in: moving an account to another
//! address takes an admin, a list of people is the caller's organization's,
//! and a new way to sign in takes a confirmation that it is still the person.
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

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use architect_auth::db::{AuthSeaOrmStorage, Migrator};
use architect_auth::proto::device::{AccountOrg, DeviceRegistration};
use architect_auth::proto::service::{EmailHistoryRequest, MigrateUserEmailRequest};
use architect_auth::proto::{AuthFlowError, AuthService};
use architect_auth::transport::vox::AuthVoxService;
use architect_auth::{
    AdminDisableTwoFactor, AuthStorage as _, AuthenticateApiKey, BanUser, BeginTwoFactorEnrollment,
    ChangePassword, ClaimInvitation, CompletePasswordReset, CreateApiKey,
    CreateDeviceAuthorization, CreateInvitation, CreateOrganization, CurrentSession,
    DisableTwoFactor, LinkAgent, LinkOAuthAccount, ListAccounts, ListAgents, ListApiKeys,
    ListMyInvitations, ListOrganizations, NewApiKey, PollDeviceToken, RefreshSession,
    RequestEmailVerification, RequestPasswordReset, RevokeOtherSessions, RevokeSession,
    SendMagicLink, SendPhoneNumberOtp, SignInEmailPassword, SignInOAuthAccount, SignOut, UnbanUser,
    UpdatePhoneNumber, VerifyPhoneNumberOtp,
};
use auth_server::config::SocialProviderConfig;
use auth_server::oauth::SocialState;
use auth_server::social::HttpProviderClient;
use auth_server::{ServerConfig, server};
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use sea_orm::{ConnectionTrait, Database, DatabaseConnection, Statement, TransactionTrait as _};
use sea_orm_migration::MigratorTrait as _;
use serde_json::{Value, json};
use tower::ServiceExt;

const PASSWORD: &str = "correct horse battery staple";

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
    async fn send_second_factor_off(&self, to: &str) {
        let what = "second factor off".to_owned();
        self.0.lock().unwrap().push((to.into(), what));
    }
}

struct Server {
    app: axum::Router,
    auth: Engine,
    db: DatabaseConnection,
    mail: Outbox,
}

/// What a page answered: where it sends the browser, and the session it set.
struct Page {
    status: StatusCode,
    location: String,
    session: String,
    body: String,
}

async fn database() -> DatabaseConnection {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let Ok(url) = std::env::var("AUTH_TEST_POSTGRES_URL") else {
        let mut options = sea_orm::ConnectOptions::new("sqlite::memory:");
        options.max_connections(1);
        return Database::connect(options).await.unwrap();
    };
    let name = format!(
        "who{}_{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    );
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
        passkey_rp_id: Some("localhost".into()),
        ..ServerConfig::local()
    };
    let provider = |id: &str| SocialProviderConfig {
        client_id: id.into(),
        client_secret: "made-up".into(),
        scopes: vec!["read:user".into()],
    };
    config.social.github = Some(provider("github"));
    config.social.tone3000 = Some(provider("tone3000"));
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
        Some(auth_ui::mailer::log_only_sms()),
    );
    Server {
        app,
        auth,
        db,
        mail,
    }
}

impl Server {
    async fn json(&self, path: &str, session: Option<&str>, body: Value) -> (StatusCode, Value) {
        let mut request = Request::post(path).header(header::CONTENT_TYPE, "application/json");
        if let Some(session) = session {
            request = request.header(header::AUTHORIZATION, format!("Bearer {session}"));
        }
        let request = request.body(Body::from(body.to_string())).unwrap();
        let answer = self.app.clone().oneshot(request).await.unwrap();
        let status = answer.status();
        let body = axum::body::to_bytes(answer.into_body(), usize::MAX).await;
        let body = serde_json::from_slice(&body.unwrap()).unwrap_or(Value::Null);
        (status, body)
    }

    async fn page(&self, request: axum::http::request::Builder, session: &str, body: &str) -> Page {
        let request = request
            .header(header::COOKIE, format!("architect-auth.session={session}"))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(body.to_owned()))
            .unwrap();
        let (head, body) = self
            .app
            .clone()
            .oneshot(request)
            .await
            .unwrap()
            .into_parts();
        let body = axum::body::to_bytes(body, usize::MAX).await;
        let of = |name| {
            let of = head.headers.get_all(name).iter();
            of.map(|value| value.to_str().unwrap().to_owned())
        };
        let location = of(header::LOCATION).next().unwrap_or_default();
        let session = of(header::SET_COOKIE)
            .find_map(|cookie| {
                let value = cookie.strip_prefix("architect-auth.session=")?;
                Some(value.split(';').next()?.to_owned())
            })
            .unwrap_or_default();
        let body = String::from_utf8_lossy(&body.unwrap()).into_owned();
        Page {
            status: head.status,
            location,
            session,
            body,
        }
    }

    async fn post(&self, path: &str, session: &str, body: &str) -> Page {
        self.page(Request::post(path), session, body).await
    }

    async fn sign_up(&self, email: &str) -> (String, uuid::Uuid) {
        let body = json!({"input": {"email": email, "password": PASSWORD, "name": null,
            "username": null, "image": null, "metadata_json": null, "ip_address": null,
            "user_agent": null}});
        let (status, answer) = self.json("/auth/sign-up/email", None, body).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        let id = answer["user"]["id"].as_str().unwrap().parse().unwrap();
        (answer["token"].as_str().unwrap().to_owned(), id)
    }

    /// Signed in with a mailed code: an account without a password, unless
    /// it had one.
    async fn by_code(&self, email: &str) -> String {
        self.post("/login/code", "", &format!("email={email}"))
            .await;
        let code = self.mailed(email);
        let body = format!("email={email}&code={code}");
        let page = self.post("/login/code/verify", "", &body).await;
        assert!(!page.session.is_empty(), "{}", page.location);
        page.session
    }

    fn mailed(&self, to: &str) -> String {
        let mail = self.mail.0.lock().unwrap().clone();
        let last = mail.into_iter().rev().find(|(at, _)| at == to);
        last.expect("a code was mailed").1
    }

    async fn guest(&self) -> String {
        self.post("/login/guest", "", "").await.session
    }

    async fn email_of(&self, session: &str) -> Option<String> {
        let token = session.to_owned();
        let bundle = self.auth.current_session(CurrentSession { token }).await;
        bundle.unwrap().user.email
    }

    async fn confirm(&self, session: &str, how: &str) -> Page {
        let body = format!("{how}&return_to=%2Faccount%2Fprofile");
        self.post("/account/confirm", session, &body).await
    }

    async fn sql(&self, sql: &str) {
        let backend = self.db.get_database_backend();
        let done = self
            .db
            .execute(Statement::from_string(backend, sql.to_owned()));
        done.await.unwrap();
    }

    /// Every way to add or change a way into the account, tried with `session`:
    /// the names of those it did not refuse.
    async fn ways_open_to(&self, session: &str) -> Vec<&'static str> {
        let mut open = Vec::new();
        let to_confirm = |page: &Page| page.location.starts_with("/account/confirm");
        // First, with the address proven: a second factor takes that, and it is
        // moved below.
        self.sql("update auth_users set email_verified = true")
            .await;
        for (name, path) in [
            ("api key", "/account/api-keys"),
            ("second factor", "/account/two-factor/enroll"),
        ] {
            let page = self.post(path, session, "name=key").await;
            // Shown on the page itself where it is made.
            if !to_confirm(&page) {
                assert_eq!(page.status, StatusCode::OK, "{name}: {}", page.location);
                open.push(name);
            }
        }
        let input = json!({"input": {"session_token": session, "new_email": "call@example.test"}});
        if self.json("/auth/change-email", None, input).await.0 == StatusCode::OK {
            open.push("change-email");
        }
        let begin = "/account/passkeys/begin";
        match self.json(begin, Some(session), json!({})).await {
            (StatusCode::OK, _) => open.push("passkey"),
            (status, why) => assert_eq!(status, StatusCode::FORBIDDEN, "{why}"),
        }
        for (name, path, body) in [
            (
                "email page",
                "/account/email",
                "new_email=page@example.test",
            ),
            ("phone", "/account/phone", "phone_number=%2B15550100000"),
            (
                "agent",
                "/account/agents/link",
                "agent_email=agent%40example.test&max_role=member",
            ),
        ] {
            let page = self.post(path, session, body).await;
            assert_eq!(page.status, StatusCode::SEE_OTHER, "{name}");
            if !to_confirm(&page) {
                open.push(name);
            }
        }
        let link = "/auth/social/github/start?mode=link&return_to=%2Faccount";
        if !to_confirm(&self.page(Request::get(link), session, "").await) {
            open.push("link");
        }
        open
    }
}

const ALL_WAYS: [&str; 8] = [
    "api key",
    "second factor",
    "change-email",
    "passkey",
    "email page",
    "phone",
    "agent",
    "link",
];

#[tokio::test]
async fn moving_an_account_to_another_address_takes_an_admin() {
    let server = server().await;
    let (person, id) = server.sign_up("person@example.test").await;
    let (other, _) = server.sign_up("other@example.test").await;
    let (admin, admin_id) = server.sign_up("admin@example.test").await;
    let role = Some("admin".to_owned());
    let made = server
        .auth
        .set_user_role_local_trusted(admin_id, role)
        .await;
    made.unwrap();
    let vox = AuthVoxService::new(server.auth.clone());

    let moving = |session: &str| MigrateUserEmailRequest {
        session_token: session.to_owned(),
        user_id: id,
        new_email: "moved@example.test".into(),
        reason: None,
    };
    let asking = |session: &str| EmailHistoryRequest {
        session_token: session.to_owned(),
        user_id: id,
    };
    // Not a guest, not somebody else, not the person: that is `change_email`.
    for session in [server.guest().await, other, person.clone()] {
        let input = json!({"input": {"session_token": session, "user_id": id,
            "new_email": "moved@example.test", "reason": null}});
        let (status, _) = server.json("/auth/migrate-user-email", None, input).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let input = json!({"input": {"session_token": session, "user_id": id}});
        let (status, _) = server.json("/auth/list-email-history", None, input).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        for refused in [
            vox.migrate_user_email(moving(&session)).await.err(),
            vox.list_email_history(asking(&session)).await.err(),
            AuthService::migrate_user_email(&server.auth, moving(&session))
                .await
                .err(),
            AuthService::list_email_history(&server.auth, asking(&session))
                .await
                .err(),
        ] {
            assert_eq!(refused, Some(AuthFlowError::PermissionDenied));
        }
    }
    let email = server.email_of(&person).await;
    assert_eq!(email.as_deref(), Some("person@example.test"), "unmoved");

    vox.migrate_user_email(moving(&admin)).await.unwrap();
    let history = vox.list_email_history(asking(&admin)).await.unwrap();
    assert_eq!(history[0].changed_by, Some(admin_id));
    let email = server.email_of(&person).await;
    assert_eq!(email.as_deref(), Some("moved@example.test"));
}

#[tokio::test]
async fn the_people_listed_are_those_of_the_callers_organization() {
    let server = server().await;
    let (owner, _) = server.sign_up("owner@example.test").await;
    let (member, member_id) = server.sign_up("member@example.test").await;
    server.sign_up("stranger@example.test").await;
    let listed = async |session: &str| {
        let list = "/auth/list-org-members";
        server.json(list, Some(session), json!({"token": ""})).await
    };
    // In no organization: nobody.
    for session in [&server.guest().await, &owner] {
        assert_eq!(listed(session).await, (StatusCode::OK, json!([])));
    }

    let new = json!({"token": "", "organization": {"name": "Band", "slug": "band",
        "logo": null, "metadata_json": null}});
    let (status, made) = server
        .json("/auth/organization/create", Some(&owner), new)
        .await;
    assert_eq!(status, StatusCode::OK, "{made}");
    let org = made["organization"]["id"].as_str().unwrap();
    let invite = json!({"token": "", "link": {"organization_id": org, "role": "member",
        "label": null, "expires_at": null, "max_uses": null}});
    let link = "/auth/organization/invite-link";
    let (status, link) = server.json(link, Some(&owner), invite).await;
    assert_eq!(status, StatusCode::OK, "{link}");
    let join = json!({"token": "", "link_token": link["token"]});
    let (status, joined) = server
        .json("/auth/organization/join", Some(&member), join)
        .await;
    assert_eq!(status, StatusCode::OK, "{joined}");
    for session in [&owner, &member] {
        let active = json!({"token": "", "organization_id": org});
        let path = "/auth/organization/set-active";
        let (status, answer) = server.json(path, Some(session), active).await;
        assert!(status.is_success(), "{status} {answer}");
        let (_, people) = listed(session).await;
        let mut roles: Vec<_> = people.as_array().unwrap().iter().collect();
        roles.sort_by_key(|person| person["role"].to_string());
        let roles: Vec<_> = roles
            .iter()
            .map(|one| (&one["email"], &one["role"]))
            .collect();
        assert_eq!(
            roles,
            [
                (&json!("member@example.test"), &json!("member")),
                (&json!("owner@example.test"), &json!("owner")),
            ]
        );
    }

    // Taken out of it, with it still active in their session.
    let gone = json!({"token": "", "organization_id": org, "user_id": member_id});
    let path = "/auth/organization/remove-member";
    let (status, answer) = server.json(path, Some(&owner), gone).await;
    assert!(status.is_success(), "{status} {answer}");
    assert_eq!(listed(&member).await.0, StatusCode::FORBIDDEN);
}

// r[verify auth.sessions.confirmed]
#[tokio::test]
async fn a_new_way_to_sign_in_takes_the_password_and_not_only_a_session() {
    let server = server().await;
    let (session, _) = server.sign_up("me@example.test").await;
    let (elsewhere, _) = server.sign_up("elsewhere@example.test").await;
    assert_eq!(server.ways_open_to(&session).await, [""; 0]);
    let email = server.email_of(&session).await;
    assert_eq!(email.as_deref(), Some("me@example.test"), "unchanged");

    for wrong in ["password=not+it", "password=", "code=ABCDEF", ""] {
        let page = server.confirm(&session, wrong).await;
        assert!(
            page.location.contains("error="),
            "{wrong}: {}",
            page.location
        );
    }
    assert_eq!(
        server.ways_open_to(&session).await,
        [""; 0],
        "none of it was right"
    );

    let password = format!("password={}", PASSWORD.replace(' ', "+"));
    let page = server.confirm(&session, &password).await;
    assert!(
        page.location.starts_with("/account/profile"),
        "{}",
        page.location
    );
    assert_eq!(server.ways_open_to(&session).await, ALL_WAYS);
    // It was that session, and only that one.
    assert_eq!(server.ways_open_to(&elsewhere).await, [""; 0]);
    let (_, renewed) = server
        .json("/auth/refresh", None, json!({"token": session}))
        .await;
    let renewed = renewed["token"].as_str().unwrap();
    assert_eq!(server.ways_open_to(renewed).await, [""; 0]);

    // For ten minutes.
    server.confirm(renewed, &password).await;
    let ago = match server.db.get_database_backend() {
        sea_orm::DbBackend::Postgres => "expires_at - interval '11 minutes'",
        _ => "strftime('%Y-%m-%dT%H:%M:%f+00:00', expires_at, '-11 minutes')",
    };
    server
        .sql(&format!("update auth_verifications set expires_at = {ago}"))
        .await;
    assert_eq!(server.ways_open_to(renewed).await, [""; 0], "too long ago");
}

#[tokio::test]
async fn an_account_without_a_password_confirms_with_a_code_sent_to_its_address() {
    let server = server().await;
    let session = server.by_code("me@example.test").await;
    let theirs = server.by_code("other@example.test").await;
    server.sql("delete from auth_verifications").await;
    for session in [&session, &theirs] {
        let page = server
            .post("/account/confirm/send", session, "return_to=%2Faccount")
            .await;
        assert!(!page.location.contains("error="), "{}", page.location);
    }
    let code = |to: &str| format!("code={}", server.mailed(to));

    server.confirm(&session, &code("other@example.test")).await;
    assert_eq!(
        server.ways_open_to(&session).await,
        [""; 0],
        "somebody else's code"
    );
    server.confirm(&session, &code("me@example.test")).await;
    assert_eq!(server.ways_open_to(&session).await, ALL_WAYS);

    // One with neither has nothing to confirm with.
    let guest = server.guest().await;
    server.confirm(&guest, "password=&code=").await;
    assert_eq!(server.ways_open_to(&guest).await, [""; 0]);
}

#[tokio::test]
async fn a_provider_nobody_signs_in_with_is_linked_as_before() {
    let server = server().await;
    let (session, _) = server.sign_up("me@example.test").await;
    let link = "/auth/social/tone3000/start?mode=link&return_to=%2Faccount";
    let page = server.page(Request::get(link), &session, "").await;
    assert!(page.location.starts_with("https://"), "{}", page.location);
}

// r[verify auth.apikey.local-trusted]
// r[verify auth.password.reset-leaves]
#[tokio::test]
async fn a_reset_leaves_api_keys_and_says_so_when_there_are_any() {
    let server = server().await;
    let reset = async |email: &str| {
        let request = RequestPasswordReset {
            email: email.to_owned(),
        };
        let token = server.auth.request_password_reset(request).await;
        let token = token.unwrap().token;
        let form = format!("email={email}&token={token}&password=another+battery+staple");
        let request = Request::post("/reset-password")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(form))
            .unwrap();
        let answer = server.app.clone().oneshot(request).await.unwrap();
        let page = axum::body::to_bytes(answer.into_body(), usize::MAX).await;
        let page = String::from_utf8(page.unwrap().to_vec()).unwrap();
        assert!(page.contains("Password changed"), "{page}");
        page
    };
    let (_, without) = server.sign_up("none@example.test").await;
    let page = reset("none@example.test").await;
    for said in ["still work", "still sign", "is still on"] {
        assert!(!page.contains(said), "{said}: {page}");
    }

    // A program with the engine in it makes a key with no session; a person
    // needs one that is confirmed (`ALL_WAYS`).
    let key = NewApiKey {
        name: Some("a bot's".into()),
        ..NewApiKey::default()
    };
    let made = server.auth.create_api_key_local_trusted(without, key);
    let made = made.await.unwrap();
    let page = reset("none@example.test").await;
    assert!(page.contains("Your API keys still work."), "{page}");
    let used = AuthenticateApiKey { key: made.key };
    let used = server.auth.authenticate_api_key(used).await.unwrap();
    assert_eq!(used.user.id, without);
    let nobody = server
        .auth
        .create_api_key_local_trusted(uuid::Uuid::new_v4(), NewApiKey::default());
    assert_eq!(nobody.await.err(), Some(AuthFlowError::InvalidCredentials));
}

impl Server {
    /// An account in daily use, made with a password and never proven: three
    /// linked accounts, an agent, eight organizations.
    async fn lived_in(&self, email: &str) -> String {
        let (session, _) = self.sign_up(email).await;
        self.confirm(&session, &format!("password={PASSWORD}"))
            .await;
        for provider in ["github", "google", "tone3000"] {
            let link = self.auth.link_oauth_account(LinkOAuthAccount {
                session_token: session.clone(),
                provider_id: provider.into(),
                account_id: format!("{provider} of {email}"),
                access_token_ciphertext: None,
                refresh_token_ciphertext: None,
                id_token_ciphertext: None,
                scope: None,
            });
            link.await.unwrap();
        }
        for n in 0..8 {
            let organization = self.auth.create_organization(CreateOrganization {
                session_token: session.clone(),
                name: format!("Band {n}"),
                slug: format!("band-{n}"),
                logo: None,
                metadata_json: None,
            });
            organization.await.unwrap();
        }
        self.sign_up("agent@example.test").await;
        let agent = "agent_email=agent%40example.test&max_role=member";
        self.post("/account/agents/link", &session, agent).await;
        session
    }

    /// How many ways to sign in, agents and organizations the account has.
    async fn has(&self, session: &str) -> [usize; 3] {
        let session_token = session.to_owned();
        let accounts = self.auth.list_accounts(ListAccounts {
            session_token: session_token.clone(),
        });
        let agents = self.auth.list_agents(ListAgents {
            session_token: session_token.clone(),
        });
        let organizations = self
            .auth
            .list_organizations(ListOrganizations { session_token });
        [
            accounts.await.unwrap().len(),
            agents.await.unwrap().len(),
            organizations.await.unwrap().len(),
        ]
    }

    async fn proven(&self, session: &str) -> bool {
        let token = session.to_owned();
        let bundle = self.auth.current_session(CurrentSession { token }).await;
        bundle.unwrap().user.email_verified
    }

    /// Prove the account's address with the code its profile page sends.
    async fn prove(&self, session: &str, email: &str) {
        self.post("/account/email/code", session, "").await;
        let code = format!("code={}", self.mailed(email));
        self.post("/account/email/confirm", session, &code).await;
        assert!(self.proven(session).await);
    }

    async fn get(&self, path: &str, session: &str) -> Page {
        self.page(Request::get(path), session, "").await
    }

    async fn sign_in(&self, email: &str) -> String {
        let input = json!({"input": {"email": email, "password": PASSWORD}});
        let (status, answer) = self.json("/auth/sign-in/email", None, input).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        answer["token"].as_str().unwrap().to_owned()
    }
}

// r[verify auth.verify.by-code]
#[tokio::test]
async fn a_code_on_the_profile_page_proves_the_address_and_everything_stays() {
    let server = server().await;
    let session = server.lived_in("me@example.test").await;
    assert_eq!(server.has(&session).await, [4, 1, 8]);
    let elsewhere = server.sign_in("me@example.test").await;

    let sent = server.post("/account/email/code", &session, "").await;
    assert!(sent.location.contains("ok="), "{}", sent.location);
    let (other, _) = server.sign_up("other@example.test").await;
    let code = format!("code={}", server.mailed("me@example.test"));
    for (whose, session, code) in [
        ("another person's session", &other, code.as_str()),
        ("a wrong code", &session, "code=ZZZZZZ"),
    ] {
        let page = server.post("/account/email/confirm", session, code).await;
        assert!(page.location.contains("error="), "{whose}");
    }
    assert!(!server.proven(&other).await && !server.proven(&session).await);

    // As a person types it.
    let typed = code.to_lowercase();
    let page = server
        .post("/account/email/confirm", &session, &typed)
        .await;
    assert!(page.location.contains("ok="), "{}", page.location);
    assert!(server.proven(&session).await);
    // Every session, way in, agent and organization is as it was.
    assert_eq!(server.has(&elsewhere).await, [4, 1, 8]);
    assert_eq!(
        server.has(&server.sign_in("me@example.test").await).await,
        [4, 1, 8]
    );
}

/// What was set up before the address was proven, as [`Server::has`].
const SET_UP: [usize; 3] = [4, 1, 8];

impl Server {
    /// Come in by a mailed code to an account whose address isn't proven.
    /// What was mailed before is forgotten, for the wait between two codes; a
    /// question that is open stays.
    async fn asked_by_code(&self, email: &str) -> Page {
        self.sql("delete from auth_verifications where identifier not like 'set-up-before:%'")
            .await;
        self.post("/login/code", "", &format!("email={email}"))
            .await;
        let answer = format!("email={email}&code={}", self.mailed(email));
        self.post("/login/code/verify", "", &answer).await
    }

    async fn reset_link(&self, email: &str) -> String {
        let asked = RequestPasswordReset {
            email: email.into(),
        };
        let link = self.auth.request_password_reset(asked).await;
        format!("email={email}&token={}", link.unwrap().token)
    }

    async fn signs_in(&self, password: &str) -> StatusCode {
        let input = json!({"input": {"email": "me@example.test", "password": password}});
        self.json("/auth/sign-in/email", None, input).await.0
    }
}

/// The ticket in a page's form.
fn ticket(page: &Page) -> String {
    let (_, after) = page.body.split_once("name=\"ticket\"").expect("a ticket");
    let (_, value) = after.split_once("value=\"").unwrap();
    value.split_once('"').unwrap().0.to_owned()
}

// r[verify auth.verify.first-proof]
#[tokio::test]
async fn who_comes_in_by_mail_is_asked_before_anything_changes() {
    let server = server().await;
    let before = server.lived_in("me@example.test").await;
    let page = server.asked_by_code("me@example.test").await;
    assert_eq!(page.session, "", "nobody is signed in yet");
    for said in ["Did you set this up?", "GitHub", "1 linked agent"] {
        assert!(page.body.contains(said), "{said}: {}", page.body);
    }
    let link = server.auth.send_magic_link(SendMagicLink {
        email: "me@example.test".into(),
        callback_url: None,
    });
    let link = format!(
        "/login/magic?email=me@example.test&token={}",
        link.await.unwrap().token
    );
    let by_link = server.page(Request::get(link), "", "").await;
    assert_eq!(by_link.session, "");
    ticket(&by_link);
    // Asked, and not answered.
    assert_eq!(server.has(&before).await, SET_UP);
    assert!(!server.proven(&before).await);

    // "Yes, that was me."
    let ticket = ticket(&page);
    let wrong = format!("ticket={ticket}&password=not+it");
    let wrong = server.post("/login/keep", "", &wrong).await;
    assert_eq!(wrong.session, "");
    assert!(!server.proven(&before).await);
    let right = format!("ticket={ticket}&password={}", PASSWORD.replace(' ', "+"));
    let kept = server.post("/login/keep", "", &right).await;
    assert!(server.proven(&kept.session).await);
    for session in [&before, &kept.session] {
        assert_eq!(server.has(session).await, SET_UP);
    }
    // Answered once.
    for path in ["/login/keep", "/login/remove"] {
        assert_eq!(server.post(path, "", &right).await.session, "", "{path}");
    }
    assert_eq!(server.has(&before).await, SET_UP);
}

#[tokio::test]
async fn what_somebody_else_set_up_goes_when_the_holder_of_the_address_says_so() {
    let server = server().await;
    let before = server.lived_in("me@example.test").await;
    let page = server.asked_by_code("me@example.test").await;
    let answer = format!("ticket={}", ticket(&page));
    let page = server.post("/login/remove", "", &answer).await;
    assert!(server.proven(&page.session).await);
    assert_eq!(server.has(&page.session).await, [0, 0, 8]);
    let token = before;
    let session = server.auth.current_session(CurrentSession { token });
    assert!(session.await.is_err(), "signed in before");
    assert_eq!(server.signs_in(PASSWORD).await, StatusCode::UNAUTHORIZED);
    // The next time nobody is asked.
    server.sql("delete from auth_verifications").await;
    server.by_code("me@example.test").await;
}

#[tokio::test]
async fn without_a_password_the_page_says_to_sign_in_as_before() {
    let server = server().await;
    let before = server.lived_in("me@example.test").await;
    server
        .sql("delete from auth_accounts where provider_id = 'credential'")
        .await;
    let page = server.asked_by_code("me@example.test").await;
    assert!(page.body.contains("Sign in the way you did before"));
    assert!(!page.body.contains("/login/keep"));

    // That way asks nothing, and the code on the profile keeps everything.
    let by_github = server.auth.sign_in_oauth_account(SignInOAuthAccount {
        provider_id: "github".into(),
        account_id: "github of me@example.test".into(),
        email: None,
        email_verified: false,
        name: None,
        image: None,
        ip_address: None,
        user_agent: None,
    });
    let session = by_github.await.unwrap().token;
    assert!(!server.proven(&session).await);
    server.sql("delete from auth_verifications").await;
    server.post("/account/email/code", &session, "").await;
    let code = format!("code={}", server.mailed("me@example.test"));
    server.post("/account/email/confirm", &session, &code).await;
    assert!(server.proven(&session).await);
    assert_eq!(server.has(&before).await, [3, 1, 8]);
}

/// The question goes to the address the account had.
#[tokio::test]
async fn an_answer_is_void_once_the_address_is_another() {
    let server = server().await;
    let before = server.lived_in("me@example.test").await;
    let page = server.asked_by_code("me@example.test").await;
    let answer = format!("ticket={}", ticket(&page));
    server
        .confirm(&before, &format!("password={PASSWORD}"))
        .await;
    let input = json!({"input": {"session_token": before, "new_email": "next@example.test"}});
    let (status, why) = server.json("/auth/change-email", None, input).await;
    assert_eq!(status, StatusCode::OK, "{why}");
    assert_eq!(server.post("/login/remove", "", &answer).await.session, "");
    assert_eq!(server.has(&before).await, SET_UP);
}

/// A second factor says who somebody is, and the mail alone doesn't.
#[tokio::test]
async fn an_account_with_a_second_factor_asks_for_that_and_nothing_else() {
    let server = server().await;
    let before = server.lived_in("me@example.test").await;
    server
        .sql("update auth_users set two_factor_enabled = true")
        .await;
    let page = server.asked_by_code("me@example.test").await;
    assert!(page.location.starts_with("/login/two-factor"));
    let page = server.reset_link("me@example.test").await;
    let page = format!("/reset-password?{page}");
    let page = server.page(Request::get(page), "", "").await;
    assert!(!page.body.contains("name=\"before\""));
    assert_eq!(server.has(&before).await, SET_UP);
    assert!(!server.proven(&before).await);
}

#[tokio::test]
async fn a_reset_says_first_what_else_it_removes_and_leaves_it_if_told_to() {
    const NEW: &str = "another+long+battery+staple+91";
    for (answer, left, proven) in [("keep", SET_UP, true), ("remove", [1, 0, 8], true)] {
        let server = server().await;
        server.lived_in("me@example.test").await;
        let link = server.reset_link("me@example.test").await;
        let open = Request::get(format!("/reset-password?{link}"));
        let page = server.page(open, "", "").await;
        for said in ["GitHub", "1 linked agent", "Leave them", "Remove them"] {
            assert!(page.body.contains(said), "{said}: {}", page.body);
        }
        let form = format!("{link}&password={NEW}");
        // No answer: nothing yet, and the link is still good.
        server.post("/reset-password", "", &form).await;
        assert_eq!(server.signs_in(PASSWORD).await, StatusCode::OK);

        let form = format!("{form}&before={answer}");
        let done = server.post("/reset-password", "", &form).await.body;
        // What still opens the account is named, and only that.
        for said in ["Your linked accounts still", "Your linked agents still"] {
            assert_eq!(done.contains(said), answer == "keep", "{said}: {done}");
        }
        assert_eq!(server.signs_in(PASSWORD).await, StatusCode::UNAUTHORIZED);
        let input = json!({"input": {"email": "me@example.test",
            "password": NEW.replace('+', " ")}});
        let (_, bundle) = server.json("/auth/sign-in/email", None, input).await;
        let session = bundle["token"].as_str().unwrap();
        assert_eq!(server.has(session).await, left, "{answer}");
        assert_eq!(server.proven(session).await, proven, "{answer}");
    }
}

/// An app that resets a password has nowhere to ask.
#[tokio::test]
async fn a_reset_nobody_was_asked_at_leaves_the_rest_and_proves_nothing() {
    let server = server().await;
    server.lived_in("me@example.test").await;
    let link = server.reset_link("me@example.test").await;
    let token = link.split_once("&token=").unwrap().1.to_owned();
    let reset = CompletePasswordReset {
        email: "me@example.test".into(),
        token,
        new_password: "another long battery staple 91".into(),
    };
    server.auth.complete_password_reset(reset).await.unwrap();
    assert_eq!(server.signs_in(PASSWORD).await, StatusCode::UNAUTHORIZED);
    let ok = server.signs_in("another long battery staple 91").await;
    assert_eq!(ok, StatusCode::OK);
    let by_github = server.auth.sign_in_oauth_account(SignInOAuthAccount {
        provider_id: "github".into(),
        account_id: "github of me@example.test".into(),
        email: None,
        email_verified: false,
        name: None,
        image: None,
        ip_address: None,
        user_agent: None,
    });
    let session = by_github.await.unwrap().token;
    assert_eq!(server.has(&session).await, SET_UP);
    assert!(!server.proven(&session).await);
}

// r[verify auth.verify.address]
#[tokio::test]
async fn a_link_confirms_the_address_it_was_mailed_to_and_no_other() {
    let server = server().await;
    let (session, user_id) = server.sign_up("first@example.test").await;
    let link = async || {
        let asked = RequestEmailVerification { user_id };
        let link = server.auth.request_email_verification(asked).await;
        let token = link.unwrap().token;
        format!("/verify-email?user_id={user_id}&token={token}")
    };
    let open = async |link: &str| server.page(Request::get(link), &session, "").await;
    let move_to = async |email: &str| {
        server
            .confirm(&session, &format!("password={PASSWORD}"))
            .await;
        let input = json!({"input": {"session_token": session, "new_email": email}});
        let (status, why) = server.json("/auth/change-email", None, input).await;
        assert_eq!(status, StatusCode::OK, "{why}");
    };

    let first = link().await;
    move_to("second@example.test").await;
    open(&first).await;
    assert!(
        !server.proven(&session).await,
        "a link to the address before"
    );
    // And not when the account is back at that address.
    move_to("first@example.test").await;
    open(&first).await;
    assert!(
        !server.proven(&session).await,
        "a link from before two changes"
    );

    // One mailed before links named their address.
    let old = architect_auth::crypto::hash_token(ServerConfig::local().secret.as_str(), "old");
    let kept = server
        .auth
        .request_email_verification(RequestEmailVerification { user_id });
    kept.await.unwrap();
    server
        .sql(&format!(
            "update auth_verifications set value_hash = '{old}' \
             where identifier = 'email-verification:{user_id}'"
        ))
        .await;
    open(&format!("/verify-email?user_id={user_id}&token=old")).await;
    assert!(!server.proven(&session).await, "a link of an older server");

    server
        .sql("delete from auth_verifications where identifier like 'email-verification:%'")
        .await;
    let last = link().await;
    open(&last).await;
    assert!(server.proven(&session).await, "its own link");
}

/// An organization of `owner`'s, and an invitation to it for `email`: its id
/// and its link's token.
async fn invite(server: &Server, owner: &str, email: &str) -> (uuid::Uuid, String) {
    let made = server.auth.create_organization(CreateOrganization {
        session_token: owner.to_owned(),
        name: "Band".into(),
        slug: format!("band-{}", uuid::Uuid::new_v4().simple()),
        logo: None,
        metadata_json: None,
    });
    let organization_id = made.await.unwrap().organization.id;
    let invited = server.auth.create_invitation(CreateInvitation {
        session_token: owner.to_owned(),
        organization_id,
        email: email.to_owned(),
        role: "member".into(),
        expires_at: architect_auth::expiry::in_days(1),
    });
    let invited = invited.await.unwrap();
    (invited.invitation.id, invited.token)
}

// r[verify auth.org.invite-address]
#[tokio::test]
async fn an_invitation_by_address_is_for_a_proven_one() {
    let server = server().await;
    let (owner, _) = server.sign_up("owner@example.test").await;
    let (id, _) = invite(&server, &owner, "invited@example.test").await;
    // Whoever types an address first may not be the one whose it is.
    let (session, _) = server.sign_up("invited@example.test").await;
    let list = async || {
        let session_token = session.clone();
        let mine = server
            .auth
            .list_my_invitations(ListMyInvitations { session_token });
        mine.await.map(|mine| mine.len())
    };
    let claim = async || {
        let session_token = session.clone();
        let claimed = server.auth.claim_invitation(ClaimInvitation {
            session_token,
            invitation_id: id,
        });
        claimed.await
    };
    assert_eq!(list().await, Err(AuthFlowError::VerificationRequired));
    assert_eq!(claim().await, Err(AuthFlowError::VerificationRequired));

    // The page asks for it, and what is confirmed leads back.
    let accept = format!("/invite/{id}/accept");
    let refused = server.post(&accept, &session, "").await;
    let profile = "/account/profile?return_to=%2Forgs";
    assert!(
        refused.location.starts_with(profile),
        "{}",
        refused.location
    );
    let back = "return_to=%2Forgs";
    let sent = server.post("/account/email/code", &session, back).await;
    assert!(sent.location.starts_with(profile), "{}", sent.location);
    let code = server.mailed("invited@example.test");
    let body = format!("code={code}&{back}");
    let done = server.post("/account/email/confirm", &session, &body).await;
    assert!(done.location.starts_with("/orgs?ok="), "{}", done.location);

    assert_eq!(list().await, Ok(1));
    let joined = server.post(&accept, &session, "").await;
    assert!(
        joined.location.starts_with("/orgs?ok="),
        "{}",
        joined.location
    );
    assert_eq!(server.has(&session).await[2], 1);
}

/// Declined on the organizations page, where there is no link in hand.
// r[verify auth.org.invite-address]
// r[verify auth.org.invite-status]
#[tokio::test]
async fn an_invitation_declined_on_the_page_is_gone() {
    let server = server().await;
    let (owner, _) = server.sign_up("owner@example.test").await;
    let (id, token) = invite(&server, &owner, "invited@example.test").await;
    let decline = format!("/invite/{id}/reject");

    // Only the one it was sent to, and only once the address is proven.
    let (session, _) = server.sign_up("invited@example.test").await;
    let refused = server.post(&decline, &session, "").await;
    let profile = "/account/profile?return_to=%2Forgs";
    assert!(
        refused.location.starts_with(profile),
        "{}",
        refused.location
    );
    let (other, _) = server.sign_up("other@example.test").await;
    server.prove(&other, "other@example.test").await;
    let refused = server.post(&decline, &other, "").await;
    assert!(
        refused.location.starts_with("/orgs?error="),
        "{}",
        refused.location
    );
    server.prove(&session, "invited@example.test").await;
    let accept = format!("/invite/{id}/accept");
    assert!(server.get("/orgs", &session).await.body.contains(&accept));

    let declined = server.post(&decline, &session, "").await;
    assert!(
        declined.location.starts_with("/orgs?ok="),
        "{}",
        declined.location
    );
    assert!(!server.get("/orgs", &session).await.body.contains(&accept));
    let link = format!("token={token}");
    for late in ["", link.as_str()] {
        let joined = server.post(&accept, &session, late).await;
        assert!(joined.location.contains("error="), "{}", joined.location);
        let again = server.post(&decline, &session, late).await;
        assert!(again.location.contains("error="), "{}", again.location);
    }
    assert_eq!(server.has(&session).await[2], 0);
}

/// The link declines too, and a wrong one says so.
// r[verify auth.org.invite-token]
#[tokio::test]
async fn an_invitations_link_declines_it_and_a_wrong_one_does_not() {
    let server = server().await;
    let (owner, _) = server.sign_up("owner@example.test").await;
    let (id, token) = invite(&server, &owner, "invited@example.test").await;
    let decline = format!("/invite/{id}/reject");
    let wrong = server.post(&decline, "", "token=wrong").await;
    assert!(wrong.location.contains("error="), "{}", wrong.location);
    let declined = server.post(&decline, "", &format!("token={token}")).await;
    assert!(declined.body.contains("Invitation declined"));
    let again = server.post(&decline, "", &format!("token={token}")).await;
    assert!(again.location.contains("error="), "{}", again.location);
}

/// Whoever made the invitation has seen its link too: it lets its holder in,
/// and says nothing of whose the address is.
// r[verify auth.org.invite-address]
#[tokio::test]
async fn an_invitations_link_lets_in_without_asking_and_proves_no_address() {
    let server = server().await;
    let (owner, _) = server.sign_up("owner@example.test").await;
    let (id, token) = invite(&server, &owner, "invited@example.test").await;
    let (session, _) = server.sign_up("invited@example.test").await;
    let accept = format!("/invite/{id}/accept");
    let joined = server
        .post(&accept, &session, &format!("token={token}"))
        .await;
    assert!(
        joined.location.starts_with("/orgs?ok="),
        "{}",
        joined.location
    );
    assert!(!server.proven(&session).await);
}

// r[verify auth.phone.proven]
#[tokio::test]
async fn only_a_proven_number_finds_an_account_and_it_finds_one() {
    let server = server().await;
    let number = "+15550100000";
    let claim = async |session: &str| {
        server
            .confirm(session, &format!("password={PASSWORD}"))
            .await;
        let claimed = server.auth.update_phone_number(UpdatePhoneNumber {
            session_token: session.to_owned(),
            phone_number: number.into(),
        });
        claimed.await
    };
    let text = async || {
        let phone_number = number.to_owned();
        let sent = server
            .auth
            .send_phone_number_otp(SendPhoneNumberOtp { phone_number });
        sent.await.unwrap().token
    };
    let sign_in = async || {
        let signed_in = server.auth.verify_phone_number_otp(VerifyPhoneNumberOtp {
            phone_number: number.into(),
            otp: text().await,
            create_session: true,
            ip_address: None,
            user_agent: None,
        });
        signed_in.await.unwrap().user.id
    };
    let (theirs, their_id) = server.sign_up("somebody@example.test").await;
    let (mine, my_id) = server.sign_up("me@example.test").await;
    claim(&theirs).await.unwrap();
    // Said of an account, not proven: it keeps nobody else from proving it.
    claim(&mine).await.unwrap();
    let body = format!("phone_number=%2B15550100000&code={}", text().await);
    let page = server.post("/account/phone/verify", &mine, &body).await;
    assert!(page.location.contains("ok="), "{}", page.location);

    assert_eq!(sign_in().await, my_id);
    // Nor does another account get it after that, by code or without.
    assert!(claim(&theirs).await.is_err());
    let body = format!("phone_number=%2B15550100000&code={}", text().await);
    let page = server.post("/account/phone/verify", &theirs, &body).await;
    assert!(page.location.contains("error="), "{}", page.location);
    assert_eq!(sign_in().await, my_id);
    assert_ne!(my_id, their_id);
}

// r[verify auth.phone.proven]
#[tokio::test]
async fn a_text_signs_nobody_in_to_an_account_that_only_says_it_has_the_number() {
    let server = server().await;
    let phone_number = "+15550100001".to_owned();
    let (theirs, their_id) = server.sign_up("somebody@example.test").await;
    server
        .confirm(&theirs, &format!("password={PASSWORD}"))
        .await;
    let claimed = server.auth.update_phone_number(UpdatePhoneNumber {
        session_token: theirs,
        phone_number: phone_number.clone(),
    });
    claimed.await.unwrap();
    let sent = server.auth.send_phone_number_otp(SendPhoneNumberOtp {
        phone_number: phone_number.clone(),
    });
    let signed_in = server.auth.verify_phone_number_otp(VerifyPhoneNumberOtp {
        phone_number,
        otp: sent.await.unwrap().token,
        create_session: true,
        ip_address: None,
        user_agent: None,
    });
    assert_ne!(signed_in.await.unwrap().user.id, their_id);
}

/// What the authenticator app with `secret` shows now.
fn code_now(secret: String) -> String {
    let secret = totp_rs::Secret::Encoded(secret).to_bytes().unwrap();
    let app = totp_rs::TOTP::new(
        totp_rs::Algorithm::SHA1,
        6,
        1,
        30,
        secret,
        None,
        "me".into(),
    );
    app.unwrap().generate_current().unwrap()
}

impl Server {
    /// `id` as the database keeps it.
    fn is(&self, id: uuid::Uuid) -> String {
        match self.db.get_database_backend() {
            sea_orm::DatabaseBackend::Sqlite => format!("id = x'{}'", id.simple()),
            _ => format!("id = '{id}'"),
        }
    }

    async fn stands(&self, session: &str) -> bool {
        let token = session.to_owned();
        let bundle = self.auth.current_session(CurrentSession { token }).await;
        bundle.is_ok()
    }

    /// A second factor begun with `session`: its key and its backup codes.
    async fn begin_second_factor(&self, session: &str) -> (String, Vec<String>) {
        self.confirm(session, &format!("password={PASSWORD}")).await;
        let token = session.to_owned();
        let bundle = self.auth.current_session(CurrentSession { token }).await;
        let id = bundle.unwrap().user.id;
        self.sql(&format!(
            "update auth_users set email_verified = true where {}",
            self.is(id)
        ))
        .await;
        let begun = self
            .auth
            .begin_two_factor_enrollment(BeginTwoFactorEnrollment {
                session_token: session.to_owned(),
                account_label: "me".into(),
                issuer: "FastTrackStudio".into(),
            });
        let begun = begun.await.unwrap();
        (begun.secret, begun.backup_codes)
    }

    /// And turned on, with a code from the app.
    async fn turn_second_factor_on(&self, session: &str) -> Vec<String> {
        let (secret, codes) = self.begin_second_factor(session).await;
        let page = self.confirm_factor(session, &code_now(secret)).await;
        assert!(page.location.contains("ok="), "{}", page.location);
        codes
    }

    async fn confirm_factor(&self, session: &str, code: &str) -> Page {
        let body = format!("code={code}");
        self.post("/account/two-factor/confirm", session, &body)
            .await
    }

    async fn second_factor(&self, session: &str, code: &str) -> Page {
        self.post(
            "/login/two-factor",
            session,
            &format!("code={code}&return_to=%2Forgs"),
        )
        .await
    }

    async fn log_in(&self, email: &str) -> Page {
        let body = format!("email={email}&password={PASSWORD}&return_to=%2Forgs");
        self.post("/login", "", &body).await
    }
}

// r[verify auth.twofactor.confirm-before-enabled]
#[tokio::test]
async fn a_second_factor_that_was_never_turned_on_completes_nothing() {
    let server = server().await;
    let (person, _) = server.sign_up("person@example.test").await;
    let (_, codes) = server.begin_second_factor(&person).await;
    let token = person.clone();
    server.auth.sign_out(SignOut { token }).await.unwrap();

    let page = server.second_factor(&person, &codes[0]).await;
    assert_eq!(page.location, "/login?return_to=%2Forgs&error=ended");
    assert!(!server.stands(&person).await);

    // Nor does it answer for a session that is on, which stays on.
    let on = server.log_in("person@example.test").await;
    assert_eq!(on.location, "/orgs");
    let page = server.second_factor(&on.session, &codes[1]).await;
    assert!(page.location.starts_with("/login/two-factor?"));
    assert!(server.stands(&on.session).await);
}

// r[verify auth.twofactor.ended-session]
#[tokio::test]
async fn a_second_factor_completes_a_sign_in_that_waits_and_no_ended_one() {
    let server = server().await;
    let me = "person@example.test";
    let (first, _) = server.sign_up(me).await;
    let mut codes = server.turn_second_factor_on(&first).await.into_iter();
    let mut code = || codes.next().unwrap();

    // One that waits, with a backup code.
    let waits = server.log_in(me).await;
    assert_eq!(waits.location, "/login/two-factor?return_to=/orgs");
    assert!(!server.stands(&waits.session).await);
    let page = server.second_factor(&waits.session, &code()).await;
    assert_eq!(page.location, "/orgs");
    assert!(server.stands(&waits.session).await);

    // Signed out, given up while it waited, replaced, ended from another.
    let signed_out = first;
    let token = signed_out.clone();
    server.auth.sign_out(SignOut { token }).await.unwrap();
    let given_up = server.log_in(me).await.session;
    let token = given_up.clone();
    server.auth.sign_out(SignOut { token }).await.unwrap();
    let replaced = waits.session;
    let token = replaced.clone();
    let renewed = server.auth.refresh_session(RefreshSession { token }).await;
    let renewed = renewed.unwrap().token;
    let revoked = server.log_in(me).await.session;
    server.second_factor(&revoked, &code()).await;
    let still_waits = server.log_in(me).await.session;
    let session_token = renewed.clone();
    let others = RevokeOtherSessions { session_token };
    server.auth.revoke_other_sessions(others).await.unwrap();

    for ended in [signed_out, given_up, replaced, revoked, still_waits] {
        let page = server.second_factor(&ended, &code()).await;
        assert_eq!(page.location, "/login?return_to=%2Forgs&error=ended");
        assert!(!server.stands(&ended).await);
    }
    assert!(server.stands(&renewed).await);
}

// r[verify auth.twofactor.ended-session]
#[tokio::test]
async fn a_sign_out_beside_the_second_factor_wins() {
    let server = server().await;
    let me = "person@example.test";
    let (first, _) = server.sign_up(me).await;
    for code in server.turn_second_factor_on(&first).await {
        let token = server.log_in(me).await.session;
        let ended = SignOut {
            token: token.clone(),
        };
        let (_, ended) = tokio::join!(
            server.second_factor(&token, &code),
            server.auth.sign_out(ended)
        );
        ended.unwrap();
        assert!(!server.stands(&token).await);
    }
}

// r[verify auth.security.sign-in-forms]
#[tokio::test]
async fn a_form_sent_from_another_site_signs_nobody_in() {
    let server = server().await;
    let me = "person@example.test";
    let (_, _) = server.sign_up(me).await;
    let login = format!("email={me}&password={PASSWORD}&return_to=%2Forgs");
    let new = |n: usize| format!("email=new{n}@example.test&password={PASSWORD}");
    let sent = async |path: &str, from: &[(&str, &str)], body: &str| {
        let request = from
            .iter()
            .fold(Request::post(path), |request, (name, value)| {
                request.header(*name, *value)
            });
        server.page(request, "", body).await
    };

    let elsewhere: [&[(&str, &str)]; 4] = [
        &[
            ("sec-fetch-site", "cross-site"),
            ("origin", "https://elsewhere.example"),
        ],
        &[
            ("sec-fetch-site", "same-site"),
            ("origin", "http://localhost:9"),
        ],
        &[("origin", "https://elsewhere.example")],
        &[("origin", "null")],
    ];
    for (n, from) in elsewhere.into_iter().enumerate() {
        for (path, body) in [
            ("/login", login.as_str()),
            ("/sign-up", &new(n)),
            ("/login/guest", ""),
            ("/login/code", "email=person@example.test"),
            (
                "/login/code/verify",
                "email=person@example.test&code=ABCDEF",
            ),
            ("/login/link", "email=person@example.test"),
            ("/login/two-factor", "code=1"),
        ] {
            let page = sent(path, from, body).await;
            assert_eq!(page.status, StatusCode::FORBIDDEN, "{path} {from:?}");
            assert!(page.session.is_empty(), "{path} {from:?}");
        }
    }
    assert!(server.mail.0.lock().unwrap().is_empty());

    let ours: [&[(&str, &str)]; 5] = [
        &[],
        &[
            ("sec-fetch-site", "same-origin"),
            ("origin", "http://localhost:8080"),
        ],
        &[("sec-fetch-site", "same-origin"), ("origin", "null")],
        &[("origin", "http://localhost:8080")],
        &[("host", "auth.test:1"), ("origin", "http://auth.test:1")],
    ];
    for (n, from) in ours.into_iter().enumerate() {
        let page = sent("/login", from, &login).await;
        assert_eq!(page.location, "/orgs", "{from:?}");
        assert!(server.stands(&page.session).await);
        let page = sent("/sign-up", from, &new(n)).await;
        assert!(server.stands(&page.session).await, "{from:?}");
        let page = sent("/login/guest", from, "").await;
        assert!(server.stands(&page.session).await, "{from:?}");
    }

    // The way here from another site is a link, and that shows the form.
    let link = Request::get("/login?return_to=%2Forgs").header("sec-fetch-site", "cross-site");
    assert_eq!(server.page(link, "", "").await.status, StatusCode::OK);
}

impl Server {
    /// Who holds the address of an account comes in by code and says that
    /// what is there isn't theirs.
    async fn remove_what_is_there(&self, email: &str) -> (Page, String) {
        let page = self.asked_by_code(email).await;
        let answer = format!("ticket={}", ticket(&page));
        let session = self.post("/login/remove", "", &answer).await.session;
        (page, session)
    }

    /// `session`'s account has a computer, shared with an organization.
    async fn has_a_computer(&self, session: &str, name: &str) {
        let org = AccountOrg {
            id: uuid::Uuid::new_v4(),
            slug: "home".into(),
            display_name: format!("{name}'s home"),
        };
        let computer = DeviceRegistration {
            device_id: uuid::Uuid::new_v4(),
            name: name.into(),
            platform: "linux".into(),
            endpoint_id: Some("a".repeat(64)),
            relay_url: None,
            offer_org: Some(org),
        };
        self.auth.register_device(session, computer).await.unwrap();
    }

    /// Its computers and whether they are shared.
    async fn computers(&self, session: &str) -> (usize, bool) {
        let list = self.auth.list_devices(session).await.unwrap();
        (list.devices.len(), list.account_org.is_some())
    }

    async fn rows(&self, table: &str) -> usize {
        let backend = self.db.get_database_backend();
        let all = Statement::from_string(backend, format!("select id from {table}"));
        self.db.query_all(all).await.unwrap().len()
    }
}

/// One that was begun before that took a proven address.
// r[verify auth.verify.first-proof]
#[tokio::test]
async fn a_second_factor_that_was_begun_is_named_and_removed() {
    let me = "me@example.test";
    for by_reset in [false, true] {
        let server = server().await;
        let (theirs, _) = server.sign_up(me).await;
        let (_, codes) = server.begin_second_factor(&theirs).await;
        server
            .sql("update auth_users set email_verified = false")
            .await;
        if by_reset {
            let link = server.reset_link(me).await;
            let open = format!("/reset-password?{link}");
            let page = server.get(&open, "").await;
            assert!(page.body.contains("A two-factor setup"), "{}", page.body);
            let form = format!("{link}&password=another+long+battery+staple+91&before=remove");
            server.post("/reset-password", "", &form).await;
        } else {
            let (page, mine) = server.remove_what_is_there(me).await;
            assert!(page.body.contains("A two-factor setup"), "{}", page.body);
            assert!(server.proven(&mine).await);
        }
        assert_eq!(server.rows("auth_two_factors").await, 0);
        let page = server.second_factor(&theirs, &codes[0]).await;
        assert_eq!(page.location, "/login?return_to=%2Forgs&error=ended");
        assert!(!server.stands(&theirs).await);
    }
}

// r[verify auth.verify.first-proof]
#[tokio::test]
async fn the_computers_somebody_else_put_on_the_account_go_too() {
    let server = server().await;
    let me = "me@example.test";
    let (theirs, _) = server.sign_up(me).await;
    server.has_a_computer(&theirs, "Attic").await;
    let (neighbour, _) = server.sign_up("neighbour@example.test").await;
    server.has_a_computer(&neighbour, "Next door").await;

    let (page, mine) = server.remove_what_is_there(me).await;
    // No ' in what is looked for: the page escapes it.
    for said in ["1 computer", "Its computers are shared with Attic"] {
        assert!(page.body.contains(said), "{said}: {}", page.body);
    }
    assert_eq!(server.computers(&mine).await, (0, false));
    assert_eq!(server.computers(&neighbour).await, (1, true));
    // And mine can be put on.
    server.has_a_computer(&mine, "Desk").await;
    assert_eq!(server.computers(&mine).await, (1, true));
}

/// An account with everything there is: what the answer keeps and removes,
/// and that the organizations, and who is in them, are as they were.
// r[verify auth.verify.first-proof]
#[tokio::test]
async fn organizations_and_everybody_in_them_stay_with_either_answer() {
    let me = "me@example.test";
    for (answer, left, computers) in [
        ("keep", SET_UP, (1, true)),
        ("remove", [0, 0, 8], (0, false)),
    ] {
        let server = server().await;
        let before = server.lived_in(me).await;
        server.has_a_computer(&before, "Desk").await;
        let key = server.auth.create_api_key(CreateApiKey {
            session_token: before.clone(),
            name: None,
            expires_at: None,
            permissions_json: None,
            rate_limit_time_window: None,
            rate_limit_max: None,
            metadata_json: None,
        });
        let key = key.await.unwrap().key;
        let (id, token) = invite(&server, &before, "friend@example.test").await;
        let (friend, _) = server.sign_up("friend@example.test").await;
        let join = format!("/invite/{id}/accept");
        server.post(&join, &friend, &format!("token={token}")).await;
        let had = server.has(&before).await;
        let members = server.rows("auth_members").await;
        assert_eq!((had[2], members), (9, 10), "invite() makes a ninth");

        // A plain sign-in and an unanswered question change nothing.
        let elsewhere = server.sign_in(me).await;
        let page = server.asked_by_code(me).await;
        assert_eq!(server.has(&before).await, had);
        assert_eq!(server.computers(&before).await, (1, true));

        let password = PASSWORD.replace(' ', "+");
        let body = format!("ticket={}&password={password}", ticket(&page));
        let path = format!("/login/{answer}");
        let mine = server.post(&path, "", &body).await.session;
        assert!(server.proven(&mine).await, "{answer}");
        assert_eq!(server.has(&mine).await, [left[0], left[1], 9], "{answer}");
        assert_eq!(server.computers(&mine).await, computers, "{answer}");
        assert_eq!(server.rows("auth_members").await, members, "{answer}");
        assert_eq!(server.rows("auth_organizations").await, 9, "{answer}");
        assert_eq!(server.has(&friend).await[2], 1, "{answer}");
        let owned = server.rows("auth_members where role = 'owner'").await;
        assert_eq!(owned, 9, "{answer}");
        let kept = answer == "keep";
        assert_eq!(server.stands(&before).await, kept);
        assert_eq!(server.stands(&elsewhere).await, kept);
        let used = server.auth.authenticate_api_key(AuthenticateApiKey { key });
        assert_eq!(used.await.is_ok(), kept);
    }
}

/// The question open in two tabs: the first answer counts, and the other
/// signs nobody in.
// r[verify auth.verify.first-proof]
#[tokio::test]
async fn a_question_is_answered_once_in_whichever_tab() {
    let me = "me@example.test";
    let password = PASSWORD.replace(' ', "+");
    for (first, left, second) in [
        ("keep", SET_UP, "remove"),
        ("remove", [0, 0, 8], "keep"),
        ("remove", [0, 0, 8], "remove"),
    ] {
        let server = server().await;
        server.lived_in(me).await;
        let [one, other] = [
            server.asked_by_code(me).await,
            server.asked_by_code(me).await,
        ]
        .map(|page| format!("ticket={}&password={password}", ticket(&page)));
        let mine = server.post(&format!("/login/{first}"), "", &one).await;
        let mine = mine.session;
        assert_eq!(server.has(&mine).await, left);
        let late = server.post(&format!("/login/{second}"), "", &other).await;
        assert_eq!(late.session, "", "{first} then {second}");
        assert!(late.body.contains("This question is closed"));
        assert_eq!(server.has(&mine).await, left, "{first} then {second}");
        assert!(server.stands(&mine).await);
    }
}

// r[verify auth.twofactor.proven-address]
#[tokio::test]
async fn a_second_factor_and_an_unproven_address_never_go_together() {
    let server = server().await;
    let me = "me@example.test";
    let (session, user_id) = server.sign_up(me).await;
    let confirmed = server
        .confirm(&session, &format!("password={PASSWORD}"))
        .await;
    // Not that the change can be made: the address may be missing yet.
    let said = "ok=Password%20confirmed";
    assert!(confirmed.location.contains(said), "{}", confirmed.location);
    let begin = async || {
        let begun = BeginTwoFactorEnrollment {
            session_token: session.clone(),
            account_label: "me".into(),
            issuer: "FastTrackStudio".into(),
        };
        server.auth.begin_two_factor_enrollment(begun).await
    };
    begin().await.unwrap_err();
    assert_eq!(server.rows("auth_two_factors").await, 0);
    let page = server.get("/account/two-factor", &session).await;
    assert!(page.body.contains("Confirm your address first"));
    assert!(!page.body.contains("/account/two-factor/enroll"));
    // Somebody without any isn't sent to confirm one.
    let guest = server.guest().await;
    let page = server.get("/account/two-factor", &guest).await;
    assert!(page.body.contains("this account has no address"));
    assert!(!page.body.contains("Confirm your address first"));

    server.prove(&session, me).await;
    let page = server.get("/account/two-factor", &session).await;
    assert!(page.body.contains("/account/two-factor/enroll"));
    let codes = server.turn_second_factor_on(&session).await;
    // On: it isn't begun anew, which would turn it off.
    begin().await.unwrap_err();
    let waits = server.log_in(me).await;
    assert!(waits.location.starts_with("/login/two-factor"));
    let page = server.second_factor(&waits.session, &codes[0]).await;
    assert_eq!(page.location, "/orgs");

    // The address stays while it is on.
    let input = json!({"input": {"session_token": session, "new_email": "next@example.test"}});
    let (status, _) = server.json("/auth/change-email", None, input.clone()).await;
    assert_ne!(status, StatusCode::OK);
    // Nor does an admin move it.
    let (admin, admin_id) = server.sign_up("admin@example.test").await;
    let role = server
        .auth
        .set_user_role_local_trusted(admin_id, Some("admin".into()));
    role.await.unwrap();
    let moving = || MigrateUserEmailRequest {
        session_token: admin.clone(),
        user_id,
        new_email: "moved@example.test".into(),
        reason: None,
    };
    AuthService::migrate_user_email(&server.auth, moving())
        .await
        .unwrap_err();
    assert_eq!(server.email_of(&session).await.as_deref(), Some(me));
    assert!(server.proven(&session).await);
    let off = DisableTwoFactor {
        session_token: session.clone(),
        code: codes[1].clone(),
    };
    server.auth.disable_two_factor(off).await.unwrap();
    let (status, why) = server.json("/auth/change-email", None, input).await;
    assert_eq!(status, StatusCode::OK, "{why}");
}

/// Two things written into an account's metadata at once are both there.
#[tokio::test]
async fn what_is_written_beside_a_sign_in_stays() {
    let server = server().await;
    let (_, id) = server.sign_up("me@example.test").await;
    let storage = AuthSeaOrmStorage::new(server.db.clone());
    let mut writes = tokio::task::JoinSet::new();
    for n in 0..12 {
        let storage = storage.clone();
        writes.spawn(async move {
            let key = format!("key {n}");
            let written = storage.set_user_metadata(id, &key, Some(json!(n)));
            written.await.unwrap();
        });
    }
    while let Some(written) = writes.join_next().await {
        written.unwrap();
    }
    let user = storage.find_user_by_id(id).await.unwrap().unwrap();
    let metadata: Value = serde_json::from_str(&user.metadata_json).unwrap();
    for n in 0..12 {
        assert_eq!(metadata[format!("key {n}")], n, "{metadata}");
    }
}

/// Somebody busy adding keys and accounts, and signing in with one, while the
/// holder of the address removes it all: nothing is left over.
// r[verify auth.verify.ways-in-take-turns]
#[tokio::test]
async fn nothing_slips_past_the_removal() {
    let server = server().await;
    for n in 0..8 {
        let me = format!("me{n}@example.test");
        let (theirs, _) = server.sign_up(&me).await;
        server
            .confirm(&theirs, &format!("password={PASSWORD}"))
            .await;
        link(&server.auth, &theirs, "github", format!("g{n}"))
            .await
            .unwrap();
        let page = server.asked_by_code(&me).await;
        let over = Arc::new(AtomicBool::new(false));
        let busy: Vec<_> = (0..6)
            .map(|which| {
                let (auth, theirs) = (server.auth.clone(), theirs.clone());
                let over = over.clone();
                tokio::spawn(async move {
                    let mut sessions = Vec::new();
                    for i in 0.. {
                        if over.load(Ordering::Relaxed) {
                            break;
                        }
                        let done = match which % 3 {
                            0 => make_key(&auth, &theirs).await,
                            1 => link(&auth, &theirs, "google", format!("{n} {which} {i}")).await,
                            _ => by_github(&auth, format!("g{n}"))
                                .await
                                .map(|session| sessions.push(session)),
                        };
                        if done.is_err() {
                            break;
                        }
                    }
                    sessions
                })
            })
            .collect();
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
        let answer = format!("ticket={}", ticket(&page));
        let mine = server.post("/login/remove", "", &answer).await.session;
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
        over.store(true, Ordering::Relaxed);
        let mut sessions = Vec::new();
        for task in busy {
            sessions.extend(task.await.unwrap());
        }
        for session in sessions {
            // One made after the removal is a new account's.
            let token = session.clone();
            let whose = server.auth.current_session(CurrentSession { token }).await;
            let email = whose.ok().and_then(|bundle| bundle.user.email);
            assert_ne!(email.as_deref(), Some(me.as_str()), "signed in past it");
        }
        assert_eq!(server.has(&mine).await, [0, 0, 0], "round {n}");
        let session_token = mine.clone();
        let keys = server.auth.list_api_keys(ListApiKeys { session_token });
        assert_eq!(keys.await.unwrap().len(), 0, "round {n}");
        server.sql("delete from auth_verifications").await;
    }
}

const ANOTHER: &str = "another long battery staple 91";

/// A person at a new device: its code, approved by `session` or not.
struct Tv {
    device_code: String,
    user_code: String,
}

impl Server {
    async fn tv(&self) -> Tv {
        let asked = CreateDeviceAuthorization {
            client_id: "tv".into(),
            scope: None,
            expires_in_seconds: None,
            interval_seconds: None,
        };
        let code = self.auth.create_device_authorization(asked).await.unwrap();
        Tv {
            device_code: code.device_code,
            user_code: code.user_code,
        }
    }

    async fn approve(&self, session: &str, tv: &Tv) -> bool {
        let code = format!("user_code={}", tv.user_code);
        let page = self.post("/auth/device/approve", session, &code).await;
        page.body.contains("Device connected")
    }

    /// The session the device gets, if it gets one.
    async fn signs_in_on(&self, tv: Tv) -> Option<String> {
        let ask = PollDeviceToken {
            device_code: tv.device_code,
            ip_address: None,
            user_agent: None,
        };
        let bundle = self.auth.poll_device_token(ask).await;
        bundle.ok().map(|bundle| bundle.token)
    }

    async fn reset(&self, token: String) -> Result<(), AuthFlowError> {
        let reset = CompletePasswordReset {
            email: "me@example.test".into(),
            token,
            new_password: ANOTHER.into(),
        };
        self.auth.complete_password_reset(reset).await
    }

    async fn reset_token(&self) -> String {
        let link = self.reset_link("me@example.test").await;
        link.split_once("&token=").unwrap().1.to_owned()
    }

    async fn change_password(&self, session: &str) -> Result<(), AuthFlowError> {
        let change = ChangePassword {
            session_token: session.to_owned(),
            current_password: PASSWORD.into(),
            new_password: "a third long battery staple 17".into(),
        };
        self.auth.change_password(change).await
    }

    /// Both at once on the account `user_id`: `one` is first to wait for it
    /// and `other` next, so what each saw before is old by its turn. `None` on
    /// `SQLite`, which does one thing at a time.
    async fn at_once<A, B>(
        &self,
        user_id: uuid::Uuid,
        one: impl Future<Output = A>,
        other: impl Future<Output = B>,
    ) -> Option<(A, B)> {
        if self.db.get_database_backend() != sea_orm::DatabaseBackend::Postgres {
            return None;
        }
        let holds = self.db.begin().await.unwrap();
        let hold = format!("select id from auth_users where id = '{user_id}' for update");
        holds.execute_unprepared(&hold).await.unwrap();
        let release = async {
            self.waiting(2).await;
            holds.commit().await.unwrap();
        };
        let other = async {
            self.waiting(1).await;
            other.await
        };
        let (one, other, ()) = tokio::join!(one, other, release);
        Some((one, other))
    }

    /// Once `count` transactions wait for another in this test's database.
    async fn waiting(&self, count: usize) {
        let sql = "select pid from pg_stat_activity \
                   where wait_event_type = 'Lock' and datname = current_database()";
        let look = async {
            let all = || Statement::from_string(sea_orm::DatabaseBackend::Postgres, sql);
            while self.db.query_all(all()).await.unwrap().len() < count {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        };
        let limit = std::time::Duration::from_secs(20);
        let waits = tokio::time::timeout(limit, look).await;
        waits.unwrap_or_else(|_| panic!("fewer than {count} wait for the account"));
    }
}

// r[verify auth.verify.ways-in-take-turns]
#[tokio::test]
async fn a_devices_code_is_worth_nothing_once_the_account_was_cleared() {
    for how in ["nothing", "remove", "reset", "new password"] {
        let server = server().await;
        let (session, _) = server.sign_up("me@example.test").await;
        let tv = server.tv().await;
        assert!(server.approve(&session, &tv).await);
        match how {
            "remove" => {
                // As `remove_what_is_there`, with the device's code left alone.
                let send = SendMagicLink {
                    email: "me@example.test".into(),
                    callback_url: None,
                };
                let link = server.auth.send_magic_link(send).await.unwrap().token;
                let link = format!("/login/magic?email=me@example.test&token={link}");
                let answer = format!("ticket={}", ticket(&server.get(&link, "").await));
                let mine = server.post("/login/remove", "", &answer).await.session;
                assert!(server.stands(&mine).await);
            }
            "reset" => {
                let token = server.reset_token().await;
                server.reset(token).await.unwrap();
            }
            "new password" => server.change_password(&session).await.unwrap(),
            _ => {}
        }
        let signed_in = server.signs_in_on(tv).await;
        assert_eq!(signed_in.is_some(), how == "nothing", "{how}");
        // Nor does what was ended approve another.
        let late = server.tv().await;
        assert_eq!(server.approve(&session, &late).await, how == "nothing");
        assert_eq!(server.signs_in_on(late).await.is_some(), how == "nothing");
    }
}

// r[verify auth.verify.ways-in-take-turns]
#[tokio::test]
async fn a_device_approved_beside_a_reset_gets_nothing() {
    for approve_first in [true, false] {
        let server = server().await;
        let (session, id) = server.sign_up("me@example.test").await;
        let (tv, token) = (server.tv().await, server.reset_token().await);
        let approve = server.approve(&session, &tv);
        let reset = server.reset(token);
        let done = if approve_first {
            server.at_once(id, approve, reset).await
        } else {
            let done = server.at_once(id, reset, approve).await;
            done.map(|(reset, approved)| (approved, reset))
        };
        let Some((approved, reset)) = done else {
            return;
        };
        reset.unwrap();
        assert_eq!(approved, approve_first);
        assert_eq!(server.signs_in_on(tv).await, None);
    }
}

/// The new password of a reset stands, whoever changes it at that moment.
// r[verify auth.verify.ways-in-take-turns]
#[tokio::test]
async fn a_password_changed_beside_a_reset_does_not_replace_the_new_one() {
    for change_first in [true, false] {
        let server = server().await;
        let (session, id) = server.sign_up("me@example.test").await;
        let token = server.reset_token().await;
        let change = server.change_password(&session);
        let reset = server.reset(token);
        let done = if change_first {
            server.at_once(id, change, reset).await
        } else {
            let done = server.at_once(id, reset, change).await;
            done.map(|(reset, changed)| (changed, reset))
        };
        let Some((changed, reset)) = done else {
            return;
        };
        reset.unwrap();
        assert_eq!(changed.is_ok(), change_first);
        assert_eq!(server.signs_in(ANOTHER).await, StatusCode::OK);
        for old in [PASSWORD, "a third long battery staple 17"] {
            assert_eq!(server.signs_in(old).await, StatusCode::UNAUTHORIZED);
        }
        assert!(!server.stands(&session).await);
    }
}

/// A reset proves the address when nothing else is there, and says so of the
/// account as it is then.
// r[verify auth.verify.ways-in-take-turns]
#[tokio::test]
async fn what_is_added_beside_a_reset_never_stays_on_a_proven_account() {
    for link_first in [true, false] {
        let server = server().await;
        let (session, id) = server.sign_up("me@example.test").await;
        let token = server.reset_token().await;
        let add = link(&server.auth, &session, "github", "theirs".into());
        let reset = server.reset(token);
        let done = if link_first {
            server.at_once(id, add, reset).await
        } else {
            let done = server.at_once(id, reset, add).await;
            done.map(|(reset, added)| (added, reset))
        };
        let Some((added, reset)) = done else {
            return;
        };
        reset.unwrap();
        assert_eq!(added.is_ok(), link_first);
        let mine = SignInEmailPassword {
            email: "me@example.test".into(),
            password: ANOTHER.into(),
            ip_address: None,
            user_agent: None,
        };
        let mine = server.auth.sign_in_email_password(mine).await.unwrap();
        assert_eq!(server.proven(&mine.token).await, !link_first);
        assert_eq!(
            server.has(&mine.token).await[0],
            1 + usize::from(link_first)
        );
    }
}

/// Signing in, and what is added, beside the account being deleted: neither
/// waits for the other for good, and nothing is left.
// r[verify auth.verify.ways-in-take-turns]
#[tokio::test]
async fn an_account_deleted_beside_what_is_added_leaves_nothing() {
    for add_first in [true, false] {
        let server = server().await;
        let (session, id) = server.sign_up("me@example.test").await;
        let storage = AuthSeaOrmStorage::new(server.db.clone());
        let add = link(&server.auth, &session, "github", "mine".into());
        let delete = storage.delete_user_by_id(id);
        let done = if add_first {
            server.at_once(id, add, delete).await
        } else {
            let done = server.at_once(id, delete, add).await;
            done.map(|(deleted, added)| (added, deleted))
        };
        let Some((added, deleted)) = done else {
            return;
        };
        deleted.unwrap();
        assert_eq!(added.is_ok(), add_first, "{added:?}");
        assert!(!matches!(added, Err(AuthFlowError::Internal(_))));
        for table in ["auth_users", "auth_accounts", "auth_sessions"] {
            assert_eq!(server.rows(table).await, 0, "{table}");
        }
    }
}

async fn make_key(auth: &Engine, session: &str) -> Result<(), AuthFlowError> {
    let key = auth.create_api_key(CreateApiKey {
        session_token: session.to_owned(),
        name: None,
        expires_at: None,
        permissions_json: None,
        rate_limit_time_window: None,
        rate_limit_max: None,
        metadata_json: None,
    });
    key.await.map(|_| ())
}

async fn link(
    auth: &Engine,
    session: &str,
    provider: &str,
    account_id: String,
) -> Result<(), AuthFlowError> {
    let linked = auth.link_oauth_account(LinkOAuthAccount {
        session_token: session.to_owned(),
        provider_id: provider.into(),
        account_id,
        access_token_ciphertext: None,
        refresh_token_ciphertext: None,
        id_token_ciphertext: None,
        scope: None,
    });
    linked.await
}

async fn by_github(auth: &Engine, account_id: String) -> Result<String, AuthFlowError> {
    let signed_in = auth.sign_in_oauth_account(SignInOAuthAccount {
        provider_id: "github".into(),
        account_id,
        email: None,
        email_verified: false,
        name: None,
        image: None,
        ip_address: None,
        user_agent: None,
    });
    signed_in.await.map(|bundle| bundle.token)
}

impl Server {
    /// An admin's session.
    async fn admin(&self) -> String {
        let (admin, id) = self.sign_up("admin@example.test").await;
        let made = self
            .auth
            .set_user_role_local_trusted(id, Some("admin".into()));
        made.await.unwrap();
        admin
    }

    async fn sign_out(&self, session: &str) {
        let token = session.to_owned();
        self.auth.sign_out(SignOut { token }).await.unwrap();
    }

    async fn renewed(&self, session: &str) -> String {
        let token = session.to_owned();
        let renewed = self.auth.refresh_session(RefreshSession { token }).await;
        renewed.unwrap().token
    }
}

/// A device's code is worth as much as the session that said yes to it.
// r[verify auth.device.approval-session]
#[tokio::test]
async fn a_devices_code_ends_with_the_session_that_approved_it() {
    for (how, stands) in [
        ("another signs out", true),
        ("renewed", true),
        ("signs out", false),
        ("ended from another", false),
        ("renewed, then signs out", false),
        ("both said yes, one signs out", true),
    ] {
        let server = server().await;
        let (mine, _) = server.sign_up("me@example.test").await;
        let other = server.sign_in("me@example.test").await;
        let tv = server.tv().await;
        assert!(server.approve(&mine, &tv).await);
        match how {
            "another signs out" => server.sign_out(&other).await,
            "renewed" => _ = server.renewed(&mine).await,
            "signs out" => server.sign_out(&mine).await,
            "ended from another" => {
                let token = mine.clone();
                let bundle = server.auth.current_session(CurrentSession { token });
                let end = RevokeSession {
                    session_token: other.clone(),
                    session_id: bundle.await.unwrap().session.id,
                };
                server.auth.revoke_session(end).await.unwrap();
            }
            "renewed, then signs out" => {
                let new = server.renewed(&mine).await;
                server.sign_out(&new).await;
            }
            _ => {
                assert!(server.approve(&other, &tv).await);
                server.sign_out(&other).await;
            }
        }
        let signed_in = server.signs_in_on(tv).await;
        assert_eq!(signed_in.is_some(), stands, "{how}");
    }
}

// r[verify auth.admin.ban-keys]
#[tokio::test]
async fn a_banned_persons_keys_wait_for_the_ban_to_end() {
    let server = server().await;
    let admin = server.admin().await;
    let (_, id) = server.sign_up("me@example.test").await;
    let made = server
        .auth
        .create_api_key_local_trusted(id, NewApiKey::default());
    let key = made.await.unwrap().key;
    let works = async || {
        let key = key.clone();
        let used = server.auth.authenticate_api_key(AuthenticateApiKey { key });
        used.await.map(|used| used.user.id)
    };
    assert_eq!(works().await, Ok(id));

    let ban = |expires_at| BanUser {
        session_token: admin.clone(),
        user_id: id,
        reason: None,
        expires_at,
    };
    server.auth.ban_user(ban(None)).await.unwrap();
    assert_eq!(works().await, Err(AuthFlowError::InvalidCredentials));
    let unban = UnbanUser {
        session_token: admin.clone(),
        user_id: id,
    };
    server.auth.unban_user(unban).await.unwrap();
    assert_eq!(works().await, Ok(id));
    // One that has run out is over, too.
    let past = chrono::Utc::now() - chrono::TimeDelta::minutes(1);
    server.auth.ban_user(ban(Some(past))).await.unwrap();
    assert_eq!(works().await, Ok(id));
}

// r[verify auth.admin.disable-two-factor]
#[tokio::test]
async fn an_admin_turns_off_a_second_factor_somebody_lost_and_nothing_else() {
    let server = server().await;
    let admin = server.admin().await;
    let (me, id) = server.sign_up("me@example.test").await;
    server.turn_second_factor_on(&me).await;
    let off = |session: &str, user_id| AdminDisableTwoFactor {
        session_token: session.to_owned(),
        user_id,
    };
    // Not somebody else, and the person takes a code.
    let (other, _) = server.sign_up("other@example.test").await;
    for session in [&other, &me] {
        let done = server.auth.admin_disable_two_factor(off(session, id)).await;
        assert_eq!(done, Err(AuthFlowError::PermissionDenied));
    }
    // Nor an admin their own.
    let token = admin.clone();
    let bundle = server.auth.current_session(CurrentSession { token }).await;
    let own = off(&admin, bundle.unwrap().user.id);
    let done = server.auth.admin_disable_two_factor(own).await;
    assert_eq!(done, Err(AuthFlowError::PermissionDenied));
    let waits = server.log_in("me@example.test").await;
    assert_eq!(waits.location, "/login/two-factor?return_to=/orgs");

    let page = server.get("/admin/users", &admin).await;
    assert_eq!(page.body.matches("Turn 2FA off").count(), 1);
    let form = format!("user_id={id}");
    let done = server.post("/admin/users/second-factor-off", &admin, &form);
    let done = done.await;
    assert!(done.location.contains("ok="), "{}", done.location);

    assert_eq!(server.mailed("me@example.test"), "second factor off");
    assert_eq!(server.rows("auth_two_factors").await, 0);
    assert!(server.stands(&me).await, "who is signed in stays so");
    assert!(
        !server.stands(&waits.session).await,
        "who waits does not get in"
    );
    assert_eq!(server.log_in("me@example.test").await.location, "/orgs");
}

// r[verify auth.twofactor.backup-codes-single-use]
#[tokio::test]
async fn a_backup_code_lets_one_in_however_many_bring_it_at_once() {
    let server = server().await;
    let (me, _) = server.sign_up("me@example.test").await;
    let codes = server.turn_second_factor_on(&me).await;
    let mut waits = Vec::new();
    for _ in 0..4 {
        waits.push(server.log_in("me@example.test").await.session);
    }
    let all = waits.iter().map(|it| server.second_factor(it, &codes[0]));
    let pages = futures::future::join_all(all).await;
    let in_now = pages.iter().filter(|page| page.location == "/orgs").count();
    assert_eq!(in_now, 1);
    // And two that bring two codes at once both get in, each code gone.
    let (one, two) = tokio::join!(
        server.log_in("me@example.test"),
        server.log_in("me@example.test")
    );
    let (one, two) = tokio::join!(
        server.second_factor(&one.session, &codes[1]),
        server.second_factor(&two.session, &codes[2])
    );
    assert_eq!([one.location, two.location], ["/orgs", "/orgs"]);
    for used in &codes[..3] {
        let again = server.log_in("me@example.test").await.session;
        let page = server.second_factor(&again, used).await;
        assert_ne!(page.location, "/orgs");
    }
}

// r[verify auth.twofactor.rate-limit]
#[tokio::test]
async fn guesses_at_a_second_factor_are_each_counted_however_many_come_at_once() {
    let server = server().await;
    let (me, id) = server.sign_up("me@example.test").await;
    let codes = server.turn_second_factor_on(&me).await;
    let waits = server.log_in("me@example.test").await.session;
    let guesses = (0..12).map(|_| server.second_factor(&waits, "000000"));
    futures::future::join_all(guesses).await;
    // Five were looked at, and no more: not even the right one is now.
    let page = server.second_factor(&waits, &codes[0]).await;
    assert_ne!(page.location, "/orgs");
    let store = AuthSeaOrmStorage::new(server.db.clone());
    let factor = store.find_two_factor_by_user_id(id).await.unwrap();
    assert_eq!(factor.unwrap().attempt_count, 13);
}

// r[verify auth.twofactor.rate-limit]
#[tokio::test]
async fn a_second_factor_that_is_on_is_not_confirmed_again() {
    let server = server().await;
    let (me, _) = server.sign_up("me@example.test").await;
    let (secret, _) = server.begin_second_factor(&me).await;
    let right = code_now(secret);
    let page = server.confirm_factor(&me, &right).await;
    assert!(page.location.contains("ok="), "{}", page.location);

    // A right code and a wrong one get the same answer.
    let again = server.confirm_factor(&me, &right).await.location;
    assert!(
        again.ends_with("error=Two-factor%20is%20on%20already."),
        "{again}"
    );
    assert_eq!(server.confirm_factor(&me, "000000").await.location, again);
}

const ADMIN_FORMS: [&str; 7] = [
    "/admin/users/role",
    "/admin/users/second-factor-off",
    "/admin/users/ban",
    "/admin/users/unban",
    "/admin/users/delete",
    "/admin/users/impersonate",
    "/admin/stop-impersonating",
];

// r[verify auth.security.admin-forms]
#[tokio::test]
async fn an_admins_form_sent_from_another_site_does_nothing() {
    let server = server().await;
    let admin = server.admin().await;
    let (_, id) = server.sign_up("me@example.test").await;
    let form = format!("user_id={id}&role=admin");
    let from = |site: &str, path: &str| Request::post(path).header("sec-fetch-site", site);
    for path in ADMIN_FORMS {
        let page = server.page(from("same-site", path), &admin, &form).await;
        assert_eq!(page.status, StatusCode::FORBIDDEN, "{path}");
        assert!(page.session.is_empty(), "{path}");
    }
    let me = async || server.auth.storage.find_user_by_id(id).await;
    let before = me().await.unwrap().unwrap();
    assert_eq!((before.role, before.banned), (None, false));

    let own = from("same-origin", ADMIN_FORMS[0]);
    let page = server.page(own, &admin, &form).await;
    assert!(page.location.contains("ok="), "{}", page.location);
    let after = me().await.unwrap().unwrap();
    assert_eq!(after.role.as_deref(), Some("admin"));
}

// r[verify auth.admin.own-session]
#[tokio::test]
async fn an_admin_signed_in_as_another_goes_back_before_managing_people() {
    let server = server().await;
    let admin = server.admin().await;
    let (_, other) = server.sign_up("other@example.test").await;
    let (_, me) = server.sign_up("me@example.test").await;
    let form = format!("user_id={other}&role=admin");
    let made = server.post(ADMIN_FORMS[0], &admin, &form).await;
    assert!(made.location.contains("ok="), "{}", made.location);
    let posing = server.post("/admin/users/impersonate", &admin, &form).await;
    let posing = posing.session;
    assert!(server.stands(&posing).await);

    let form = format!("user_id={me}&role=admin");
    for path in ADMIN_FORMS.iter().filter(|path| path.contains("/users/")) {
        let page = server.post(path, &posing, &form).await;
        assert!(page.location.contains("error="), "{path} {}", page.location);
    }
    let person = server.auth.storage.find_user_by_id(me).await;
    let person = person.unwrap().unwrap();
    assert_eq!((person.role, person.banned), (None, false));

    // Every page offers the way back, and this one nobody to manage.
    for path in ["/account", "/account/profile", "/account/sessions", "/orgs"] {
        let page = server.get(path, &posing).await;
        assert!(page.body.contains("Stop impersonating"), "{path}");
        let page = server.get(path, &admin).await;
        assert!(!page.body.contains("Stop impersonating"), "{path}");
    }
    let page = server.get("/admin/users", &posing).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("Stop impersonating"));
    assert!(!page.body.contains("me@example.test"));
    server.post("/admin/stop-impersonating", &posing, "").await;
    assert!(!server.stands(&posing).await);
    let page = server.get("/admin/users", &admin).await;
    assert!(page.body.contains("me@example.test"));
}

// r[verify auth.device.own-session]
#[tokio::test]
async fn a_device_is_approved_in_the_persons_own_session() {
    let server = server().await;
    let admin = server.admin().await;
    let (me, id) = server.sign_up("me@example.test").await;
    let form = format!("user_id={id}");
    let posing = server.post("/admin/users/impersonate", &admin, &form).await;
    let posing = server.renewed(&posing.session).await;
    let tv = server.tv().await;
    let path = format!("/auth/device?user_code={}", tv.user_code);
    let page = server.get(&path, &posing).await;
    assert!(page.body.contains("Stop impersonating"));
    assert!(!page.body.contains("/auth/device/approve"));
    assert!(!server.approve(&posing, &tv).await);
    // A code that doesn't exist gets the same answer.
    let code = format!("user_code={}", tv.user_code);
    let there = server.post("/auth/device/approve", &posing, &code).await;
    let not = server.post("/auth/device/approve", &posing, "user_code=NONE");
    assert_eq!(there.body, not.await.body);

    let page = server.get(&path, &me).await;
    assert!(page.body.contains("/auth/device/approve"));
    assert!(server.approve(&me, &tv).await);
    let device = server.signs_in_on(tv).await.expect("it is signed in");
    assert!(server.stands(&device).await);
}

/// The path of every form of the pages, read from where they are routed.
fn forms() -> Vec<String> {
    let routers = [
        include_str!("../../../crates/auth-ui/src/lib.rs"),
        include_str!("../src/ui.rs"),
    ];
    let mut forms = Vec::new();
    for route in routers.iter().flat_map(|it| it.split(".route(").skip(1)) {
        let route = route.split_once(".with_state(").map_or(route, |it| it.0);
        let path = route.split('"').nth(1).unwrap();
        if route.contains("post(") {
            forms.push(path.replace("{id}", &uuid::Uuid::new_v4().to_string()));
        }
    }
    forms
}

// r[verify auth.security.own-forms]
#[tokio::test]
async fn every_form_of_the_pages_is_taken_from_these_pages_only() {
    let server = server().await;
    let (me, _) = server.sign_up("me@example.test").await;
    let tv = server.tv().await;
    let form = format!("user_code={}", tv.user_code);
    let forms = forms();
    for named in ["/auth/device/approve", "/account/unlink", "/login"] {
        assert!(forms.iter().any(|path| path == named), "{named}");
    }
    assert!(forms.len() > 60, "{}", forms.len());
    let sent = async |path: &str, site: &str, body: &str| {
        let request = Request::post(path).header("sec-fetch-site", site);
        server.page(request, &me, body).await
    };
    let refused = |page: &Page| page.body.contains("<h1>Nothing was done</h1>");
    for path in &forms {
        for site in ["same-site", "cross-site"] {
            let page = sent(path, site, &form).await;
            assert_eq!(page.status, StatusCode::FORBIDDEN, "{path}");
            assert!(refused(&page), "{path}");
        }
    }
    assert!(server.stands(&me).await);
    assert!(server.signs_in_on(tv).await.is_none());

    let tv = server.tv().await;
    let form = format!("user_code={}", tv.user_code);
    let page = sent("/auth/device/approve", "same-origin", &form).await;
    assert!(page.body.contains("Device connected"));
    for path in forms.iter().filter(|path| !path.starts_with("/auth/")) {
        assert!(!refused(&sent(path, "same-origin", "").await), "{path}");
    }
}

// r[verify auth.admin.disable-two-factor-operator]
#[tokio::test]
async fn whoever_runs_the_server_helps_its_only_admin() {
    let server = server().await;
    let admin = server.admin().await;
    server.turn_second_factor_on(&admin).await;
    let token = admin.clone();
    let bundle = server.auth.current_session(CurrentSession { token }).await;
    let id = bundle.unwrap().user.id;
    let off = server.auth.disable_two_factor_local_trusted(id);
    off.await.unwrap();
    assert!(server.stands(&admin).await);
    assert_eq!(server.log_in("admin@example.test").await.location, "/orgs");
}

// r[verify auth.org.linked-agent-ban]
#[tokio::test]
async fn an_agent_has_nothing_of_its_owner_while_they_are_banned() {
    let server = server().await;
    let admin = server.admin().await;
    let (owner, id) = server.sign_up("owner@example.test").await;
    let (agent, _) = server.sign_up("agent@example.test").await;
    server
        .sql("update auth_users set email_verified = true")
        .await;
    let band = CreateOrganization {
        session_token: owner.clone(),
        name: "The band".into(),
        slug: "the-band".into(),
        logo: None,
        metadata_json: None,
    };
    server.auth.create_organization(band).await.unwrap();
    let password = format!("password={PASSWORD}");
    server.confirm(&owner, &password).await;
    let link = LinkAgent {
        session_token: owner,
        agent_email: "agent@example.test".into(),
        max_role: "member".into(),
    };
    server.auth.link_agent(link).await.unwrap();
    let sees = async || {
        let ask = ListOrganizations {
            session_token: agent.clone(),
        };
        server.auth.list_organizations(ask).await.unwrap().len()
    };
    assert_eq!(sees().await, 1);
    let ban = format!("user_id={id}");
    server.post("/admin/users/ban", &admin, &ban).await;
    assert_eq!(sees().await, 0);
    server.post("/admin/users/unban", &admin, &ban).await;
    assert_eq!(sees().await, 1);
}

// r[verify auth.sessions.revoke-renewed]
#[tokio::test]
async fn ending_a_session_as_it_is_renewed_ends_it_or_says_so() {
    let server = server().await;
    let (me, _) = server.sign_up("me@example.test").await;
    let id_of = async |token: String| {
        let bundle = server.auth.current_session(CurrentSession { token }).await;
        bundle.unwrap().session.id
    };
    for round in 0..12 {
        let other = server.sign_in("me@example.test").await;
        let end = RevokeSession {
            session_token: me.clone(),
            session_id: id_of(other.clone()).await,
        };
        let renew = RefreshSession { token: other };
        let (renewed, ended) = tokio::join!(
            server.auth.refresh_session(renew),
            server.auth.revoke_session(end.clone())
        );
        let goes_on = match renewed {
            Ok(renewed) => server.stands(&renewed.token).await,
            Err(_) => false,
        };
        assert_eq!(ended.is_ok(), !goes_on, "round {round}: {ended:?}");
    }
    // Renewed a while ago, on a page that shows the old one still.
    let other = server.sign_in("me@example.test").await;
    let form = format!("session_id={}", id_of(other.clone()).await);
    let new = server.renewed(&other).await;
    let page = server.post("/account/sessions/revoke", &me, &form).await;
    assert!(
        page.location.contains("error=That%20session%20was%20over"),
        "{}",
        page.location
    );
    assert!(server.stands(&new).await);
    let form = format!("session_id={}", id_of(new.clone()).await);
    let page = server.post("/account/sessions/revoke", &me, &form).await;
    assert!(page.location.contains("ok="), "{}", page.location);
    assert!(!server.stands(&new).await);
}
