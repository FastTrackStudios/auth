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

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use architect_auth::db::{AuthSeaOrmStorage, Migrator};
use architect_auth::proto::service::{EmailHistoryRequest, MigrateUserEmailRequest};
use architect_auth::proto::{AuthFlowError, AuthService};
use architect_auth::transport::vox::AuthVoxService;
use architect_auth::{
    AuthenticateApiKey, BeginTwoFactorEnrollment, ClaimInvitation, CreateInvitation,
    CreateOrganization, CurrentSession, LinkOAuthAccount, ListAccounts, ListAgents,
    ListMyInvitations, ListOrganizations, NewApiKey, RefreshSession, RequestEmailVerification,
    RequestPasswordReset, RevokeOtherSessions, SendPhoneNumberOtp, SignOut, UpdatePhoneNumber,
    VerifyPhoneNumberOtp,
};
use auth_server::config::SocialProviderConfig;
use auth_server::oauth::SocialState;
use auth_server::social::HttpProviderClient;
use auth_server::{ServerConfig, server};
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use sea_orm::{ConnectionTrait, Database, DatabaseConnection, Statement};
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
        let answer = self.app.clone().oneshot(request).await.unwrap();
        let of = |name| {
            let of = answer.headers().get_all(name).iter();
            of.map(|value| value.to_str().unwrap().to_owned())
        };
        Page {
            status: answer.status(),
            location: of(header::LOCATION).next().unwrap_or_default(),
            session: of(header::SET_COOKIE)
                .find_map(|cookie| {
                    let value = cookie.strip_prefix("architect-auth.session=")?;
                    Some(value.split(';').next()?.to_owned())
                })
                .unwrap_or_default(),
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
        let input = json!({"input": {"session_token": session, "new_email": "call@example.test"}});
        if self.json("/auth/change-email", None, input).await.0 == StatusCode::OK {
            open.push("change-email");
        }
        let begin = "/account/passkeys/begin";
        match self.json(begin, Some(session), json!({})).await {
            (StatusCode::OK, _) => open.push("passkey"),
            (status, why) => assert_eq!(status, StatusCode::FORBIDDEN, "{why}"),
        }
        let to_confirm = |page: &Page| page.location.starts_with("/account/confirm");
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
        let link = "/auth/social/github/start?mode=link&return_to=%2Faccount";
        if !to_confirm(&self.page(Request::get(link), session, "").await) {
            open.push("link");
        }
        open
    }
}

const ALL_WAYS: [&str; 8] = [
    "change-email",
    "passkey",
    "email page",
    "phone",
    "agent",
    "api key",
    "second factor",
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
        page.contains("Your API keys still work.")
    };
    let (_, without) = server.sign_up("none@example.test").await;
    assert!(!reset("none@example.test").await);

    // A program with the engine in it makes a key with no session; a person
    // needs one that is confirmed (`ALL_WAYS`).
    let key = NewApiKey {
        name: Some("a bot's".into()),
        ..NewApiKey::default()
    };
    let made = server.auth.create_api_key_local_trusted(without, key);
    let made = made.await.unwrap();
    assert!(reset("none@example.test").await);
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

impl Server {
    async fn stands(&self, session: &str) -> bool {
        let token = session.to_owned();
        let bundle = self.auth.current_session(CurrentSession { token }).await;
        bundle.is_ok()
    }

    /// A second factor begun with `session`: its key and its backup codes.
    async fn begin_second_factor(&self, session: &str) -> (String, Vec<String>) {
        self.confirm(session, &format!("password={PASSWORD}")).await;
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
        let code = app.unwrap().generate_current().unwrap();
        let page = self
            .post(
                "/account/two-factor/confirm",
                session,
                &format!("code={code}"),
            )
            .await;
        assert!(page.location.contains("ok="), "{}", page.location);
        codes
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
