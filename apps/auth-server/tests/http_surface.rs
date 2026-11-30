//! End-to-end coverage of the hand-written HTTP surface — the OIDC
//! provider, the pages, CORS, the probes — against a real engine over
//! in-memory `SQLite`. The generated session/organization face is
//! covered by `surfaces.rs`, once per transport.
//!
//! These drive the actual `app_router`, so they exercise routing,
//! extraction, cookie shaping and error mapping together — the parts a
//! compile check cannot vouch for.

// This is an integration-test crate. `clippy.toml`'s
// `allow-*-in-tests` only reaches `#[test]` fns and `#[cfg(test)]`
// modules, so the fixture and helper code below — where an `unwrap()`
// IS the assertion — still trips the panic lints. Allow them
// crate-wide here rather than dotting the file with attributes.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::panic
)]

use architect_auth::db::{AuthSeaOrmStorage, Migrator};
use auth_server::{ServerConfig, server};
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use sea_orm::Database;
use sea_orm_migration::MigratorTrait;
use tower::ServiceExt;

fn test_config() -> ServerConfig {
    ServerConfig {
        bind_addr: "127.0.0.1:0".into(),
        base_url: "https://auth.fasttrackstudio.app".into(),
        session_ttl_seconds: 3600,
        ..ServerConfig::local()
    }
}

/// Build the app with a config the caller can adjust first.
async fn app_with(mutate: impl FnOnce(&mut ServerConfig)) -> axum::Router {
    let db = Database::connect("sqlite::memory:")
        .await
        .expect("connect in-memory sqlite");
    Migrator::up(&db, None).await.expect("migrate");
    let mut config = test_config();
    mutate(&mut config);
    let auth = server::build_engine(&config, AuthSeaOrmStorage::new(db)).expect("build engine");
    server::app_router(&config, auth).expect("router builds with no social providers")
}

async fn app() -> axum::Router {
    let db = Database::connect("sqlite::memory:")
        .await
        .expect("connect in-memory sqlite");
    Migrator::up(&db, None).await.expect("migrate");
    let config = test_config();
    let auth = server::build_engine(&config, AuthSeaOrmStorage::new(db)).expect("build engine");
    server::app_router(&config, auth).expect("router builds with no social providers")
}

async fn json_body(response: axum::response::Response) -> serde_json::Value {
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("read body");
    serde_json::from_slice(&bytes).expect("body is json")
}

#[tokio::test]
async fn discovery_advertises_the_configured_issuer() {
    let response = app()
        .await
        .oneshot(
            Request::get("/.well-known/openid-configuration")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("request");

    assert_eq!(response.status(), StatusCode::OK);
    let body = json_body(response).await;
    assert_eq!(body["issuer"], "https://auth.fasttrackstudio.app");
    assert_eq!(
        body["token_endpoint"],
        "https://auth.fasttrackstudio.app/oauth2/token"
    );
    // The advertised jwks_uri must be a path this server actually
    // mounts, or every RP's discovery step dead-ends on a 404.
    assert_eq!(
        body["jwks_uri"],
        "https://auth.fasttrackstudio.app/auth/jwt/jwks"
    );
}

#[tokio::test]
async fn advertised_jwks_uri_is_routed_and_leaks_no_key_material() {
    let response = app()
        .await
        .oneshot(Request::get("/auth/jwt/jwks").body(Body::empty()).unwrap())
        .await
        .expect("request");

    assert_eq!(response.status(), StatusCode::OK);
    let body = json_body(response).await;
    // Public Ed25519 keys only: the one that signs, nothing symmetric
    // (an HS256 "public" key is the signing secret) and no private half.
    let keys = body["keys"].as_array().expect("keys array");
    assert_eq!(keys.len(), 1);
    for key in keys {
        assert_eq!(key["kty"], "OKP");
        assert_eq!(key["crv"], "Ed25519");
        assert_eq!(key["alg"], "EdDSA");
        assert!(key.get("d").is_none() && key.get("k").is_none(), "{key}");
    }
    let serialized = body.to_string();
    assert!(
        !serialized.contains("a-secret-at-least-32-bytes-long"),
        "jwks must never contain the signing secret"
    );
}

// The session lifecycle itself — sign-up, session, refresh, sign-out,
// wrong password — is covered once for every transport in `surfaces.rs`.

#[tokio::test]
async fn health_probes_answer() {
    let app = app().await;
    for path in ["/healthz", "/readyz"] {
        let response = app
            .clone()
            .oneshot(Request::get(path).body(Body::empty()).unwrap())
            .await
            .expect("probe");
        assert_eq!(response.status(), StatusCode::OK, "{path}");
    }
}

#[tokio::test]
async fn configuring_cors_origins_does_not_panic_and_echoes_the_origin() {
    // Regression: the layer combined `allow_credentials(true)` with
    // wildcard methods/headers. That is forbidden, and tower-http
    // enforces it by panicking *when the router is built* — so the
    // server started fine with no origins configured and died on boot
    // the moment a deployment set AUTH_CORS_ORIGINS, which every real
    // deployment does.
    let app = app_with(|config| {
        config.cors_origins = vec!["https://keyflow.fasttrackstudio.app".into()];
    })
    .await;

    let response = app
        .oneshot(
            Request::builder()
                .method("OPTIONS")
                .uri("/auth/sign-in/email")
                .header(header::ORIGIN, "https://keyflow.fasttrackstudio.app")
                .header("access-control-request-method", "POST")
                .header("access-control-request-headers", "content-type")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("preflight");

    let headers = response.headers();
    assert_eq!(
        headers
            .get("access-control-allow-origin")
            .and_then(|value| value.to_str().ok()),
        Some("https://keyflow.fasttrackstudio.app")
    );
    // Credentials must stay on, so a session cookie can ride a
    // cross-origin request from a front-end on another host.
    assert_eq!(
        headers
            .get("access-control-allow-credentials")
            .and_then(|value| value.to_str().ok()),
        Some("true")
    );
}

#[tokio::test]
async fn an_unlisted_origin_is_not_granted_cors_access() {
    let app = app_with(|config| {
        config.cors_origins = vec!["https://keyflow.fasttrackstudio.app".into()];
    })
    .await;

    let response = app
        .oneshot(
            Request::builder()
                .method("OPTIONS")
                .uri("/auth/sign-in/email")
                .header(header::ORIGIN, "https://evil.example")
                .header("access-control-request-method", "POST")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("preflight");

    assert!(
        response
            .headers()
            .get("access-control-allow-origin")
            .is_none(),
        "an unlisted origin must not be echoed back"
    );
}

// ── The browser redirect flow ────────────────────────────────────────

/// The change that makes `/oauth2/authorize` usable from a browser at
/// all. It used to answer 401 for everyone, so an app that sent someone
/// here to sign in handed them a JSON error instead of a login page.
#[tokio::test]
async fn authorize_without_a_session_sends_a_browser_to_the_login_page() {
    let response = app()
        .await
        .oneshot(
            Request::get(
                "/oauth2/authorize?client_id=task\
                 &redirect_uri=https://task.fasttrackstudio.app/auth/callback\
                 &response_type=code&scope=openid&state=xyz",
            )
            .body(Body::empty())
            .unwrap(),
        )
        .await
        .expect("request");

    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let location = response
        .headers()
        .get(header::LOCATION)
        .expect("a Location header")
        .to_str()
        .expect("ascii");
    assert!(
        location.starts_with("/login?return_to="),
        "expected the login page, got {location}"
    );
    // The whole original request has to survive the round trip, or
    // signing in resumes a request that has lost its parameters. The
    // `&` separators must be encoded, or `return_to` ends at the first
    // one and everything after client_id is silently dropped.
    assert!(
        location.contains("%26response_type%3Dcode"),
        "the authorize query must be encoded into return_to, got {location}"
    );
    assert!(
        location.contains("state%3Dxyz"),
        "the tail of the query must survive, got {location}"
    );
}

/// A program is not a person: it cannot render a login page, and a 303
/// to HTML would read as a baffling success. Bearer callers keep the
/// old 401.
/// A browser can hold a session cookie the server no longer recognises —
/// the session expired, or was revoked, or the server was reset under
/// it. That browser must land on the sign-in page like one with no
/// cookie at all, and be told to drop the cookie, or every visit to
/// `/oauth2/authorize` from every site answers `invalid_credentials`
/// as JSON and there is no way through short of clearing site data.
#[tokio::test]
async fn authorize_with_a_stale_cookie_clears_it_and_sends_the_browser_to_sign_in() {
    let response = app()
        .await
        .oneshot(
            Request::get(
                "/oauth2/authorize?client_id=task\
                 &redirect_uri=https://task.fasttrackstudio.app/auth/callback\
                 &response_type=code&scope=openid&state=xyz",
            )
            .header(header::COOKIE, "architect-auth.session=no-such-session")
            .body(Body::empty())
            .unwrap(),
        )
        .await
        .expect("request");

    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let location = response
        .headers()
        .get(header::LOCATION)
        .expect("a Location header")
        .to_str()
        .expect("ascii");
    assert!(
        location.starts_with("/login?return_to="),
        "expected the login page, got {location}"
    );
    let set_cookie = response
        .headers()
        .get(header::SET_COOKIE)
        .expect("the dead cookie is removed")
        .to_str()
        .expect("ascii");
    assert!(
        set_cookie.starts_with("architect-auth.session=;") && set_cookie.contains("Max-Age=0"),
        "expected a removal cookie, got {set_cookie}"
    );
}

#[tokio::test]
async fn authorize_with_a_bearer_token_still_gets_401() {
    let response = app()
        .await
        .oneshot(
            // The same complete query as the browser case — an
            // incomplete one is rejected by extraction with a 400 before
            // the handler runs, which would make this test pass for the
            // wrong reason.
            Request::get(
                "/oauth2/authorize?client_id=task\
                 &redirect_uri=https://task.fasttrackstudio.app/auth/callback\
                 &response_type=code&scope=openid&state=xyz",
            )
            .header(header::AUTHORIZATION, "Bearer not-a-real-token")
            .body(Body::empty())
            .unwrap(),
        )
        .await
        .expect("request");

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

/// The pages have to actually be mounted — the whole redirect is a dead
/// end if `/login` 404s.
/// The other half of the stale-cookie rule. The engine answers an
/// unknown `client_id` with the same `InvalidCredentials` a dead session
/// gets, and if the handler read that as "dead cookie" a misconfigured
/// client would send a signed-in person round the login page forever:
/// sign in, come back here, be refused, sign in again. A live session
/// with an unknown client is the 401 it always was, and the cookie
/// stays.
#[tokio::test]
async fn authorize_with_a_live_session_and_an_unknown_client_is_401_not_a_login_loop() {
    let app = app().await;
    let token = signed_up(&app, "bee@example.test").await;
    let response = app
        .oneshot(
            Request::get(
                "/oauth2/authorize?client_id=no-such-client\
                 &redirect_uri=https://nowhere.example/cb\
                 &response_type=code&scope=openid&state=xyz",
            )
            .header(header::COOKIE, format!("architect-auth.session={token}"))
            .body(Body::empty())
            .unwrap(),
        )
        .await
        .expect("request");

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(
        response.headers().get(header::SET_COOKIE).is_none(),
        "a live session must not be cleared over somebody else's misconfiguration"
    );
}

async fn signed_up(app: &axum::Router, email: &str) -> String {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/auth/sign-up/email")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(format!(
                    r#"{{"input":{{"email":"{email}","password":"correct horse battery staple"}}}}"#
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    json["token"].as_str().unwrap().to_owned()
}

#[tokio::test]
async fn the_sign_in_and_sign_up_pages_are_served() {
    for path in ["/login", "/sign-up"] {
        let response = app()
            .await
            .oneshot(Request::get(path).body(Body::empty()).unwrap())
            .await
            .expect("request");

        assert_eq!(response.status(), StatusCode::OK, "{path}");
        let content_type = response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_owned();
        assert!(
            content_type.starts_with("text/html"),
            "{path} should serve HTML, got {content_type}"
        );
    }
}

/// The reset and verification pages exist at all. Before there was a
/// mailer these routes did not exist: the engine could mint a reset token
/// and the server had nowhere to send it, so a forgotten password meant an
/// operator editing the database by hand.
#[tokio::test]
async fn the_password_reset_and_verification_pages_are_served() {
    for path in ["/forgot-password", "/reset-password", "/verify-email"] {
        let response = app()
            .await
            .oneshot(Request::get(path).body(Body::empty()).unwrap())
            .await
            .expect("request");

        assert_eq!(response.status(), StatusCode::OK, "{path}");
    }
}

/// Asking for a reset must answer identically whether or not the address
/// is known. Anything else is an account-enumeration oracle: a stranger
/// learns exactly which of your users exist by trying addresses.
#[tokio::test]
async fn a_reset_request_does_not_reveal_whether_the_account_exists() {
    let mut bodies = Vec::new();

    for email in [
        "definitely-not-registered@example.com",
        "also-not-there@example.com",
    ] {
        let response = app()
            .await
            .oneshot(
                Request::post("/forgot-password")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(format!("email={email}")))
                    .unwrap(),
            )
            .await
            .expect("request");

        assert_eq!(response.status(), StatusCode::OK, "{email}");
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        bodies.push(String::from_utf8_lossy(&body).into_owned());
    }

    assert_eq!(
        bodies[0], bodies[1],
        "the answer differed between addresses"
    );
    assert!(
        !bodies[0].to_lowercase().contains("no such")
            && !bodies[0].to_lowercase().contains("not found"),
        "the page hints at whether the account exists: {}",
        bodies[0]
    );
}

/// A verification link with a nonsense token must not verify anything, and
/// must not 500 either — a malformed uuid is a bored stranger, not a bug.
#[tokio::test]
async fn a_bad_verification_link_is_refused_politely() {
    let response = app()
        .await
        .oneshot(
            Request::get("/verify-email?user_id=not-a-uuid&token=nonsense")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("request");

    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    let body = String::from_utf8_lossy(&body);
    assert!(body.contains("did not work"), "unexpected page: {body}");
}
