//! The issuer's tokens as a relying party that checks them itself sees
//! them (drive#215, drive's `docs/auth.md`): signed `EdDSA` with a key the
//! JWKS publishes (found from discovery), verified here with a generic
//! JWT library and again with raw Ed25519, with the claims Drive needs to
//! decide without asking (`email`, `orgs`); tokens signed HS256 before
//! the switch still accepted; no algorithm but the key's own; and device
//! statements (drive#183) signed with the same keys.

// An integration-test crate: an `unwrap()` here IS the assertion (see
// `http_surface.rs`).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use architect_auth::OidcClientConfig;
use architect_auth::db::{AuthSeaOrmStorage, Migrator};
use auth_client::oidc::{self, Pkce};
use auth_server::{ServerConfig, server};
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use sea_orm::Database;
use sea_orm_migration::MigratorTrait;
use serde_json::{Value, json};
use tower::ServiceExt;

const ISSUER: &str = "https://auth.fasttrackstudio.app";
/// The audience of every access token (the engine's default).
const AUDIENCE: &str = "architect-auth";
const REDIRECT: &str = "https://fasttrackstudio.app/drive/auth/callback";
/// `ServerConfig::local()`'s secret: what the HS256 tokens of before were
/// signed with (kid `primary`).
const LOCAL_SECRET: &str = "a-secret-at-least-32-bytes-long!!";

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

async fn app_with(accept_hs256: bool) -> axum::Router {
    let db = Database::connect("sqlite::memory:")
        .await
        .expect("connect in-memory sqlite");
    Migrator::up(&db, None).await.expect("migrate");
    let config = ServerConfig {
        bind_addr: "127.0.0.1:0".into(),
        base_url: ISSUER.into(),
        session_ttl_seconds: 3600,
        jwt_accept_hs256: accept_hs256,
        oidc_clients: vec![client("drive", true), client("elsewhere", false)],
        ..ServerConfig::local()
    };
    let auth = server::build_engine(&config, AuthSeaOrmStorage::new(db)).expect("build engine");
    server::app_router(&config, auth).expect("router builds")
}

async fn app() -> axum::Router {
    app_with(true).await
}

async fn send(app: &axum::Router, request: Request<Body>) -> (StatusCode, String, String) {
    let response = app.clone().oneshot(request).await.expect("request");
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
    (
        status,
        String::from_utf8_lossy(&bytes).into_owned(),
        location,
    )
}

/// A new account: its session token and the sign-up answer.
async fn signed_up(app: &axum::Router, email: &str) -> (String, Value) {
    let (status, body, _) = send(
        app,
        Request::post("/auth/sign-up/email")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(format!(
                r#"{{"input":{{"email":"{email}","password":"correct horse battery staple"}}}}"#
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "sign up {email}: {body}");
    let json: Value = serde_json::from_str(&body).unwrap();
    (
        json["token"].as_str().expect("a session token").to_owned(),
        json,
    )
}

/// `client_id`'s access token from the code flow a browser goes through.
async fn access_token(app: &axum::Router, session: &str, client_id: &str) -> String {
    let pkce = Pkce::from_entropy([7; 32], [9; 16]);
    let url = oidc::authorize_url("", client_id, REDIRECT, &pkce, oidc::DEFAULT_SCOPE);
    let (status, body, location) = send(
        app,
        Request::get(url)
            .header(header::COOKIE, format!("architect-auth.session={session}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER, "authorize: {body}");
    let code = location
        .split(['?', '&'])
        .find_map(|kv| kv.strip_prefix("code="))
        .unwrap_or_else(|| panic!("no code in {location}"));
    let (status, body, _) = send(
        app,
        Request::post(oidc::TOKEN_PATH)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(oidc::token_request_body(
                client_id, REDIRECT, code, &pkce,
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "token: {body}");
    oidc::access_token_from(&body).expect("an access token")
}

async fn post_json(
    app: &axum::Router,
    path: &str,
    token: &str,
    body: Value,
) -> (StatusCode, Value) {
    let (status, body, _) = send(
        app,
        Request::post(path)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::from(body.to_string()))
            .unwrap(),
    )
    .await;
    (status, serde_json::from_str(&body).unwrap_or(Value::Null))
}

async fn get_json(app: &axum::Router, path: &str, token: Option<&str>) -> (StatusCode, Value) {
    let mut request = Request::get(path);
    if let Some(token) = token {
        request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    let (status, body, _) = send(app, request.body(Body::empty()).unwrap()).await;
    (status, serde_json::from_str(&body).unwrap_or(Value::Null))
}

/// The key set, found the way a relying party finds it: discovery's
/// `jwks_uri`.
async fn jwks(app: &axum::Router) -> (Value, JwkSet) {
    let (status, discovery) = get_json(app, "/.well-known/openid-configuration", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        discovery["id_token_signing_alg_values_supported"],
        json!(["EdDSA"])
    );
    let path = discovery["jwks_uri"]
        .as_str()
        .unwrap()
        .strip_prefix(ISSUER)
        .unwrap()
        .to_owned();
    let (status, raw) = get_json(app, &path, None).await;
    assert_eq!(status, StatusCode::OK);
    let set: JwkSet = serde_json::from_value(raw.clone()).expect("a JWK set");
    (raw, set)
}

/// `token` verified as Drive will: the key its `kid` names in the JWKS,
/// `EdDSA` only, the issuer and `audience`.
fn verify(set: &JwkSet, token: &str, audience: &str) -> Value {
    let header = jsonwebtoken::decode_header(token).unwrap();
    assert_eq!(header.alg, Algorithm::EdDSA);
    let kid = header.kid.expect("a kid");
    let jwk = set.find(&kid).expect("the kid is published");
    let key = DecodingKey::from_jwk(jwk).unwrap();
    let mut validation = Validation::new(Algorithm::EdDSA);
    validation.set_issuer(&[ISSUER]);
    validation.set_audience(&[audience]);
    let claims = jsonwebtoken::decode::<Value>(token, &key, &validation)
        .expect("verifies with the published key")
        .claims;
    // And by hand, with nothing but the JWK's `x` and Ed25519.
    let x = jwk_x(set, &kid);
    let (signed, signature) = token.rsplit_once('.').unwrap();
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, x)
        .verify(
            signed.as_bytes(),
            &URL_SAFE_NO_PAD.decode(signature).unwrap(),
        )
        .expect("a valid Ed25519 signature");
    claims
}

fn jwk_x(set: &JwkSet, kid: &str) -> Vec<u8> {
    let jwk = serde_json::to_value(set.find(kid).unwrap()).unwrap();
    assert_eq!(jwk["kty"], "OKP");
    assert_eq!(jwk["crv"], "Ed25519");
    URL_SAFE_NO_PAD.decode(jwk["x"].as_str().unwrap()).unwrap()
}

fn payload(token: &str) -> Value {
    let part = token.split('.').nth(1).unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).unwrap()).unwrap()
}

async fn create_org(app: &axum::Router, token: &str, name: &str) {
    let request: Value =
        serde_json::from_str(&auth_client::orgs::create_request(name).unwrap()).unwrap();
    let (status, body) = post_json(app, auth_client::orgs::CREATE_PATH, token, request).await;
    assert_eq!(status, StatusCode::OK, "create {name}: {body}");
}

/// `(slug, role)` of every org `organization/list` answers `token`.
async fn listed_orgs(app: &axum::Router, token: &str) -> Vec<(String, String)> {
    let (status, listed) = post_json(app, "/auth/organization/list", token, json!({})).await;
    assert_eq!(status, StatusCode::OK, "list: {listed}");
    let mut orgs: Vec<_> = listed
        .as_array()
        .unwrap()
        .iter()
        .map(|b| {
            (
                b["organization"]["slug"].as_str().unwrap().to_owned(),
                b["membership"]["role"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    orgs.sort();
    orgs
}

fn claimed_orgs(claims: &Value) -> Vec<(String, String)> {
    let mut orgs: Vec<_> = claims["orgs"]
        .as_array()
        .expect("an orgs claim")
        .iter()
        .map(|o| {
            assert!(o["id"].as_str().is_some_and(|id| !id.is_empty()));
            (
                o["slug"].as_str().unwrap().to_owned(),
                o["role"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    orgs.sort();
    orgs
}

// r[verify auth.jwt.vouched-claims]
// r[verify auth.oidc.jwks]
#[tokio::test]
async fn an_access_token_verifies_against_the_published_jwks_and_says_who_and_which_orgs() {
    let app = app().await;
    let (session, signup) = signed_up(&app, "ada@example.com").await;
    let first = access_token(&app, &session, "drive").await;
    create_org(&app, &first, "Adult Jam").await;
    create_org(&app, &first, "Days to Praise").await;
    // The orgs are the ones at minting: a token minted after.
    let token = access_token(&app, &session, "drive").await;

    let (raw, set) = jwks(&app).await;
    // Only public Ed25519 keys: no symmetric material, ever.
    for key in raw["keys"].as_array().unwrap() {
        assert_eq!(key["kty"], "OKP");
        assert_eq!(key["alg"], "EdDSA");
        assert_eq!(key["use"], "sig");
        assert!(key.get("k").is_none() && key.get("d").is_none(), "{key}");
    }
    assert!(!raw.to_string().contains(LOCAL_SECRET));

    let claims = verify(&set, &token, AUDIENCE);
    assert_eq!(claims["iss"], ISSUER);
    assert_eq!(claims["sub"], signup["user"]["id"]);
    assert_eq!(claims["client_id"], "drive");
    assert_eq!(claims["token_use"], "access");
    assert!(claims["grant"].as_str().is_some());
    assert_eq!(claims["scope"], oidc::DEFAULT_SCOPE);
    assert_eq!(claims["email"], "ada@example.com");
    assert_eq!(claims["email_verified"], false);
    assert!(claims.get("extra").is_none(), "claims are flat: {claims}");
    let exp = claims["exp"].as_i64().unwrap();
    let iat = claims["iat"].as_i64().unwrap();
    assert!(exp > iat && exp - iat <= 3600);

    // The orgs claim is what organization/list answers the same token.
    let orgs = claimed_orgs(&claims);
    assert_eq!(
        orgs,
        [
            ("adult-jam".to_owned(), "owner".to_owned()),
            ("days-to-praise".to_owned(), "owner".to_owned())
        ]
    );
    assert_eq!(orgs, listed_orgs(&app, &token).await);

    // And the token still works everywhere it did.
    let (status, info) = get_json(&app, "/oauth2/userinfo", Some(&token)).await;
    assert_eq!(status, StatusCode::OK, "{info}");
    assert_eq!(info["email"], "ada@example.com");
}

#[tokio::test]
async fn a_third_partys_token_carries_no_orgs() {
    let app = app().await;
    let (session, _) = signed_up(&app, "ada@example.com").await;
    let first = access_token(&app, &session, "drive").await;
    create_org(&app, &first, "Adult Jam").await;

    let elsewhere = access_token(&app, &session, "elsewhere").await;
    let (_, set) = jwks(&app).await;
    let claims = verify(&set, &elsewhere, AUDIENCE);
    assert_eq!(claims["client_id"], "elsewhere");
    assert!(claims.get("orgs").is_none(), "{claims}");
    // organization/list does not answer it either.
    let (status, _) = post_json(&app, "/auth/organization/list", &elsewhere, json!({})).await;
    assert_ne!(status, StatusCode::OK);
}

/// What an access token looked like before the switch: the same claims,
/// nested under `extra`, HS256 with the server secret, kid `primary`.
fn as_before_the_switch(token: &str) -> String {
    let mut claims = payload(token);
    let object = claims.as_object_mut().unwrap();
    let mut extra = serde_json::Map::new();
    for name in ["scope", "client_id", "nonce", "grant", "token_use"] {
        if let Some(value) = object.remove(name) {
            extra.insert(name.into(), value);
        }
    }
    for name in ["email", "email_verified", "orgs"] {
        object.remove(name);
    }
    object.insert("extra".into(), Value::Object(extra));
    let mut header = Header::new(Algorithm::HS256);
    header.kid = Some("primary".into());
    jsonwebtoken::encode(
        &header,
        &claims,
        &EncodingKey::from_secret(LOCAL_SECRET.as_bytes()),
    )
    .unwrap()
}

#[tokio::test]
async fn a_token_signed_before_the_switch_keeps_working_until_hs256_is_turned_off() {
    for accept in [true, false] {
        let app = app_with(accept).await;
        let (session, _) = signed_up(&app, "ada@example.com").await;
        let token = access_token(&app, &session, "drive").await;
        create_org(&app, &token, "Adult Jam").await;
        let old = as_before_the_switch(&token);
        assert_eq!(payload(&old)["extra"]["token_use"], "access");

        let (status, info) = get_json(&app, "/oauth2/userinfo", Some(&old)).await;
        let (list_status, _) = post_json(&app, "/auth/organization/list", &old, json!({})).await;
        if accept {
            assert_eq!(status, StatusCode::OK, "{info}");
            assert_eq!(info["email"], "ada@example.com");
            assert_eq!(list_status, StatusCode::OK);
            assert_eq!(
                listed_orgs(&app, &old).await,
                [("adult-jam".to_owned(), "owner".to_owned())]
            );
        } else {
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{info}");
            assert_ne!(list_status, StatusCode::OK);
        }
    }
}

// r[verify auth.jwt.algorithms]
#[tokio::test]
async fn no_algorithm_but_the_keys_own_is_taken() {
    let app = app().await;
    let (session, _) = signed_up(&app, "ada@example.com").await;
    let token = access_token(&app, &session, "drive").await;
    let (_, set) = jwks(&app).await;
    let kid = jsonwebtoken::decode_header(&token).unwrap().kid.unwrap();
    let claims = payload(&token);

    // The public key as an HMAC secret, under the EdDSA kid (the classic
    // algorithm confusion), and HS256 with the server secret under it.
    let mut header = Header::new(Algorithm::HS256);
    header.kid = Some(kid.clone());
    let confused = jsonwebtoken::encode(
        &header,
        &claims,
        &EncodingKey::from_secret(&jwk_x(&set, &kid)),
    )
    .unwrap();
    let secret_under_ed_kid = jsonwebtoken::encode(
        &header,
        &claims,
        &EncodingKey::from_secret(LOCAL_SECRET.as_bytes()),
    )
    .unwrap();
    // `alg: none`, unsigned.
    let none = format!(
        "{}.{}.",
        URL_SAFE_NO_PAD.encode(json!({ "alg": "none", "kid": kid }).to_string()),
        token.split('.').nth(1).unwrap()
    );
    // EdDSA claimed under the shared-secret kid.
    let (head, rest) = token.split_once('.').unwrap();
    let mut ed_header: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(head).unwrap()).unwrap();
    ed_header["kid"] = json!("primary");
    let ed_under_hs_kid = format!("{}.{rest}", URL_SAFE_NO_PAD.encode(ed_header.to_string()));
    // A changed claim under a good signature.
    let mut tampered_claims = claims.clone();
    tampered_claims["sub"] = json!(uuid::Uuid::new_v4().to_string());
    let (signed, signature) = token.rsplit_once('.').unwrap();
    let tampered = format!(
        "{}.{}.{signature}",
        signed.split('.').next().unwrap(),
        URL_SAFE_NO_PAD.encode(tampered_claims.to_string())
    );

    for (what, forged) in [
        ("hmac with the public key", confused),
        ("hmac under the ed kid", secret_under_ed_kid),
        ("alg none", none),
        ("ed under the hs kid", ed_under_hs_kid),
        ("tampered claims", tampered),
    ] {
        let (status, _) = get_json(&app, "/oauth2/userinfo", Some(&forged)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{what}");
    }
    let (status, _) = get_json(&app, "/oauth2/userinfo", Some(&token)).await;
    assert_eq!(status, StatusCode::OK);
}

// r[verify auth.jwt.device-statement]
#[tokio::test]
async fn a_device_statement_vouches_for_a_device_key_with_the_accounts_orgs() {
    let app = app().await;
    let (session, signup) = signed_up(&app, "ada@example.com").await;
    let token = access_token(&app, &session, "drive").await;
    create_org(&app, &token, "Adult Jam").await;
    let device_key = "5e".repeat(32);

    let (status, answer) = post_json(
        &app,
        "/auth/devices/statement",
        &token,
        json!({ "public_key": device_key }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let statement = answer["statement"].as_str().unwrap();
    let header = jsonwebtoken::decode_header(statement).unwrap();
    assert_eq!(header.typ.as_deref(), Some("device-statement+jwt"));
    assert_eq!(header.kid.as_deref(), answer["kid"].as_str());

    let (_, set) = jwks(&app).await;
    let claims = verify(&set, statement, "fts-device");
    assert_eq!(claims["sub"], signup["user"]["id"]);
    assert_eq!(claims["token_use"], "device");
    assert_eq!(claims["cnf"]["jwk"]["kty"], "OKP");
    assert_eq!(claims["cnf"]["jwk"]["crv"], "Ed25519");
    assert_eq!(
        URL_SAFE_NO_PAD
            .decode(claims["cnf"]["jwk"]["x"].as_str().unwrap())
            .unwrap(),
        vec![0x5e; 32]
    );
    assert_eq!(claimed_orgs(&claims), listed_orgs(&app, &token).await);
    let lifetime = claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap();
    assert_eq!(lifetime, 24 * 60 * 60);

    // A statement is not an access token, anywhere.
    let (status, _) = get_json(&app, "/oauth2/userinfo", Some(statement)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = post_json(&app, "/auth/organization/list", statement, json!({})).await;
    assert_ne!(status, StatusCode::OK);

    // A bearer only (a cookie would let any page get one), a real key,
    // and a token at all.
    let (status, _, _) = send(
        &app,
        Request::post("/auth/devices/statement")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::COOKIE, format!("architect-auth.session={session}"))
            .body(Body::from(json!({ "public_key": device_key }).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = post_json(
        &app,
        "/auth/devices/statement",
        &token,
        json!({ "public_key": "not-a-key" }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = post_json(
        &app,
        "/auth/devices/statement",
        "not-a-token",
        json!({ "public_key": device_key }),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}
