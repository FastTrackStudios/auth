//! **The `FastTrackStudio` identity server** — `architect-auth` as a
//! deployable service instead of an embedded library.
//!
//! `architect-auth` is a complete auth engine (password, OAuth, passkey,
//! 2FA, magic link, API keys, organizations, teams, and a working OIDC
//! provider), but it ships as a library with no way to *run* it: the
//! only wire surface is a vox RPC trait a host has to mount, and the
//! HTTP side is route metadata with no router behind it. Every app that
//! wanted auth therefore embedded its own copy and its own user store —
//! which is exactly why one account cannot span Task, Session, Signal,
//! Keyflow and Ignition.
//!
//! This crate closes that gap. It is both:
//!
//! * a **library** — [`server::build`] hands back a configured engine
//!   and a [`Host`](host::Host) you can turn into an axum
//!   [`Router`](axum::Router) and mount inside a larger app; and
//! * a **binary** (`auth-server`) — configuration from the environment,
//!   migrations on boot, listener, health probes.
//!
//! # Surfaces
//!
//! The services are declared once, as `#[auth_macros::service]` traits in
//! `auth-proto`, and every wire below is generated from them — nothing in
//! this crate hand-writes a route that mirrors an RPC method:
//!
//! | Path | Purpose |
//! |------|---------|
//! | `/vox` | vox RPC over WebSocket — the native path for the Rust apps |
//! | `POST /auth/<method>` | `AuthService` as HTTP+JSON — sign-up, sign-in, session, refresh, sign-out, profile |
//! | `POST /auth/organization/<method>` | `OrganizationService` as HTTP+JSON — orgs, members, invitations, roles |
//! | `POST /auth/devices/<method>` | `DeviceService` as HTTP+JSON — an account's devices and the org they share |
//! | `POST /auth/devices/app/{introduce,list,remove}` | an app's own devices on an account, each speaking by its key |
//! | `/.well-known/openid-configuration` | OIDC discovery |
//! | `/oauth2/{authorize,token,userinfo}` | OIDC provider |
//! | `/auth/jwt/jwks` (alias `/oauth2/jwks.json`) | the Ed25519 public keys access tokens are signed with |
//! | `POST /auth/devices/statement` | a device statement: the account vouches for a device key (drive#183) |
//! | `/auth/social/{github,google,tone3000}/{start,callback}` | social sign-in and account linking |
//! | `/auth/accounts`, `/auth/accounts/{provider}/unlink` | linked accounts |
//! | `/oauth2/linked-token` | a linked GitHub token for a relying party (see [`social`]) |
//! | `/login`, `/sign-up`, `/account`, … | hosted pages |
//! | `/health`, `/healthz`, `/readyz` | probes |
//!
//! Clients are generated too: `auth_proto::AuthServiceClient` (vox) and
//! `auth_proto::AuthServiceHttpClient` (HTTP), and the same pair for
//! organizations. `apps/auth-server/tests/surfaces.rs` drives one suite
//! through every transport.
//!
//! # Known limitations
//!
//! **Tokens are signed `EdDSA` (Ed25519).** The keys live in the database,
//! sealed with `AUTH_SECRET` (`architect_auth::signing_keys`), rotate on
//! their own (a new key is published a day before it signs; an old one
//! stays published until its last token has expired), and are published
//! at `/auth/jwt/jwks`, so a relying party verifies tokens offline. Tokens
//! signed HS256 before the switch verify until `AUTH_JWT_ACCEPT_HS256` is
//! turned off.
//!
//! **The wire surface is what the traits declare.** `architect-auth`'s
//! engine speaks ~150 commands; the three `#[auth_macros::service]` traits
//! expose the session, organization and device lifecycles. Exposing more is a
//! trait method away — both faces and both clients follow.

pub mod config;
pub mod dev;
pub mod env;
pub mod host;
pub mod mail;
pub mod oauth;
pub mod server;
pub mod social;
pub mod ui;

pub use config::{ConfigError, ServerConfig, SocialConfig, SocialProviderConfig};
pub use server::{
    AuthServer, VOX_SUBPROTOCOL, app_router, app_router_with_social, build, build_engine,
    http_router, serve, vox_router,
};
