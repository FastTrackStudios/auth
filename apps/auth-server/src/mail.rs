//! Outgoing mail.
//!
//! `architect-auth` is deliberately delivery-agnostic: every flow that
//! needs to reach a person — email verification, password reset, the email
//! OTP — mints a token and *returns* it to the caller. The engine never
//! sends anything and has no mailer trait. That is the right split: a
//! library has no business owning an SMTP connection, and an embedder that
//! already has a mail pipeline should use it.
//!
//! It does mean a deployment without this module has flows that cannot
//! complete. Before it existed the issuer could create a password-reset
//! token and then drop it on the floor, which is why there was no
//! forgot-password route at all: there was nowhere for the token to go.
//!
//! Configuration is optional. With no SMTP host set the mailer runs in
//! **log mode** — it records what it would have sent, at INFO, including
//! the link — so local development and a first deploy work without
//! credentials. That is a development convenience and a production
//! hazard: a log-mode server in production silently fails to deliver
//! anything while looking healthy, so `is_live()` is surfaced at startup.

use lettre::message::header::ContentType;
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};

/// Everything needed to send, or the absence of it.
#[derive(Clone, Debug, auth_macros::Config)]
#[config(prefix = "AUTH_SMTP")]
pub struct MailConfig {
    /// SMTP host. `None` puts the mailer in log mode.
    pub host: Option<String>,
    #[config(default = 587u16)]
    pub port: u16,
    pub username: Option<String>,
    /// Same `_FILE` indirection as `AUTH_SECRET`: a mounted file does not
    /// appear in `kubectl describe pod`.
    #[config(secret)]
    pub password: Option<String>,
    /// Envelope and header `From`. Must be an address the provider has
    /// been told this server may send as, or everything bounces.
    #[config(env = "AUTH_MAIL_FROM", default = "noreply@localhost")]
    pub from: String,
    /// The externally visible origin, used to build the links in mail.
    /// Must be the public URL — a link to the pod address helps nobody.
    /// Copied from `AUTH_BASE_URL` by `ServerConfig::load`.
    #[config(skip)]
    pub base_url: String,
}

#[derive(Clone)]
pub struct Mailer {
    config: MailConfig,
    transport: Option<AsyncSmtpTransport<Tokio1Executor>>,
}

#[derive(Debug, thiserror::Error)]
pub enum MailError {
    #[error("smtp transport could not be built: {0}")]
    Transport(#[from] lettre::transport::smtp::Error),
    #[error("message could not be built: {0}")]
    Build(#[from] lettre::error::Error),
    #[error("address is not valid: {0}")]
    Address(#[from] lettre::address::AddressError),
}

impl Mailer {
    pub fn new(config: MailConfig) -> Result<Self, MailError> {
        let transport = match config.host.as_deref() {
            None => None,
            Some(host) => {
                // STARTTLS on the submission port, which is what every
                // transactional provider expects; `relay` refuses to fall
                // back to plaintext, so a downgrade fails loudly rather
                // than shipping credentials in the clear.
                let mut builder =
                    AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(host)?.port(config.port);
                if let (Some(user), Some(pass)) = (&config.username, &config.password) {
                    builder = builder.credentials(Credentials::new(user.clone(), pass.clone()));
                }
                Some(builder.build())
            }
        };
        Ok(Self { config, transport })
    }

    /// A mailer that only ever logs, which cannot fail to build.
    ///
    /// The `None` host arm of [`Mailer::new`] builds no transport and so
    /// has nothing to fail at — but that is a fact about the body of a
    /// function returning `Result`, and three call sites were asserting
    /// it with `.expect("a mailer with no host cannot fail to build")`.
    /// Naming the infallible case makes it infallible in the type.
    #[must_use]
    pub fn log_only(config: MailConfig) -> Self {
        Self {
            config: MailConfig {
                host: None,
                ..config
            },
            transport: None,
        }
    }

    /// Whether mail will actually leave the building.
    #[must_use]
    pub const fn is_live(&self) -> bool {
        self.transport.is_some()
    }

    /// Absolute link into this server, for use in mail.
    #[must_use]
    pub fn link(&self, path: &str) -> String {
        format!("{}{}", self.config.base_url.trim_end_matches('/'), path)
    }

    pub async fn send(&self, to: &str, subject: &str, body: String) -> Result<(), MailError> {
        let Some(transport) = &self.transport else {
            // Deliberately logs the whole body: in log mode the operator
            // IS the mail transport, and a verification link they cannot
            // read is useless.
            tracing::info!(
                target: "auth_server::mail",
                to, subject, body, "mail not sent (no SMTP host configured)"
            );
            return Ok(());
        };

        let message = Message::builder()
            .from(self.config.from.parse()?)
            .to(to.parse()?)
            .subject(subject)
            .header(ContentType::TEXT_PLAIN)
            .body(body)?;

        match transport.send(message).await {
            Ok(_) => {
                tracing::info!(target: "auth_server::mail", to, subject, "sent");
                Ok(())
            }
            Err(err) => {
                // Never fatal to the caller. A sign-up that succeeded must
                // not be reported as failed because the mail provider had
                // a bad minute — the account exists, and the person can
                // ask for another link.
                tracing::error!(target: "auth_server::mail", to, subject, %err, "send failed");
                Err(err.into())
            }
        }
    }

    pub async fn send_email_verification(&self, to: &str, user_id: uuid::Uuid, token: &str) {
        let link = self.link(&format!(
            "/verify-email?user_id={user_id}&token={}",
            urlencode(token)
        ));
        let body = format!(
            "Confirm your FastTrackStudio account by opening this link:\n\n\
             {link}\n\n\
             It is valid for a limited time. If you did not create an account, \
             you can ignore this message — nothing will happen until the link \
             is opened.\n"
        );
        let _ = self
            .send(to, "Confirm your FastTrackStudio account", body)
            .await;
    }

    /// A one-click sign-in link.
    pub async fn send_magic_link(&self, to: &str, url: &str) {
        let body = format!(
            "Open this link to sign in to FastTrackStudio:\n\n\
             {url}\n\n\
             It works once and expires shortly. If you did not ask to sign \
             in, ignore this message — nothing happens until the link is \
             opened.\n"
        );
        let _ = self.send(to, "Sign in to FastTrackStudio", body).await;
    }

    /// A short code to type back into a sign-in page.
    pub async fn send_login_code(&self, to: &str, code: &str) {
        // The code is in the subject as well as the body: on a phone
        // that is what shows in the notification, which is the whole
        // reason to prefer a code over a link.
        let body = format!(
            "Your FastTrackStudio sign-in code is:\n\n\
             {code}\n\n\
             It expires shortly and works once. If you did not ask to sign \
             in, ignore this message.\n"
        );
        let _ = self
            .send(to, &format!("{code} is your sign-in code"), body)
            .await;
    }

    /// That an administrator turned the account's second factor off.
    pub async fn send_second_factor_off(&self, to: &str) {
        let page = self.link("/account/two-factor");
        let body = format!(
            "An administrator turned off two-factor for your FastTrackStudio \
             account. Your password alone signs you in now. You can turn it \
             on again here:\n\n\
             {page}\n\n\
             If you did not ask for this, change your password and turn \
             two-factor on again.\n"
        );
        let _ = self
            .send(
                to,
                "Two-factor is off for your FastTrackStudio account",
                body,
            )
            .await;
    }

    pub async fn send_password_reset(&self, to: &str, token: &str) {
        let link = self.link(&format!(
            "/reset-password?email={}&token={}",
            urlencode(to),
            urlencode(token)
        ));
        let body = format!(
            "Someone asked to reset the password for this FastTrackStudio \
             account. Open this link to choose a new one:\n\n\
             {link}\n\n\
             If that was not you, ignore this message. Your password has not \
             been changed, and nothing happens until the link is opened.\n"
        );
        let _ = self
            .send(to, "Reset your FastTrackStudio password", body)
            .await;
    }
}

/// Percent-encode a value going into a query parameter.
///
/// A token that happens to contain `&` or `+` would otherwise silently
/// truncate the link and strand someone mid-reset.
fn urlencode(value: &str) -> String {
    architect_auth::percent::encode_component(value)
}

/// The mailer, as `auth-ui`'s sign-in pages want it.
///
/// A thin adapter rather than `auth-ui` depending on lettre: that crate
/// renders pages and should not grow an SMTP stack to do it.
#[async_trait::async_trait]
impl auth_ui::mailer::LoginMailer for Mailer {
    async fn send_magic_link(&self, to: &str, url: &str) {
        Self::send_magic_link(self, to, url).await;
    }

    async fn send_login_code(&self, to: &str, code: &str) {
        Self::send_login_code(self, to, code).await;
    }

    async fn send_second_factor_off(&self, to: &str) {
        Self::send_second_factor_off(self, to).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> MailConfig {
        MailConfig {
            host: None,
            port: 587,
            username: None,
            password: None,
            from: "noreply@example.com".into(),
            base_url: "https://auth.example.com/".into(),
        }
    }

    #[test]
    fn without_a_host_the_mailer_is_not_live() {
        let mailer = Mailer::new(config()).expect("build");
        assert!(!mailer.is_live());
    }

    #[test]
    fn links_are_absolute_and_do_not_double_the_slash() {
        let mailer = Mailer::new(config()).expect("build");
        assert_eq!(
            mailer.link("/verify-email?x=1"),
            "https://auth.example.com/verify-email?x=1"
        );
    }

    /// A token is opaque and may contain anything. If it reaches the link
    /// unencoded, the query truncates at the first `&` and the person is
    /// sent to a reset page missing the token that authorises it.
    #[test]
    fn tokens_are_encoded_into_the_link() {
        assert_eq!(urlencode("a&b=c+d"), "a%26b%3Dc%2Bd");
        assert_eq!(urlencode("plain-token_123"), "plain-token_123");
    }
}
