//! `/account/confirm`: the password again, or a code sent to the account's
//! address, before a way to sign in is added or changed. See
//! `architect_auth::confirm`.

use architect_auth::confirm::ConfirmWith;
use architect_auth::proto::AuthFlowError;
use architect_auth::{AuthStorage, SendEmailOtp};
use axum::Form;
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse as _, Redirect, Response};
use dioxus::prelude::*;

use crate::UiState;
use crate::page::{Flash, flash_to, safe_path, sign_in_first, token_of};
use crate::profile::{FlashLine, message};
use crate::settings::Nav;

const PATH: &str = "/account/confirm";

#[derive(Debug, Default, serde::Deserialize)]
pub struct PageQuery {
    #[serde(default)]
    pub ok: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub return_to: Option<String>,
}

#[derive(Debug, serde::Deserialize)]
pub struct ConfirmForm {
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub return_to: Option<String>,
}

/// This page, and back to `return_to` afterwards.
#[must_use]
pub fn path(return_to: &str) -> String {
    let return_to = architect_auth::percent::encode_component(return_to);
    format!("{PATH}?return_to={return_to}")
}

/// What a page answers a refused change with: this page first where that is
/// what was missing, else the reason, on the page itself.
pub(crate) fn refused(page: &str, error: &AuthFlowError) -> Response {
    match error {
        AuthFlowError::VerificationRequired => Redirect::to(&path(page)).into_response(),
        error => flash_to(page, &Flash::Error(message(error))),
    }
}

/// `GET /account/confirm?return_to=…`
pub async fn page<S>(
    State(state): State<UiState<S>>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
) -> Response
where
    S: AuthStorage,
{
    let return_to = safe_path(q.return_to.as_deref());
    let Some(token) = token_of(&headers, &state.cookie) else {
        return sign_in_first(&path(&return_to));
    };
    let (Ok(with), Some(nav)) = (
        state.auth.confirm_with(&token).await,
        Nav::build(&state, &headers, PATH).await,
    ) else {
        return sign_in_first(&path(&return_to));
    };
    crate::settings::document(
        "Confirm it's you",
        "Confirm it's you",
        "Before a way into your account is added or changed.",
        &nav,
        rsx! {
            ConfirmView {
                with,
                return_to,
                flash: Flash::from_query(q.ok.as_deref(), q.error.as_deref()),
            }
        },
    )
}

/// `POST /account/confirm/send`: mail the code to the account's address.
pub async fn send<S>(
    State(state): State<UiState<S>>,
    headers: HeaderMap,
    Form(form): Form<ConfirmForm>,
) -> Response
where
    S: AuthStorage,
{
    let back = path(&safe_path(form.return_to.as_deref()));
    let Some(token) = token_of(&headers, &state.cookie) else {
        return sign_in_first(&back);
    };
    let email = match state.auth.confirm_with(&token).await {
        Ok(ConfirmWith::CodeTo(email)) => email,
        Ok(_) => return Redirect::to(&back).into_response(),
        Err(_) => return sign_in_first(&back),
    };
    flash_to(&back, &mail_code(&state, email).await)
}

/// Mail a code to `email`, and what to say about it.
pub(crate) async fn mail_code<S>(state: &UiState<S>, email: String) -> Flash
where
    S: AuthStorage,
{
    let sent = SendEmailOtp {
        email: email.clone(),
    };
    match state.auth.send_email_otp(sent).await {
        Ok(code) => {
            state.mailer.send_login_code(&email, &code.token).await;
            Flash::Ok("A code is on its way.".into())
        }
        Err(AuthFlowError::PermissionDenied) => {
            Flash::Error("A code was sent a moment ago. Check your inbox.".into())
        }
        Err(error) => Flash::Error(message(&error)),
    }
}

/// What to say of a refused password or code.
pub(crate) fn not_right(error: &AuthFlowError) -> Flash {
    Flash::Error(match error {
        AuthFlowError::InvalidCredentials => "That isn't right, or the code has expired.".into(),
        AuthFlowError::PermissionDenied => {
            "Too many wrong tries. Wait a few minutes and try again.".into()
        }
        error => message(error),
    })
}

/// `POST /account/confirm`
pub async fn confirm<S>(
    State(state): State<UiState<S>>,
    headers: HeaderMap,
    Form(form): Form<ConfirmForm>,
) -> Response
where
    S: AuthStorage,
{
    let return_to = safe_path(form.return_to.as_deref());
    let back = path(&return_to);
    let Some(token) = token_of(&headers, &state.cookie) else {
        return sign_in_first(&back);
    };
    // Only what was shown: the page it goes back to says what comes next.
    let shown = match form.password {
        Some(_) => "Password confirmed.",
        None => "Address confirmed.",
    };
    let answer = form.password.or(form.code).unwrap_or_default();
    match state.auth.confirm_session(&token, &answer).await {
        Ok(()) => flash_to(&return_to, &Flash::Ok(shown.into())),
        Err(AuthFlowError::SessionExpired) => sign_in_first(&back),
        Err(error) => flash_to(&back, &not_right(&error)),
    }
}

#[component]
fn ConfirmView(with: ConfirmWith, return_to: String, flash: Option<Flash>) -> Element {
    rsx! {
        FlashLine { flash }
        section { class: "panel",
            match with {
                ConfirmWith::Password => rsx! {
                    form { method: "post", action: "{PATH}", class: "stack",
                        input { r#type: "hidden", name: "return_to", value: "{return_to}" }
                        label { r#for: "password", "Your password" }
                        input { id: "password", name: "password", r#type: "password", required: true, autocomplete: "current-password", autofocus: true }
                        button { r#type: "submit", "Continue" }
                    }
                },
                ConfirmWith::CodeTo(email) => rsx! {
                    form { method: "post", action: "{PATH}/send", class: "stack",
                        input { r#type: "hidden", name: "return_to", value: "{return_to}" }
                        p { class: "hint", "This account has no password, so we send a code to {email}." }
                        button { r#type: "submit", "Send a code" }
                    }
                    form { method: "post", action: "{PATH}", class: "stack",
                        input { r#type: "hidden", name: "return_to", value: "{return_to}" }
                        label { r#for: "code", "Code" }
                        input { id: "code", name: "code", required: true, autocomplete: "one-time-code", autocapitalize: "characters", spellcheck: "false" }
                        button { r#type: "submit", "Continue" }
                    }
                },
                ConfirmWith::Nothing => rsx! {
                    p { class: "hint", "This account has no password and no address yet, so there is nothing to confirm it with. Add those on your profile first." }
                },
            }
        }
    }
}
