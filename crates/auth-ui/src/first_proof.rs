//! "Did you set this up?": asked once, of whoever comes in by mail to an
//! account whose address nobody had confirmed.
//!
//! See [`architect_auth::first_proof`]. Until this is answered nobody is
//! signed in and nothing in the account changes, so the page can be left.

use architect_auth::AuthStorage;
use architect_auth::first_proof::WaysIn;
use architect_auth::proto::AuthFlowError;
use axum::Form;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::Response;
use dioxus::prelude::*;

use crate::UiState;
use crate::login::{signed_in, user_agent};
use crate::page::{document, safe_path};

#[derive(Debug, serde::Deserialize)]
pub struct AnswerForm {
    pub ticket: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub return_to: Option<String>,
}

/// The question, for the holder of `ticket`.
pub(crate) async fn ask<S>(
    state: &UiState<S>,
    ticket: &str,
    return_to: &str,
    error: Option<String>,
) -> Response
where
    S: AuthStorage,
{
    let Ok((email, before)) = state.auth.set_up_before(ticket).await else {
        return closed(return_to);
    };
    document(
        "Did you set this up?",
        rsx! {
            AskView {
                email,
                password: before.password,
                before: listed(&before),
                ticket: ticket.to_owned(),
                return_to: return_to.to_owned(),
                error,
            }
        },
    )
}

/// `POST /login/keep`: "I set it up", with the password.
pub async fn keep<S>(
    State(state): State<UiState<S>>,
    headers: HeaderMap,
    Form(form): Form<AnswerForm>,
) -> Response
where
    S: AuthStorage,
{
    let return_to = safe_path(form.return_to.as_deref());
    let address = crate::client_ip(&headers);
    let kept = state
        .auth
        .keep_set_up(&form.ticket, &form.password, address, user_agent(&headers))
        .await;
    match kept {
        Ok(bundle) => signed_in(&state.cookie, &headers, &bundle, &return_to),
        Err(error) => {
            let why = match error {
                AuthFlowError::PermissionDenied => {
                    "Too many wrong tries. Wait fifteen minutes and try again."
                }
                _ => "That isn't this account's password.",
            };
            ask(&state, &form.ticket, &return_to, Some(why.into())).await
        }
    }
}

/// `POST /login/remove`: "I didn't, remove it".
pub async fn remove<S>(
    State(state): State<UiState<S>>,
    headers: HeaderMap,
    Form(form): Form<AnswerForm>,
) -> Response
where
    S: AuthStorage,
{
    let return_to = safe_path(form.return_to.as_deref());
    let address = crate::client_ip(&headers);
    let removed = state
        .auth
        .remove_set_up(&form.ticket, address, user_agent(&headers));
    match removed.await {
        Ok(bundle) => signed_in(&state.cookie, &headers, &bundle, &return_to),
        Err(_) => closed(&return_to),
    }
}

/// The question was answered, perhaps in another tab, or is too old.
fn closed(return_to: &str) -> Response {
    let back = architect_auth::percent::encode_component(return_to);
    document(
        "Sign in again",
        rsx! {
            h1 { "This question is closed" }
            p { class: "sub",
                "It was answered already, or left open too long. Nothing was changed just now."
            }
            a { class: "button", href: "/login?return_to={back}", "Go to sign in" }
        },
    )
}

/// `before` in words, one line each.
#[must_use]
pub fn listed(before: &WaysIn) -> Vec<String> {
    let mut lines = Vec::new();
    if before.password {
        lines.push("A password".to_owned());
    }
    let linked = before.linked.iter();
    lines.extend(linked.map(|provider| format!("A linked {} account", name_of(provider))));
    let counted = [
        (before.passkeys, "passkey", "passkeys"),
        (usize::from(before.phone), "phone number", "phone numbers"),
        (before.api_keys, "API key", "API keys"),
        (before.agents, "linked agent", "linked agents"),
        (before.computers, "computer", "computers"),
        (
            before.sessions,
            "place it is signed in",
            "places it is signed in",
        ),
    ];
    for (count, one, more) in counted {
        match count {
            0 => {}
            1 => lines.push(format!("1 {one}")),
            _ => lines.push(format!("{count} {more}")),
        }
    }
    if before.second_factor {
        lines.push("A two-factor setup".to_owned());
    }
    if let Some(org) = &before.shared_org {
        lines.push(format!("Its computers are shared with {org}"));
    }
    lines
}

fn name_of(provider: &str) -> &str {
    match provider {
        "github" => "GitHub",
        "google" => "Google",
        "tone3000" => "TONE3000",
        other => other,
    }
}

#[component]
fn AskView(
    email: String,
    password: bool,
    before: Vec<String>,
    ticket: String,
    return_to: String,
    error: Option<String>,
) -> Element {
    let back = architect_auth::percent::encode_component(&return_to);
    rsx! {
        h1 { "Did you set this up?" }
        p { class: "sub",
            "{email} is yours. Nobody had confirmed that before, and its account already has:"
        }
        ul { class: "sub",
            for line in before {
                li { "{line}" }
            }
        }
        if let Some(message) = error {
            p { class: "error", role: "alert", "{message}" }
        }
        h2 { "Yes, that was me" }
        if password {
            form { method: "post", action: "/login/keep", class: "stack",
                input { r#type: "hidden", name: "ticket", value: "{ticket}" }
                input { r#type: "hidden", name: "return_to", value: "{return_to}" }
                label { r#for: "password", "The account's password" }
                input { id: "password", name: "password", r#type: "password", required: true, autocomplete: "current-password" }
                button { r#type: "submit", "Sign in and keep everything" }
            }
            p { class: "alt",
                a { href: "/forgot-password?return_to={back}", "Forgot the password? Reset it" }
            }
        } else {
            p { class: "hint",
                "Sign in the way you did before, then confirm your address with a code on your profile page. Everything stays."
            }
            a { class: "button", href: "/login?return_to=%2Faccount%2Fprofile", "Go to sign in" }
        }
        h2 { "No, that wasn't me" }
        p { class: "hint",
            "Remove all of the above and sign in. Whoever set it up can't get in any more. This can't be undone. Not sure? Leave this page: nothing changes."
        }
        p { class: "hint",
            "Organizations stay, with everyone in them. Look through their members afterwards."
        }
        form { method: "post", action: "/login/remove", class: "stack",
            input { r#type: "hidden", name: "ticket", value: "{ticket}" }
            input { r#type: "hidden", name: "return_to", value: "{return_to}" }
            button { r#type: "submit", class: "secondary danger", "Remove them and sign in" }
        }
    }
}
