//! A form that signs somebody in, and an admin's, is posted from this
//! server's own pages.
//!
//! The browser says where a post comes from: `Sec-Fetch-Site`, or `Origin`
//! in one that doesn't know it yet. A program says neither, and is answered
//! as before.

use std::sync::Arc;

use axum::Router;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderName, Method, StatusCode, header};
use axum::middleware::{Next, from_fn_with_state};
use axum::response::{IntoResponse, Response};
use dioxus::prelude::*;

use crate::page::document;

/// `routes`, whose posts are taken from the pages of the server at
/// `base_url` only.
// r[impl auth.security.sign-in-forms]
// r[impl auth.security.admin-forms]
pub fn from_own_pages(routes: Router, base_url: &str) -> Router {
    routes.route_layer(from_fn_with_state(Arc::from(base_url), own_pages_only))
}

async fn own_pages_only(
    State(base_url): State<Arc<str>>,
    request: Request,
    next: Next,
) -> Response {
    if request.method() == Method::POST && from_another_site(request.headers(), &base_url) {
        return refused();
    }
    next.run(request).await
}

/// Whether the browser says so. The address it reached this server by counts
/// as well as the configured one: a page can't choose either.
fn from_another_site(headers: &HeaderMap, base_url: &str) -> bool {
    let said = |name: HeaderName| {
        headers
            .get(name)
            .map(|value| value.to_str().unwrap_or("null"))
    };
    if let Some(site) = said(HeaderName::from_static("sec-fetch-site")) {
        // `none`: the person did it themselves, with no page.
        return !matches!(site, "same-origin" | "none");
    }
    let Some(origin) = said(header::ORIGIN) else {
        return false;
    };
    let from = host_of(origin);
    from.is_none() || (from != host_of(base_url) && from != said(header::HOST))
}

fn host_of(url: &str) -> Option<&str> {
    url.split_once("://")?.1.split('/').next()
}

fn refused() -> Response {
    let page = document(
        "Nothing was done",
        rsx! {
            h1 { "Nothing was done" }
            p { class: "sub",
                "This form was sent from another website. Open the page here and send it again."
            }
            p { class: "alt", a { href: "/account", "Go to your account" } }
        },
    );
    (StatusCode::FORBIDDEN, page).into_response()
}

#[cfg(test)]
mod tests {
    use super::{HeaderMap, HeaderName, from_another_site};

    const OURS: &str = "https://auth.example";

    fn sent(headers: &[(&'static str, &'static str)]) -> bool {
        let headers = headers.iter().map(|(name, value)| {
            let value = value.parse().expect("a header's value");
            (HeaderName::from_static(name), value)
        });
        from_another_site(&headers.collect::<HeaderMap>(), OURS)
    }

    // r[verify auth.security.sign-in-forms]
    #[test]
    fn the_browsers_own_word_on_the_site_goes_first() {
        assert!(!sent(&[("sec-fetch-site", "same-origin")]));
        assert!(!sent(&[("sec-fetch-site", "none")]));
        assert!(sent(&[("sec-fetch-site", "cross-site")]));
        assert!(sent(&[("sec-fetch-site", "same-site")]));
        // A page that sends no referrer sends no origin either.
        assert!(!sent(&[
            ("sec-fetch-site", "same-origin"),
            ("origin", "null")
        ]));
        assert!(sent(&[("sec-fetch-site", "cross-site"), ("origin", OURS)]));
    }

    // r[verify auth.security.sign-in-forms]
    #[test]
    fn an_older_browser_names_the_page() {
        assert!(!sent(&[("origin", OURS)]));
        assert!(sent(&[("origin", "https://elsewhere.example")]));
        assert!(sent(&[(
            "origin",
            "https://auth.example.elsewhere.example"
        )]));
        assert!(sent(&[("origin", "null")]));
        // Reached by another address than the configured one.
        let here = [
            ("host", "127.0.0.1:8080"),
            ("origin", "http://127.0.0.1:8080"),
        ];
        assert!(!sent(&here));
        let other_port = [("host", "127.0.0.1:8080"), ("origin", "http://127.0.0.1:9")];
        assert!(sent(&other_port));
    }

    // r[verify auth.security.sign-in-forms]
    #[test]
    fn a_program_says_nothing_of_it() {
        assert!(!sent(&[]));
        assert!(!sent(&[("host", "auth.example")]));
    }
}
