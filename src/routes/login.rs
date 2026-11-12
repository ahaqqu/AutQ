//! `GET /login` — the bilingual login page (§1: minimal UI, same origin),
//! plus the shared "where to go after login" safety check.

use std::sync::Arc;

use axum::extract::{Query, State};
use axum::response::Redirect;
use serde::Deserialize;

use crate::i18n::Lang;
use crate::routes::pages;
use crate::state::AppState;

#[derive(Debug, Deserialize)]
pub struct LoginQuery {
    pub lang: Option<String>,
    /// Post-login landing path (relative only; see [`safe_continue`]).
    #[serde(rename = "continue")]
    pub continue_to: Option<String>,
    /// Notice key: signed_out | upstream | csrf | unverified | disabled
    pub notice: Option<String>,
}

/// Only same-origin relative paths may be used as a post-login target.
/// Rejects `//…`, any scheme (`:` before the first `/`), and backslashes —
/// the open-redirect guard at the login boundary.
pub fn safe_continue(raw: Option<&str>) -> String {
    match raw {
        Some(path)
            if path.starts_with('/')
                && !path.starts_with("//")
                && !path.starts_with("/\\")
                && !path.contains(':')
                && !path.contains('\\') =>
        {
            path.to_owned()
        }
        _ => "/".to_owned(),
    }
}

/// Build a `/login` URL with a language and notice suffix. `extra` must
/// already be encoded or a fixed literal (`&notice=…`).
pub fn login_url(lang: Lang, extra: &str) -> String {
    format!("/login?lang={}{}", lang.code(), extra)
}

pub fn login_redirect(lang: Lang, extra: &str) -> Redirect {
    Redirect::to(login_url(lang, extra).as_str())
}

pub async fn login_page(
    State(_state): State<Arc<AppState>>,
    Query(query): Query<LoginQuery>,
    headers: axum::http::HeaderMap,
) -> String {
    let accept_language = headers
        .get(axum::http::header::ACCEPT_LANGUAGE)
        .and_then(|v| v.to_str().ok());
    let lang = Lang::resolve(query.lang.as_deref(), accept_language);
    let strings = lang.strings();
    let notice_html = match query.notice.as_deref() {
        Some("signed_out") => Some(strings.login_signed_out),
        Some("upstream") => Some(strings.login_error_upstream),
        Some("csrf") => Some(strings.login_error_csrf),
        Some("unverified") => Some(strings.login_error_unverified),
        Some("disabled") => Some(strings.login_error_disabled),
        _ => None,
    };
    let notice = notice_html
        .map(|text| format!("<p class=\"notice\">{}</p>", pages::escape(text)))
        .unwrap_or_default();

    let continue_to = safe_continue(query.continue_to.as_deref());
    let start_url = format!(
        "/login/google?lang={}&continue={}",
        lang.code(),
        urlencoding_of(&continue_to)
    );
    let body = format!(
        "<h1>{title}</h1>\n<p>{subtitle}</p>\n{notice}\n\
         <a class=\"button\" href=\"{start_url}\">{google}</a>",
        title = pages::escape(strings.login_title),
        subtitle = pages::escape(strings.login_subtitle),
        google = pages::escape(strings.login_google),
        start_url = start_url,
    );
    pages::document(lang, strings.login_title, &body)
}

/// Minimal percent-encoding for the few characters that can appear in a
/// relative continue path (query strings).
fn urlencoding_of(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for b in path.bytes() {
        match b {
            b'A'..=b'Z'
            | b'a'..=b'z'
            | b'0'..=b'9'
            | b'/'
            | b'-'
            | b'_'
            | b'.'
            | b'~'
            | b'='
            | b'&'
            | b'?' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}
