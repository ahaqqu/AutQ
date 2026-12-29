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
    /// Upstream prompt hint (§4.2): only `select_account` is acted on — it
    /// rides on the Google start link so the browser reaches the account
    /// chooser. Any other value is ignored here.
    pub prompt: Option<String>,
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

/// The one upstream prompt AutQ honours (§4.2): Google's account chooser,
/// which is what makes account switching possible.
pub const SELECT_ACCOUNT: &str = "select_account";

/// Does `prompt` ask for the account chooser? The only prompt value any
/// route acts on: `/authorize` rejects the rest with `invalid_request`, and
/// the UX pages (`/login`, `/login/google`) ignore them.
pub fn is_select_account(prompt: Option<&str>) -> bool {
    prompt == Some(SELECT_ACCOUNT)
}

/// `/login/google?…` start link for an already-validated landing path (see
/// [`safe_continue`]), optionally reaching Google's account chooser.
pub fn google_start_url(lang: Lang, continue_to: &str, select_account: bool) -> String {
    let mut url = format!(
        "/login/google?lang={}&continue={}",
        lang.code(),
        crate::util::percent_encode_component(continue_to)
    );
    if select_account {
        url.push_str("&prompt=");
        url.push_str(SELECT_ACCOUNT);
    }
    url
}

pub fn login_redirect(lang: Lang, extra: &str) -> Redirect {
    Redirect::to(login_url(lang, extra).as_str())
}

pub async fn login_page(
    State(_state): State<Arc<AppState>>,
    Query(query): Query<LoginQuery>,
    headers: axum::http::HeaderMap,
    uri: axum::http::Uri,
) -> axum::response::Response {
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
    let start_url = google_start_url(
        lang,
        &continue_to,
        is_select_account(query.prompt.as_deref()),
    );
    let body = format!(
        "<h1>{title}</h1>\n<p>{subtitle}</p>\n{notice}\n\
         <a class=\"button\" href=\"{start_url}\">{google}</a>",
        title = pages::escape(strings.login_title),
        subtitle = pages::escape(strings.login_subtitle),
        google = pages::escape(strings.login_google),
        // Attribute context: `&` separators must be entity-escaped.
        start_url = pages::escape(&start_url),
    );
    // axum maps a bare String return to text/plain; nosniff would then stop
    // browsers from rendering the page at all (found live in the Gate 3
    // browser run). Pages MUST go through html_response.
    let current = uri
        .path_and_query()
        .map(|pq| pq.as_str().to_owned())
        .unwrap_or_else(|| "/login".to_owned());
    super::pages::html_response(super::pages::document(
        lang,
        strings.login_title,
        &body,
        &current,
    ))
}
