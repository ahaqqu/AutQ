//! Minimal HTML rendering: one document shell + escaping. No templating
//! engine — the pages are tiny and fully auditable (login + signed-in home).

use crate::i18n::Lang;

/// Escape for HTML text/attribute contexts (& < > " ').
pub fn escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

const CSS: &str = ":root{color-scheme:light dark}\
body{font-family:system-ui,sans-serif;display:flex;min-height:100vh;margin:0;\
align-items:center;justify-content:center;background:#f6f7f8;color:#1a1d21}\
@media(prefers-color-scheme:dark){body{background:#141619;color:#e8eaed}}\
main{max-width:26rem;padding:2.5rem;text-align:center}\
h1{font-size:1.4rem;margin:0 0 .5rem}p{margin:.4rem 0;color:#5c6470}\
@media(prefers-color-scheme:dark){p{color:#9aa0a6}}\
.notice{padding:.6rem;border:1px solid #d8dde3;border-radius:.5rem;font-size:.9rem}\
.button{display:inline-block;margin-top:1.2rem;padding:.7rem 1.4rem;border-radius:.5rem;\
background:#1a73e8;color:#fff;text-decoration:none;font-weight:600}\
.button:visited{color:#fff}.button:hover{background:#1765cc}\
.lang{margin-top:1.4rem;font-size:.85rem}\
.lang a{color:inherit}footer{margin-top:2rem;font-size:.75rem;color:#9aa0a6}\
form.buttonlike{display:inline}\
button{font:inherit;font-weight:600;border:none;border-radius:.5rem;padding:.7rem 1.4rem;\
background:#1a73e8;color:#fff;cursor:pointer;margin-top:1.2rem}\
button:hover{background:#1765cc}";

/// Rewrite the `lang` query parameter of `current` (path + query) to the
/// other language, preserving the path and every other pair verbatim. The
/// language toggle therefore never leaves the page the user is on — a
/// `continue`/`prompt`/`notice` context survives the switch (query values
/// stay as received; our own `lang` pair is appended last).
pub fn lang_switch_url(current: &str, target_code: &str) -> String {
    let (path, query) = current.split_once('?').unwrap_or((current, ""));
    let mut out = String::with_capacity(current.len() + 12);
    out.push_str(path);
    let mut first = true;
    for pair in query.split('&').filter(|pair| !pair.is_empty()) {
        if pair.split('=').next() == Some("lang") {
            continue;
        }
        out.push(if first { '?' } else { '&' });
        out.push_str(pair);
        first = false;
    }
    out.push(if first { '?' } else { '&' });
    out.push_str("lang=");
    out.push_str(target_code);
    out
}

/// Full HTML document shell. `current` is the request's path + query, used to
/// keep the language switch on the same page.
pub fn document(lang: Lang, title: &str, body: &str, current: &str) -> String {
    let strings = lang.strings();
    let switch_code = match lang {
        Lang::En => "id",
        Lang::Id => "en",
    };
    let switch_href = escape(&lang_switch_url(current, switch_code));
    format!(
        "<!DOCTYPE html>\n<html lang=\"{lang_attr}\">\n<head>\n\
         <meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <title>{title}</title>\n<style>{CSS}</style>\n</head>\n<body>\n<main>\n{body}\n\
         <p class=\"lang\"><a href=\"{switch_href}\">{switch_label}</a></p>\n\
         <footer>{footer}</footer>\n</main>\n</body>\n</html>\n",
        lang_attr = escape(strings.html_lang),
        title = escape(title),
        body = body,
        switch_href = switch_href,
        switch_label = escape(strings.switch_language),
        footer = escape(strings.footer_note),
    )
}

use axum::response::IntoResponse;

pub fn html_response(body: String) -> axum::response::Response {
    use axum::http::{header, StatusCode};
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        body,
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::{escape, lang_switch_url};

    #[test]
    fn lang_switch_preserves_path_and_other_pairs() {
        assert_eq!(lang_switch_url("/login", "id"), "/login?lang=id");
        assert_eq!(
            lang_switch_url("/login?lang=en", "id"),
            "/login?lang=id",
            "existing lang is replaced, not duplicated"
        );
        // `continue`/`prompt`/`notice` contexts survive the switch verbatim.
        assert_eq!(
            lang_switch_url(
                "/login?continue=%2Fauthorize%3Fx%3D1&prompt=select_account",
                "id"
            ),
            "/login?continue=%2Fauthorize%3Fx%3D1&prompt=select_account&lang=id"
        );
        assert_eq!(
            lang_switch_url("/?lang=en&notice=csrf", "id"),
            "/?notice=csrf&lang=id"
        );
    }

    #[test]
    fn escape_covers_all_html_specials() {
        assert_eq!(
            escape("<a href=\"x'&\">"),
            "&lt;a href=&quot;x&#39;&amp;&quot;&gt;"
        );
    }
}
