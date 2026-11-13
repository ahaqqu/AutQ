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

/// Full HTML document shell.
pub fn document(lang: Lang, title: &str, body: &str) -> String {
    let strings = lang.strings();
    let switch_code = match lang {
        Lang::En => "id",
        Lang::Id => "en",
    };
    let switch_query = if switch_code == "en" {
        String::new()
    } else {
        format!("?lang={switch_code}")
    };
    format!(
        "<!DOCTYPE html>\n<html lang=\"{lang_attr}\">\n<head>\n\
         <meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <title>{title}</title>\n<style>{CSS}</style>\n</head>\n<body>\n<main>\n{body}\n\
         <p class=\"lang\"><a href=\"/login{switch_query}\">{switch_label}</a></p>\n\
         <footer>{footer}</footer>\n</main>\n</body>\n</html>\n",
        lang_attr = escape(strings.html_lang),
        title = escape(title),
        body = body,
        switch_query = switch_query,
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
