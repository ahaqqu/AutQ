//! Minimal HTML rendering: one document shell + escaping. No templating
//! engine — the pages are tiny and fully auditable (login + signed-in home).
//! The stylesheet uses the RumaQ A1 semantic palette (espresso stage/canvas,
//! porcelain card, gold CTA/hairlines, berry accents, cream text) with
//! system font stacks only — CSP stays `style-src 'unsafe-inline'` with no
//! scripts, external assets, or web fonts (§4.9 item 4).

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

// RumaQ A1 tokens: stage `#100D0B`, canvas `#1A1513`, porcelain card
// `#FFFCF7 → #FAF2E5`, espresso `#211C19`, gold ramp `#FBB924 → #EE960B`,
// berry `#D81661 / #C20E56 / #980942` (soft `#FCE7F0`), cream `#FFF9F2`.
const CSS: &str = r#":root{color-scheme:dark}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;
font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;color:#FFF9F2;
background:#100D0B;
background-image:radial-gradient(48rem 30rem at 12% -8%,rgba(251,185,36,.16),transparent 60%),
radial-gradient(52rem 34rem at 92% 110%,rgba(216,22,97,.18),transparent 62%)}
main{width:100%;max-width:25rem;padding:1.25rem;text-align:center}
.card{margin:0 auto;padding:2.3rem 2rem 2.1rem;border:1px solid rgba(238,150,11,.4);
border-radius:1.1rem;background:linear-gradient(180deg,#FFFCF7,#FAF2E5);color:#211C19;
box-shadow:0 1.6rem 3rem rgba(0,0,0,.55)}
.brand{margin:0 0 1.05rem;font-size:.78rem;font-weight:700;letter-spacing:.3em;
text-transform:uppercase;color:#C20E56}
h1{margin:0 0 .5rem;font-size:1.45rem;line-height:1.25;color:#211C19}
p{margin:.45rem 0;color:#6B5F55;font-size:.95rem}
strong{color:#211C19}
.notice{margin:1rem 0 0;padding:.65rem .8rem;border:1px solid #C20E56;border-radius:.55rem;
background:#FCE7F0;color:#980942;font-size:.88rem}
a.button{display:inline-block;margin:1.35rem .25rem 0;padding:.72rem 1.5rem;border-radius:.65rem;
border:1px solid #EE960B;background:linear-gradient(135deg,#FBB924,#EE960B);color:#211C19;
font:inherit;font-weight:700;text-decoration:none}
a.button:visited{color:#211C19}
a.button:hover{filter:brightness(1.06)}
form.buttonlike{display:inline-block;margin:1.35rem .25rem 0}
form.buttonlike button{font:inherit;font-weight:700;border:1px solid #211C19;border-radius:.65rem;
padding:.72rem 1.5rem;background:#211C19;color:#FFF9F2;cursor:pointer}
form.buttonlike button:hover{background:#37302B}
:focus-visible{outline:2px solid #FBB924;outline-offset:2px}
.card :focus-visible{outline-color:#D81661}
.lang{margin:1.4rem 0 0;font-size:.85rem}
.lang a{color:#FFF9F2;text-decoration:underline;text-underline-offset:3px;
text-decoration-color:rgba(251,185,36,.65)}
footer{margin-top:1.5rem;font-size:.75rem;color:rgba(255,249,242,.62)}
@media(max-width:30rem){.card{padding:1.9rem 1.3rem 1.7rem}}"#;

/// The request's own path + query — the base the language toggle rewrites.
pub fn current_path(uri: &axum::http::Uri) -> &str {
    uri.path_and_query().map(|pq| pq.as_str()).unwrap_or("/")
}

/// Rewrite the `lang` query parameter of `current` (path + query) to the
/// other language, preserving the path and every other pair verbatim. The
/// language toggle therefore never leaves the page the user is on — a
/// `continue`/`prompt`/`notice` context survives the switch (query values
/// stay as received; our own `lang` pair is appended last). An encoded
/// `lang` key (`la%6Eg`) counts as ours too: keeping it would hand the
/// next request a duplicate field, which `Query` rejects with 400.
pub fn lang_switch_url(current: &str, target_code: &str) -> String {
    let (path, query) = current.split_once('?').unwrap_or((current, ""));
    let mut out = String::with_capacity(current.len() + 12);
    out.push_str(path);
    let mut first = true;
    for pair in query.split('&').filter(|pair| !pair.is_empty()) {
        let key = pair.split('=').next().unwrap_or(pair);
        if key == "lang" || decode_key(key).as_deref() == Some("lang") {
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

/// Percent-decode a query key well enough to recognise our own parameter:
/// valid `%XX` escapes are decoded the way `Query` decodes them; anything
/// malformed yields `None` (left alone — such a key never reaches a
/// rendered page, the extractor rejects the request first).
fn decode_key(key: &str) -> Option<String> {
    let bytes = key.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = std::str::from_utf8(bytes.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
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
    // The wordmark is the product name — language-invariant by definition,
    // so it stays outside the i18n string table.
    format!(
        "<!DOCTYPE html>\n<html lang=\"{lang_attr}\">\n<head>\n\
         <meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <meta name=\"theme-color\" content=\"#1A1513\">\n\
         <title>{title}</title>\n<style>{CSS}</style>\n</head>\n<body>\n<main>\n\
         <section class=\"card\">\n<p class=\"brand\">AutQ</p>\n{body}\n</section>\n\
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
    fn lang_switch_replaces_a_percent_encoded_lang_key() {
        // `la%6Eg` decodes to `lang` at the extractor, so keeping it would
        // make the follow-up request fail as a duplicate field (400).
        assert_eq!(
            lang_switch_url("/login?la%6Eg=id&notice=csrf", "en"),
            "/login?notice=csrf&lang=en"
        );
        assert_eq!(
            lang_switch_url("/login?%6C%61%6E%67=id", "en"),
            "/login?lang=en"
        );
        // A malformed escape is not ours — kept verbatim.
        assert_eq!(
            lang_switch_url("/login?la%ZZ=id", "en"),
            "/login?la%ZZ=id&lang=en"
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
