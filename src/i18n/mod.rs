//! Bilingual user-facing copy (en/id), the *-Q family convention.
//! No hardcoded copy in routes — everything goes through here.

pub mod en;
pub mod id;

use serde::Deserialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub enum Lang {
    En,
    Id,
}

impl Lang {
    pub fn parse(value: &str) -> Option<Lang> {
        match value.to_ascii_lowercase().as_str() {
            "en" | "english" => Some(Lang::En),
            "id" | "id-id" | "bahasa" | "indonesian" => Some(Lang::Id),
            _ => None,
        }
    }

    pub fn code(self) -> &'static str {
        match self {
            Lang::En => "en",
            Lang::Id => "id",
        }
    }

    /// Resolve the language for a request: explicit `?lang=` wins, then the
    /// `Accept-Language` header, then English.
    pub fn resolve(lang_param: Option<&str>, accept_language: Option<&str>) -> Lang {
        if let Some(explicit) = lang_param.and_then(Lang::parse) {
            return explicit;
        }
        if let Some(header) = accept_language {
            for part in header.split(',') {
                let tag = part
                    .split(';')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                if let Some(lang) = Lang::parse(&tag) {
                    return lang;
                }
            }
        }
        Lang::En
    }

    pub fn strings(self) -> &'static Strings {
        match self {
            Lang::En => &en::STRINGS,
            Lang::Id => &id::STRINGS,
        }
    }
}

/// All user-facing strings. Views render from this struct only.
#[derive(Debug, Clone, Copy)]
pub struct Strings {
    pub html_lang: &'static str,
    pub login_title: &'static str,
    pub login_subtitle: &'static str,
    pub login_google: &'static str,
    pub login_signed_out: &'static str,
    pub login_error_upstream: &'static str,
    pub login_error_csrf: &'static str,
    pub login_error_unverified: &'static str,
    pub login_error_disabled: &'static str,
    pub home_title: &'static str,
    pub home_intro: &'static str,
    pub home_signed_in_as: &'static str,
    /// Start the Google account-chooser flow to switch identities (§4.2).
    pub home_switch_account: &'static str,
    pub home_sign_out: &'static str,
    pub switch_language: &'static str,
    pub footer_note: &'static str,
}

#[cfg(test)]
mod tests {
    use super::Lang;

    #[test]
    fn parse_accepts_case_insensitive_indonesian_tags() {
        assert_eq!(Lang::parse("id"), Some(Lang::Id));
        assert_eq!(Lang::parse("id-ID"), Some(Lang::Id));
    }
}
