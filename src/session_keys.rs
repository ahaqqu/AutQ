//! Canonical session-key names (§4.5). Every `Session::insert`/`get` in the
//! codebase must use one of these constants — a magic string here is a
//! rename-breaking typo away from silently dropping a session field, so the
//! names live in exactly one place.

/// Authenticated AutQ user id (`store::users::users.id`).
pub const USER_ID: &str = "user_id";
/// Account email cached in the session for display.
pub const EMAIL: &str = "email";
/// Session creation time, epoch milliseconds — anchors the absolute
/// lifetime cap (§4.5).
pub const CREATED_AT: &str = "created_at";
/// Last activity time, epoch milliseconds — anchors the sliding refresh.
pub const LAST_SEEN: &str = "last_seen";

// --- OAuth round-trip stash (`/login/google` → callback), §4.2 ---

/// Upstream `state` (CSRF token) bound to this browser's session.
pub const OAUTH_CSRF: &str = "oauth_csrf";
/// Upstream `nonce` echoed in the ID token.
pub const OAUTH_NONCE: &str = "oauth_nonce";
/// Upstream PKCE verifier.
pub const OAUTH_VERIFIER: &str = "oauth_verifier";
/// Post-login landing path (validated by `login::safe_continue`).
pub const OAUTH_CONTINUE: &str = "oauth_continue";
/// UI language chosen at sign-in start, carried to the callback so notice
/// redirects match the page the user came from.
pub const OAUTH_LANG: &str = "oauth_lang";
