-- Secondary index mapping SSO sessions to their user, for logout cleanup and
-- the deletion cascade (§4.9 item 8): tower-sessions' own store table stores
-- opaque session data, so the owner link is kept here where it is queryable.
CREATE TABLE session_owners (
    session_id TEXT PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE
);
