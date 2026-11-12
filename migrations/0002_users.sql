-- Canonical identity (§4.8): one row per person. `sub` is an immutable ULID,
-- never reissued (§4.6). The Google `subject` is the join key for upserts —
-- never email (§4.6 / D11: email reassignment must not become a takeover
-- primitive).
CREATE TABLE users (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    sub            TEXT NOT NULL UNIQUE,
    google_subject TEXT NOT NULL UNIQUE,
    email          TEXT NOT NULL,
    email_verified INTEGER NOT NULL,
    name           TEXT,
    picture        TEXT,
    created_at     TEXT NOT NULL,
    updated_at     TEXT NOT NULL
);
