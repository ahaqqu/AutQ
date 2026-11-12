-- Client registry (§4.6) — A3 ships the relying-party fields; A4 extends
-- with service clients, secret hashes, and public JWKs.
CREATE TABLE clients (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    client_id     TEXT NOT NULL UNIQUE,
    redirect_uris TEXT NOT NULL, -- JSON array; exact-match only (§4.9 item 2)
    scopes        TEXT NOT NULL, -- JSON array
    skip_consent  INTEGER NOT NULL DEFAULT 1,
    pkce_required INTEGER NOT NULL DEFAULT 1,
    created_at    TEXT NOT NULL
);
