-- Authorization codes (§4.8): stored hashed, single-use consumed
-- transactionally (§4.9 item 13), 60-second TTL (T1), nonce stored for the
-- ID token echo (D6).
CREATE TABLE auth_codes (
    code_hash      TEXT PRIMARY KEY,
    client_id      TEXT NOT NULL,
    redirect_uri   TEXT NOT NULL,
    pkce_challenge TEXT NOT NULL,
    subject        TEXT NOT NULL,
    scope          TEXT NOT NULL,
    nonce          TEXT,
    expires_at     INTEGER NOT NULL,
    consumed       INTEGER NOT NULL DEFAULT 0,
    created_at     TEXT NOT NULL
);

CREATE INDEX idx_auth_codes_client ON auth_codes (client_id);
