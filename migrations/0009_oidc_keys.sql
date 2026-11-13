-- JWKS versioning (§4.8): public halves only — private keys live in 0600
-- files under /etc/autq/secrets (delivered via systemd LoadCredential=), so
-- database exfiltration does not yield a token forge (Rev 2 invariant).
-- Rows version what was published when; retirement is stamped when a key
-- file disappears (the rotation runbook's step 2).
CREATE TABLE oidc_keys (
    kid        TEXT PRIMARY KEY,
    alg        TEXT NOT NULL,
    public_jwk TEXT NOT NULL,
    not_before TEXT NOT NULL,
    not_after  TEXT,
    retired_at TEXT
);
