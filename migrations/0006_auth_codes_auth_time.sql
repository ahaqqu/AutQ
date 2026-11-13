-- auth_time (OIDC Core §2): when the upstream authentication actually
-- happened, carried from the SSO session creation time into the ID token —
-- not the code-mint time. Pre-existing rows (impossible in practice: codes
-- expire in 60 seconds) fall back to 0 rather than lying about a recent
-- authentication.
ALTER TABLE auth_codes ADD COLUMN auth_time INTEGER NOT NULL DEFAULT 0;
