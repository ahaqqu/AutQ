-- Full client registry (§4.6): service clients (client_credentials, A6),
-- secret hashes only (§4.8: "client secrets stored only as SHA-256 hashes"),
-- public JWK for private_key_jwt (Rev 2 D14), revocation marker.
ALTER TABLE clients ADD COLUMN kind        TEXT NOT NULL DEFAULT 'rp';
ALTER TABLE clients ADD COLUMN audiences   TEXT NOT NULL DEFAULT '[]';
ALTER TABLE clients ADD COLUMN secret_hash TEXT;
ALTER TABLE clients ADD COLUMN public_jwk  TEXT;
ALTER TABLE clients ADD COLUMN revoked_at  TEXT;
