-- Append-only audit log (§4.9 item 5): every login, token issuance, client
-- change, failed validation. Rows are only ever inserted; retention ≥ 1 year.
-- `subject_tag` is a truncated HMAC of `sub` (§4.9 item 5) so records
-- correlate subjects without raw identifiers.
CREATE TABLE audit_log (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          TEXT NOT NULL,
    actor       TEXT NOT NULL,
    action      TEXT NOT NULL,
    client_id   TEXT,
    subject_tag TEXT,
    ip          TEXT,
    result      TEXT NOT NULL,
    detail      TEXT
);

CREATE INDEX idx_audit_ts ON audit_log (ts);
CREATE INDEX idx_audit_action ON audit_log (action);
