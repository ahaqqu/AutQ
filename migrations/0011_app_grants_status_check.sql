-- Audit 2026-11-15 (L5): the per-app kill switch must fail closed. Any
-- legacy status outside {'allow','denied'} coerces to 'denied', then a CHECK
-- makes foreign statuses unrepresentable at rest (the reader's strict
-- `status = 'allow'` comparison is the runtime half of the same rule).
UPDATE app_grants SET status = 'denied' WHERE status NOT IN ('allow', 'denied');
CREATE TABLE app_grants_checked (
    subject    TEXT NOT NULL,
    client_id  TEXT NOT NULL,
    status     TEXT NOT NULL CHECK (status IN ('allow', 'denied')),
    created_at TEXT NOT NULL,
    PRIMARY KEY (subject, client_id)
);
INSERT INTO app_grants_checked SELECT subject, client_id, status, created_at FROM app_grants;
DROP TABLE app_grants;
ALTER TABLE app_grants_checked RENAME TO app_grants;
