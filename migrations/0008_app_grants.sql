-- Coarse per-app entitlement (§4.6): "this person may use this app".
-- v1 default is allow-by-absence; the row exists so a kill-switch per app is
-- possible without a code deploy.
CREATE TABLE app_grants (
    subject    TEXT NOT NULL,
    client_id  TEXT NOT NULL,
    status     TEXT NOT NULL, -- 'allow' | 'denied'
    created_at TEXT NOT NULL,
    PRIMARY KEY (subject, client_id)
);
