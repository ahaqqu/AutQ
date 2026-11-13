-- Deletion tombstones (§4.6/D12, §4.9 item 15, §9.11): after a purge, the
-- google_subject mapping is tombstoned for a retention window so a
-- returning Google account is issued a NEW sub — never the old one, which
-- would silently resurrect app projections and the domain data hanging off
-- them. PK is a hash of the subject (no raw identifiers at rest).
CREATE TABLE deleted_subjects (
    google_subject_hash TEXT PRIMARY KEY,
    retired_sub         TEXT NOT NULL,
    deleted_at          TEXT NOT NULL,
    expires_at          INTEGER NOT NULL
);
