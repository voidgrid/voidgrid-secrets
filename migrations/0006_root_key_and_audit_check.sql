-- The root key this database is encrypted under, as a fingerprint that
-- says nothing about the key, and the key that checks the audit log,
-- encrypted by the root key. The server fills the row in at its next
-- start; from then on the TOTP and OIDC secrets are bound to their rows.
CREATE TABLE root_key (
    id              INTEGER PRIMARY KEY CHECK (id = 1),
    fingerprint     TEXT NOT NULL,
    audit_key_enc   TEXT NOT NULL,
    audit_key_nonce TEXT NOT NULL,
    created_at      TEXT NOT NULL
);

-- Each entry's check value covers the entry and the check value before it.
-- Empty for entries from before the check started.
ALTER TABLE audit_log ADD COLUMN mac TEXT;

CREATE TABLE audit_chain (
    id         INTEGER PRIMARY KEY CHECK (id = 1),
    started_at TEXT NOT NULL,
    -- first_id is the first entry the check covered; pruned_mac is the
    -- check value of the last covered entry that was deleted for its age.
    first_id   INTEGER NOT NULL,
    pruned_mac TEXT NOT NULL,
    last_id    INTEGER NOT NULL,
    last_mac   TEXT NOT NULL,
    -- problem is the first problem found, kept until the operator accepts it.
    problem    TEXT NOT NULL,
    mac        TEXT NOT NULL
);
