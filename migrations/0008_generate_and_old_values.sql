-- Generated values, old values and key pairs. Every existing secret stays
-- as it was: replaced by hand, with no old value kept until its next change.
ALTER TABLE secrets ADD COLUMN can_generate INTEGER NOT NULL DEFAULT 0;
-- The kind and size last generated, offered again next time.
ALTER TABLE secrets ADD COLUMN gen_kind TEXT NOT NULL DEFAULT '';
ALTER TABLE secrets ADD COLUMN gen_size INTEGER NOT NULL DEFAULT 0;
-- Counts the values this secret has had, to tell which one a token fetched.
ALTER TABLE secrets ADD COLUMN value_version INTEGER NOT NULL DEFAULT 1;
ALTER TABLE secrets ADD COLUMN value_set_at TEXT NOT NULL DEFAULT '';
-- 1 after a generated value is put to use, until the change is marked done.
ALTER TABLE secrets ADD COLUMN awaiting_done INTEGER NOT NULL DEFAULT 0;
UPDATE secrets SET value_set_at = updated_at;

-- Two secrets that are the halves of one key and always change together.
CREATE TABLE key_pairs (
    private_id INTEGER PRIMARY KEY REFERENCES secrets(id) ON DELETE CASCADE,
    public_id  INTEGER NOT NULL UNIQUE REFERENCES secrets(id) ON DELETE CASCADE,
    kind       TEXT NOT NULL CHECK (kind IN ('ssh', 'wireguard'))
);

-- Values a secret had before ('old'), or will get once it is put to use
-- ('held'). Encrypted like current values. The two halves of a key pair
-- have the same change_id.
CREATE TABLE secret_values (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    secret_id    INTEGER NOT NULL REFERENCES secrets(id) ON DELETE CASCADE,
    change_id    INTEGER NOT NULL DEFAULT 0,
    state        TEXT NOT NULL CHECK (state IN ('held', 'old')),
    wrapped_dek  TEXT NOT NULL,
    dek_nonce    TEXT NOT NULL,
    ciphertext   TEXT NOT NULL,
    value_nonce  TEXT NOT NULL,
    set_at       TEXT NOT NULL,
    replaced_at  TEXT,
    -- NULL: kept until the change that replaced it is marked done.
    delete_after TEXT,
    -- 1 if the value was known to work when it was replaced.
    confirmed    INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX idx_secret_values_secret ON secret_values (secret_id);
CREATE UNIQUE INDEX idx_secret_values_held ON secret_values (secret_id) WHERE state = 'held';

-- Which value each token fetched last.
CREATE TABLE secret_fetches (
    token_id      INTEGER NOT NULL REFERENCES machine_tokens(id) ON DELETE CASCADE,
    secret_id     INTEGER NOT NULL REFERENCES secrets(id) ON DELETE CASCADE,
    value_version INTEGER NOT NULL,
    fetched_at    TEXT NOT NULL,
    PRIMARY KEY (token_id, secret_id)
);
