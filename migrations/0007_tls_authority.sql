-- The server's own certificate authority, which issues the certificate it
-- answers HTTPS with. The private key is encrypted by the root key; the
-- certificate is public. The server fills the row in at its next start.
CREATE TABLE tls_authority (
    id         INTEGER PRIMARY KEY CHECK (id = 1),
    cert_pem   TEXT NOT NULL,
    key_enc    TEXT NOT NULL,
    key_nonce  TEXT NOT NULL,
    created_at TEXT NOT NULL
);
