-- Esquema de SecureBroker. Ningún secreto se almacena en claro.

CREATE TABLE IF NOT EXISTS users (
    id                    INTEGER PRIMARY KEY AUTOINCREMENT,
    username              TEXT    NOT NULL UNIQUE,
    password_hash         TEXT    NOT NULL,          -- Argon2id (PHC string con sal y parámetros)
    kek_salt              BLOB    NOT NULL,          -- 16 B, distinta de la sal del hash
    public_key            BLOB    NOT NULL,          -- Ed25519, 32 B (pública: va en claro)
    dek_nonce             BLOB    NOT NULL,          -- 12 B
    wrapped_dek           BLOB    NOT NULL,          -- AES-GCM(KEK, DEK): 32 B + 16 B de tag
    private_key_nonce     BLOB    NOT NULL,          -- 12 B
    wrapped_private_key   BLOB    NOT NULL,          -- AES-GCM(KEK, clave privada): 32 B + 16 B
    created_at            TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

CREATE TABLE IF NOT EXISTS portfolios (
    user_id           INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    nonce             BLOB    NOT NULL,
    encrypted_payload BLOB    NOT NULL               -- AES-GCM(DEK): saldo, posiciones y nº de órdenes
);

CREATE TABLE IF NOT EXISTS orders (
    order_id          TEXT    PRIMARY KEY,           -- UNIQUE: impide replay
    user_id           INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    nonce             BLOB    NOT NULL,
    encrypted_payload BLOB    NOT NULL,              -- AES-GCM(DEK): orden canónica
    signature         BLOB    NOT NULL,              -- Ed25519, 64 bytes (no revela el contenido)
    created_at        TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

-- Registro de nonces por clave: la restricción UNIQUE detecta reutilizaciones.
CREATE TABLE IF NOT EXISTS used_nonces (
    key_id TEXT NOT NULL,
    nonce  BLOB NOT NULL,
    PRIMARY KEY (key_id, nonce)
);

CREATE INDEX IF NOT EXISTS idx_orders_user ON orders(user_id);
