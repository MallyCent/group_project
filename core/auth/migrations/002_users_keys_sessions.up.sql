CREATE TABLE users (
    user_id      TEXT PRIMARY KEY,
    idp          TEXT NOT NULL CHECK (idp IN ('yandex', 'github')),
    idp_user_id  TEXT NOT NULL,
    display_name TEXT NOT NULL DEFAULT '',
    system_role  TEXT NOT NULL DEFAULT 'user' CHECK (system_role IN ('user', 'admin')),
    active       BOOLEAN NOT NULL DEFAULT TRUE,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (idp, idp_user_id)
);

CREATE TABLE signing_keys (
    kid            TEXT PRIMARY KEY,
    algorithm      TEXT NOT NULL CHECK (algorithm IN ('RS256')),
    private_key    TEXT NOT NULL,
    public_key     TEXT NOT NULL,
    is_active      BOOLEAN NOT NULL DEFAULT FALSE,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    deactivated_at TIMESTAMPTZ
);

-- Активным может быть только один ключ.
CREATE UNIQUE INDEX signing_keys_one_active ON signing_keys (is_active) WHERE is_active;

CREATE TABLE sessions (
    token_hash TEXT PRIMARY KEY,
    client_id  TEXT NOT NULL REFERENCES clients (client_id),
    user_id    TEXT NOT NULL REFERENCES users (user_id) ON DELETE CASCADE,
    resource   TEXT NOT NULL,
    scope      TEXT[] NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX sessions_user_id_idx ON sessions (user_id);