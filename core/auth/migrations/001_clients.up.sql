CREATE TABLE clients (
    client_id                  TEXT PRIMARY KEY,
    client_name                TEXT NOT NULL,
    client_type                TEXT NOT NULL CHECK (client_type IN ('confidential', 'public', 'cimd')),
    client_secret_hash         TEXT,
    description                TEXT,
    redirect_uris              TEXT[] NOT NULL DEFAULT '{}',
    grant_types                TEXT[] NOT NULL DEFAULT '{}',
    response_types             TEXT[] NOT NULL DEFAULT '{}',
    allowed_scopes             TEXT[] NOT NULL DEFAULT '{}',
    token_endpoint_auth_method TEXT NOT NULL,
    active                     BOOLEAN NOT NULL DEFAULT TRUE,
    created_at                 TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at                 TIMESTAMPTZ NOT NULL DEFAULT now()
);