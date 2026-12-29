package storage

import (
	"context"
	"errors"
	"fmt"

	"github.com/MallyCent/group_project/core/auth/internal/model"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ErrClientNotFound возвращается, когда клиента с таким client_id нет в базе.
var ErrClientNotFound = errors.New("client not found")

type ClientStore struct {
	pool *pgxpool.Pool
}

func NewClientStore(pool *pgxpool.Pool) *ClientStore {
	return &ClientStore{pool: pool}
}

// GetClient читает клиента по client_id.
func (s *ClientStore) GetClient(ctx context.Context, clientID string) (*model.Client, error) {
	const query = `
SELECT client_id, client_name, client_type, client_secret_hash, description,
       redirect_uris, grant_types, response_types, allowed_scopes,
       token_endpoint_auth_method, active, created_at, updated_at
FROM clients
WHERE client_id = $1`

	var c model.Client
	// Тип читаем в обычную строку, затем приводим к model.ClientType.
	var clientType string

	err := s.pool.QueryRow(ctx, query, clientID).Scan(
		&c.ClientID, &c.ClientName, &clientType, &c.ClientSecretHash, &c.Description,
		&c.RedirectURIs, &c.GrantTypes, &c.ResponseTypes, &c.AllowedScopes,
		&c.TokenEndpointAuthMethod, &c.Active, &c.CreatedAt, &c.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrClientNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get client %q: %w", clientID, err)
	}

	if !c.Active {
		return nil, ErrClientNotFound
	}

	c.ClientType = model.ClientType(clientType)
	return &c, nil
}
