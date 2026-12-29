package storage

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/MallyCent/group_project/core/auth/internal/model"
)

func TestGetClient(t *testing.T) {
	if os.Getenv("DATABASE_URL") == "" {
		t.Skip("DATABASE_URL is not set")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	pool, err := NewPool(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	const id = "test-client-go"
	_, err = pool.Exec(ctx, `
INSERT INTO clients (client_id, client_name, client_type, token_endpoint_auth_method,
                     redirect_uris, allowed_scopes)
VALUES ($1, 'Test', 'public', 'none', ARRAY['https://example.com/cb'], ARRAY['core:read:write'])
ON CONFLICT (client_id) DO NOTHING`, id)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), "DELETE FROM clients WHERE client_id = $1", id)
	})

	store := NewClientStore(pool)

	c, err := store.GetClient(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if c.ClientName != "Test" || c.ClientType != model.ClientPublic {
		t.Errorf("got name %q, type %q", c.ClientName, c.ClientType)
	}
	if len(c.RedirectURIs) != 1 || !c.Active {
		t.Errorf("unexpected redirect URIs %v or active %v", c.RedirectURIs, c.Active)
	}

	_, err = store.GetClient(ctx, "no-such-client")
	if !errors.Is(err, ErrClientNotFound) {
		t.Errorf("want ErrClientNotFound, got %v", err)

		_, err = pool.Exec(ctx, "UPDATE clients SET active = false WHERE client_id = $1", id)
		if err != nil {
			t.Fatal(err)
		}
		_, err = store.GetClient(ctx, id)
		if !errors.Is(err, ErrClientNotFound) {
			t.Errorf("blocked client: want ErrClientNotFound, got %v", err)
		}
	}
}
