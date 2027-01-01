package storage

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/MallyCent/group_project/core/auth/internal/model"
)

func TestGetOrCreateUser(t *testing.T) {
	if os.Getenv("DATABASE_URL") == "" {
		t.Skip("DATABASE_URL is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	pool, err := NewPool(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	const idpID = "test-getorcreate-1"
	cleanup := func() {
		_, _ = pool.Exec(context.Background(),
			"DELETE FROM users WHERE idp = 'yandex' AND idp_user_id = $1", idpID)
	}
	cleanup()
	t.Cleanup(cleanup)

	s := NewUserStore(pool)
	id1, active, err := s.GetOrCreate(ctx, model.IdPYandex, idpID)
	if err != nil {
		t.Fatal(err)
	}
	if !active {
		t.Error("new user should be active")
	}
	id2, _, err := s.GetOrCreate(ctx, model.IdPYandex, idpID)
	if err != nil {
		t.Fatal(err)
	}
	if id1 != id2 {
		t.Errorf("same provider user got different ids: %s and %s", id1, id2)
	}
}
