package storage

import (
	"context"
	"os"
	"testing"
	"time"
)

func TestActiveSigningKey(t *testing.T) {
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

	store := NewSigningKeyStore(pool)

	first, err := store.ActiveSigningKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	second, err := store.ActiveSigningKey(ctx)
	if err != nil {
		t.Fatal(err)
	}

	if first.KID != second.KID {
		t.Errorf("active key changed: %s -> %s", first.KID, second.KID)
	}
	if !first.IsActive || first.KID == "" {
		t.Errorf("unexpected key: %+v", first)
	}
}
