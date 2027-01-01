package storage

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

func TestStateStoreOneTime(t *testing.T) {
	addr := os.Getenv("VALKEY_ADDR")
	if addr == "" {
		t.Skip("VALKEY_ADDR is not set")
	}
	rdb := redis.NewClient(&redis.Options{Addr: addr})
	defer rdb.Close()

	ctx := context.Background()
	s := NewStateStore(rdb)
	key := HashKey("oauth2_test", "c-state-test", time.Now().Format(time.RFC3339Nano))

	if err := s.Put(ctx, key, map[string]string{"a": "b"}, time.Minute); err != nil {
		t.Fatal(err)
	}
	var got map[string]string
	if err := s.Get(ctx, key, &got); err != nil || got["a"] != "b" {
		t.Fatalf("get: %v, %v", got, err)
	}

	first, err := s.Delete(ctx, key)
	if err != nil || !first {
		t.Fatalf("first delete: want true, got %v, %v", first, err)
	}
	second, err := s.Delete(ctx, key)
	if err != nil || second {
		t.Fatalf("second delete: want false, got %v, %v", second, err)
	}
	if err := s.Get(ctx, key, &got); !errors.Is(err, ErrStateNotFound) {
		t.Fatalf("after delete: want ErrStateNotFound, got %v", err)
	}
}
