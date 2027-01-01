package storage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"
)

var ErrStateNotFound = errors.New("state not found")

// StateStore — Хранилище состояний (Valkey) для короткоживущих данных входа (AUT-05).
type StateStore struct{ rdb *redis.Client }

func NewStateStore(rdb *redis.Client) *StateStore { return &StateStore{rdb: rdb} }

// HashKey строит ключ вида prefix:<hex(sha256(client_id + secret))>, как в AUT-05.
func HashKey(prefix, clientID, secret string) string {
	sum := sha256.Sum256([]byte(clientID + secret))
	return prefix + ":" + hex.EncodeToString(sum[:])
}

// Put сохраняет значение в JSON с временем жизни ttl.
func (s *StateStore) Put(ctx context.Context, key string, value any, ttl time.Duration) error {
	b, err := json.Marshal(value)
	if err != nil {
		return fmt.Errorf("marshal state: %w", err)
	}
	return s.rdb.Set(ctx, key, b, ttl).Err()
}

// Get читает значение в dst. Ключа нет (истёк или удалён) — ErrStateNotFound.
func (s *StateStore) Get(ctx context.Context, key string, dst any) error {
	b, err := s.rdb.Get(ctx, key).Bytes()
	if errors.Is(err, redis.Nil) {
		return ErrStateNotFound
	}
	if err != nil {
		return fmt.Errorf("get state: %w", err)
	}
	return json.Unmarshal(b, dst)
}

// Delete удаляет ключ и возвращает true, только если удалил его именно этот вызов.
// Для одноразовых кодов: из двух параллельных запросов получит токены только один.
func (s *StateStore) Delete(ctx context.Context, key string) (bool, error) {
	n, err := s.rdb.Del(ctx, key).Result()
	if err != nil {
		return false, fmt.Errorf("delete state: %w", err)
	}
	return n == 1, nil
}
