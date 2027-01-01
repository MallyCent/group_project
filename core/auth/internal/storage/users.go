package storage

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"

	"github.com/MallyCent/group_project/core/auth/internal/model"
	"github.com/jackc/pgx/v5/pgxpool"
)

type UserStore struct{ pool *pgxpool.Pool }

func NewUserStore(pool *pgxpool.Pool) *UserStore { return &UserStore{pool: pool} }

// GetOrCreate возвращает user_id и флаг active по паре (idp, idp_user_id).
// Если пользователя нет, создаёт его (AUT-16). При гонке двух входов ON CONFLICT
// оставляет одну запись, и оба запроса получают один и тот же user_id.
func (s *UserStore) GetOrCreate(ctx context.Context, idp model.IdentityProvider, idpUserID string) (string, bool, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", false, fmt.Errorf("user id: %w", err)
	}
	newID := base64.RawURLEncoding.EncodeToString(raw)

	const ins = `
INSERT INTO users (user_id, idp, idp_user_id)
VALUES ($1, $2, $3)
ON CONFLICT (idp, idp_user_id) DO NOTHING`
	if _, err := s.pool.Exec(ctx, ins, newID, string(idp), idpUserID); err != nil {
		return "", false, fmt.Errorf("insert user: %w", err)
	}

	var userID string
	var active bool
	const sel = `SELECT user_id, active FROM users WHERE idp = $1 AND idp_user_id = $2`
	if err := s.pool.QueryRow(ctx, sel, string(idp), idpUserID).Scan(&userID, &active); err != nil {
		return "", false, fmt.Errorf("select user: %w", err)
	}
	return userID, active, nil
}
