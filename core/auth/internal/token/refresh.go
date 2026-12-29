package token

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

var (
	ErrInvalidGrant  = errors.New("invalid_grant")
	ErrInvalidTarget = errors.New("invalid_target")
	ErrAccessDenied  = errors.New("access_denied")
)

// Refresh обменивает refresh_token на новую пару токенов (AUT-29).
// Всё происходит в одной транзакции: строка сессии блокируется, поэтому
// один и тот же refresh_token нельзя использовать дважды даже при параллельных запросах.
func (i *Issuer) Refresh(ctx context.Context, clientID, refreshToken, resource string) (*Tokens, error) {
	tx, err := i.Pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	oldHash := RefreshHash(clientID, refreshToken)

	var (
		userID    string
		stored    string
		scope     []string
		expiresAt time.Time
		active    *bool
	)
	const sel = `
SELECT s.user_id, s.resource, s.scope, s.expires_at, u.active
FROM sessions s
LEFT JOIN users u ON u.user_id = s.user_id
WHERE s.token_hash = $1
FOR UPDATE OF s`
	err = tx.QueryRow(ctx, sel, oldHash).Scan(&userID, &stored, &scope, &expiresAt, &active)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrInvalidGrant
	}
	if err != nil {
		return nil, fmt.Errorf("find session: %w", err)
	}

	now := time.Now()

	// Срок истёк: запись удаляем и сообщаем клиенту об ошибке.
	if now.After(expiresAt) {
		if _, err := tx.Exec(ctx, "DELETE FROM sessions WHERE token_hash = $1", oldHash); err != nil {
			return nil, fmt.Errorf("delete expired session: %w", err)
		}
		if err := tx.Commit(ctx); err != nil {
			return nil, fmt.Errorf("commit: %w", err)
		}
		return nil, ErrInvalidGrant
	}

	// Ресурс не совпал: токен не трогаем, чтобы его можно было использовать для правильного ресурса.
	if resource != stored {
		return nil, ErrInvalidTarget
	}

	// Пользователь не найден или заблокирован.
	if active == nil || !*active {
		return nil, ErrAccessDenied
	}

	refresh, newHash, err := newRefresh(clientID)
	if err != nil {
		return nil, err
	}
	access, err := i.signAccess(clientID, userID, resource, scope, now)
	if err != nil {
		return nil, err
	}

	// Старый токен заменяем новым: его хэш и срок.
	const upd = `UPDATE sessions SET token_hash = $1, expires_at = $2 WHERE token_hash = $3`
	if _, err := tx.Exec(ctx, upd, newHash, now.Add(refreshTTL), oldHash); err != nil {
		return nil, fmt.Errorf("rotate session: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("commit: %w", err)
	}

	return &Tokens{
		AccessToken:  access,
		RefreshToken: refresh,
		ExpiresIn:    int(accessTTL.Seconds()),
		Scope:        scope,
	}, nil
}

// newRefresh создаёт новый refresh_token и его хэш для таблицы сессий.
func newRefresh(clientID string) (string, string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", "", fmt.Errorf("refresh token: %w", err)
	}
	tok := base64.RawURLEncoding.EncodeToString(raw)
	return tok, RefreshHash(clientID, tok), nil
}
