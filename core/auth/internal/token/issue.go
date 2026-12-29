package token

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/MallyCent/group_project/core/auth/internal/model"
	"github.com/golang-jwt/jwt/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Issuer выпускает пару токенов (AUT-04.1).
type Issuer struct {
	Issuer string
	Pool   *pgxpool.Pool
	Key    *model.SigningKey
	Priv   *rsa.PrivateKey
}

// Tokens — результат выдачи.
type Tokens struct {
	AccessToken  string   `json:"access_token"`
	RefreshToken string   `json:"refresh_token"`
	ExpiresIn    int      `json:"expires_in"`
	Scope        []string `json:"scope"`
}

const (
	accessTTL  = 5 * time.Minute
	refreshTTL = 30 * 24 * time.Hour
)

// Issue создаёт сессию и выдаёт access_token и refresh_token.
func (i *Issuer) Issue(ctx context.Context, clientID, userID, resource string, scope []string) (*Tokens, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, fmt.Errorf("refresh token: %w", err)
	}
	refresh := base64.RawURLEncoding.EncodeToString(raw)

	now := time.Now()
	hash := RefreshHash(clientID, refresh)

	const insert = `
INSERT INTO sessions (token_hash, client_id, user_id, resource, scope, created_at, expires_at)
VALUES ($1, $2, $3, $4, $5, $6, $7)`
	if _, err := i.Pool.Exec(ctx, insert, hash, clientID, userID, resource, scope, now, now.Add(refreshTTL)); err != nil {
		return nil, fmt.Errorf("save session: %w", err)
	}

	access, err := i.signAccess(clientID, userID, resource, scope, now)
	if err != nil {
		return nil, err
	}

	return &Tokens{
		AccessToken:  access,
		RefreshToken: refresh,
		ExpiresIn:    int(accessTTL.Seconds()),
	}, nil
}

func (i *Issuer) signAccess(clientID, userID, resource string, scope []string, now time.Time) (string, error) {
	jtiRaw := make([]byte, 16)
	if _, err := rand.Read(jtiRaw); err != nil {
		return "", fmt.Errorf("jti: %w", err)
	}

	claims := Claims{
		ClientID: clientID,
		Scope:    scope,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    i.Issuer,
			Subject:   userID,
			Audience:  jwt.ClaimStrings{resource},
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(accessTTL)),
			ID:        base64.RawURLEncoding.EncodeToString(jtiRaw),
		},
	}

	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	tok.Header["kid"] = i.Key.KID
	tok.Header["typ"] = "JWT"

	signed, err := tok.SignedString(i.Priv)
	if err != nil {
		return "", fmt.Errorf("sign access token: %w", err)
	}
	return signed, nil
}

// RefreshHash — хэш от client_id и refresh-токена. По нему ищется сессия (AUT-04).
func RefreshHash(clientID, refresh string) string {
	sum := sha256.Sum256([]byte(clientID + refresh))
	return hex.EncodeToString(sum[:])
}
