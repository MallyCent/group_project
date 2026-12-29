package token

import (
	"crypto/rsa"
	"errors"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// Claims — то, что сервер авторизации кладёт в access_token (AUT-04.1).
type Claims struct {
	ClientID string   `json:"client_id"`
	Scope    []string `json:"scope"`
	jwt.RegisteredClaims
}

// Verifier проверяет подпись и обязательные поля access_token.
type Verifier struct {
	Issuer string
	Keys   map[string]*rsa.PublicKey // kid -> публичный ключ
}

var ErrInvalidToken = errors.New("invalid token")

// Verify проверяет токен для ресурса audience (AUT-13..15: aud = ресурс сервера авторизации).
func (v *Verifier) Verify(raw, audience string) (*Claims, error) {
	claims := &Claims{}
	parser := jwt.NewParser(
		jwt.WithValidMethods([]string{jwt.SigningMethodRS256.Alg()}),
		jwt.WithIssuer(v.Issuer),
		jwt.WithAudience(audience),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
		jwt.WithLeeway(30*time.Second),
	)

	_, err := parser.ParseWithClaims(raw, claims, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		key, ok := v.Keys[kid]
		if !ok {
			return nil, fmt.Errorf("unknown kid %q", kid)
		}
		return key, nil
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidToken, err)
	}
	return claims, nil
}
