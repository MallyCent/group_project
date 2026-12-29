package storage

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"

	"github.com/MallyCent/group_project/core/auth/internal/model"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type SigningKeyStore struct {
	pool *pgxpool.Pool
}

func NewSigningKeyStore(pool *pgxpool.Pool) *SigningKeyStore {
	return &SigningKeyStore{pool: pool}
}

// ActiveSigningKey возвращает ключ для подписи новых токенов.
// Если ключей ещё нет (первый запуск), создаёт пару RSA и сохраняет её как активную.
func (s *SigningKeyStore) ActiveSigningKey(ctx context.Context) (*model.SigningKey, error) {
	key, err := s.loadActive(ctx)
	if err == nil {
		return key, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("load active key: %w", err)
	}

	key, err = s.createActive(ctx)
	if err != nil {
		return nil, err
	}
	return key, nil
}

func (s *SigningKeyStore) loadActive(ctx context.Context) (*model.SigningKey, error) {
	const query = `
SELECT kid, algorithm, private_key, public_key, is_active, created_at, deactivated_at
FROM signing_keys
WHERE is_active = TRUE`

	var k model.SigningKey
	var alg string
	err := s.pool.QueryRow(ctx, query).Scan(
		&k.KID, &alg, &k.PrivateKey, &k.PublicKey, &k.IsActive, &k.CreatedAt, &k.DeactivatedAt,
	)
	if err != nil {
		return nil, err
	}
	k.Algorithm = model.SigningAlgorithm(alg)
	return &k, nil
}

func (s *SigningKeyStore) createActive(ctx context.Context) (*model.SigningKey, error) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("generate rsa key: %w", err)
	}

	privPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: mustMarshalPKCS8(priv),
	})
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("marshal public key: %w", err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})

	kidBytes := make([]byte, 16)
	if _, err := rand.Read(kidBytes); err != nil {
		return nil, fmt.Errorf("generate kid: %w", err)
	}
	kid := base64.RawURLEncoding.EncodeToString(kidBytes)

	const insert = `
INSERT INTO signing_keys (kid, algorithm, private_key, public_key, is_active)
VALUES ($1, 'RS256', $2, $3, TRUE)`

	if _, err := s.pool.Exec(ctx, insert, kid, string(privPEM), string(pubPEM)); err != nil {
		// Если другой экземпляр сервера уже создал активный ключ, берём его.
		return s.loadActive(ctx)
	}

	return &model.SigningKey{
		KID:        kid,
		Algorithm:  model.AlgorithmRS256,
		PrivateKey: string(privPEM),
		PublicKey:  string(pubPEM),
		IsActive:   true,
	}, nil
}

func mustMarshalPKCS8(priv *rsa.PrivateKey) []byte {
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		panic(err)
	}
	return der
}
