package token

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"

	"github.com/MallyCent/group_project/core/auth/internal/model"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ParsePrivateKey читает приватный RSA-ключ из PEM (PKCS#8), в таком виде он хранится в signing_keys.
func ParsePrivateKey(pemData string) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(pemData))
	if block == nil {
		return nil, errors.New("private key: invalid PEM")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("private key: %w", err)
	}
	priv, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("private key: not RSA")
	}
	return priv, nil
}

// NewIssuer собирает Issuer из ключа, который вернул SigningKeyStore.ActiveSigningKey.
func NewIssuer(issuerURL string, pool *pgxpool.Pool, key *model.SigningKey) (*Issuer, error) {
	priv, err := ParsePrivateKey(key.PrivateKey)
	if err != nil {
		return nil, err
	}
	return &Issuer{Issuer: issuerURL, Pool: pool, Key: key, Priv: priv}, nil
}
