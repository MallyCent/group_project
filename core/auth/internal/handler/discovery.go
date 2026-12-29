package handler

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"strings"

	"github.com/MallyCent/group_project/core/auth/internal/storage"
)

// Metadata отдаёт /.well-known/oauth-authorization-server (AUT-06).
// issuer передаётся из конфигурации и совпадает с адресом приложения.
func Metadata(issuer string) http.HandlerFunc {
	base := strings.TrimRight(issuer, "/")
	doc := map[string]any{
		"issuer":                        base,
		"authorization_endpoint":        base + "/oauth2/authorize",
		"device_authorization_endpoint": base + "/oauth2/device/authorize",
		"token_endpoint":                base + "/oauth2/token",
		"jwks_uri":                      base + "/oauth2/jwks",
		"response_types_supported":      []string{"code"},
		"response_modes_supported":      []string{"query"},
		"grant_types_supported": []string{
			"authorization_code",
			"refresh_token",
			"urn:ietf:params:oauth:grant-type:device_code",
			"urn:ietf:params:oauth:grant-type:token-exchange",
		},
		"token_endpoint_auth_methods_supported": []string{"none", "client_secret_post"},
		"code_challenge_methods_supported":      []string{"S256"},
		"client_id_metadata_document_supported": true,
		"scopes_supported":                      []string{"mcp:read:write", "core:read:write", "admin:read:write"},
	}
	body, _ := json.Marshal(doc)

	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}
}

// JWKS отдаёт публичные ключи подписи в формате JWK (AUT-07).
func JWKS(keys *storage.SigningKeyStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		key, err := keys.ActiveSigningKey(r.Context())
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}

		pub, err := parseRSAPublicKey(key.PublicKey)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}

		jwk := map[string]string{
			"kty": "RSA",
			"use": "sig",
			"alg": "RS256",
			"kid": key.KID,
			"n":   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
			"e":   base64.RawURLEncoding.EncodeToString(bigEndianExponent(pub.E)),
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{jwk}})
	}
}

func parseRSAPublicKey(pemData string) (*rsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(pemData))
	if block == nil {
		return nil, fmt.Errorf("invalid PEM")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	pub, ok := parsed.(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("not an RSA key")
	}
	return pub, nil
}

// bigEndianExponent кодирует экспоненту без ведущих нулевых байтов.
func bigEndianExponent(e int) []byte {
	var out []byte
	for v := e; v > 0; v >>= 8 {
		out = append([]byte{byte(v)}, out...)
	}
	return out
}
