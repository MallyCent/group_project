package token

import (
	"crypto/rand"
	"crypto/rsa"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestVerify(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	v := &Verifier{
		Issuer: "https://app.test",
		Keys:   map[string]*rsa.PublicKey{"k1": &priv.PublicKey},
	}

	sign := func(alg jwt.SigningMethod, key any, kid string, exp time.Time) string {
		claims := Claims{
			ClientID: "c1",
			Scope:    []string{"core:read:write"},
			RegisteredClaims: jwt.RegisteredClaims{
				Issuer:    "https://app.test",
				Subject:   "u1",
				Audience:  jwt.ClaimStrings{"urn:core:internal"},
				IssuedAt:  jwt.NewNumericDate(time.Now()),
				ExpiresAt: jwt.NewNumericDate(exp),
			},
		}
		tok := jwt.NewWithClaims(alg, claims)
		tok.Header["kid"] = kid
		s, err := tok.SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}

	good := sign(jwt.SigningMethodRS256, priv, "k1", time.Now().Add(5*time.Minute))
	if _, err := v.Verify(good, "urn:core:internal"); err != nil {
		t.Fatalf("valid token rejected: %v", err)
	}

	cases := map[string]string{
		"expired":     sign(jwt.SigningMethodRS256, priv, "k1", time.Now().Add(-time.Minute)),
		"unknown kid": sign(jwt.SigningMethodRS256, priv, "k2", time.Now().Add(5*time.Minute)),
		"wrong key":   sign(jwt.SigningMethodRS256, mustKey(t), "k1", time.Now().Add(5*time.Minute)),
	}
	for name, raw := range cases {
		if _, err := v.Verify(raw, "urn:core:internal"); err == nil {
			t.Errorf("%s: token accepted", name)
		}
	}

	if _, err := v.Verify(good, "urn:mcp"); err == nil {
		t.Error("wrong audience: token accepted")
	}
}

func mustKey(t *testing.T) *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return k
}
