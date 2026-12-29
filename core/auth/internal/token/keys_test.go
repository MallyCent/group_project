package token

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"testing"
	"time"

	"github.com/MallyCent/group_project/core/auth/internal/model"
)

func storedPEM(t *testing.T, priv *rsa.PrivateKey) string {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

func TestParsePrivateKey(t *testing.T) {
	orig, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	got, err := ParsePrivateKey(storedPEM(t, orig))
	if err != nil {
		t.Fatal(err)
	}
	if got.N.Cmp(orig.N) != 0 {
		t.Error("parsed key differs from original")
	}

	if _, err := ParsePrivateKey("not a key"); err == nil {
		t.Error("invalid PEM accepted")
	}
}

func TestNewIssuerSignsVerifiableToken(t *testing.T) {
	orig, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	key := &model.SigningKey{
		KID:        "k1",
		Algorithm:  model.AlgorithmRS256,
		PrivateKey: storedPEM(t, orig),
	}

	iss, err := NewIssuer("https://app.test", nil, key)
	if err != nil {
		t.Fatal(err)
	}

	raw, err := iss.signAccess("c1", "u1", "urn:core:internal", []string{"core:read:write"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}

	v := &Verifier{
		Issuer: "https://app.test",
		Keys:   map[string]*rsa.PublicKey{"k1": &orig.PublicKey},
	}
	if _, err := v.Verify(raw, "urn:core:internal"); err != nil {
		t.Fatalf("token signed with stored key rejected: %v", err)
	}
}
