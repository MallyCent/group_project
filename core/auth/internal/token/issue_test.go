package token

import (
	"crypto/rand"
	"crypto/rsa"
	"testing"
	"time"

	"github.com/MallyCent/group_project/core/auth/internal/model"
)

func TestSignedAccessTokenVerifies(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	key := &model.SigningKey{KID: "k1", Algorithm: model.AlgorithmRS256}
	iss := &Issuer{Issuer: "https://app.test", Key: key, Priv: priv}

	raw, err := iss.signAccess("c1", "u1", "urn:core:internal", []string{"core:read:write"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}

	v := &Verifier{Issuer: "https://app.test", Keys: map[string]*rsa.PublicKey{"k1": &priv.PublicKey}}
	claims, err := v.Verify(raw, "urn:core:internal")
	if err != nil {
		t.Fatalf("issued token rejected: %v", err)
	}
	if claims.Subject != "u1" || claims.ClientID != "c1" {
		t.Errorf("unexpected claims: sub=%q client=%q", claims.Subject, claims.ClientID)
	}
}

func TestRefreshHashIsStable(t *testing.T) {
	a := RefreshHash("c1", "secret")
	if a != RefreshHash("c1", "secret") {
		t.Error("hash differs for the same input")
	}
	if a == RefreshHash("c2", "secret") {
		t.Error("hash does not depend on client_id")
	}
}
