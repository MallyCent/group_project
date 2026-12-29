package token

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/MallyCent/group_project/core/auth/internal/model"
	"github.com/MallyCent/group_project/core/auth/internal/storage"
)

func TestRefreshRotation(t *testing.T) {
	if os.Getenv("DATABASE_URL") == "" {
		t.Skip("DATABASE_URL is not set")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	pool, err := storage.NewPool(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	const (
		cid      = "c-refresh-test"
		uid      = "u-refresh-test"
		resource = "urn:core:internal"
	)
	cleanup := func() {
		bg := context.Background()
		_, _ = pool.Exec(bg, "DELETE FROM sessions WHERE client_id = $1", cid)
		_, _ = pool.Exec(bg, "DELETE FROM clients WHERE client_id = $1", cid)
		_, _ = pool.Exec(bg, "DELETE FROM users WHERE user_id = $1", uid)
	}
	cleanup()
	t.Cleanup(cleanup)

	if _, err := pool.Exec(ctx,
		`INSERT INTO users (user_id, idp, idp_user_id, display_name) VALUES ($1, 'yandex', 'test-refresh', 't')`,
		uid); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `
INSERT INTO clients (client_id, client_name, client_type, token_endpoint_auth_method,
                     redirect_uris, grant_types, allowed_scopes)
VALUES ($1, 't', 'public', 'none', ARRAY['https://example.com/cb'],
        ARRAY['refresh_token'], ARRAY['core:read:write'])`, cid); err != nil {
		t.Fatal(err)
	}

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	iss := &Issuer{Issuer: "https://app.test", Pool: pool, Key: &model.SigningKey{KID: "k1"}, Priv: priv}
	scope := []string{"core:read:write"}

	first, err := iss.Issue(ctx, cid, uid, resource, scope)
	if err != nil {
		t.Fatal(err)
	}

	// Чужой ресурс: ошибка, токен не расходуется.
	if _, err := iss.Refresh(ctx, cid, first.RefreshToken, "urn:mcp"); !errors.Is(err, ErrInvalidTarget) {
		t.Fatalf("wrong resource: want ErrInvalidTarget, got %v", err)
	}

	second, err := iss.Refresh(ctx, cid, first.RefreshToken, resource)
	if err != nil {
		t.Fatalf("refresh failed: %v", err)
	}
	if second.RefreshToken == first.RefreshToken {
		t.Error("refresh token was not rotated")
	}

	// Старый токен одноразовый.
	if _, err := iss.Refresh(ctx, cid, first.RefreshToken, resource); !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("reused token: want ErrInvalidGrant, got %v", err)
	}

	third, err := iss.Refresh(ctx, cid, second.RefreshToken, resource)
	if err != nil {
		t.Fatalf("second refresh failed: %v", err)
	}

	// Заблокированный пользователь.
	if _, err := pool.Exec(ctx, "UPDATE users SET active = false WHERE user_id = $1", uid); err != nil {
		t.Fatal(err)
	}
	if _, err := iss.Refresh(ctx, cid, third.RefreshToken, resource); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("blocked user: want ErrAccessDenied, got %v", err)
	}
	if _, err := pool.Exec(ctx, "UPDATE users SET active = true WHERE user_id = $1", uid); err != nil {
		t.Fatal(err)
	}

	// Истёкший срок.
	if _, err := pool.Exec(ctx,
		"UPDATE sessions SET expires_at = now() - interval '1 hour' WHERE client_id = $1", cid); err != nil {
		t.Fatal(err)
	}
	if _, err := iss.Refresh(ctx, cid, third.RefreshToken, resource); !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("expired: want ErrInvalidGrant, got %v", err)
	}
}
