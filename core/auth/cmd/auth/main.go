package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/MallyCent/group_project/core/auth/internal/handler"
	"github.com/MallyCent/group_project/core/auth/internal/storage"
	"github.com/MallyCent/group_project/core/auth/internal/token"
)

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	pool, err := storage.NewPool(ctx)
	cancel()
	if err != nil {
		log.Fatalf("database: %v", err)
	}
	defer pool.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})

	issuer := os.Getenv("ISSUER")
	if issuer == "" {
		issuer = "http://127.0.0.1:8080"
	}
	keys := storage.NewSigningKeyStore(pool)
	mux.Handle("GET /.well-known/oauth-authorization-server", handler.Metadata(issuer))
	mux.Handle("GET /oauth2/jwks", handler.JWKS(keys))

	clients := storage.NewClientStore(pool)
	signingKey, err := keys.ActiveSigningKey(context.Background())
	if err != nil {
		log.Fatalf("signing key: %v", err)
	}
	tokenIssuer, err := token.NewIssuer(issuer, pool, signingKey)
	if err != nil {
		log.Fatalf("token issuer: %v", err)
	}

	mux.Handle("POST /oauth2/token", &handler.TokenEndpoint{
		Clients: clients,
		Branches: map[string]handler.Branch{
			"refresh_token": handler.RefreshBranch(tokenIssuer),
		},
	})

	server := &http.Server{
		Addr:              "127.0.0.1:8080",
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}

	log.Printf("listening on %s", server.Addr)
	log.Fatal(server.ListenAndServe())
}
