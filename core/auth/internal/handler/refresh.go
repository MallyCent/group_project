package handler

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/MallyCent/group_project/core/auth/internal/model"
	"github.com/MallyCent/group_project/core/auth/internal/token"
)

// RefreshBranch — ветка grant_type=refresh_token в /oauth2/token (AUT-29).
func RefreshBranch(iss *token.Issuer) Branch {
	return func(w http.ResponseWriter, r *http.Request, c *model.Client) {
		refresh, ok := single(r.PostForm, "refresh_token")
		if !ok {
			oauthError(w, http.StatusBadRequest, "invalid_request", "refresh_token is missing or duplicated")
			return
		}
		resource, ok := single(r.PostForm, "resource")
		if !ok {
			oauthError(w, http.StatusBadRequest, "invalid_request", "resource is missing or duplicated")
			return
		}

		tokens, err := iss.Refresh(r.Context(), c.ClientID, refresh, resource)
		switch {
		case errors.Is(err, token.ErrInvalidGrant):
			oauthError(w, http.StatusBadRequest, "invalid_grant", "refresh token is invalid or expired")
			return
		case errors.Is(err, token.ErrInvalidTarget):
			oauthError(w, http.StatusBadRequest, "invalid_target", "resource does not match the original grant")
			return
		case errors.Is(err, token.ErrAccessDenied):
			oauthError(w, http.StatusForbidden, "access_denied", "user is blocked or not found")
			return
		case err != nil:
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":  tokens.AccessToken,
			"token_type":    "Bearer",
			"expires_in":    tokens.ExpiresIn,
			"refresh_token": tokens.RefreshToken,
			"scope":         tokens.Scope,
		})
	}
}
