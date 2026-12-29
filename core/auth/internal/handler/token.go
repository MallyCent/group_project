package handler

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"

	"github.com/MallyCent/group_project/core/auth/internal/model"
	"github.com/MallyCent/group_project/core/auth/internal/storage"
)

const formContentType = "application/x-www-form-urlencoded"

const (
	grantAuthorizationCode = "authorization_code"
	grantRefreshToken      = "refresh_token"
	grantDeviceCode        = "urn:ietf:params:oauth:grant-type:device_code"
	grantTokenExchange     = "urn:ietf:params:oauth:grant-type:token-exchange"
)

var supportedGrants = []string{grantAuthorizationCode, grantRefreshToken, grantDeviceCode, grantTokenExchange}

// Branch обрабатывает конкретный grant_type после общей проверки (AUT-28..31).
type Branch func(w http.ResponseWriter, r *http.Request, c *model.Client)

// TokenEndpoint реализует общую часть /oauth2/token (AUT-27).
type TokenEndpoint struct {
	Clients  *storage.ClientStore
	Branches map[string]Branch
}

func (e *TokenEndpoint) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// 1. Только POST.
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// 2. Content-Type строго form-urlencoded.
	if r.Header.Get("Content-Type") != formContentType {
		oauthError(w, http.StatusBadRequest, "invalid_request", "Content-Type must be application/x-www-form-urlencoded")
		return
	}
	if err := r.ParseForm(); err != nil {
		oauthError(w, http.StatusBadRequest, "invalid_request", "malformed form")
		return
	}

	// 3. grant_type: обязателен, не продублирован, из списка поддерживаемых.
	grant, ok := single(r.PostForm, "grant_type")
	if !ok {
		oauthError(w, http.StatusBadRequest, "invalid_request", "grant_type is missing or duplicated")
		return
	}
	if !slices.Contains(supportedGrants, grant) {
		oauthError(w, http.StatusBadRequest, "unsupported_grant_type", "unsupported grant_type")
		return
	}

	// 4. client_id.
	clientID, ok := single(r.PostForm, "client_id")
	if !ok {
		oauthError(w, http.StatusBadRequest, "invalid_request", "client_id is missing or duplicated")
		return
	}

	// 5. Клиент (AUT-01.1). Заблокированный и несуществующий — одинаково.
	c, err := e.Clients.GetClient(r.Context(), clientID)
	if errors.Is(err, storage.ErrClientNotFound) {
		oauthError(w, http.StatusBadRequest, "invalid_client", "client not found")
		return
	}
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	// 6. Аутентификация клиента.
	if !authenticate(w, c, r.PostForm["client_secret"]) {
		return
	}

	// 7. Грант должен быть разрешён этому клиенту.
	if !slices.Contains(c.GrantTypes, grant) {
		oauthError(w, http.StatusBadRequest, "unauthorized_client", "grant_type is not allowed for this client")
		return
	}

	// 8. Передаём управление ветке гранта.
	branch, ok := e.Branches[grant]
	if !ok {
		http.Error(w, "grant not implemented", http.StatusNotImplemented)
		return
	}
	branch(w, r, c)
}

// single возвращает значение параметра, если он есть ровно один раз и не пустой.
func single(form url.Values, key string) (string, bool) {
	vals := form[key]
	if len(vals) != 1 || vals[0] == "" {
		return "", false
	}
	return vals[0], true
}

// authenticate проверяет client_secret по типу клиента (шаг 6 AUT-27).
func authenticate(w http.ResponseWriter, c *model.Client, vals []string) bool {
	switch c.ClientType {
	case model.ClientCIMD:
		if len(vals) > 0 {
			oauthError(w, http.StatusBadRequest, "invalid_client", "CIMD client must not send client_secret")
			return false
		}
		return true

	case model.ClientPublic:
		if len(vals) > 0 {
			oauthError(w, http.StatusBadRequest, "invalid_request", "public client must not send client_secret")
			return false
		}
		return true

	default: // confidential
		if len(vals) != 1 || vals[0] == "" || c.ClientSecretHash == nil {
			oauthError(w, http.StatusBadRequest, "invalid_client", "client_secret is missing or duplicated")
			return false
		}
		got := []byte(hashSecret(vals[0]))
		if subtle.ConstantTimeCompare(got, []byte(*c.ClientSecretHash)) != 1 {
			oauthError(w, http.StatusBadRequest, "invalid_client", "client authentication failed")
			return false
		}
		return true
	}
}

// hashSecret — SHA-256. Для client_secret это достаточно: секрет генерируется
// сервером случайно и очень длинный, перебрать его по хэшу невозможно.
func hashSecret(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

// oauthError отдаёт ошибку в формате OAuth: JSON с полями error и error_description.
func oauthError(w http.ResponseWriter, status int, code, desc string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code, "error_description": desc})
}
