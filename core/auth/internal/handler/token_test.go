package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/MallyCent/group_project/core/auth/internal/model"
)

const formType = "application/x-www-form-urlencoded"

func TestTokenEndpointRejectsBeforeDB(t *testing.T) {
	ep := &TokenEndpoint{} // Clients = nil: эти проверки не доходят до базы

	cases := []struct {
		name   string
		method string
		ctype  string
		body   string
		status int
		code   string
	}{
		{"GET not allowed", http.MethodGet, "", "", http.StatusMethodNotAllowed, ""},
		{"wrong content type", http.MethodPost, "application/json", "grant_type=refresh_token", http.StatusBadRequest, "invalid_request"},
		{"missing grant", http.MethodPost, formType, "client_id=c1", http.StatusBadRequest, "invalid_request"},
		{"duplicate grant", http.MethodPost, formType, "grant_type=refresh_token&grant_type=refresh_token&client_id=c1", http.StatusBadRequest, "invalid_request"},
		{"unknown grant", http.MethodPost, formType, "grant_type=password&client_id=c1", http.StatusBadRequest, "unsupported_grant_type"},
		{"missing client_id", http.MethodPost, formType, "grant_type=refresh_token", http.StatusBadRequest, "invalid_request"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, "/oauth2/token", strings.NewReader(tc.body))
			if tc.ctype != "" {
				req.Header.Set("Content-Type", tc.ctype)
			}
			rec := httptest.NewRecorder()
			ep.ServeHTTP(rec, req)

			if rec.Code != tc.status {
				t.Fatalf("status: want %d, got %d", tc.status, rec.Code)
			}
			if tc.code != "" && !strings.Contains(rec.Body.String(), tc.code) {
				t.Errorf("body %q does not contain %q", rec.Body.String(), tc.code)
			}
		})
	}
}

func TestAuthenticate(t *testing.T) {
	hash := hashSecret("s3cret")
	confidential := &model.Client{ClientType: model.ClientConfidential, ClientSecretHash: &hash}
	public := &model.Client{ClientType: model.ClientPublic}
	cimd := &model.Client{ClientType: model.ClientCIMD}

	cases := []struct {
		name string
		c    *model.Client
		vals []string
		ok   bool
	}{
		{"confidential correct", confidential, []string{"s3cret"}, true},
		{"confidential wrong", confidential, []string{"nope"}, false},
		{"confidential missing", confidential, nil, false},
		{"confidential duplicated", confidential, []string{"s3cret", "s3cret"}, false},
		{"public without secret", public, nil, true},
		{"public with secret", public, []string{"s3cret"}, false},
		{"cimd without secret", cimd, nil, true},
		{"cimd with secret", cimd, []string{"s3cret"}, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			got := authenticate(rec, tc.c, tc.vals)
			if got != tc.ok {
				t.Fatalf("want %v, got %v", tc.ok, got)
			}
			if !got && rec.Code != http.StatusBadRequest {
				t.Errorf("failed auth should return 400, got %d", rec.Code)
			}
		})
	}
}
