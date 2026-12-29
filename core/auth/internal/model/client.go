package model

import "time"

type ClientType string

const (
	ClientConfidential ClientType = "confidential"
	ClientPublic       ClientType = "public"
	ClientCIMD         ClientType = "cimd"
)

type Client struct {
	ClientID                string
	ClientName              string
	ClientType              ClientType
	ClientSecretHash        *string
	Description             *string
	RedirectURIs            []string
	GrantTypes              []string
	ResponseTypes           []string
	AllowedScopes           []string
	TokenEndpointAuthMethod string
	Active                  bool
	CreatedAt               time.Time
	UpdatedAt               time.Time
}
