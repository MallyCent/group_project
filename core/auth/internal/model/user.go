package model

import "time"

type IdentityProvider string

const (
	IdPYandex IdentityProvider = "yandex"
	IdPGitHub IdentityProvider = "github"
)

type SystemRole string

const (
	RoleUser  SystemRole = "user"
	RoleAdmin SystemRole = "admin"
)

type User struct {
	UserID      string
	IdP         IdentityProvider
	IdPUserID   string
	DisplayName string
	SystemRole  SystemRole
	Active      bool
	CreatedAt   time.Time
	UpdatedAt   time.Time
}
