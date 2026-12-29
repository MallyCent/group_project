package model

import "time"

type Session struct {
	TokenHash string
	ClientID  string
	UserID    string
	Resource  string
	Scope     []string
	CreatedAt time.Time
	ExpiresAt time.Time
}
