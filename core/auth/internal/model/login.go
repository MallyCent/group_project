package model

import "time"

// AuthRequest хранит запрос клиента до выдачи authorization code.
type AuthRequest struct {
	ClientID            string
	RedirectURI         string
	ResponseType        string
	CodeChallenge       string
	CodeChallengeMethod string
	Resource            string
	Scope               []string
	State               string
}

// IdPRequest хранит наш запрос к Яндексу или GitHub.
type IdPRequest struct {
	ClientID       string
	RedirectURI    string
	ResponseType   string
	State          string
	AuthRequestKey string
}

// AuthorizationCode хранит данные до обмена кода на токены.
type AuthorizationCode struct {
	IdP                 IdentityProvider
	IdPUserID           string
	ClientID            string
	RedirectURI         string
	CodeChallenge       string
	CodeChallengeMethod string
	Resource            string
	Scope               []string
}

type DeviceStatus string

const (
	DevicePending  DeviceStatus = "pending"
	DeviceApproved DeviceStatus = "approved"
	DeviceDenied   DeviceStatus = "denied"
)

// DeviceSession хранит состояние входа по коду устройства.
type DeviceSession struct {
	ClientID            string
	Resource            string
	Scope               []string
	CodeChallenge       string
	CodeChallengeMethod string
	Status              DeviceStatus
	UserID              string
	PollInterval        time.Duration
	LastPollAt          *time.Time
}
