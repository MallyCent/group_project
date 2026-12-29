package model

import "time"

type SigningAlgorithm string

const AlgorithmRS256 SigningAlgorithm = "RS256"

type SigningKey struct {
	KID           string
	Algorithm     SigningAlgorithm
	PrivateKey    string
	PublicKey     string
	IsActive      bool
	CreatedAt     time.Time
	DeactivatedAt *time.Time
}
