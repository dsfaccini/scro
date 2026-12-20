// Package claim describes the provisioner's input to first-passkey setup.
package claim

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
	"time"
)

// Link is a provisioning operation and the claim it installs.
type Link struct {
	OperationID string    `json:"operation_id"`
	Hash        string    `json:"claim_hash"`
	ExpiresAt   time.Time `json:"expires_at"`
}

var operationID = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,128}$`)

func ValidOperationID(id string) bool { return operationID.MatchString(id) }

func ValidHash(hash string) bool {
	decoded, err := hex.DecodeString(hash)
	return err == nil && len(decoded) == sha256.Size && hash == strings.ToLower(hash) && hash != strings.Repeat("0", 2*sha256.Size)
}

func (l Link) Valid() bool {
	return ValidOperationID(l.OperationID) && ValidHash(l.Hash) && !l.ExpiresAt.IsZero()
}
