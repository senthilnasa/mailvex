package crypto

import (
	"crypto/rand"
	"encoding/base64"
)

// SessionTokenPrefix marks a console session token (as opposed to an API key).
const SessionTokenPrefix = "mvx_sess_"

// GenerateSessionToken returns a new random session token and the hash to store for it.
func GenerateSessionToken() (raw, hash string, err error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", "", err
	}
	raw = SessionTokenPrefix + base64.RawURLEncoding.EncodeToString(b)
	return raw, HashAPIKey(raw), nil
}
