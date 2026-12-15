package crypto

import (
	"crypto/hmac"
	"crypto/sha256"
	"sync"
)

// devMasterKey is the master key used when none is configured (development and tests only;
// config.Load refuses to start a production deployment without one).
var devMasterKey = []byte("mailvex-homelab-32byte-masterkek")

var (
	platformSecretMu sync.RWMutex
	platformSecret   []byte
)

// SetPlatformSecret installs the deployment's master key as the root of every token-signing
// secret (tracking links, VERP return paths, unsubscribe links). Each process calls it once at
// start-up with the same MVX_MASTER_KEY, so a token minted by the worker verifies in the API.
func SetPlatformSecret(masterKey []byte) {
	platformSecretMu.Lock()
	defer platformSecretMu.Unlock()
	if len(masterKey) == 0 {
		platformSecret = nil
		return
	}
	platformSecret = append([]byte(nil), masterKey...)
}

// DeriveKey returns a 32-byte secret for one purpose ("tracking", "verp", "unsubscribe"),
// derived from the platform master key. Different purposes get unrelated keys, so a token
// for one cannot be replayed as another, and none of them can be forged without the master key.
func DeriveKey(purpose string) []byte {
	platformSecretMu.RLock()
	root := platformSecret
	platformSecretMu.RUnlock()
	if len(root) == 0 {
		root = devMasterKey
	}
	mac := hmac.New(sha256.New, root)
	mac.Write([]byte("mailvex/token-secret/v1/" + purpose))
	return mac.Sum(nil)
}
