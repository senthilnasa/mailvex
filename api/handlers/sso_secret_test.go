package handlers

import (
	"bytes"
	"strings"
	"testing"

	"github.com/senthilnasa/mailvex/core/crypto"
	"github.com/senthilnasa/mailvex/core/repository"
)

func TestSSOClientSecretIsSealed(t *testing.T) {
	enc, _ := crypto.NewEnvelopeEncryption(bytes.Repeat([]byte{0x07}, 32))
	a := NewAPI(repository.NewMemoryRepository(), nil, enc)

	sealed, err := a.sealSSOSecret("s3cr3t-value")
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if strings.Contains(sealed, "s3cr3t-value") {
		t.Fatalf("client secret stored in plain text")
	}
	plain, err := a.openSSOSecret(sealed)
	if err != nil || plain != "s3cr3t-value" {
		t.Fatalf("secret does not open again: %q %v", plain, err)
	}
}
