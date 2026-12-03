package api

import (
	"context"
	"testing"
	"time"

	"github.com/senthilnasa/mailvex/core/crypto"
	"github.com/senthilnasa/mailvex/core/domain"
)

// sessionFor signs a user in for a test and returns the session token to send as a Bearer token.
func sessionFor(t *testing.T, s *Server, userID string) string {
	t.Helper()
	raw, hash, err := crypto.GenerateSessionToken()
	if err != nil {
		t.Fatalf("session token: %v", err)
	}
	if err := s.repo.CreateUserSession(context.Background(), &domain.UserSession{UserID: userID, TokenHash: hash, ExpiresAt: time.Now().UTC().Add(time.Hour)}); err != nil {
		t.Fatalf("session: %v", err)
	}
	return raw
}
