package repository_test

import (
	"context"
	"testing"
	"time"

	"github.com/senthilnasa/mailvex/core/domain"
	"github.com/senthilnasa/mailvex/core/repository"
)

func TestUserSessionsSurviveRestartAndExpire(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	repo1, err := repository.NewPersistentMemoryRepository(dir)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	_ = repo1.CreateUserSession(ctx, &domain.UserSession{UserID: "user_1", TokenHash: "live", ExpiresAt: time.Now().UTC().Add(time.Hour)})
	_ = repo1.CreateUserSession(ctx, &domain.UserSession{UserID: "user_1", TokenHash: "old", ExpiresAt: time.Now().UTC().Add(-time.Minute)})
	if err := repo1.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	repo2, err := repository.NewPersistentMemoryRepository(dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if s, err := repo2.GetUserSessionByTokenHash(ctx, "live"); err != nil || s.UserID != "user_1" {
		t.Fatalf("session lost on restart: %v", err)
	}
	if _, err := repo2.GetUserSessionByTokenHash(ctx, "old"); err == nil {
		t.Fatal("an expired session was accepted")
	}

	_ = repo2.DeleteUserSessionsForUser(ctx, "user_1")
	if _, err := repo2.GetUserSessionByTokenHash(ctx, "live"); err == nil {
		t.Fatal("session still valid after the user's sessions were ended")
	}
}
