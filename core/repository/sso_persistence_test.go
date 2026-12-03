package repository_test

import (
	"context"
	"testing"

	"github.com/senthilnasa/mailvex/core/domain"
	"github.com/senthilnasa/mailvex/core/repository"
)

// The encrypted SSO client secret is left out of the provider's JSON, so it needs its own field in
// the snapshot to survive a restart.
func TestSSOClientSecretSurvivesRestart(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	repo1, err := repository.NewPersistentMemoryRepository(dir)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := repo1.CreateSSOProvider(ctx, &domain.SSOProvider{ID: "sso_1", OrgID: "org_1", Name: "Google", ProviderType: "oidc", ClientSecretEnc: "sealed.ciphertext", IsActive: true}); err != nil {
		t.Fatalf("create provider: %v", err)
	}
	if err := repo1.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	repo2, err := repository.NewPersistentMemoryRepository(dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	p, err := repo2.GetSSOProvider(ctx, "sso_1")
	if err != nil {
		t.Fatalf("provider lost on restart: %v", err)
	}
	if p.ClientSecretEnc != "sealed.ciphertext" || p.Name != "Google" {
		t.Fatalf("provider not restored intact: %+v", p)
	}
}

// A suppression added on an otherwise quiet server must survive a restart, or Mailvex would mail
// an address that bounced or unsubscribed.
func TestSuppressionSurvivesRestart(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	repo1, err := repository.NewPersistentMemoryRepository(dir)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := repo1.AddSuppression(ctx, &domain.Suppression{ID: "supp_1", TenantID: "ten_1", Address: "gone@example.com", AddressDomain: "example.com", Type: "hard_bounce", Source: "dsn"}); err != nil {
		t.Fatalf("add suppression: %v", err)
	}
	if err := repo1.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	repo2, err := repository.NewPersistentMemoryRepository(dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	suppressed, _, _ := repo2.CheckSuppression(ctx, "ten_1", "", "gone@example.com")
	if !suppressed {
		t.Fatal("suppression lost on restart")
	}
}
