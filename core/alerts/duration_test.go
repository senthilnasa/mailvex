package alerts

import (
	"context"
	"testing"
	"time"

	"github.com/senthilnasa/mailvex/core/domain"
	"github.com/senthilnasa/mailvex/core/repository"
)

// A rule with duration_minutes fires only after its condition has held that long without a break.
func TestAlertRuleWaitsForDuration(t *testing.T) {
	repo := repository.NewMemoryRepository()
	engine := NewEngine(repo, NewDispatcher(&mockHTTPClient{}))
	ctx := context.Background()
	tenantID := "tenant_dur"
	rule := &domain.AlertRule{ID: "arule_dur", TenantID: &tenantID, Name: "Sustained bounces", MetricType: "bounce_rate",
		ComparisonOperator: ">", Threshold: 0.05, DurationMinutes: 10, CooldownMinutes: 60, Severity: "warning", IsEnabled: true}
	_ = repo.CreateAlertRule(ctx, rule)

	if inc, err := engine.EvaluateRule(ctx, rule, 0.09); err != nil || inc != nil {
		t.Fatalf("fired on the first breach despite a 10-minute duration: %v %v", inc, err)
	}

	// Still breaching, but only 5 minutes in.
	engine.breachSince[rule.ID] = time.Now().UTC().Add(-5 * time.Minute)
	if inc, _ := engine.EvaluateRule(ctx, rule, 0.09); inc != nil {
		t.Fatalf("fired after 5 of 10 minutes")
	}

	// A recovery restarts the clock.
	if inc, _ := engine.EvaluateRule(ctx, rule, 0.01); inc != nil {
		t.Fatalf("fired while under the threshold")
	}
	if _, ok := engine.breachSince[rule.ID]; ok {
		t.Fatalf("recovery did not reset the breach clock")
	}

	// Breaching for the full 10 minutes fires.
	_, _ = engine.EvaluateRule(ctx, rule, 0.09)
	engine.breachSince[rule.ID] = time.Now().UTC().Add(-11 * time.Minute)
	inc, err := engine.EvaluateRule(ctx, rule, 0.09)
	if err != nil || inc == nil || inc.Status != "firing" {
		t.Fatalf("did not fire after the condition held for 10 minutes: %v %v", inc, err)
	}
}
