package policy

import (
	"testing"

	"github.com/Helixar-AI/ReleaseGuard/internal/config"
	"github.com/Helixar-AI/ReleaseGuard/internal/model"
)

func TestEvaluate_CryptoHighFailsDefaultPolicy(t *testing.T) {
	findings := []model.Finding{{
		ID:       "RG-CRYPTO-021",
		Category: model.CategoryCrypto,
		Severity: model.SeverityHigh,
	}}

	got := NewEvaluator(config.DefaultConfig()).Evaluate(findings)
	if got.Result != model.OutcomeFail {
		t.Fatalf("Evaluate() result = %q, want %q", got.Result, model.OutcomeFail)
	}
}

func TestEvaluate_CryptoMediumPassesDefaultPolicy(t *testing.T) {
	findings := []model.Finding{{
		ID:       "RG-CRYPTO-020",
		Category: model.CategoryCrypto,
		Severity: model.SeverityMedium,
	}}

	got := NewEvaluator(config.DefaultConfig()).Evaluate(findings)
	if got.Result != model.OutcomePass {
		t.Fatalf("Evaluate() result = %q, want %q", got.Result, model.OutcomePass)
	}
}

func TestEvaluate_CategoryGateMatchesInfoSeverity(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Policy.FailOn = []config.PolicyGate{{Category: model.CategoryCrypto}}
	cfg.Policy.WarnOn = nil
	findings := []model.Finding{{
		ID:       "RG-CRYPTO-001",
		Category: model.CategoryCrypto,
		Severity: model.SeverityInfo,
	}}

	got := NewEvaluator(cfg).Evaluate(findings)
	if got.Result != model.OutcomeFail {
		t.Fatalf("Evaluate() result = %q, want %q", got.Result, model.OutcomeFail)
	}
	if len(got.Gates) != 1 || got.Gates[0].Rule != "category:crypto" || got.Gates[0].Result != model.OutcomeFail {
		t.Fatalf("Evaluate() gates = %+v, want one failed crypto category gate", got.Gates)
	}
	if len(got.Gates[0].Findings) != 1 || got.Gates[0].Findings[0] != findings[0].ID {
		t.Fatalf("matched findings = %v, want [%s]", got.Gates[0].Findings, findings[0].ID)
	}
}
