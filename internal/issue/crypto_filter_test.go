package issue

import (
	"strings"
	"testing"

	"github.com/Helixar-AI/ReleaseGuard/internal/config"
	"github.com/Helixar-AI/ReleaseGuard/internal/model"
)

func TestFilterFindings_ExcludesCryptoCategory(t *testing.T) {
	cfg := config.GitHubIssuesConfig{Severities: []string{"critical", "high"}}
	creator, err := NewGitHubCreator("token", "owner/repo", cfg)
	if err != nil {
		t.Fatal(err)
	}

	findings := []model.Finding{
		{ID: "RG-SEC-001", Category: model.CategorySecret, Severity: model.SeverityCritical},
		{ID: "RG-CRYPTO-001", Category: model.CategoryCrypto, Severity: model.SeverityCritical},
	}

	matched := creator.filterFindings(findings)
	if len(matched) != 1 {
		t.Fatalf("expected only the secret finding after filtering crypto, got %d findings", len(matched))
	}
	if matched[0].ID != "RG-SEC-001" {
		t.Errorf("matched finding has ID %q, want %q", matched[0].ID, "RG-SEC-001")
	}
}

func TestBuildBody_AfterFilter_HasNoCryptoRuleID(t *testing.T) {
	cfg := config.GitHubIssuesConfig{Severities: []string{"critical", "high"}}
	creator, err := NewGitHubCreator("token", "owner/repo", cfg)
	if err != nil {
		t.Fatal(err)
	}

	secretEvidence := strings.Join([]string{"AKIA", "***REDACTED"}, "")
	cryptoEvidence := "crypto-only-evidence-marker"
	secretFinding := model.Finding{
		ID:       "RG-SEC-001",
		Category: model.CategorySecret,
		Severity: model.SeverityCritical,
		Evidence: secretEvidence,
	}
	cryptoFinding := model.Finding{
		ID:       "RG-CRYPTO-001",
		Category: model.CategoryCrypto,
		Severity: model.SeverityCritical,
		Evidence: cryptoEvidence,
	}
	findings := []model.Finding{secretFinding, cryptoFinding}
	result := &model.ScanResult{InputPath: "./dist"}

	body := creator.buildBody(creator.filterFindings(findings), result)
	if !strings.Contains(body, secretFinding.ID) {
		t.Errorf("body should contain matched finding ID %q", secretFinding.ID)
	}
	if strings.Contains(body, cryptoFinding.ID) {
		t.Errorf("body contains crypto finding ID %q after filtering", cryptoFinding.ID)
	}
	if strings.Contains(body, cryptoFinding.Evidence) {
		t.Errorf("body contains crypto evidence %q after filtering", cryptoFinding.Evidence)
	}
}

func TestFilterFindings_OtherCategoriesUnchanged(t *testing.T) {
	cfg := config.GitHubIssuesConfig{Severities: []string{"critical", "high"}}
	creator, err := NewGitHubCreator("token", "owner/repo", cfg)
	if err != nil {
		t.Fatal(err)
	}

	findings := []model.Finding{
		{ID: "secret", Category: model.CategorySecret, Severity: model.SeverityCritical},
		{ID: "metadata", Category: model.CategoryMetadata, Severity: model.SeverityHigh},
		{ID: "unexpected", Category: model.CategoryUnexpected, Severity: model.SeverityCritical},
		{ID: "policy", Category: model.CategoryPolicy, Severity: model.SeverityHigh},
		{ID: "license", Category: model.CategoryLicense, Severity: model.SeverityCritical},
	}

	matched := creator.filterFindings(findings)
	if len(matched) != len(findings) {
		t.Fatalf("expected %d matched findings, got %d", len(findings), len(matched))
	}
	for i, finding := range findings {
		if matched[i].ID != finding.ID {
			t.Errorf("matched finding %d has ID %q, want %q", i, matched[i].ID, finding.ID)
		}
	}
}
