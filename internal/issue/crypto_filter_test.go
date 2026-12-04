package issue

import (
	"testing"

	"github.com/Helixar-AI/ReleaseGuard/internal/config"
	"github.com/Helixar-AI/ReleaseGuard/internal/model"
)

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
