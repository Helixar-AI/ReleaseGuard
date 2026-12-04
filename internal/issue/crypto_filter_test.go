package issue

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Helixar-AI/ReleaseGuard/internal/config"
	"github.com/Helixar-AI/ReleaseGuard/internal/model"
)

func TestFilterFindings_ExcludesCryptoCategory(t *testing.T) {
	for _, tc := range []struct {
		name     string
		category string
	}{
		{name: "canonical category", category: model.CategoryCrypto},
		{name: "variant category spelling", category: "Crypto"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.GitHubIssuesConfig{Severities: []string{"critical", "high"}}
			creator, err := NewGitHubCreator("token", "owner/repo", cfg)
			if err != nil {
				t.Fatal(err)
			}

			findings := []model.Finding{
				{ID: "RG-SEC-001", Category: model.CategorySecret, Severity: model.SeverityCritical},
				{ID: "RG-CRYPTO-001", Category: tc.category, Severity: model.SeverityCritical},
			}

			matched := creator.filterFindings(findings)
			if len(matched) != 1 {
				t.Fatalf("expected only the secret finding after filtering crypto, got %d findings", len(matched))
			}
			if matched[0].ID != "RG-SEC-001" {
				t.Errorf("matched finding has ID %q, want %q", matched[0].ID, "RG-SEC-001")
			}
		})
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
	cryptoPath := "crypto-filter-path-marker"
	cryptoMessage := "crypto-filter-message-marker"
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
		Path:     cryptoPath,
		Message:  cryptoMessage,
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
	if strings.Contains(body, cryptoFinding.Path) {
		t.Errorf("body contains crypto finding path %q after filtering", cryptoFinding.Path)
	}
	if strings.Contains(body, cryptoFinding.Message) {
		t.Errorf("body contains crypto finding message %q after filtering", cryptoFinding.Message)
	}
	if strings.Contains(body, cryptoFinding.Evidence) {
		t.Errorf("body contains crypto evidence %q after filtering", cryptoFinding.Evidence)
	}
}

func TestCreateForFindingsCryptoOnlyDoesNotPost(t *testing.T) {
	var handlerCalls int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handlerCalls++
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(issueResponse{
			Number:  43,
			HTMLURL: "https://github.com/owner/repo/issues/43",
		})
	}))
	defer server.Close()

	cfg := config.GitHubIssuesConfig{Severities: []string{"critical"}}
	creator, err := NewGitHubCreator("test-token", "owner/repo", cfg)
	if err != nil {
		t.Fatal(err)
	}
	creator.baseURL = server.URL

	findings := []model.Finding{{
		ID:       "RG-CRYPTO-POST-001",
		Category: model.CategoryCrypto,
		Severity: model.SeverityCritical,
	}}
	result := &model.ScanResult{InputPath: "./dist"}

	url, err := creator.CreateForFindings(findings, result)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if handlerCalls != 0 {
		t.Errorf("handler called %d times, want 0", handlerCalls)
	}
	if url != "" {
		t.Errorf("expected empty URL, got %q", url)
	}
}

func TestCreateForFindingsMixedFindingsExcludesCryptoData(t *testing.T) {
	var handlerCalls int
	var captured issueRequest
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handlerCalls++
		if err := json.NewDecoder(r.Body).Decode(&captured); err != nil {
			t.Errorf("failed to decode issue request: %v", err)
		}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(issueResponse{
			Number:  44,
			HTMLURL: "https://github.com/owner/repo/issues/44",
		})
	}))
	defer server.Close()

	cfg := config.GitHubIssuesConfig{Severities: []string{"critical"}}
	creator, err := NewGitHubCreator("test-token", "owner/repo", cfg)
	if err != nil {
		t.Fatal(err)
	}
	creator.baseURL = server.URL

	secretEvidence := strings.Join([]string{"AKIA", "***REDACTED"}, "")
	secretFinding := model.Finding{
		ID:       "RG-SEC-POST-001",
		Category: model.CategorySecret,
		Severity: model.SeverityCritical,
		Path:     "secrets/source.txt",
		Message:  "secret finding marker",
		Evidence: secretEvidence,
	}
	cryptoFinding := model.Finding{
		ID:       "RG-CRYPTO-POST-001",
		Category: model.CategoryCrypto,
		Severity: model.SeverityCritical,
		Path:     "crypto-post-path-marker.pem",
		Message:  "crypto-post-message-marker",
		Evidence: "crypto-post-evidence-marker",
	}
	inventoryMarker := "crypto-inventory-occurrence-marker"
	findings := []model.Finding{secretFinding, cryptoFinding}
	result := &model.ScanResult{
		InputPath: "./dist",
		Findings:  []model.Finding{secretFinding, cryptoFinding},
		Crypto: &model.CryptoInventory{
			Assets: []model.CryptoAsset{{
				Occurrences: []model.Occurrence{{Path: inventoryMarker}},
			}},
		},
	}

	url, err := creator.CreateForFindings(findings, result)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if handlerCalls != 1 {
		t.Fatalf("handler called %d times, want 1", handlerCalls)
	}
	if url != "https://github.com/owner/repo/issues/44" {
		t.Errorf("unexpected URL: %s", url)
	}
	if !strings.Contains(captured.Body, secretFinding.ID) {
		t.Errorf("request body should contain secret finding ID %q", secretFinding.ID)
	}

	payload := captured.Title + "\n" + captured.Body
	for _, marker := range []string{
		cryptoFinding.ID,
		cryptoFinding.Path,
		cryptoFinding.Message,
		cryptoFinding.Evidence,
		inventoryMarker,
	} {
		if strings.Contains(payload, marker) {
			t.Errorf("request title or body contains crypto marker %q", marker)
		}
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
