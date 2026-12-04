package issue

import (
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Helixar-AI/ReleaseGuard/internal/config"
	"github.com/Helixar-AI/ReleaseGuard/internal/model"
	"github.com/Helixar-AI/ReleaseGuard/internal/scan"
)

func TestBuildBody_SecretFindingsOnPEMFilesCarryNoBodyCharacters(t *testing.T) {
	root := t.TempDir()
	artifacts, bodyLines := writeIssuePEMFixtures(t, root)
	findings, err := (&scan.SecretsScanner{}).Scan(root, artifacts, &config.Config{})
	if err != nil {
		t.Fatalf("Scan() returned an error: %v", err)
	}
	for _, expected := range []struct {
		id   string
		path string
	}{
		{id: "RG-SEC-099", path: artifacts[0].Path},
		{id: "RG-SEC-099", path: artifacts[1].Path},
		{id: "RG-SEC-001", path: artifacts[2].Path},
	} {
		if !hasIssueFinding(findings, expected.id, expected.path) {
			t.Fatalf("scanner did not produce expected finding %s", expected.id)
		}
	}

	creator, err := NewGitHubCreator("token", "owner/repo", config.GitHubIssuesConfig{
		Severities: []string{
			model.SeverityCritical,
			model.SeverityHigh,
			model.SeverityMedium,
			model.SeverityLow,
			model.SeverityInfo,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	filtered := creator.filterFindings(findings)
	body := creator.buildBody(filtered, &model.ScanResult{InputPath: "fixture"})
	if !strings.Contains(body, "[redacted: PEM block content]") {
		t.Error("issue body does not contain the PEM redaction marker")
	}
	for fixtureIndex, lines := range bodyLines {
		for lineIndex, line := range lines {
			bodyChars := strings.TrimRight(line, "=")
			if len(bodyChars) < 4 {
				continue
			}
			for _, fragment := range []string{bodyChars[:4], bodyChars[len(bodyChars)-4:]} {
				if strings.Contains(body, fragment) {
					t.Errorf("issue body contains a PEM body fragment (fixture %d, line %d, fragment length %d)", fixtureIndex, lineIndex, len(fragment))
				}
			}
		}
	}
}

func writeIssuePEMFixtures(t *testing.T, root string) ([]model.Artifact, [][]string) {
	t.Helper()

	entropyData := make([]byte, 45)
	for i := range entropyData {
		entropyData[i] = byte(i*37 + 11)
	}
	entropyLine := "key" + base64.StdEncoding.EncodeToString(entropyData) + "A"
	entropyBytes, err := base64.StdEncoding.DecodeString(entropyLine)
	if err != nil {
		t.Fatalf("decoding entropy fixture: %v", err)
	}
	entropyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: entropyBytes})
	entropyBody := issuePEMBodyLines(t, entropyPEM)

	escapedPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: []byte("escaped PEM fixture body!"),
	})
	escapedBody := issuePEMBodyLines(t, escapedPEM)
	escapedJSON, err := json.Marshal(map[string]string{"key": string(escapedPEM)})
	if err != nil {
		t.Fatalf("marshalling escaped fixture: %v", err)
	}

	patternMatch := strings.Join([]string{"AKIA", strings.Repeat("A", 16)}, "")
	patternLine := patternMatch + strings.Repeat("C", 44)
	patternBytes, err := base64.StdEncoding.DecodeString(patternLine)
	if err != nil {
		t.Fatalf("decoding pattern fixture: %v", err)
	}
	patternPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: patternBytes})
	patternBody := issuePEMBodyLines(t, patternPEM)

	artifacts := []model.Artifact{
		writeIssuePEMFile(t, root, "entropy.pem", entropyPEM, "text/plain"),
		writeIssuePEMFile(t, root, "escaped.json", escapedJSON, "application/json"),
		writeIssuePEMFile(t, root, "certificate.pem", patternPEM, "text/plain"),
	}
	return artifacts, [][]string{entropyBody, escapedBody, patternBody}
}

func writeIssuePEMFile(t *testing.T, root, relPath string, content []byte, mime string) model.Artifact {
	t.Helper()
	if err := os.WriteFile(filepath.Join(root, relPath), content, 0o600); err != nil {
		t.Fatal(err)
	}
	return model.Artifact{Path: relPath, MIME: mime}
}

func issuePEMBodyLines(t *testing.T, content []byte) []string {
	t.Helper()
	lines := strings.Split(strings.TrimSuffix(string(content), "\n"), "\n")
	if len(lines) < 3 {
		t.Fatal("PEM fixture has no body lines")
	}
	return lines[1 : len(lines)-1]
}

func hasIssueFinding(findings []model.Finding, id, path string) bool {
	for _, finding := range findings {
		if finding.ID == id && finding.Path == path {
			return true
		}
	}
	return false
}
