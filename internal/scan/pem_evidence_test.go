package scan

import (
	"encoding/base64"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Helixar-AI/ReleaseGuard/internal/config"
	"github.com/Helixar-AI/ReleaseGuard/internal/model"
)

func TestSecrets_PrivateKeyMarkerEvidenceUnchanged(t *testing.T) {
	root := t.TempDir()
	pemBytes := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: []byte("marker fixture bytes"),
	})
	artifact := writeSecretTestFile(t, root, "marker.pem", pemBytes, "text/plain")

	finding := findSecretTestFinding(t, scanSecretTestFiles(t, root, artifact), "RG-SEC-010", artifact.Path)
	header := strings.SplitN(string(pemBytes), "\n", 2)[0]
	matchedHeader := strings.TrimSuffix(header, "-----")
	if finding.Evidence != redactSecret(matchedHeader) {
		t.Error("private-key marker evidence changed")
	}
}

func TestSecrets_EvidenceOutsidePEMUnchanged(t *testing.T) {
	root := t.TempDir()
	patternMatch := strings.Join([]string{"AKIA", strings.Repeat("A", 16)}, "")
	entropyToken := syntheticEntropyToken()
	pemBytes := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: []byte("outside evidence fixture"),
	})
	content := strings.Join([]string{
		"credential=" + patternMatch,
		string(pemBytes),
		"key " + entropyToken,
	}, "")
	artifact := writeSecretTestFile(t, root, "outside.txt", []byte(content), "text/plain")

	findings := scanSecretTestFiles(t, root, artifact)
	patternFinding := findSecretTestFinding(t, findings, "RG-SEC-001", artifact.Path)
	if patternFinding.Evidence != redactSecret(patternMatch) {
		t.Error("pattern evidence outside PEM changed")
	}
	entropyFinding := findSecretTestFinding(t, findings, "RG-SEC-099", artifact.Path)
	if entropyFinding.Evidence != redactSecret(entropyToken) {
		t.Error("entropy evidence outside PEM changed")
	}
}

func writeSecretTestFile(t *testing.T, root, relPath string, content []byte, mime string) model.Artifact {
	t.Helper()
	if err := os.WriteFile(filepath.Join(root, relPath), content, 0o600); err != nil {
		t.Fatal(err)
	}
	return model.Artifact{Path: relPath, MIME: mime}
}

func scanSecretTestFiles(t *testing.T, root string, artifacts ...model.Artifact) []model.Finding {
	t.Helper()
	findings, err := (&SecretsScanner{}).Scan(root, artifacts, &config.Config{})
	if err != nil {
		t.Fatalf("Scan() returned an error: %v", err)
	}
	return findings
}

func findSecretTestFinding(t *testing.T, findings []model.Finding, id, path string) model.Finding {
	t.Helper()
	for _, finding := range findings {
		if finding.ID == id && finding.Path == path {
			return finding
		}
	}
	t.Fatalf("finding %s for path %s was not produced", id, path)
	return model.Finding{}
}

func syntheticEntropyToken() string {
	data := make([]byte, 48)
	for i := range data {
		data[i] = byte(i*37 + 11)
	}
	return base64.RawStdEncoding.EncodeToString(data)
}
