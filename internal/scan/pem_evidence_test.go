package scan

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
)

const testPEMRedaction = "[redacted: PEM block content]"

func TestSecrets_EntropyEvidenceOnPEMBodyLineIsFixed(t *testing.T) {
	root := t.TempDir()
	bodyLine := syntheticPEMEntropyBodyLine(t)
	pemBytes := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: decodePEMBodyLine(t, bodyLine),
	})
	if !strings.Contains(string(pemBytes), "\n"+bodyLine+"\n") {
		t.Fatal("PEM fixture did not preserve its entropy body line")
	}
	if !lineHasSecretContext(bodyLine) || !isHighEntropyToken(bodyLine) {
		t.Fatal("PEM fixture body line does not meet entropy scanner conditions")
	}
	artifact := writeSecretTestFile(t, root, "entropy.pem", pemBytes, "text/plain")
	finding := findSecretTestFinding(t, scanSecretTestFiles(t, root, artifact), "RG-SEC-099", artifact.Path)
	bodyFragmentLeak := strings.Contains(finding.Evidence, bodyLine[:4]) ||
		strings.Contains(finding.Evidence, bodyLine[len(bodyLine)-4:])
	if finding.Evidence != testPEMRedaction {
		t.Errorf("evidence uses PEM redaction: %t; body-fragment leak: %t", finding.Evidence == testPEMRedaction, bodyFragmentLeak)
	}
}

func TestSecrets_EntropyEvidenceOnEscapedPEMIsFixed(t *testing.T) {
	root := t.TempDir()
	blockBytes := []byte("escaped PEM fixture body!")
	if len(blockBytes)%3 == 0 {
		t.Fatal("escaped PEM fixture must produce base64 padding")
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: blockBytes})
	bodyLines := pemBodyLines(t, pemBytes)
	if len(bodyLines) != 1 || !strings.HasSuffix(bodyLines[0], "=") {
		t.Fatal("escaped PEM fixture does not end with base64 padding")
	}
	content, err := json.Marshal(map[string]string{"key": string(pemBytes)})
	if err != nil {
		t.Fatalf("marshalling escaped PEM fixture: %v", err)
	}
	artifact := writeSecretTestFile(t, root, "escaped.json", content, "application/json")
	finding := findSecretTestFinding(t, scanSecretTestFiles(t, root, artifact), "RG-SEC-099", artifact.Path)
	bodyChars := strings.TrimRight(bodyLines[0], "=")
	bodyTailLeak := strings.Contains(finding.Evidence, bodyChars[len(bodyChars)-4:])
	if finding.Evidence != testPEMRedaction {
		t.Errorf("evidence uses PEM redaction: %t; body-tail leak: %t", finding.Evidence == testPEMRedaction, bodyTailLeak)
	}
}

func TestSecrets_PatternEvidenceInsidePEMBodyIsFixed(t *testing.T) {
	root := t.TempDir()
	patternMatch := strings.Join([]string{"AKIA", strings.Repeat("A", 16)}, "")
	bodyLine := patternMatch + strings.Repeat("C", 44)
	blockBytes := decodePEMBodyLine(t, bodyLine)
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: blockBytes})
	if !strings.Contains(string(pemBytes), "\n"+bodyLine+"\n") {
		t.Fatal("certificate fixture did not preserve its pattern body line")
	}
	artifact := writeSecretTestFile(t, root, "certificate.pem", pemBytes, "text/plain")
	finding := findSecretTestFinding(t, scanSecretTestFiles(t, root, artifact), "RG-SEC-001", artifact.Path)
	bodyFragmentLeak := strings.Contains(finding.Evidence, patternMatch[:4]) ||
		strings.Contains(finding.Evidence, patternMatch[len(patternMatch)-4:])
	if finding.Evidence != testPEMRedaction {
		t.Errorf("evidence uses PEM redaction: %t; body-fragment leak: %t", finding.Evidence == testPEMRedaction, bodyFragmentLeak)
	}
}

func TestPEM_LongBlockEntropyEvidenceIsRedacted(t *testing.T) {
	root := t.TempDir()
	targetBodyLine := syntheticPEMEntropyBodyLine(t)
	pemBytes := pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: decodePEMBodyLine(t, targetBodyLine),
	})
	pemLines := strings.Split(strings.TrimSuffix(string(pemBytes), "\n"), "\n")
	contentLines := []string{pemLines[0]}
	for range 600 {
		contentLines = append(contentLines, syntheticPEMBodyShapeLine(t))
	}
	contentLines = append(contentLines, pemLines[1:]...)
	artifact := writeSecretTestFile(t, root, "long.pem", []byte(strings.Join(contentLines, "\n")+"\n"), "text/plain")

	finding := findSecretTestFinding(t, scanSecretTestFiles(t, root, artifact), "RG-SEC-099", artifact.Path)
	bodyFragmentLeak := strings.Contains(finding.Evidence, targetBodyLine[:4]) ||
		strings.Contains(finding.Evidence, targetBodyLine[len(targetBodyLine)-4:])
	if finding.Line <= 500 {
		t.Errorf("entropy finding line %d is not past line 500", finding.Line)
	}
	if finding.Evidence != testPEMRedaction {
		t.Errorf("evidence uses PEM redaction: %t; body-fragment leak: %t", finding.Evidence == testPEMRedaction, bodyFragmentLeak)
	}
}

func TestPEM_CRLFContentPreservesEvidence(t *testing.T) {
	root := t.TempDir()
	patternMatch := strings.Join([]string{"AKIA", strings.Repeat("A", 16)}, "")
	entropyToken := syntheticEntropyToken()
	bodyLine := syntheticPEMEntropyBodyLine(t)
	pemBytes := pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: decodePEMBodyLine(t, bodyLine),
	})
	pemLines := strings.Split(strings.TrimSuffix(string(pemBytes), "\n"), "\n")
	contentLines := []string{"credential=" + patternMatch}
	contentLines = append(contentLines, pemLines...)
	contentLines = append(contentLines, "key "+entropyToken)
	content := strings.Join(contentLines, "\r\n") + "\r\n"
	artifact := writeSecretTestFile(t, root, "crlf.pem", []byte(content), "text/plain")

	findings := scanSecretTestFiles(t, root, artifact)
	patternFinding := findSecretTestFindingAt(t, findings, "RG-SEC-001", artifact.Path, 1)
	if patternFinding.Evidence != redactSecret(patternMatch) {
		t.Error("pattern evidence outside CRLF PEM content changed")
	}
	bodyFinding := findSecretTestFindingAt(t, findings, "RG-SEC-099", artifact.Path, 3)
	if bodyFinding.Evidence != testPEMRedaction {
		t.Errorf("entropy evidence uses PEM redaction: %t", bodyFinding.Evidence == testPEMRedaction)
	}
	outsideFinding := findSecretTestFindingAt(t, findings, "RG-SEC-099", artifact.Path, 5)
	if outsideFinding.Evidence != redactSecret(entropyToken) {
		t.Error("entropy evidence after CRLF PEM content changed")
	}
}

func TestSecrets_PrivateKeyMarkerEvidenceUnchanged(t *testing.T) {
	root := t.TempDir()
	entropyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: decodePEMBodyLine(t, syntheticPEMEntropyBodyLine(t)),
	})
	escapedPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: []byte("escaped PEM fixture body!"),
	})
	escapedJSON, err := json.Marshal(map[string]string{"key": string(escapedPEM)})
	if err != nil {
		t.Fatalf("marshalling escaped PEM fixture: %v", err)
	}
	fixtures := []struct {
		artifact model.Artifact
		pemBytes []byte
	}{
		{artifact: writeSecretTestFile(t, root, "entropy.pem", entropyPEM, "text/plain"), pemBytes: entropyPEM},
		{artifact: writeSecretTestFile(t, root, "escaped.json", escapedJSON, "application/json"), pemBytes: escapedPEM},
	}
	artifacts := []model.Artifact{fixtures[0].artifact, fixtures[1].artifact}
	findings := scanSecretTestFiles(t, root, artifacts...)
	for _, fixture := range fixtures {
		finding := findSecretTestFinding(t, findings, "RG-SEC-010", fixture.artifact.Path)
		header := strings.SplitN(string(fixture.pemBytes), "\n", 2)[0]
		matchedHeader := strings.TrimSuffix(header, "-----")
		if finding.Evidence != redactSecret(matchedHeader) {
			t.Errorf("private-key marker evidence changed for %s", fixture.artifact.Path)
		}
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

func findSecretTestFindingAt(t *testing.T, findings []model.Finding, id, path string, line int) model.Finding {
	t.Helper()
	for _, finding := range findings {
		if finding.ID == id && finding.Path == path && finding.Line == line {
			return finding
		}
	}
	t.Fatalf("finding %s for path %s at line %d was not produced", id, path, line)
	return model.Finding{}
}

func syntheticEntropyToken() string {
	data := make([]byte, 48)
	for i := range data {
		data[i] = byte(i*37 + 11)
	}
	return base64.RawStdEncoding.EncodeToString(data)
}

func syntheticPEMEntropyBodyLine(t *testing.T) string {
	t.Helper()
	data := make([]byte, 45)
	for i := range data {
		data[i] = byte(i*37 + 11)
	}
	line := "key" + base64.StdEncoding.EncodeToString(data) + "A"
	if len(line) != 64 {
		t.Fatal("entropy body fixture has an unexpected length")
	}
	return line
}

func decodePEMBodyLine(t *testing.T, line string) []byte {
	t.Helper()
	decoded, err := base64.StdEncoding.DecodeString(line)
	if err != nil {
		t.Fatalf("decoding PEM body fixture: %v", err)
	}
	return decoded
}

func pemBodyLines(t *testing.T, pemBytes []byte) []string {
	t.Helper()
	lines := strings.Split(strings.TrimSuffix(string(pemBytes), "\n"), "\n")
	if len(lines) < 3 {
		t.Fatal("PEM fixture has no body lines")
	}
	return lines[1 : len(lines)-1]
}
