package issue

import (
	"bytes"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Helixar-AI/ReleaseGuard/internal/cbom"
	"github.com/Helixar-AI/ReleaseGuard/internal/cbom/cbomtest"
	"github.com/Helixar-AI/ReleaseGuard/internal/collect"
	"github.com/Helixar-AI/ReleaseGuard/internal/config"
	"github.com/Helixar-AI/ReleaseGuard/internal/model"
	"github.com/Helixar-AI/ReleaseGuard/internal/scan"
)

const issueFixedPEMEvidence = "[redacted: PEM block content]"

func TestIssueBody_NoKeyBytesAndNoCryptoFindings(t *testing.T) {
	fixture := makeIssueLeakFixture(t)
	artifacts, err := collect.NewWalker().Walk(fixture.root)
	if err != nil {
		t.Fatalf("collect fixture: %v", err)
	}
	cfg := config.DefaultConfig()
	secretFindings, err := (&scan.SecretsScanner{}).Scan(fixture.root, artifacts, cfg)
	if err != nil {
		t.Fatalf("run secret scanner: %v", err)
	}
	catalogue, err := cbom.LoadCatalogue()
	if err != nil {
		t.Fatalf("load crypto catalogue: %v", err)
	}
	inventory, err := cbom.Inventory(fixture.root, artifacts, cfg, catalogue)
	if err != nil {
		t.Fatalf("build crypto inventory: %v", err)
	}
	t.Run("cbom_asset_names_have_no_key_material", func(t *testing.T) {
		for _, asset := range inventory.Assets {
			label := "CBOM asset name"
			if len(asset.Occurrences) > 0 {
				label = asset.Occurrences[0].Path + " CBOM asset name"
			}
			assertIssueTextHasNoNeedles(t, label, asset.Name, fixture.matcher)
		}
	})
	cryptoFindings := cbom.Findings(inventory)
	if len(cryptoFindings) == 0 {
		t.Fatal("fixture produced no crypto findings")
	}
	findings := append(secretFindings, cryptoFindings...)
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
		t.Fatal("create issue renderer")
	}
	filtered := creator.filterFindings(findings)
	result := &model.ScanResult{InputPath: "generated fixture"}
	title := creator.buildTitle(filtered, result)
	body := creator.buildBody(filtered, result)

	if strings.Contains(title, "RG-CRYPTO-") || strings.Contains(body, "RG-CRYPTO-") {
		t.Error("issue title or body contains a crypto rule ID")
	}
	if !strings.Contains(body, issueFixedPEMEvidence) {
		t.Error("issue body does not include fixed PEM redaction evidence")
	}
	t.Run("asset_marker_absent_from_findings_and_issue_text", func(t *testing.T) {
		for _, finding := range findings {
			if strings.Contains(finding.Message, fixture.assetMarker) {
				t.Errorf("asset marker appears in finding message for %s", finding.Path)
			}
		}
		if strings.Contains(title, fixture.assetMarker) || strings.Contains(body, fixture.assetMarker) {
			t.Error("asset marker appears in issue title or body")
		}
	})

	secretCount := 0
	for _, finding := range filtered {
		if finding.Category != model.CategorySecret {
			continue
		}
		secretCount++
		wantEvidence := issueFixedPEMEvidence
		if finding.ID == "RG-SEC-010" {
			wantEvidence = fixture.markerEvidenceByPath[finding.Path]
		}
		if finding.Evidence != wantEvidence {
			t.Errorf("secret evidence is not redacted as expected for %s (%s)", finding.Path, finding.ID)
		}
		if finding.Evidence == "" || !strings.Contains(body, "- **Evidence:** `"+finding.Evidence+"`") {
			t.Errorf("issue body does not carry redacted evidence for %s", finding.Path)
		}
	}
	if secretCount == 0 {
		t.Fatal("issue body has no secret findings to inspect")
	}

	assertIssueTextHasNoNeedles(t, "issue title", title, fixture.matcher)
	assertIssueTextHasNoNeedles(t, "issue body", body, fixture.matcher)
}

type issueLeakFixture struct {
	root                 string
	needles              [][]byte
	redactionNeedles     [][]byte
	matcher              issueNeedleMatcher
	markerEvidenceByPath map[string]string
	assetMarker          string
}

func makeIssueLeakFixture(t *testing.T) issueLeakFixture {
	t.Helper()
	root := t.TempDir()
	markerBytes := make([]byte, 8)
	if _, err := rand.Read(markerBytes); err != nil {
		t.Fatalf("generate asset marker: %v", err)
	}
	fixture := issueLeakFixture{
		root:                 root,
		markerEvidenceByPath: make(map[string]string),
		assetMarker:          "asset-marker-" + hex.EncodeToString(markerBytes),
	}
	var privateDER [][]byte
	var privateNumbers [][]byte
	var privatePEMBlocks [][]byte

	rsaKey := cbomtest.GenRSA(t, 2048)
	rsaDER := x509.MarshalPKCS1PrivateKey(rsaKey)
	rsaType := "RSA " + "PRIVATE KEY"
	rsaPEM := issuePrivatePEM(t, rsaType, rsaDER)
	writeIssueLeakFile(t, root, "rsa-private.pem", rsaPEM)
	fixture.markerEvidenceByPath["rsa-private.pem"] = issueMarkerEvidence(rsaType)
	privateDER = append(privateDER, rsaDER)
	privateNumbers = append(privateNumbers, rsaKey.D.Bytes(), rsaKey.Primes[0].Bytes(), rsaKey.Primes[1].Bytes())
	privatePEMBlocks = append(privatePEMBlocks, rsaPEM)

	ecKey := cbomtest.GenECDSA(t, elliptic.P256())
	ecSEC1DER, err := x509.MarshalECPrivateKey(ecKey)
	if err != nil {
		t.Fatalf("marshal generated EC private key: %v", err)
	}
	ecType := "EC " + "PRIVATE KEY"
	ecPEM := issuePrivatePEM(t, ecType, ecSEC1DER)
	writeIssueLeakFile(t, root, "p256-sec1.pem", ecPEM)
	fixture.markerEvidenceByPath["p256-sec1.pem"] = issueMarkerEvidence(ecType)
	privateDER = append(privateDER, ecSEC1DER)
	ecScalar, err := ecKey.Bytes()
	if err != nil {
		t.Fatalf("encode generated EC private scalar: %v", err)
	}
	privateNumbers = append(privateNumbers, ecScalar, bytes.TrimLeft(ecScalar, "\x00"))
	privatePEMBlocks = append(privatePEMBlocks, ecPEM)

	ecPKCS8DER, err := x509.MarshalPKCS8PrivateKey(ecKey)
	if err != nil {
		t.Fatalf("marshal generated PKCS#8 EC private key: %v", err)
	}
	privateType := "PRIVATE " + "KEY"
	ecPKCS8PEM := issuePrivatePEM(t, privateType, ecPKCS8DER)
	writeIssueLeakFile(t, root, "p256-pkcs8.pem", ecPKCS8PEM)
	fixture.markerEvidenceByPath["p256-pkcs8.pem"] = issueMarkerEvidence(privateType)
	privateDER = append(privateDER, ecPKCS8DER)
	privatePEMBlocks = append(privatePEMBlocks, ecPKCS8PEM)

	_, edKey := cbomtest.GenEd25519(t)
	edDER, err := x509.MarshalPKCS8PrivateKey(edKey)
	if err != nil {
		t.Fatalf("marshal generated Ed25519 private key: %v", err)
	}
	edPEM := issuePrivatePEM(t, privateType, edDER)
	writeIssueLeakFile(t, root, "ed25519-private.pem", edPEM)
	fixture.markerEvidenceByPath["ed25519-private.pem"] = issueMarkerEvidence(privateType)
	privateDER = append(privateDER, edDER)
	privateNumbers = append(privateNumbers, edKey.Seed())
	privatePEMBlocks = append(privatePEMBlocks, edPEM)

	escapedJSON, err := json.Marshal(map[string]string{"key": string(edPEM)})
	if err != nil {
		t.Fatalf("marshal escaped PEM JSON fixture: %v", err)
	}
	writeIssueLeakFile(t, root, "escaped-key.json", escapedJSON)
	fixture.markerEvidenceByPath["escaped-key.json"] = issueMarkerEvidence(privateType)
	privatePEMBlocks = append(privatePEMBlocks, edPEM)

	if err := writeIssueLeakCertificate(t, root, rsaKey, fixture.assetMarker); err != nil {
		t.Fatal("write generated certificate fixture")
	}
	if err := writeIssueLeakBundle(t, root); err != nil {
		t.Fatal("write generated CA bundle fixture")
	}

	keywordPEM := issueKeywordPEM(t)
	writeIssueLeakFile(t, root, "keyword-body.pem", keywordPEM)
	fixture.markerEvidenceByPath["keyword-body.pem"] = issueMarkerEvidence(rsaType)
	privatePEMBlocks = append(privatePEMBlocks, keywordPEM)

	escapedBlock := pem.EncodeToMemory(&pem.Block{Type: privateType, Bytes: []byte("escaped PEM fixture body!")})
	escapedLines := issueLeakPEMBodyLines(t, escapedBlock)
	if len(escapedLines) != 1 || !strings.HasSuffix(escapedLines[0], "=") {
		t.Fatal("escaped PEM fixture does not contain a padded body line")
	}
	escapedPaddedJSON, err := json.Marshal(map[string]string{"key": string(escapedBlock)})
	if err != nil {
		t.Fatalf("marshal padded escaped fixture: %v", err)
	}
	writeIssueLeakFile(t, root, "escaped-padded.json", escapedPaddedJSON)
	fixture.markerEvidenceByPath["escaped-padded.json"] = issueMarkerEvidence(privateType)
	privatePEMBlocks = append(privatePEMBlocks, escapedBlock)

	patternMatch := strings.Join([]string{"AKIA", strings.Repeat("A", 16)}, "")
	patternLine := patternMatch + strings.Repeat("C", 44)
	patternBytes, err := base64.StdEncoding.DecodeString(patternLine)
	if err != nil {
		t.Fatalf("decode generated pattern-shaped PEM line: %v", err)
	}
	patternPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: patternBytes})
	writeIssueLeakFile(t, root, "pattern-body.pem", patternPEM)
	fixture.markerEvidenceByPath["pattern-body.pem"] = issueMarkerEvidence("CERTIFICATE")
	privatePEMBlocks = append(privatePEMBlocks, patternPEM)
	writeIssueLeakFile(t, root, "LICENSE", []byte("SPDX-License-Identifier: Apache-2.0\n"))

	materials := append(append([][]byte(nil), privateDER...), privateNumbers...)
	fixture.needles = cbomtest.LeakNeedles(materials...)
	for _, der := range privateDER {
		fixture.needles = appendIssueDERWindows(fixture.needles, der)
	}
	for _, number := range privateNumbers {
		fixture.needles = appendIssueNumberNeedles(fixture.needles, number)
	}
	for _, encoded := range privatePEMBlocks {
		for _, line := range issueLeakPEMBodyLines(t, encoded) {
			fixture.needles = appendIssueNeedle(fixture.needles, []byte(line))
			fixture.redactionNeedles = appendIssueNeedle(fixture.redactionNeedles, []byte(issueRedact(line)))
		}
	}
	fixture.needles = dedupeIssueNeedles(fixture.needles)
	fixture.redactionNeedles = dedupeIssueNeedles(fixture.redactionNeedles)
	fixture.matcher = newIssueNeedleMatcher(fixture.needles, fixture.redactionNeedles)
	setIssueFixtureTimes(t, root, time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC))
	return fixture
}

func issuePrivatePEM(t *testing.T, blockType string, der []byte) []byte {
	t.Helper()
	data := pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der})
	if len(data) == 0 {
		t.Fatal("encode generated private key PEM")
	}
	return data
}

func issueMarkerEvidence(blockType string) string {
	return issueRedact("-----BEGIN " + blockType)
}

func writeIssueLeakCertificate(t *testing.T, root string, key *rsa.PrivateKey, commonName string) error {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(31),
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(2040, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return err
	}
	writeIssueLeakFile(t, root, "rsa-certificate.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	return nil
}

func writeIssueLeakBundle(t *testing.T, root string) error {
	t.Helper()
	var bundle bytes.Buffer
	for range 12 {
		key := cbomtest.GenECDSA(t, elliptic.P256())
		_, _, der := cbomtest.CACert(t, key, nil, nil)
		if err := pem.Encode(&bundle, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
			return err
		}
	}
	writeIssueLeakFile(t, root, "ca-bundle.pem", bundle.Bytes())
	return nil
}

func issueKeywordPEM(t *testing.T) []byte {
	t.Helper()
	data := make([]byte, 45)
	for index := range data {
		data[index] = byte(index*37 + 11)
	}
	bodyLine := "key" + base64.StdEncoding.EncodeToString(data) + "A"
	decoded, err := base64.StdEncoding.DecodeString(bodyLine)
	if err != nil {
		t.Fatalf("decode generated keyword PEM line: %v", err)
	}
	blockType := "RSA " + "PRIVATE KEY"
	encoded := pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: decoded})
	if !bytes.Contains(encoded, []byte("\n"+bodyLine+"\n")) {
		t.Fatal("keyword fixture did not preserve its PEM body line")
	}
	return encoded
}

func issueLeakPEMBodyLines(t *testing.T, data []byte) []string {
	t.Helper()
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if len(lines) < 3 {
		t.Fatal("generated PEM fixture has no body lines")
	}
	return lines[1 : len(lines)-1]
}

func writeIssueLeakFile(t *testing.T, root, relPath string, data []byte) {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(relPath))
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatalf("create fixture parent directory: %v", err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write generated fixture file %s: %v", relPath, err)
	}
}

func appendIssueDERWindows(needles [][]byte, der []byte) [][]byte {
	for _, encoded := range []string{
		base64.StdEncoding.EncodeToString(der),
		base64.URLEncoding.EncodeToString(der),
		base64.RawStdEncoding.EncodeToString(der),
		base64.RawURLEncoding.EncodeToString(der),
		strings.ToLower(hex.EncodeToString(der)),
		strings.ToUpper(hex.EncodeToString(der)),
	} {
		for index := 0; index+16 <= len(encoded); index++ {
			needles = appendIssueNeedle(needles, []byte(encoded[index:index+16]))
		}
	}
	return needles
}

func appendIssueNumberNeedles(needles [][]byte, data []byte) [][]byte {
	for _, encoded := range []string{
		base64.StdEncoding.EncodeToString(data),
		base64.URLEncoding.EncodeToString(data),
		strings.ToLower(hex.EncodeToString(data)),
		strings.ToUpper(hex.EncodeToString(data)),
	} {
		needles = appendIssueNeedle(needles, []byte(encoded))
	}
	return needles
}

func appendIssueNeedle(needles [][]byte, needle []byte) [][]byte {
	if len(needle) < 4 {
		return needles
	}
	return append(needles, append([]byte(nil), needle...))
}

func dedupeIssueNeedles(needles [][]byte) [][]byte {
	seen := make(map[string]struct{}, len(needles))
	result := make([][]byte, 0, len(needles))
	for _, needle := range needles {
		if len(needle) < 4 {
			continue
		}
		if _, ok := seen[string(needle)]; ok {
			continue
		}
		seen[string(needle)] = struct{}{}
		result = append(result, needle)
	}
	return result
}

func issueRedact(value string) string {
	if len(value) <= 8 {
		return "***"
	}
	return value[:4] + strings.Repeat("*", len(value)-8) + value[len(value)-4:]
}

func setIssueFixtureTimes(t *testing.T, root string, modified time.Time) {
	t.Helper()
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		return os.Chtimes(path, modified, modified)
	})
	if err != nil {
		t.Fatalf("set fixture modification times: %v", err)
	}
}

type issueNeedleMatcher struct {
	windows    map[[16]byte]int
	redactions []issueIndexedNeedle
}

type issueIndexedNeedle struct {
	value []byte
	index int
}

func newIssueNeedleMatcher(needles, redactions [][]byte) issueNeedleMatcher {
	matcher := issueNeedleMatcher{windows: make(map[[16]byte]int)}
	for index, needle := range needles {
		if len(needle) < 16 {
			continue
		}
		for offset := 0; offset+16 <= len(needle); offset++ {
			var window [16]byte
			copy(window[:], needle[offset:offset+16])
			if _, exists := matcher.windows[window]; !exists {
				matcher.windows[window] = index
			}
		}
	}
	for index, needle := range redactions {
		matcher.redactions = append(matcher.redactions, issueIndexedNeedle{value: needle, index: len(needles) + index})
	}
	return matcher
}

func (matcher issueNeedleMatcher) find(rendered string) (int, bool) {
	data := []byte(rendered)
	for _, needle := range matcher.redactions {
		if bytes.Contains(data, needle.value) {
			return needle.index, true
		}
	}
	for offset := 0; offset+16 <= len(data); offset++ {
		var window [16]byte
		copy(window[:], data[offset:offset+16])
		if index, ok := matcher.windows[window]; ok {
			return index, true
		}
	}
	return 0, false
}

func assertIssueTextHasNoNeedles(t *testing.T, label, rendered string, matcher issueNeedleMatcher) {
	t.Helper()
	if index, found := matcher.find(rendered); found {
		t.Errorf("generated key material found in %s (needle index %d)", label, index)
	}
}
