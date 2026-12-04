package integration_test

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
	"fmt"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Helixar-AI/ReleaseGuard/internal/cbom/cbomtest"
	"github.com/Helixar-AI/ReleaseGuard/internal/model"
)

const fixedPEMEvidence = "[redacted: PEM block content]"

type cbomLeakFixture struct {
	root                 string
	needles              [][]byte
	redactionNeedles     [][]byte
	matcher              needleMatcher
	keyPaths             map[string]struct{}
	markerEvidenceByPath map[string]string
	assetMarker          string
}

type keyFixtureMaterial struct {
	path      string
	blockType string
	pemBytes  []byte
}

func TestCBOM_NoKeyBytesInAnyOutput(t *testing.T) {
	clearSourceDateEpoch(t)
	fixture := makeCBOMLeakFixture(t)
	for _, format := range []string{"cli", "json", "sarif", "markdown", "html"} {
		t.Run("check_"+format, func(t *testing.T) {
			run := runCheckForCBOMTest(t, fixture.root, format, nil)
			assertOutputDirectoryHasNoNeedles(t, run.outputDir, fixture.matcher)
			assertTextHasNoNeedles(t, "check --format "+format+" stdout", run.stdout, fixture.matcher)
			assertTextHasNoNeedles(t, "check --format "+format+" stderr", run.stderr, fixture.matcher)
		})
	}
	t.Run("sbom", func(t *testing.T) {
		run := runSBOMForCBOMTest(t, fixture.root, nil)
		assertOutputDirectoryHasNoNeedles(t, run.outputDir, fixture.matcher)
		assertTextHasNoNeedles(t, "sbom stdout", run.stdout, fixture.matcher)
		assertTextHasNoNeedles(t, "sbom stderr", run.stderr, fixture.matcher)
	})
}

func TestCBOM_SecretFindingEvidenceIsMarkerOrFixed(t *testing.T) {
	clearSourceDateEpoch(t)
	fixture := makeCBOMLeakFixture(t)
	run := runCheckForCBOMTest(t, fixture.root, "json", nil)
	data, err := os.ReadFile(run.reportPath)
	if err != nil {
		t.Fatalf("read JSON report: %v", err)
	}
	var result model.ScanResult
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatal("decode JSON report")
	}
	if result.Crypto == nil {
		t.Fatal("JSON report does not contain the CBOM inventory")
	}

	t.Run("secret_evidence_redacted_for_all_fixture_files", func(t *testing.T) {
		secretFindingsByPath := make(map[string]int)
		markerFindingsByPath := make(map[string]int)
		for _, finding := range result.Findings {
			if finding.Category != model.CategorySecret {
				continue
			}
			secretFindingsByPath[finding.Path]++
			wantEvidence := fixedPEMEvidence
			if finding.ID == "RG-SEC-010" {
				wantEvidence = fixture.markerEvidenceByPath[finding.Path]
				markerFindingsByPath[finding.Path]++
			}
			if finding.Evidence != wantEvidence {
				t.Errorf("secret finding evidence is not redacted as expected for %s (%s)", finding.Path, finding.ID)
			}
		}
		for path := range fixture.keyPaths {
			if secretFindingsByPath[path] == 0 {
				t.Errorf("no secret finding was reported for generated key file %s", path)
			}
			if markerFindingsByPath[path] == 0 {
				t.Errorf("no private-key marker finding was reported for generated key file %s", path)
			}
		}
		for _, path := range []string{"keyword-body.pem", "escaped-padded.json", "pattern-body.pem"} {
			if secretFindingsByPath[path] == 0 {
				t.Errorf("no secret finding was reported for crafted file %s", path)
			}
		}
	})
	t.Run("asset_marker_absent_from_finding_messages", func(t *testing.T) {
		for _, finding := range result.Findings {
			if strings.Contains(finding.Message, fixture.assetMarker) {
				t.Errorf("asset marker appears in finding message for %s", finding.Path)
			}
		}
	})
}

type cbomTestRun struct {
	outputDir  string
	reportPath string
	stdout     string
	stderr     string
}

func runCheckForCBOMTest(t *testing.T, root, format string, env []string) cbomTestRun {
	t.Helper()
	layout := newCBOMTestLayout(t, "report-"+format+".out")
	return runCheckAtLayout(t, root, format, env, layout)
}

func runCheckAtLayout(t *testing.T, root, format string, env []string, layout cbomTestLayout) cbomTestRun {
	t.Helper()
	args := []string{
		"--config", layout.configPath,
		"check", root,
		"--cbom",
		"--format", format,
		"--out", layout.reportPath,
	}
	stdout, stderr, exitCode := runCLI(t, layout.workDir, env, args...)
	if exitCode > 1 {
		t.Fatalf("check --format %s exit code = %d", format, exitCode)
	}
	assertNonEmptyOutput(t, layout.reportPath, "check report")
	assertNonEmptyOutput(t, filepath.Join(layout.outputDir, "cbom.cdx.json"), "CBOM")
	return cbomTestRun{outputDir: layout.outputDir, reportPath: layout.reportPath, stdout: stdout, stderr: stderr}
}

func runSBOMForCBOMTest(t *testing.T, root string, env []string) cbomTestRun {
	t.Helper()
	layout := newCBOMTestLayout(t, "sbom.cdx.json")
	stdout, stderr, exitCode := runCLI(t, layout.workDir, env,
		"--config", layout.configPath,
		"sbom", root,
		"--cbom",
		"--format", "cyclonedx",
		"--out", layout.reportPath,
	)
	if exitCode != 0 {
		t.Fatalf("sbom --cbom exit code = %d", exitCode)
	}
	assertNonEmptyOutput(t, layout.reportPath, "SBOM report")
	assertNonEmptyOutput(t, filepath.Join(layout.outputDir, "cbom.cdx.json"), "CBOM")
	return cbomTestRun{outputDir: layout.outputDir, reportPath: layout.reportPath, stdout: stdout, stderr: stderr}
}

func assertNonEmptyOutput(t *testing.T, path, label string) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		t.Fatalf("%s output is missing or empty", label)
	}
}

type cbomTestLayout struct {
	workDir    string
	outputDir  string
	configPath string
	reportPath string
}

func newCBOMTestLayout(t *testing.T, reportName string) cbomTestLayout {
	t.Helper()
	workDir := t.TempDir()
	outputDir := filepath.Join(workDir, "output")
	if err := os.MkdirAll(outputDir, 0o700); err != nil {
		t.Fatalf("create output directory: %v", err)
	}
	configPath := filepath.Join(workDir, "config.yml")
	contents := fmt.Sprintf("output:\n  directory: %q\n", outputDir)
	if err := os.WriteFile(configPath, []byte(contents), 0o600); err != nil {
		t.Fatalf("write test config: %v", err)
	}
	return cbomTestLayout{
		workDir:    workDir,
		outputDir:  outputDir,
		configPath: configPath,
		reportPath: filepath.Join(outputDir, reportName),
	}
}

func makeCBOMLeakFixture(t *testing.T) cbomLeakFixture {
	t.Helper()
	root := filepath.Join(t.TempDir(), "fixture")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatalf("create fixture directory: %v", err)
	}
	markerBytes := make([]byte, 8)
	if _, err := rand.Read(markerBytes); err != nil {
		t.Fatalf("generate asset marker: %v", err)
	}
	fixture := cbomLeakFixture{
		root:                 root,
		keyPaths:             make(map[string]struct{}),
		markerEvidenceByPath: make(map[string]string),
		assetMarker:          "asset-marker-" + hex.EncodeToString(markerBytes),
	}
	var privateDER [][]byte
	var privateNumbers [][]byte
	var privatePEMBlocks [][]byte

	rsaKey := cbomtest.GenRSA(t, 2048)
	rsaDER := x509.MarshalPKCS1PrivateKey(rsaKey)
	rsaType := "RSA " + "PRIVATE KEY"
	rsaPEM := encodePrivatePEM(t, rsaType, rsaDER)
	registerPrivateKeyFixture(t, &fixture, keyFixtureMaterial{path: "rsa-private.pem", blockType: rsaType, pemBytes: rsaPEM})
	privateDER = append(privateDER, rsaDER)
	privateNumbers = append(privateNumbers, rsaKey.D.Bytes(), rsaKey.Primes[0].Bytes(), rsaKey.Primes[1].Bytes())
	privatePEMBlocks = append(privatePEMBlocks, rsaPEM)

	ecKey := cbomtest.GenECDSA(t, elliptic.P256())
	ecSEC1DER, err := x509.MarshalECPrivateKey(ecKey)
	if err != nil {
		t.Fatalf("marshal generated EC private key: %v", err)
	}
	ecSEC1Type := "EC " + "PRIVATE KEY"
	ecSEC1PEM := encodePrivatePEM(t, ecSEC1Type, ecSEC1DER)
	registerPrivateKeyFixture(t, &fixture, keyFixtureMaterial{path: "p256-sec1.pem", blockType: ecSEC1Type, pemBytes: ecSEC1PEM})
	privateDER = append(privateDER, ecSEC1DER)
	ecScalar, err := ecKey.Bytes()
	if err != nil {
		t.Fatalf("encode generated EC private scalar: %v", err)
	}
	privateNumbers = append(privateNumbers, ecScalar, bytes.TrimLeft(ecScalar, "\x00"))
	privatePEMBlocks = append(privatePEMBlocks, ecSEC1PEM)

	ecPKCS8DER, err := x509.MarshalPKCS8PrivateKey(ecKey)
	if err != nil {
		t.Fatalf("marshal generated PKCS#8 EC private key: %v", err)
	}
	privateType := "PRIVATE " + "KEY"
	ecPKCS8PEM := encodePrivatePEM(t, privateType, ecPKCS8DER)
	registerPrivateKeyFixture(t, &fixture, keyFixtureMaterial{path: "p256-pkcs8.pem", blockType: privateType, pemBytes: ecPKCS8PEM})
	privateDER = append(privateDER, ecPKCS8DER)
	privatePEMBlocks = append(privatePEMBlocks, ecPKCS8PEM)

	_, edKey := cbomtest.GenEd25519(t)
	edDER, err := x509.MarshalPKCS8PrivateKey(edKey)
	if err != nil {
		t.Fatalf("marshal generated Ed25519 private key: %v", err)
	}
	edPEM := encodePrivatePEM(t, privateType, edDER)
	registerPrivateKeyFixture(t, &fixture, keyFixtureMaterial{path: "ed25519-private.pem", blockType: privateType, pemBytes: edPEM})
	privateDER = append(privateDER, edDER)
	privateNumbers = append(privateNumbers, edKey.Seed())
	privatePEMBlocks = append(privatePEMBlocks, edPEM)

	jsonPEM, err := json.Marshal(map[string]string{"key": string(edPEM)})
	if err != nil {
		t.Fatalf("marshal escaped PEM JSON fixture: %v", err)
	}
	writeCBOMFixtureFile(t, root, "escaped-key.json", jsonPEM)
	registerKeyFindingPath(&fixture, "escaped-key.json", privateType)
	privatePEMBlocks = append(privatePEMBlocks, edPEM)

	if err := writeRSAFixtureCertificate(t, root, rsaKey, fixture.assetMarker); err != nil {
		t.Fatal("write generated certificate fixture")
	}
	if err := writeCABundleFixture(t, root); err != nil {
		t.Fatal("write generated CA bundle fixture")
	}

	keywordPEM := keywordPEMFixture(t)
	writeCBOMFixtureFile(t, root, "keyword-body.pem", keywordPEM)
	registerMarkerEvidencePath(&fixture, "keyword-body.pem", "RSA "+"PRIVATE KEY")
	privatePEMBlocks = append(privatePEMBlocks, keywordPEM)

	escapedType := "PRIVATE " + "KEY"
	escapedBlock := pem.EncodeToMemory(&pem.Block{Type: escapedType, Bytes: []byte("escaped PEM fixture body!")})
	escapedLines := pemBodyLines(t, escapedBlock)
	if len(escapedLines) != 1 || !strings.HasSuffix(escapedLines[0], "=") {
		t.Fatal("escaped PEM fixture does not contain a padded body line")
	}
	escapedJSON, err := json.Marshal(map[string]string{"key": string(escapedBlock)})
	if err != nil {
		t.Fatalf("marshal padded escaped fixture: %v", err)
	}
	writeCBOMFixtureFile(t, root, "escaped-padded.json", escapedJSON)
	registerMarkerEvidencePath(&fixture, "escaped-padded.json", escapedType)
	privatePEMBlocks = append(privatePEMBlocks, escapedBlock)

	patternMatch := strings.Join([]string{"AKIA", strings.Repeat("A", 16)}, "")
	patternLine := patternMatch + strings.Repeat("C", 44)
	patternBytes, err := base64.StdEncoding.DecodeString(patternLine)
	if err != nil {
		t.Fatalf("decode generated pattern-shaped PEM line: %v", err)
	}
	patternPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: patternBytes})
	if !bytes.Contains(patternPEM, []byte("\n"+patternLine+"\n")) {
		t.Fatal("pattern-shaped fixture did not preserve its PEM body line")
	}
	writeCBOMFixtureFile(t, root, "pattern-body.pem", patternPEM)
	registerMarkerEvidencePath(&fixture, "pattern-body.pem", "CERTIFICATE")
	privatePEMBlocks = append(privatePEMBlocks, patternPEM)
	writeCBOMFixtureFile(t, root, "LICENSE", []byte("SPDX-License-Identifier: Apache-2.0\n"))

	materials := append(append([][]byte(nil), privateDER...), privateNumbers...)
	fixture.needles = cbomtest.LeakNeedles(materials...)
	for _, der := range privateDER {
		fixture.needles = appendDERWindowNeedles(fixture.needles, der)
	}
	for _, number := range privateNumbers {
		fixture.needles = appendEncodedNeedles(fixture.needles, number)
	}
	for _, encoded := range privatePEMBlocks {
		for _, line := range pemBodyLines(t, encoded) {
			fixture.needles = appendNeedle(fixture.needles, []byte(line))
			fixture.redactionNeedles = appendNeedle(fixture.redactionNeedles, []byte(redactFixtureEvidence(line)))
		}
	}
	fixture.needles = dedupeNeedles(fixture.needles)
	fixture.redactionNeedles = dedupeNeedles(fixture.redactionNeedles)
	fixture.matcher = newNeedleMatcher(fixture.needles, fixture.redactionNeedles)
	setFixtureFileTimes(t, root, time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC))
	return fixture
}

func encodePrivatePEM(t *testing.T, blockType string, der []byte) []byte {
	t.Helper()
	data := pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der})
	if len(data) == 0 {
		t.Fatal("encode generated private key PEM")
	}
	return data
}

func registerPrivateKeyFixture(t *testing.T, fixture *cbomLeakFixture, material keyFixtureMaterial) {
	t.Helper()
	writeCBOMFixtureFile(t, fixture.root, material.path, material.pemBytes)
	registerKeyFindingPath(fixture, material.path, material.blockType)
}

func registerKeyFindingPath(fixture *cbomLeakFixture, path, blockType string) {
	fixture.keyPaths[path] = struct{}{}
	registerMarkerEvidencePath(fixture, path, blockType)
}

func registerMarkerEvidencePath(fixture *cbomLeakFixture, path, blockType string) {
	matchedHeader := "-----BEGIN " + blockType
	fixture.markerEvidenceByPath[path] = redactFixtureEvidence(matchedHeader)
}

func writeRSAFixtureCertificate(t *testing.T, root string, key *rsa.PrivateKey, commonName string) error {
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
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	writeCBOMFixtureFile(t, root, "rsa-certificate.pem", data)
	return nil
}

func writeCABundleFixture(t *testing.T, root string) error {
	t.Helper()
	var bundle bytes.Buffer
	for range 12 {
		key := cbomtest.GenECDSA(t, elliptic.P256())
		_, _, der := cbomtest.CACert(t, key, nil, nil)
		if err := pem.Encode(&bundle, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
			return err
		}
	}
	writeCBOMFixtureFile(t, root, "ca-bundle.pem", bundle.Bytes())
	return nil
}

func keywordPEMFixture(t *testing.T) []byte {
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

func pemBodyLines(t *testing.T, data []byte) []string {
	t.Helper()
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if len(lines) < 3 {
		t.Fatal("generated PEM fixture has no body lines")
	}
	return lines[1 : len(lines)-1]
}

func writeCBOMFixtureFile(t *testing.T, root, relPath string, data []byte) {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(relPath))
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatalf("create fixture parent directory: %v", err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write generated fixture file %s: %v", relPath, err)
	}
}

func appendDERWindowNeedles(needles [][]byte, der []byte) [][]byte {
	for _, encoded := range []string{
		base64.StdEncoding.EncodeToString(der),
		base64.URLEncoding.EncodeToString(der),
		base64.RawStdEncoding.EncodeToString(der),
		base64.RawURLEncoding.EncodeToString(der),
		strings.ToLower(hex.EncodeToString(der)),
		strings.ToUpper(hex.EncodeToString(der)),
	} {
		for index := 0; index+16 <= len(encoded); index++ {
			needles = appendNeedle(needles, []byte(encoded[index:index+16]))
		}
	}
	return needles
}

func appendEncodedNeedles(needles [][]byte, data []byte) [][]byte {
	for _, encoded := range []string{
		base64.StdEncoding.EncodeToString(data),
		base64.URLEncoding.EncodeToString(data),
		strings.ToLower(hex.EncodeToString(data)),
		strings.ToUpper(hex.EncodeToString(data)),
	} {
		needles = appendNeedle(needles, []byte(encoded))
	}
	return needles
}

func appendNeedle(needles [][]byte, needle []byte) [][]byte {
	if len(needle) < 4 {
		return needles
	}
	return append(needles, append([]byte(nil), needle...))
}

func dedupeNeedles(needles [][]byte) [][]byte {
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

func redactFixtureEvidence(value string) string {
	if len(value) <= 8 {
		return "***"
	}
	return value[:4] + strings.Repeat("*", len(value)-8) + value[len(value)-4:]
}

func setFixtureFileTimes(t *testing.T, root string, modified time.Time) {
	t.Helper()
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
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

type needleMatcher struct {
	windows    map[[16]byte]int
	redactions []indexedNeedle
}

type indexedNeedle struct {
	value []byte
	index int
}

func newNeedleMatcher(needles, redactions [][]byte) needleMatcher {
	matcher := needleMatcher{windows: make(map[[16]byte]int)}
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
		matcher.redactions = append(matcher.redactions, indexedNeedle{value: needle, index: len(needles) + index})
	}
	return matcher
}

func (matcher needleMatcher) find(rendered string) (int, bool) {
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

func assertOutputDirectoryHasNoNeedles(t *testing.T, root string, matcher needleMatcher) {
	t.Helper()
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		relative, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		assertTextHasNoNeedles(t, filepath.ToSlash(relative), string(data), matcher)
		return nil
	})
	if err != nil {
		t.Fatalf("scan generated output directory: %v", err)
	}
}

func assertTextHasNoNeedles(t *testing.T, label, rendered string, matcher needleMatcher) {
	t.Helper()
	if index, found := matcher.find(rendered); found {
		t.Errorf("generated key material found in %s (needle index %d)", label, index)
	}
}

func clearSourceDateEpoch(t *testing.T) {
	t.Helper()
	previous, existed := os.LookupEnv("SOURCE_DATE_EPOCH")
	if err := os.Unsetenv("SOURCE_DATE_EPOCH"); err != nil {
		t.Fatalf("unset SOURCE_DATE_EPOCH: %v", err)
	}
	t.Cleanup(func() {
		if existed {
			_ = os.Setenv("SOURCE_DATE_EPOCH", previous)
		} else {
			_ = os.Unsetenv("SOURCE_DATE_EPOCH")
		}
	})
}
