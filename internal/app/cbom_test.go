package app

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Helixar-AI/ReleaseGuard/internal/cdx/cdxtest"
	"github.com/Helixar-AI/ReleaseGuard/internal/config"
	"github.com/Helixar-AI/ReleaseGuard/internal/model"
)

func TestCheck_WithoutCBOM_NoCryptoFindingsNoCBOMFile(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "server.pem"), testCertificatePEM(t, 2048), 0600); err != nil {
		t.Fatalf("write certificate: %v", err)
	}
	configPath, outputDir := writeCBOMTestConfig(t, "")
	reportPath := filepath.Join(outputDir, "report.json")

	if _, err := Check(CheckOptions{
		Path:       root,
		Format:     "json",
		Out:        reportPath,
		ConfigPath: configPath,
	}); err != nil {
		t.Fatalf("check: %v", err)
	}

	data, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatalf("read report: %v", err)
	}
	var result model.ScanResult
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatalf("decode report: %v", err)
	}
	if result.Crypto != nil {
		t.Fatal("report contains a crypto inventory while CBOM is disabled")
	}
	for _, finding := range result.Findings {
		if finding.Category == model.CategoryCrypto {
			t.Fatalf("crypto finding %q exists while CBOM is disabled", finding.ID)
		}
	}
	if _, err := os.Stat(filepath.Join(outputDir, "cbom.cdx.json")); !os.IsNotExist(err) {
		t.Fatalf("CBOM file stat error = %v, want file absent", err)
	}
}

func TestCBOMEnabled_Precedence(t *testing.T) {
	cfg := config.DefaultConfig()
	if cbomEnabled(nil, cfg) {
		t.Fatal("cbomEnabled(nil, disabled config) = true, want false")
	}
	cfg.CBOM.Enabled = true
	if !cbomEnabled(nil, cfg) {
		t.Fatal("cbomEnabled(nil, enabled config) = false, want true")
	}
	flag := true
	if !cbomEnabled(&flag, cfg) {
		t.Fatal("cbomEnabled(true, enabled config) = false, want true")
	}
	flag = false
	if cbomEnabled(&flag, cfg) {
		t.Fatal("cbomEnabled(false, enabled config) = true, want false")
	}
}

func TestCBOMPath_Precedence(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Output.Directory = filepath.Join("evidence", "reports")
	cfg.CBOM.Output = filepath.Join("configured", "inventory.json")

	if got, want := cbomPath("flagged/inventory.json", cfg), "flagged/inventory.json"; got != want {
		t.Errorf("cbomPath with flag = %q, want %q", got, want)
	}
	if got, want := cbomPath("", cfg), cfg.CBOM.Output; got != want {
		t.Errorf("cbomPath with configured output = %q, want %q", got, want)
	}
	cfg.CBOM.Output = ""
	if got, want := cbomPath("", cfg), filepath.Join(cfg.Output.Directory, "cbom.cdx.json"); got != want {
		t.Errorf("cbomPath default = %q, want %q", got, want)
	}
}

func TestCheckCBOM_WritesSchemaValidCBOM(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "LICENSE"), []byte("test license\n"), 0600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	_, _, outputDir := runCBOMCheck(t, root, "")
	data, err := os.ReadFile(filepath.Join(outputDir, "cbom.cdx.json"))
	if err != nil {
		t.Fatalf("read CBOM: %v", err)
	}
	cdxtest.Validate(t, data)
}

func TestCheckCBOM_RSA2048AndP256Assets_Classified(t *testing.T) {
	root := t.TempDir()
	writeFixtureFile(t, filepath.Join(root, "certs", "server.pem"), testCertificatePEM(t, 2048))
	writeFixtureFile(t, filepath.Join(root, "keys", "signing.pem"), testECPrivateKeyPEM(t))

	_, result, _ := runCBOMCheck(t, root, "")
	if result.Crypto == nil {
		t.Fatal("report has no crypto inventory")
	}

	gotIDs := make([]string, 0, 3)
	for _, finding := range result.Findings {
		if finding.Category == model.CategoryCrypto || finding.ID == "RG-SEC-010" {
			gotIDs = append(gotIDs, finding.ID)
		}
	}
	sort.Strings(gotIDs)
	wantIDs := []string{"RG-CRYPTO-020", "RG-CRYPTO-021", "RG-SEC-010"}
	if strings.Join(gotIDs, ",") != strings.Join(wantIDs, ",") {
		t.Fatalf("crypto fixture finding IDs = %v, want %v", gotIDs, wantIDs)
	}

	classified := map[model.CryptoAssetKind]bool{}
	for _, asset := range result.Crypto.Assets {
		if asset.Kind == model.CryptoAssetCertificate && hasOccurrencePath(asset, "certs/server.pem") {
			classified[asset.Kind] = asset.Classification.Class == model.CryptoClassClassicalPriority && asset.Classification.Severity == model.SeverityHigh
		}
		if asset.Kind == model.CryptoAssetPrivateKey && hasOccurrencePath(asset, "keys/signing.pem") {
			classified[asset.Kind] = asset.Classification.Class == model.CryptoClassClassicalPriority && asset.Classification.Severity == model.SeverityMedium
		}
	}
	if !classified[model.CryptoAssetCertificate] || !classified[model.CryptoAssetPrivateKey] {
		t.Fatalf("certificate and private key classifications were not as expected: certificate=%t private-key=%t", classified[model.CryptoAssetCertificate], classified[model.CryptoAssetPrivateKey])
	}
}

func TestCheckCBOM_DeprecatedAssetGivesFailOutcome_CBOMStillWritten(t *testing.T) {
	root := t.TempDir()
	writeFixtureFile(t, filepath.Join(root, "server.pem"), testCertificatePEM(t, 1024))
	outcome, _, outputDir := runCBOMCheck(t, root, "scanning:\n  secrets:\n    enabled: false\n")
	if outcome.Policy != model.OutcomeFail {
		t.Fatalf("policy outcome = %q, want %q", outcome.Policy, model.OutcomeFail)
	}
	if _, err := os.Stat(filepath.Join(outputDir, "cbom.cdx.json")); err != nil {
		t.Fatalf("CBOM file stat: %v", err)
	}
}

func TestCheckCBOM_SeverityOverrideChangesOutcome(t *testing.T) {
	root := t.TempDir()
	writeFixtureFile(t, filepath.Join(root, "server.pem"), testCertificatePEM(t, 1024))
	extra := "cbom:\n  severities:\n    deprecated: low\nscanning:\n  secrets:\n    enabled: false\n"
	outcome, result, _ := runCBOMCheck(t, root, extra)
	if outcome.Policy != model.OutcomePass {
		t.Fatalf("policy outcome = %q, want %q after severity override", outcome.Policy, model.OutcomePass)
	}
	cryptoFindings := 0
	for _, finding := range result.Findings {
		if finding.Category == model.CategoryCrypto {
			cryptoFindings++
			if finding.ID != "RG-CRYPTO-030" || finding.Severity != model.SeverityLow {
				t.Errorf("crypto finding = (%q, %q), want (RG-CRYPTO-030, %q)", finding.ID, finding.Severity, model.SeverityLow)
			}
		}
	}
	if cryptoFindings != 1 {
		t.Fatalf("crypto finding count = %d, want 1", cryptoFindings)
	}
}

func TestCheckCBOM_CABundleOneAssetOneFinding(t *testing.T) {
	root := t.TempDir()
	writeFixtureFile(t, filepath.Join(root, "roots.pem"), testCABundlePEM(t, 5))
	extra := "scanning:\n  secrets:\n    enabled: false\n"
	_, result, _ := runCBOMCheck(t, root, extra)
	if result.Crypto == nil {
		t.Fatal("report has no crypto inventory")
	}
	bundleAssets := 0
	certificateAssets := 0
	for _, asset := range result.Crypto.Assets {
		switch asset.Kind {
		case model.CryptoAssetCertificateBundle:
			bundleAssets++
		case model.CryptoAssetCertificate:
			certificateAssets++
		}
	}
	if bundleAssets != 1 || certificateAssets != 0 {
		t.Fatalf("bundle assets = %d, member certificate assets = %d; want 1 and 0", bundleAssets, certificateAssets)
	}
	cryptoFindings := 0
	for _, finding := range result.Findings {
		if finding.Category == model.CategoryCrypto {
			cryptoFindings++
			if finding.ID != "RG-CRYPTO-040" {
				t.Errorf("bundle finding ID = %q, want RG-CRYPTO-040", finding.ID)
			}
		}
	}
	if cryptoFindings != 1 {
		t.Fatalf("crypto finding count = %d, want 1", cryptoFindings)
	}
}

func TestCheckCBOM_ExcludePathsApply(t *testing.T) {
	root := t.TempDir()
	writeFixtureFile(t, filepath.Join(root, "excluded", "server.pem"), testCertificatePEM(t, 2048))
	writeFixtureFile(t, filepath.Join(root, "included", "server.pem"), testCertificatePEM(t, 2048))
	extra := "scanning:\n  exclude_paths:\n    - excluded\n"
	_, result, _ := runCBOMCheck(t, root, extra)
	if result.Crypto == nil {
		t.Fatal("report has no crypto inventory")
	}
	includedCertificateFound := false
	for _, asset := range result.Crypto.Assets {
		if asset.Kind == model.CryptoAssetCertificate {
			if hasOccurrencePath(asset, "excluded/server.pem") {
				t.Fatal("certificate from an excluded path appears in the inventory")
			}
			if hasOccurrencePath(asset, "included/server.pem") {
				includedCertificateFound = true
			}
		}
	}
	if !includedCertificateFound {
		t.Fatal("certificate from a non-excluded path is absent from the inventory")
	}
	for _, finding := range result.Findings {
		if finding.Category == model.CategoryCrypto && finding.Path == "excluded/server.pem" {
			t.Fatal("crypto finding from an excluded path appears in the report")
		}
	}
}

func runCBOMCheck(t *testing.T, root, extra string) (CheckOutcome, model.ScanResult, string) {
	t.Helper()
	t.Setenv("SOURCE_DATE_EPOCH", "1700000000")
	configPath, outputDir := writeCBOMTestConfig(t, extra)
	reportPath := filepath.Join(outputDir, "report.json")
	outcome, err := Check(CheckOptions{
		Path:       root,
		Format:     "json",
		Out:        reportPath,
		ConfigPath: configPath,
		CBOM:       cbomBool(true),
	})
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	data, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatalf("read report: %v", err)
	}
	var result model.ScanResult
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatalf("decode report: %v", err)
	}
	return outcome, result, outputDir
}

func cbomBool(value bool) *bool {
	return &value
}

func testCertificatePEM(t *testing.T, keyBits int) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, keyBits)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	now := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	certificate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "server.test"},
		NotBefore:             now,
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		SignatureAlgorithm:    x509.SHA256WithRSA,
	}
	der, err := x509.CreateCertificate(rand.Reader, certificate, certificate, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func testECPrivateKeyPEM(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate EC key: %v", err)
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal EC key: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
}

func testCABundlePEM(t *testing.T, count int) []byte {
	t.Helper()
	var bundle bytes.Buffer
	for index := 1; index <= count; index++ {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("generate CA key: %v", err)
		}
		name := fmt.Sprintf("root-%d.test", index)
		now := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
		certificate := &x509.Certificate{
			Version:               1,
			SerialNumber:          big.NewInt(int64(index)),
			Subject:               pkix.Name{CommonName: name},
			NotBefore:             now,
			NotAfter:              now.AddDate(10, 0, 0),
			KeyUsage:              x509.KeyUsageCertSign,
			SignatureAlgorithm:    x509.ECDSAWithSHA256,
			BasicConstraintsValid: true,
			IsCA:                  true,
		}
		der, err := x509.CreateCertificate(rand.Reader, certificate, certificate, &key.PublicKey, key)
		if err != nil {
			t.Fatalf("create CA certificate: %v", err)
		}
		if err := pem.Encode(&bundle, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
			t.Fatalf("encode CA certificate: %v", err)
		}
	}
	return bundle.Bytes()
}

func writeFixtureFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatalf("create fixture directory: %v", err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
}

func hasOccurrencePath(asset model.CryptoAsset, path string) bool {
	for _, occurrence := range asset.Occurrences {
		if occurrence.Path == path {
			return true
		}
	}
	return false
}

func writeCBOMTestConfig(t *testing.T, extra string) (string, string) {
	t.Helper()
	configDir := t.TempDir()
	outputDir := t.TempDir()
	configPath := filepath.Join(configDir, "config.yml")
	contents := fmt.Sprintf("output:\n  directory: %q\n%s", outputDir, extra)
	if err := os.WriteFile(configPath, []byte(contents), 0600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return configPath, outputDir
}
