package app

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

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

func writeCBOMTestConfig(t *testing.T, extra string) (string, string) {
	t.Helper()
	configDir := t.TempDir()
	outputDir := t.TempDir()
	configPath := filepath.Join(configDir, "config.yml")
	contents := "output:\n  directory: " + filepath.ToSlash(outputDir) + "\n" + extra
	if err := os.WriteFile(configPath, []byte(contents), 0600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return configPath, outputDir
}
