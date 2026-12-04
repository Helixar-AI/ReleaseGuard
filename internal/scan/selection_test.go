package scan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Helixar-AI/ReleaseGuard/internal/config"
	"github.com/Helixar-AI/ReleaseGuard/internal/model"
)

// Scanner selection tests set MIME values directly to exercise selection
// independently of MIME detection.
func TestSecretsScanner_SelectsTextFilesOnly(t *testing.T) {
	root := t.TempDir()
	accessKey := "AKIA" + strings.Repeat("A", 16)
	textPath := filepath.Join(root, "text.txt")
	binaryPath := filepath.Join(root, "binary.dat")
	if err := os.WriteFile(textPath, []byte(accessKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	binaryContent := append([]byte{0, 1, 2, 3}, []byte(accessKey+"\n")...)
	if err := os.WriteFile(binaryPath, binaryContent, 0o600); err != nil {
		t.Fatal(err)
	}

	artifacts := []model.Artifact{
		{Path: "text.txt", MIME: "text/plain; charset=utf-8"},
		{Path: "binary.dat", MIME: "application/octet-stream"},
	}
	findings, err := (&SecretsScanner{}).Scan(root, artifacts, &config.Config{})
	if err != nil {
		t.Fatalf("Scan() error = %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("Scan() returned %d findings, want 1", len(findings))
	}
	if findings[0].Path != "text.txt" {
		t.Errorf("finding path = %q, want %q", findings[0].Path, "text.txt")
	}
	if findings[0].ID != "RG-SEC-001" {
		t.Errorf("finding ID = %q, want %q", findings[0].ID, "RG-SEC-001")
	}
}

func TestMetadataScanner_SelectsTextFilesOnly(t *testing.T) {
	root := t.TempDir()
	buildPathLine := "/home/" + "builder/" + "src/main.go"
	textPath := filepath.Join(root, "text.txt")
	binaryPath := filepath.Join(root, "binary.dat")
	if err := os.WriteFile(textPath, []byte(buildPathLine+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	binaryContent := append([]byte{0, 1, 2, 3}, []byte(buildPathLine+"\n")...)
	if err := os.WriteFile(binaryPath, binaryContent, 0o600); err != nil {
		t.Fatal(err)
	}

	artifacts := []model.Artifact{
		{Path: "text.txt", MIME: "text/plain; charset=utf-8"},
		{Path: "binary.dat", MIME: "application/octet-stream"},
	}
	cfg := &config.Config{
		Scanning: config.ScanConfig{
			Metadata: config.MetadataConfig{FailOnBuildPaths: true},
		},
	}
	findings, err := (&MetadataScanner{}).Scan(root, artifacts, cfg)
	if err != nil {
		t.Fatalf("Scan() error = %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("Scan() returned %d findings, want 1", len(findings))
	}
	if findings[0].Path != "text.txt" {
		t.Errorf("finding path = %q, want %q", findings[0].Path, "text.txt")
	}
	if findings[0].Category != model.CategoryMetadata {
		t.Errorf("finding category = %q, want %q", findings[0].Category, model.CategoryMetadata)
	}
}
