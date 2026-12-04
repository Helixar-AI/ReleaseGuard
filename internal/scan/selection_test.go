package scan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Helixar-AI/ReleaseGuard/internal/config"
	"github.com/Helixar-AI/ReleaseGuard/internal/model"
)

func TestIsBinaryMIME_Table(t *testing.T) {
	tests := []struct {
		mime       string
		wantBinary bool
	}{
		{mime: "text/plain; charset=utf-8", wantBinary: false},
		{mime: "application/json", wantBinary: false},
		{mime: "application/xml", wantBinary: false},
		{mime: "application/javascript", wantBinary: false},
		{mime: "application/x-sh", wantBinary: false},
		{mime: "application/octet-stream", wantBinary: true},
		{mime: "image/png", wantBinary: true},
	}

	for _, tt := range tests {
		t.Run(tt.mime, func(t *testing.T) {
			if got := isBinaryMIME(tt.mime); got != tt.wantBinary {
				t.Errorf("isBinaryMIME(%q) = %t, want %t", tt.mime, got, tt.wantBinary)
			}
		})
	}
}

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
