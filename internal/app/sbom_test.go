package app

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDefaultSBOMOut(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "evidence")
	tests := []struct {
		format string
		name   string
	}{
		{format: "cyclonedx", name: "sbom.cdx.json"},
		{format: "spdx", name: "sbom.spdx.json"},
		{format: "releaseguard-json", name: "sbom.releaseguard.json"},
	}
	for _, test := range tests {
		t.Run(test.format, func(t *testing.T) {
			if got, want := defaultSBOMOut(test.format, dir), filepath.Join(dir, test.name); got != want {
				t.Errorf("defaultSBOMOut(%q, %q) = %q, want %q", test.format, dir, got, want)
			}
		})
	}
}

func TestSBOM_InvalidSourceDateEpochIsError(t *testing.T) {
	configPath := sbomTestConfig(t)
	t.Setenv("SOURCE_DATE_EPOCH", "invalid")

	err := SBOM(t.TempDir(), "cyclonedx", "", configPath, false)
	if err == nil {
		t.Fatal("SBOM() error = nil, want invalid SOURCE_DATE_EPOCH error")
	}
	if !strings.Contains(err.Error(), "SOURCE_DATE_EPOCH") {
		t.Errorf("SBOM() error = %q, want SOURCE_DATE_EPOCH context", err)
	}
}

func TestSBOM_InvalidSourceDateEpochIgnoredForLegacyFormats(t *testing.T) {
	for _, format := range []string{"spdx", "releaseguard-json"} {
		t.Run(format, func(t *testing.T) {
			t.Setenv("SOURCE_DATE_EPOCH", "invalid")
			if err := SBOM(t.TempDir(), format, "", sbomTestConfig(t), false); err != nil {
				t.Fatalf("SBOM(%q) error = %v, want success", format, err)
			}
		})
	}
}

func sbomTestConfig(t *testing.T) string {
	t.Helper()
	configDir := t.TempDir()
	outputDir := t.TempDir()
	configPath := filepath.Join(configDir, "config.yml")
	configContents := []byte(fmt.Sprintf("output:\n  directory: %q\n", outputDir))
	if err := os.WriteFile(configPath, configContents, 0600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return configPath
}
