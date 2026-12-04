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

	err := SBOM(SBOMOptions{Path: t.TempDir(), Format: "cyclonedx", ConfigPath: configPath})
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
			if err := SBOM(SBOMOptions{Path: t.TempDir(), Format: format, ConfigPath: sbomTestConfig(t)}); err != nil {
				t.Fatalf("SBOM(%q) error = %v, want success", format, err)
			}
		})
	}
}

func TestSBOMCBOM_WritesBothFiles(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "LICENSE"), []byte("test license\n"), 0600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	configPath, outputDir := writeCBOMTestConfig(t, "")
	t.Setenv("SOURCE_DATE_EPOCH", "1700000000")

	if err := SBOM(SBOMOptions{
		Path:       root,
		Format:     "cyclonedx",
		ConfigPath: configPath,
		CBOM:       cbomBool(true),
	}); err != nil {
		t.Fatalf("SBOM: %v", err)
	}
	for _, name := range []string{"sbom.cdx.json", "cbom.cdx.json"} {
		if _, err := os.Stat(filepath.Join(outputDir, name)); err != nil {
			t.Errorf("%s stat: %v", name, err)
		}
	}
}

func TestSBOMCBOM_DefaultCBOMPathIgnoresOut(t *testing.T) {
	root := t.TempDir()
	configPath, outputDir := writeCBOMTestConfig(t, "")
	customOutputDir := t.TempDir()
	out := filepath.Join(customOutputDir, "custom-sbom.json")
	t.Setenv("SOURCE_DATE_EPOCH", "1700000000")

	if err := SBOM(SBOMOptions{
		Path:       root,
		Format:     "cyclonedx",
		Out:        out,
		ConfigPath: configPath,
		CBOM:       cbomBool(true),
	}); err != nil {
		t.Fatalf("SBOM: %v", err)
	}
	if _, err := os.Stat(out); err != nil {
		t.Fatalf("custom SBOM stat: %v", err)
	}
	if _, err := os.Stat(filepath.Join(outputDir, "cbom.cdx.json")); err != nil {
		t.Fatalf("default CBOM stat: %v", err)
	}
	if _, err := os.Stat(filepath.Join(customOutputDir, "cbom.cdx.json")); !os.IsNotExist(err) {
		t.Fatalf("CBOM next to custom SBOM stat error = %v, want file absent", err)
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
