package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDefaultConfig_CBOMDisabledWithDefaultSeverities(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.CBOM.Enabled {
		t.Error("CBOM.Enabled = true, want false")
	}
	if cfg.CBOM.Output != "" {
		t.Errorf("CBOM.Output = %q, want empty", cfg.CBOM.Output)
	}
	if cfg.CBOM.MaxFileSizeMB != 16 {
		t.Errorf("CBOM.MaxFileSizeMB = %d, want 16", cfg.CBOM.MaxFileSizeMB)
	}
	assertDefaultSeverities(t, cfg.CBOM.Severities)
}

func TestLoad_CBOMPartialSeverityOverrideKeepsDefaults(t *testing.T) {
	path := writeConfigFile(t, "cbom:\n  severities:\n    deprecated: critical\n")

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	want := defaultSeverities()
	want.Deprecated = "critical"
	if cfg.CBOM.Severities != want {
		t.Errorf("CBOM.Severities = %+v, want %+v", cfg.CBOM.Severities, want)
	}
}

func TestLoad_NoCBOMBlock_DefaultsApply(t *testing.T) {
	path := writeConfigFile(t, "version: 2\n")

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.CBOM.Enabled {
		t.Error("CBOM.Enabled = true, want false")
	}
	if cfg.CBOM.Output != "" {
		t.Errorf("CBOM.Output = %q, want empty", cfg.CBOM.Output)
	}
	if cfg.CBOM.MaxFileSizeMB != 16 {
		t.Errorf("CBOM.MaxFileSizeMB = %d, want 16", cfg.CBOM.MaxFileSizeMB)
	}
	assertDefaultSeverities(t, cfg.CBOM.Severities)
}

func TestLoad_InvalidCBOMFileSizeIsError(t *testing.T) {
	tests := []struct {
		name  string
		value string
	}{
		{name: "zero", value: "0"},
		{name: "negative", value: "-1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			contents := "cbom:\n  max_file_size_mb: " + tt.value + "\n"
			path := writeConfigFile(t, contents)
			_, err := Load(path)
			if err == nil {
				t.Fatal("Load() error = nil, want invalid file size error")
			}
			if !strings.Contains(err.Error(), "cbom.max_file_size_mb") {
				t.Errorf("Load() error = %q, want it to name cbom.max_file_size_mb", err)
			}
		})
	}
}

func TestLoad_InvalidCBOMSeverityIsError(t *testing.T) {
	severities := []string{
		"post_quantum",
		"hybrid",
		"classical_interim",
		"classical_priority_signature",
		"classical_priority_key_exchange",
		"deprecated",
		"ca_bundle",
		"unclassified",
	}
	for _, severity := range severities {
		t.Run(severity, func(t *testing.T) {
			contents := "cbom:\n  severities:\n    " + severity + ": invalid\n"
			path := writeConfigFile(t, contents)
			_, err := Load(path)
			if err == nil {
				t.Fatal("Load() error = nil, want invalid severity error")
			}
			key := "cbom.severities." + severity
			if !strings.Contains(err.Error(), key) {
				t.Errorf("Load() error = %q, want it to name %s", err, key)
			}
		})
	}
}

func TestLoad_UnknownSigningModeIsError(t *testing.T) {
	path := writeConfigFile(t, "signing:\n  mode: remote\n")

	_, err := Load(path)
	if err == nil {
		t.Fatal("Load() error = nil, want invalid signing mode error")
	}
	if !strings.Contains(err.Error(), "signing.mode") {
		t.Errorf("Load() error = %q, want it to name signing.mode", err)
	}
}

func writeConfigFile(t *testing.T, contents string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yml")
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatalf("write temporary config: %v", err)
	}
	return path
}

func assertDefaultSeverities(t *testing.T, got CBOMSeverities) {
	t.Helper()
	want := defaultSeverities()
	if got != want {
		t.Errorf("CBOM.Severities = %+v, want %+v", got, want)
	}
}

func defaultSeverities() CBOMSeverities {
	return CBOMSeverities{
		PostQuantum:                  "pass",
		Hybrid:                       "pass",
		ClassicalInterim:             "low",
		ClassicalPrioritySignature:   "medium",
		ClassicalPriorityKeyExchange: "high",
		Deprecated:                   "high",
		CABundle:                     "info",
		Unclassified:                 "info",
	}
}
