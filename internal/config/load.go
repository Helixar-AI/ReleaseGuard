package config

import (
	"fmt"
	"os"

	"github.com/spf13/viper"
)

const DefaultConfigFile = ".releaseguard.yml"

// Load reads the config file and merges it with defaults.
// If path is empty, it looks for .releaseguard.yml in the current directory.
func Load(path string) (*Config, error) {
	cfg := DefaultConfig()

	v := viper.New()
	if path != "" {
		v.SetConfigFile(path)
	} else {
		v.AddConfigPath(".")
		v.SetConfigName(".releaseguard")
		v.SetConfigType("yml")
	}

	if err := v.ReadInConfig(); err != nil {
		if _, ok := err.(viper.ConfigFileNotFoundError); ok {
			// No config file found; use defaults.
			return cfg, nil
		}
		return nil, fmt.Errorf("reading config: %w", err)
	}

	if err := v.Unmarshal(cfg); err != nil {
		return nil, fmt.Errorf("parsing config: %w", err)
	}
	if err := validateConfig(cfg); err != nil {
		return nil, err
	}

	return cfg, nil
}

func validateConfig(cfg *Config) error {
	if cfg.CBOM.MaxFileSizeMB <= 0 {
		return fmt.Errorf("invalid config %q value %d: must be greater than zero", "cbom.max_file_size_mb", cfg.CBOM.MaxFileSizeMB)
	}

	severities := []struct {
		key   string
		value string
	}{
		{"cbom.severities.post_quantum", cfg.CBOM.Severities.PostQuantum},
		{"cbom.severities.hybrid", cfg.CBOM.Severities.Hybrid},
		{"cbom.severities.classical_interim", cfg.CBOM.Severities.ClassicalInterim},
		{"cbom.severities.classical_priority_signature", cfg.CBOM.Severities.ClassicalPrioritySignature},
		{"cbom.severities.classical_priority_key_exchange", cfg.CBOM.Severities.ClassicalPriorityKeyExchange},
		{"cbom.severities.deprecated", cfg.CBOM.Severities.Deprecated},
		{"cbom.severities.ca_bundle", cfg.CBOM.Severities.CABundle},
		{"cbom.severities.unclassified", cfg.CBOM.Severities.Unclassified},
	}
	for _, severity := range severities {
		if !validCBOMSeverity(severity.value) {
			return fmt.Errorf("invalid config %q value %q: must be pass, info, low, medium, high, or critical", severity.key, severity.value)
		}
	}

	if cfg.Signing.Mode != "keyless" && cfg.Signing.Mode != "local" {
		return fmt.Errorf("invalid config %q value %q: must be keyless or local", "signing.mode", cfg.Signing.Mode)
	}
	return nil
}

func validCBOMSeverity(value string) bool {
	switch value {
	case "pass", "info", "low", "medium", "high", "critical":
		return true
	default:
		return false
	}
}

// EnsureEvidenceDir creates the output evidence directory if it does not exist.
func EnsureEvidenceDir(dir string) error {
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("creating evidence directory %q: %w", dir, err)
	}
	return nil
}
