package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoad_RepoStyleConfigLoads(t *testing.T) {
	content, err := os.ReadFile(filepath.Join("..", "..", DefaultConfigFile))
	if err != nil {
		t.Fatalf("read repository config: %v", err)
	}

	path := filepath.Join(t.TempDir(), "releaseguard.yml")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatalf("write temporary config: %v", err)
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.Signing.Mode != "keyless" {
		t.Errorf("Signing.Mode = %q, want keyless", cfg.Signing.Mode)
	}
	if got, want := cfg.CBOM, DefaultConfig().CBOM; got != want {
		t.Errorf("CBOM = %+v, want defaults %+v", got, want)
	}
}
