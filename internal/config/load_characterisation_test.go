package config

import (
	"os"
	"path/filepath"
	"reflect"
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
	if cfg.Version != 2 {
		t.Errorf("Version = %d, want 2", cfg.Version)
	}
	if cfg.Project.Name != "releaseguard" {
		t.Errorf("Project.Name = %q, want releaseguard", cfg.Project.Name)
	}
	wantExcludes := []string{"bin", "test/fixtures", "examples"}
	if !reflect.DeepEqual(cfg.Scanning.ExcludePaths, wantExcludes) {
		t.Errorf("Scanning.ExcludePaths = %v, want %v", cfg.Scanning.ExcludePaths, wantExcludes)
	}
	if cfg.Signing.Mode != "keyless" {
		t.Errorf("Signing.Mode = %q, want keyless", cfg.Signing.Mode)
	}
}
