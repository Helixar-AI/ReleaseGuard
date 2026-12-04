package app

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/Helixar-AI/ReleaseGuard/internal/model"
)

func TestCheck_ReturnsFailOutcomeWithoutExiting(t *testing.T) {
	configDir := t.TempDir()
	outputDir := t.TempDir()
	configPath := filepath.Join(configDir, "config.yml")
	configContents := []byte(fmt.Sprintf("output:\n  directory: %q\n", outputDir))
	if err := os.WriteFile(configPath, configContents, 0600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot determine test file path")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
	path := filepath.Join(root, "test", "fixtures", "react-dist")

	outcome, err := Check(CheckOptions{
		Path:       path,
		Format:     "cli",
		ConfigPath: configPath,
	})
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	if outcome.Policy != model.OutcomeFail {
		t.Fatalf("policy outcome = %q, want %q", outcome.Policy, model.OutcomeFail)
	}
}
