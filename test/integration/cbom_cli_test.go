package integration_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLI_HelpListsCBOMFlags(t *testing.T) {
	for _, command := range []string{"check", "sbom"} {
		t.Run(command, func(t *testing.T) {
			stdout, stderr, exitCode := runCLI(t, t.TempDir(), nil, command, "--help")
			if exitCode != 0 {
				t.Fatalf("%s --help exit code = %d\nstdout:\n%s\nstderr:\n%s", command, exitCode, stdout, stderr)
			}
			for _, flag := range []string{"--cbom", "--cbom-out"} {
				if !strings.Contains(stdout, flag) {
					t.Errorf("%s help does not list %s:\n%s", command, flag, stdout)
				}
			}
			wantCBOMOutHelp := "CBOM output path (default: cbom.output, else <output.directory>/cbom.cdx.json)"
			if !strings.Contains(stdout, wantCBOMOutHelp) {
				t.Errorf("%s help does not describe the CBOM output default:\n%s", command, stdout)
			}
		})
	}
}

func TestCLI_CBOMFalseOverridesConfig(t *testing.T) {
	workDir := t.TempDir()
	configDir := t.TempDir()
	outputDir := t.TempDir()
	configPath := filepath.Join(configDir, "config.yml")
	contents := fmt.Sprintf("cbom:\n  enabled: true\noutput:\n  directory: %q\n", outputDir)
	if err := os.WriteFile(configPath, []byte(contents), 0600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	reportPath := filepath.Join(workDir, "report.json")
	fixturePath := filepath.Join(fixturesDir(t), "clean-dist")
	t.Run("flag false overrides config", func(t *testing.T) {
		stdout, stderr, exitCode := runCLI(t, workDir, nil,
			"--config", configPath,
			"check", fixturePath,
			"--format", "json",
			"--out", reportPath,
			"--cbom=false",
		)
		if exitCode != 0 {
			t.Fatalf("check --cbom=false exit code = %d\nstdout:\n%s\nstderr:\n%s", exitCode, stdout, stderr)
		}
		if _, err := os.Stat(filepath.Join(outputDir, "cbom.cdx.json")); !os.IsNotExist(err) {
			t.Fatalf("CBOM file stat error = %v, want file absent", err)
		}
	})
	t.Run("unset flag uses config", func(t *testing.T) {
		stdout, stderr, exitCode := runCLI(t, workDir, nil,
			"--config", configPath,
			"check", fixturePath,
			"--format", "json",
			"--out", reportPath,
		)
		if exitCode != 0 {
			t.Fatalf("check without --cbom exit code = %d\nstdout:\n%s\nstderr:\n%s", exitCode, stdout, stderr)
		}
		if _, err := os.Stat(filepath.Join(outputDir, "cbom.cdx.json")); err != nil {
			t.Fatalf("CBOM file stat: %v, want file present", err)
		}
	})
}
