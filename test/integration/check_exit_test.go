package integration_test

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestCLI_Check_ExitCodeAndStreams(t *testing.T) {
	tests := []struct {
		name         string
		fixture      string
		wantExitCode int
		wantStdout   string
		wantStderr   string
		wantNoPolicy bool
	}{
		{
			name:         "policy failure",
			fixture:      "react-dist",
			wantExitCode: 1,
			wantStderr:   "Policy FAILED",
		},
		{
			name:         "policy pass",
			fixture:      "clean-dist",
			wantExitCode: 0,
			wantStdout:   "Policy PASSED.",
		},
		{
			name:         "unreadable path",
			fixture:      "missing-path",
			wantExitCode: 1,
			wantStderr:   "collecting artifacts",
			wantNoPolicy: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			workDir := t.TempDir()
			fixturePath := filepath.Join(fixturesDir(t), tt.fixture)
			stdout, stderr, exitCode := runCLI(t, workDir, nil, "check", fixturePath)

			if exitCode != tt.wantExitCode {
				t.Errorf("exit code = %d, want %d\nstdout:\n%s\nstderr:\n%s", exitCode, tt.wantExitCode, stdout, stderr)
			}
			if tt.wantStdout != "" && !strings.HasSuffix(strings.TrimSpace(stdout), tt.wantStdout) {
				t.Errorf("stdout does not end with %q:\n%s", tt.wantStdout, stdout)
			}
			if tt.wantStderr != "" && !strings.Contains(stderr, tt.wantStderr) {
				t.Errorf("stderr does not contain %q:\n%s", tt.wantStderr, stderr)
			}
			if tt.wantStderr != "" && strings.Contains(stdout, "Policy PASSED") {
				t.Errorf("stdout contains a pass message after policy failure:\n%s", stdout)
			}
			if tt.wantNoPolicy && (strings.Contains(stdout, "Policy PASSED") || strings.Contains(stderr, "Policy FAILED")) {
				t.Errorf("error exit reported a policy outcome\nstdout:\n%s\nstderr:\n%s", stdout, stderr)
			}
		})
	}
}
