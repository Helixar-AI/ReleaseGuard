package integration_test

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
)

var (
	cliBuildOnce   sync.Once
	cliBuildDir    string
	cliBinaryPath  string
	cliBuildErr    error
	cliBuildOutput []byte
)

func TestMain(m *testing.M) {
	code := m.Run()
	if cliBuildDir != "" {
		_ = os.RemoveAll(cliBuildDir)
	}
	os.Exit(code)
}

func buildBinary(t *testing.T) string {
	t.Helper()

	cliBuildOnce.Do(func() {
		cliBuildDir, cliBuildErr = os.MkdirTemp("", "releaseguard-integration-")
		if cliBuildErr != nil {
			return
		}

		_, file, _, ok := runtime.Caller(0)
		if !ok {
			cliBuildErr = errors.New("cannot determine integration test file path")
			return
		}

		cliBinaryPath = filepath.Join(cliBuildDir, "releaseguard")
		root := filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
		cmd := exec.Command("go", "build", "-o", cliBinaryPath, "./cmd/releaseguard")
		cmd.Dir = root
		cliBuildOutput, cliBuildErr = cmd.CombinedOutput()
	})

	if cliBuildErr != nil {
		t.Fatalf("build releaseguard: %v\n%s", cliBuildErr, cliBuildOutput)
	}
	return cliBinaryPath
}

func runCLI(t *testing.T, workDir string, env []string, args ...string) (stdout, stderr string, exitCode int) {
	t.Helper()

	cmd := exec.Command(buildBinary(t), args...)
	cmd.Dir = workDir
	cmd.Env = append(os.Environ(), env...)
	var stdoutBuffer, stderrBuffer bytes.Buffer
	cmd.Stdout = &stdoutBuffer
	cmd.Stderr = &stderrBuffer

	err := cmd.Run()
	if err == nil {
		return stdoutBuffer.String(), stderrBuffer.String(), 0
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("run releaseguard: %v", err)
	}
	return stdoutBuffer.String(), stderrBuffer.String(), exitErr.ExitCode()
}
