package app

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Helixar-AI/ReleaseGuard/internal/model"
)

func TestCheck_JSONReportTimestampsFromSourceDateEpoch(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "1700000000")
	opts := timestampCheckOptions(t)
	_, result := runTimestampCheck(t, opts)
	want := time.Unix(1700000000, 0).UTC()

	if result.Timestamp != want.Format(time.RFC3339) {
		t.Errorf("timestamp = %q, want %q", result.Timestamp, want.Format(time.RFC3339))
	}
	if result.Manifest == nil {
		t.Error("report has no manifest")
	} else if !result.Manifest.GeneratedAt.Equal(want) {
		t.Errorf("manifest.generated_at = %s, want %s", result.Manifest.GeneratedAt, want)
	}
	if result.PolicyResult == nil {
		t.Error("report has no policy result")
	} else if !result.PolicyResult.Timestamp.Equal(want) {
		t.Errorf("policy_result.timestamp = %s, want %s", result.PolicyResult.Timestamp, want)
	}
}

func TestCheck_JSONReportTwoRunsByteIdentical_WithSourceDateEpoch(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "1700000000")
	opts := timestampCheckOptions(t)
	first, _ := runTimestampCheck(t, opts)
	second, _ := runTimestampCheck(t, opts)

	if string(first) != string(second) {
		t.Fatal("JSON report differs between runs with the same SOURCE_DATE_EPOCH and arguments")
	}
}

func TestCheck_JSONReportTimestampsAreNowWhenUnset(t *testing.T) {
	unsetSourceDateEpoch(t)
	opts := timestampCheckOptions(t)
	before := time.Now().UTC().Add(-3 * time.Second)
	_, result := runTimestampCheck(t, opts)
	after := time.Now().UTC().Add(3 * time.Second)

	if result.Manifest == nil {
		t.Fatal("report has no manifest")
	}
	if result.PolicyResult == nil {
		t.Fatal("report has no policy result")
	}
	reportTime, err := time.Parse(time.RFC3339Nano, result.Timestamp)
	if err != nil {
		t.Fatalf("parse timestamp %q: %v", result.Timestamp, err)
	}
	for name, got := range map[string]time.Time{
		"timestamp":               reportTime,
		"manifest.generated_at":   result.Manifest.GeneratedAt,
		"policy_result.timestamp": result.PolicyResult.Timestamp,
	} {
		if got.Before(before) || got.After(after) {
			t.Errorf("%s = %s, want a time between %s and %s", name, got, before, after)
		}
	}
}

func TestCheck_InvalidSourceDateEpochIsError(t *testing.T) {
	fixtureRoot := timestampFixtureRoot(t)
	missingRoot := filepath.Join(t.TempDir(), "missing")

	for _, tt := range []struct {
		name            string
		epoch           string
		cbom            *bool
		path            string
		wantError       string
		wantNoReport    bool
		wantNoOutputDir bool
	}{
		{
			name:            "without CBOM",
			epoch:           "invalid",
			cbom:            cbomBool(false),
			path:            fixtureRoot,
			wantError:       "reading source date epoch: SOURCE_DATE_EPOCH must be a non-negative integer",
			wantNoReport:    true,
			wantNoOutputDir: true,
		},
		{
			name:         "with CBOM",
			epoch:        "invalid",
			cbom:         cbomBool(true),
			path:         missingRoot,
			wantError:    "reading source date epoch: SOURCE_DATE_EPOCH must be a non-negative integer",
			wantNoReport: true,
		},
		{
			name:         "outside_rfc3339_range",
			epoch:        "253402300800",
			cbom:         cbomBool(false),
			path:         fixtureRoot,
			wantError:    "reading source date epoch: SOURCE_DATE_EPOCH is outside the RFC 3339 supported range",
			wantNoReport: true,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("SOURCE_DATE_EPOCH", tt.epoch)
			opts := timestampCheckOptions(t)
			opts.Path = tt.path
			opts.CBOM = tt.cbom
			if _, err := Check(opts); err == nil || !strings.Contains(err.Error(), tt.wantError) {
				t.Errorf("Check() error = %v, want %q", err, tt.wantError)
			}
			if tt.wantNoReport {
				assertTimestampPathAbsent(t, opts.Out, "report file")
			}
			if tt.wantNoOutputDir {
				assertTimestampPathAbsent(t, filepath.Dir(opts.Out), "output directory")
			}
		})
	}
}

func timestampCheckOptions(t *testing.T) CheckOptions {
	t.Helper()
	configDir := t.TempDir()
	outputParent := t.TempDir()
	outputDir := filepath.Join(outputParent, "evidence")
	configPath := filepath.Join(configDir, "config.yml")
	contents := fmt.Sprintf("output:\n  directory: %q\n", outputDir)
	if err := os.WriteFile(configPath, []byte(contents), 0600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return CheckOptions{
		Path:       timestampFixtureRoot(t),
		Format:     "json",
		Out:        filepath.Join(outputDir, "report.json"),
		ConfigPath: configPath,
	}
}

func assertTimestampPathAbsent(t *testing.T, path, name string) {
	t.Helper()
	info, err := os.Stat(path)
	if err == nil {
		t.Errorf("%s exists (size %d), want it absent", name, info.Size())
	} else if !os.IsNotExist(err) {
		t.Errorf("%s stat error = %v", name, err)
	}
}

func timestampFixtureRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", "..", "test", "fixtures", "clean-dist"))
	if err != nil {
		t.Fatalf("resolve clean fixture path: %v", err)
	}
	return root
}

func runTimestampCheck(t *testing.T, opts CheckOptions) ([]byte, model.ScanResult) {
	t.Helper()
	if _, err := Check(opts); err != nil {
		t.Fatalf("check: %v", err)
	}
	data, err := os.ReadFile(opts.Out)
	if err != nil {
		t.Fatalf("read report: %v", err)
	}
	var result model.ScanResult
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatalf("decode report: %v", err)
	}
	return data, result
}

func unsetSourceDateEpoch(t *testing.T) {
	t.Helper()
	value, wasSet := os.LookupEnv("SOURCE_DATE_EPOCH")
	if err := os.Unsetenv("SOURCE_DATE_EPOCH"); err != nil {
		t.Fatalf("unset SOURCE_DATE_EPOCH: %v", err)
	}
	t.Cleanup(func() {
		if wasSet {
			_ = os.Setenv("SOURCE_DATE_EPOCH", value)
		} else {
			_ = os.Unsetenv("SOURCE_DATE_EPOCH")
		}
	})
}
