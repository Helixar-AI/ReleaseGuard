package app

import (
	"encoding/json"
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
	if result.Manifest == nil || !result.Manifest.GeneratedAt.Equal(want) {
		t.Errorf("manifest.generated_at = %v, want %s", result.Manifest, want)
	}
	if result.PolicyResult == nil || !result.PolicyResult.Timestamp.Equal(want) {
		t.Errorf("policy_result.timestamp = %v, want %s", result.PolicyResult, want)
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
	policyTime, err := time.Parse(time.RFC3339Nano, result.Timestamp)
	if err != nil {
		t.Fatalf("parse timestamp %q: %v", result.Timestamp, err)
	}
	for name, got := range map[string]time.Time{
		"timestamp":               policyTime,
		"manifest.generated_at":   result.Manifest.GeneratedAt,
		"policy_result.timestamp": result.PolicyResult.Timestamp,
	} {
		if got.Before(before) || got.After(after) {
			t.Errorf("%s = %s, want a time between %s and %s", name, got, before, after)
		}
	}
}

func TestCheck_InvalidSourceDateEpochIsError(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "invalid")
	fixtureRoot := timestampFixtureRoot(t)
	missingRoot := filepath.Join(t.TempDir(), "missing")

	for _, tt := range []struct {
		name string
		cbom *bool
		path string
	}{
		{name: "without CBOM", cbom: cbomBool(false), path: fixtureRoot},
		{name: "with CBOM", cbom: cbomBool(true), path: missingRoot},
	} {
		t.Run(tt.name, func(t *testing.T) {
			opts := timestampCheckOptions(t)
			opts.Path = tt.path
			opts.CBOM = tt.cbom
			if _, err := Check(opts); err == nil || !strings.Contains(err.Error(), "SOURCE_DATE_EPOCH") {
				t.Fatalf("Check() error = %v, want an invalid SOURCE_DATE_EPOCH error before scanning", err)
			}
		})
	}
}

func timestampCheckOptions(t *testing.T) CheckOptions {
	t.Helper()
	configPath, outputDir := writeCBOMTestConfig(t, "")
	return CheckOptions{
		Path:       timestampFixtureRoot(t),
		Format:     "json",
		Out:        filepath.Join(outputDir, "report.json"),
		ConfigPath: configPath,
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
