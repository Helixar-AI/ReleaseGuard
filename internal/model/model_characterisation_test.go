package model

import (
	"encoding/json"
	"testing"
)

func TestFinding_JSONUnchangedWithoutRuleVersion(t *testing.T) {
	finding := Finding{
		ID:             "finding-1",
		Category:       CategorySecret,
		Severity:       SeverityHigh,
		Path:           "cert.pem",
		Line:           7,
		Message:        "private key detected",
		Evidence:       "fingerprint",
		RecommendedFix: "rotate key",
		RuleID:         "RG-SEC-010",
	}

	got, err := json.Marshal(finding)
	if err != nil {
		t.Fatalf("marshal finding: %v", err)
	}

	const want = `{"id":"finding-1","category":"secret","severity":"high","path":"cert.pem","line":7,"message":"private key detected","evidence":"fingerprint","autofixable":false,"recommended_fix":"rotate key","rule_id":"RG-SEC-010"}`
	if string(got) != want {
		t.Fatalf("finding JSON changed:\n got: %s\nwant: %s", got, want)
	}
}

func TestScanResult_JSONWithoutCryptoUnchanged(t *testing.T) {
	result := ScanResult{
		Version:     "1.2.3",
		InputPath:   "artifact",
		Findings:    []Finding{},
		EvidenceDir: "evidence",
		Timestamp:   "2026-12-04T00:00:00Z",
	}

	got, err := json.Marshal(result)
	if err != nil {
		t.Fatalf("marshal scan result: %v", err)
	}

	const want = `{"version":"1.2.3","input_path":"artifact","manifest":null,"findings":[],"policy_result":null,"evidence_dir":"evidence","timestamp":"2026-12-04T00:00:00Z"}`
	if string(got) != want {
		t.Fatalf("scan result JSON changed:\n got: %s\nwant: %s", got, want)
	}
}
