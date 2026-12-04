package integration_test

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Helixar-AI/ReleaseGuard/internal/model"
)

func TestCBOM_TwoRunsByteIdentical(t *testing.T) {
	clearSourceDateEpoch(t)
	fixture := makeCBOMLeakFixture(t)

	checkFirst := runCheckForCBOMTest(t, fixture.root, "sarif", nil)
	checkSecond := runCheckForCBOMTest(t, fixture.root, "sarif", nil)
	checkFirstCBOM := readCBOMTestFile(t, filepath.Join(checkFirst.outputDir, "cbom.cdx.json"))
	checkSecondCBOM := readCBOMTestFile(t, filepath.Join(checkSecond.outputDir, "cbom.cdx.json"))
	checkFirstSARIF := readCBOMTestFile(t, checkFirst.reportPath)
	checkSecondSARIF := readCBOMTestFile(t, checkSecond.reportPath)
	assertByteIdentical(t, "check CBOM", checkFirstCBOM, checkSecondCBOM)
	assertByteIdentical(t, "check SARIF", checkFirstSARIF, checkSecondSARIF)

	copyRoot := copyCBOMFixtureAtTime(t, fixture.root, time.Date(2025, 2, 3, 4, 5, 6, 0, time.UTC))
	checkCopy := runCheckForCBOMTest(t, copyRoot, "sarif", nil)
	checkCopyCBOM := readCBOMTestFile(t, filepath.Join(checkCopy.outputDir, "cbom.cdx.json"))
	assertByteIdentical(t, "CBOM from copied fixture", checkFirstCBOM, checkCopyCBOM)

	checkEpoch := runCheckForCBOMTest(t, fixture.root, "sarif", []string{"SOURCE_DATE_EPOCH=1700000000"})
	epochCBOM := readCBOMTestFile(t, filepath.Join(checkEpoch.outputDir, "cbom.cdx.json"))
	epochSARIF := readCBOMTestFile(t, checkEpoch.reportPath)
	assertByteIdentical(t, "SARIF with SOURCE_DATE_EPOCH", checkFirstSARIF, epochSARIF)
	baseNormalised, baseTimestamp := normaliseCBOMTimestamp(t, checkFirstCBOM)
	epochNormalised, epochTimestamp := normaliseCBOMTimestamp(t, epochCBOM)
	assertByteIdentical(t, "CBOM apart from metadata.timestamp", baseNormalised, epochNormalised)
	if baseTimestamp != "" {
		t.Errorf("unset SOURCE_DATE_EPOCH produced CBOM metadata.timestamp")
	}
	if epochTimestamp != "2023-11-14T22:13:20Z" {
		t.Errorf("CBOM metadata.timestamp does not match SOURCE_DATE_EPOCH")
	}

	sbomFirst := runSBOMForCBOMTest(t, fixture.root, nil)
	sbomSecond := runSBOMForCBOMTest(t, fixture.root, nil)
	assertByteIdentical(t, "SBOM CBOM", readCBOMTestFile(t, filepath.Join(sbomFirst.outputDir, "cbom.cdx.json")), readCBOMTestFile(t, filepath.Join(sbomSecond.outputDir, "cbom.cdx.json")))
	assertByteIdentical(t, "SBOM CycloneDX", readCBOMTestFile(t, sbomFirst.reportPath), readCBOMTestFile(t, sbomSecond.reportPath))

	jsonLayout := newCBOMTestLayout(t, "report.json")
	jsonFirst := runCheckAtLayout(t, fixture.root, "json", []string{"SOURCE_DATE_EPOCH=1700000000"}, jsonLayout)
	jsonFirstReport := readCBOMTestFile(t, jsonFirst.reportPath)
	jsonFirstCBOM := readCBOMTestFile(t, filepath.Join(jsonFirst.outputDir, "cbom.cdx.json"))
	jsonSecond := runCheckAtLayout(t, fixture.root, "json", []string{"SOURCE_DATE_EPOCH=1700000000"}, jsonLayout)
	jsonSecondReport := readCBOMTestFile(t, jsonSecond.reportPath)
	jsonSecondCBOM := readCBOMTestFile(t, filepath.Join(jsonSecond.outputDir, "cbom.cdx.json"))
	assertByteIdentical(t, "JSON report with SOURCE_DATE_EPOCH", jsonFirstReport, jsonSecondReport)
	assertByteIdentical(t, "JSON-run CBOM with SOURCE_DATE_EPOCH", jsonFirstCBOM, jsonSecondCBOM)

	changedTimeRoot := copyCBOMFixtureAtTime(t, fixture.root, time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC))
	jsonChanged := runCheckAtLayout(t, changedTimeRoot, "json", []string{"SOURCE_DATE_EPOCH=1700000000"}, jsonLayout)
	jsonChangedReport := readCBOMTestFile(t, jsonChanged.reportPath)
	jsonChangedCBOM := readCBOMTestFile(t, filepath.Join(jsonChanged.outputDir, "cbom.cdx.json"))
	if bytes.Equal(jsonFirstReport, jsonChangedReport) {
		t.Error("JSON report did not change when input file modification times changed")
	}
	assertByteIdentical(t, "CBOM after input file modification times changed", jsonFirstCBOM, jsonChangedCBOM)
	assertArtifactTimesDiffer(t, jsonFirstReport, jsonChangedReport)
}

func copyCBOMFixtureAtTime(t *testing.T, source string, modified time.Time) string {
	t.Helper()
	root := filepath.Join(t.TempDir(), "fixture-copy")
	err := filepath.WalkDir(source, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		relative, err := filepath.Rel(source, path)
		if err != nil {
			return err
		}
		destination := filepath.Join(root, relative)
		if entry.IsDir() {
			return os.MkdirAll(destination, 0o700)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(destination), 0o700); err != nil {
			return err
		}
		return os.WriteFile(destination, data, 0o600)
	})
	if err != nil {
		t.Fatalf("copy generated fixture: %v", err)
	}
	setFixtureFileTimes(t, root, modified)
	return root
}

func readCBOMTestFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read generated output %s: %v", filepath.Base(path), err)
	}
	return data
}

func assertByteIdentical(t *testing.T, label string, first, second []byte) {
	t.Helper()
	if !bytes.Equal(first, second) {
		t.Errorf("%s differs between equivalent runs", label)
	}
}

func normaliseCBOMTimestamp(t *testing.T, data []byte) ([]byte, string) {
	t.Helper()
	var document map[string]any
	if err := json.Unmarshal(data, &document); err != nil {
		t.Fatal("decode CycloneDX document")
	}
	metadata, ok := document["metadata"].(map[string]any)
	if !ok {
		t.Fatal("CycloneDX document has no metadata object")
	}
	timestamp, _ := metadata["timestamp"].(string)
	metadata["timestamp"] = "<normalised>"
	encoded, err := json.Marshal(document)
	if err != nil {
		t.Fatal("encode normalized CycloneDX document")
	}
	return encoded, timestamp
}

func assertArtifactTimesDiffer(t *testing.T, first, second []byte) {
	t.Helper()
	firstTimes := artifactTimesByPath(t, first)
	secondTimes := artifactTimesByPath(t, second)
	if len(firstTimes) == 0 || len(firstTimes) != len(secondTimes) {
		t.Fatal("JSON reports have different artifact inventories")
	}
	different := false
	for path, firstTime := range firstTimes {
		secondTime, ok := secondTimes[path]
		if !ok {
			t.Fatalf("JSON report is missing artifact %s", path)
		}
		if !firstTime.Equal(secondTime) {
			different = true
		}
	}
	if !different {
		t.Error("JSON report does not record changed artifact modification times")
	}
}

func artifactTimesByPath(t *testing.T, data []byte) map[string]time.Time {
	t.Helper()
	var result model.ScanResult
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatal("decode scan JSON report")
	}
	if result.Manifest == nil {
		t.Fatal("JSON report has no manifest")
	}
	times := make(map[string]time.Time, len(result.Manifest.Artifacts))
	for _, artifact := range result.Manifest.Artifacts {
		times[artifact.Path] = artifact.Timestamps.Modified
	}
	return times
}
