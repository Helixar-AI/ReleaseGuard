package sbom

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"github.com/Helixar-AI/ReleaseGuard/internal/model"
)

func TestWriteReleaseGuardJSON_KeepsPreviousKeys(t *testing.T) {
	bill := &model.SBOM{
		Format:      model.SBOMFormatCycloneDX,
		Version:     "1",
		GeneratedAt: time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC),
		InputPath:   "input",
		Components:  []model.SBOMComponent{},
		Total:       0,
	}
	out := filepath.Join(t.TempDir(), "bill.json")

	if err := NewEngine(nil).Write(bill, "releaseguard-json", out); err != nil {
		t.Fatalf("Write(): %v", err)
	}

	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("ReadFile(): %v", err)
	}
	var document map[string]json.RawMessage
	if err := json.Unmarshal(data, &document); err != nil {
		t.Fatalf("unmarshal document: %v", err)
	}
	wantKeys := []string{"components", "format", "generated_at", "input_path", "total", "version"}
	gotKeys := make([]string, 0, len(document))
	for key := range document {
		gotKeys = append(gotKeys, key)
	}
	sort.Strings(gotKeys)
	if len(gotKeys) != len(wantKeys) {
		t.Fatalf("keys = %v, want %v", gotKeys, wantKeys)
	}
	for i := range wantKeys {
		if gotKeys[i] != wantKeys[i] {
			t.Fatalf("keys = %v, want %v", gotKeys, wantKeys)
		}
	}
}

func TestWriteSPDX_ContentUnchanged(t *testing.T) {
	bill := &model.SBOM{
		Format:      model.SBOMFormatCycloneDX,
		Version:     "1",
		GeneratedAt: time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC),
		InputPath:   "input",
		Components: []model.SBOMComponent{
			{
				Name:       "zeta",
				Version:    "2.0.0",
				PackageURL: "pkg:npm/zeta@2.0.0",
				Licenses:   []string{"MIT"},
				Ecosystem:  "node",
			},
			{
				Name:       "alpha",
				Version:    "1.0.0",
				PackageURL: "pkg:npm/alpha@1.0.0",
				Licenses:   []string{"Apache-2.0"},
				Ecosystem:  "node",
				Hashes:     []model.Hash{{Algorithm: "SHA-256", Value: "aabb"}},
			},
		},
		Total: 2,
	}
	out := filepath.Join(t.TempDir(), "bill.json")

	if err := NewEngine(nil).Write(bill, "spdx", out); err != nil {
		t.Fatalf("Write(): %v", err)
	}

	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("ReadFile(): %v", err)
	}
	var document map[string]any
	if err := json.Unmarshal(data, &document); err != nil {
		t.Fatalf("unmarshal document: %v", err)
	}
	delete(document, "generated_at")
	components := document["components"].([]any)
	sort.Slice(components, func(i, j int) bool {
		left := components[i].(map[string]any)["purl"].(string)
		right := components[j].(map[string]any)["purl"].(string)
		return left < right
	})
	document["components"] = components

	got, err := json.Marshal(document)
	if err != nil {
		t.Fatalf("marshal normalised document: %v", err)
	}
	want := `{"components":[{"ecosystem":"node","hashes":[{"algorithm":"SHA-256","value":"aabb"}],"licenses":["Apache-2.0"],"name":"alpha","purl":"pkg:npm/alpha@1.0.0","version":"1.0.0"},{"ecosystem":"node","licenses":["MIT"],"name":"zeta","purl":"pkg:npm/zeta@2.0.0","version":"2.0.0"}],"format":"spdx","input_path":"input","total":2,"version":"1"}`
	if string(got) != want {
		t.Fatalf("SPDX content = %s, want %s", got, want)
	}
}
