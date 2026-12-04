package sbom

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/CycloneDX/cyclonedx-go"
	"github.com/Helixar-AI/ReleaseGuard/internal/cdx"
	"github.com/Helixar-AI/ReleaseGuard/internal/model"
)

func TestNormalise_ScopedAndNestedNpmNames(t *testing.T) {
	components := []model.SBOMComponent{
		{
			Name:       "parent/node_modules/@scope/pkg",
			Version:    "1.2.3",
			PackageURL: "pkg:npm/parent/node_modules/@scope/pkg@1.2.3",
			Ecosystem:  "node",
		},
		{
			Name:       "@scope/tool",
			Version:    "2.0.0",
			PackageURL: "pkg:npm/@scope/tool@2.0.0",
			Ecosystem:  "node",
		},
		{
			Name:       "parent/node_modules/left-pad",
			Version:    "1.3.0",
			PackageURL: "pkg:npm/parent/node_modules/left-pad@1.3.0",
			Ecosystem:  "node",
		},
	}

	got := Normalise(components)
	want := map[string]string{
		"@scope/pkg":  "pkg:npm/%40scope/pkg@1.2.3",
		"@scope/tool": "pkg:npm/%40scope/tool@2.0.0",
		"left-pad":    "pkg:npm/left-pad@1.3.0",
	}
	if len(got) != len(want) {
		t.Fatalf("Normalise() returned %d components, want %d", len(got), len(want))
	}
	for _, component := range got {
		if purl, ok := want[component.Name]; !ok || purl != component.PackageURL {
			t.Errorf("normalised component = (%q, %q), want purl %q", component.Name, component.PackageURL, purl)
		}
	}
}

func TestNormalise_MergesEqualPurls_UnionOfLicensesAndHashes(t *testing.T) {
	components := []model.SBOMComponent{
		{
			Name:        "zeta",
			Version:     "1.0.0",
			PackageURL:  "pkg:npm/pkg@1.0.0",
			Ecosystem:   "node",
			Description: "later entry",
			Licenses:    []string{"MIT"},
			Hashes: []model.Hash{
				{Algorithm: "sha512", Value: "b"},
				{Algorithm: "sha256", Value: "a"},
			},
		},
		{
			Name:        "alpha",
			Version:     "1.0.0",
			PackageURL:  "pkg:npm/pkg@1.0.0",
			Ecosystem:   "node",
			Description: "kept entry",
			Licenses:    []string{"Apache-2.0", "MIT"},
			Hashes: []model.Hash{
				{Algorithm: "sha256", Value: "a"},
			},
		},
		{
			Name:        "parent/node_modules/pkg",
			Version:     "1.0.0",
			PackageURL:  "pkg:npm/parent/node_modules/pkg@1.0.0",
			Ecosystem:   "node",
			Description: "nested entry",
			Licenses:    []string{"MIT"},
			Hashes: []model.Hash{
				{Algorithm: "sha384", Value: "c"},
			},
		},
	}

	got := Normalise(components)
	if len(got) != 1 {
		t.Fatalf("Normalise() returned %d components, want 1", len(got))
	}
	want := model.SBOMComponent{
		Name:        "alpha",
		Version:     "1.0.0",
		PackageURL:  "pkg:npm/pkg@1.0.0",
		Ecosystem:   "node",
		Description: "kept entry",
		Licenses:    []string{"Apache-2.0", "MIT"},
		Hashes: []model.Hash{
			{Algorithm: "sha256", Value: "a"},
			{Algorithm: "sha384", Value: "c"},
			{Algorithm: "sha512", Value: "b"},
		},
	}
	if !reflect.DeepEqual(got[0], want) {
		t.Fatalf("Normalise() component = %#v, want %#v", got[0], want)
	}
}

func TestNormalise_TotalOrder(t *testing.T) {
	components := []model.SBOMComponent{
		{Name: "z", Version: "1", PackageURL: "pkg:pypi/z@1", Ecosystem: "python"},
		{Name: "b", Version: "1", PackageURL: "pkg:npm/b@1", Ecosystem: "node"},
		{Name: "g", Version: "1", PackageURL: "pkg:golang/g@1", Ecosystem: "go"},
		{Name: "a", Version: "1", PackageURL: "pkg:npm/a@1", Ecosystem: "node"},
	}

	got := Normalise(components)
	gotPURLs := make([]string, len(got))
	for i := range got {
		gotPURLs[i] = got[i].PackageURL
	}
	want := []string{"pkg:golang/g@1", "pkg:npm/a@1", "pkg:npm/b@1", "pkg:pypi/z@1"}
	if !reflect.DeepEqual(gotPURLs, want) {
		t.Fatalf("Normalise() purl order = %v, want %v", gotPURLs, want)
	}
}

func TestWriteCycloneDX_MetadataToolAndComponent(t *testing.T) {
	doc := writeCycloneDXDocument(t, &model.SBOM{}, cdx.Meta{
		ToolVersion: "2.3.4",
		ProjectName: "storefront",
	})
	if doc.BOMFormat != cyclonedx.BOMFormat {
		t.Errorf("bomFormat = %q, want %q", doc.BOMFormat, cyclonedx.BOMFormat)
	}
	if doc.SpecVersion != cyclonedx.SpecVersion1_6 {
		t.Errorf("specVersion = %q, want %q", doc.SpecVersion, cyclonedx.SpecVersion1_6)
	}
	if doc.Metadata == nil {
		t.Fatal("metadata is nil")
	}
	if doc.Metadata.Lifecycles == nil || len(*doc.Metadata.Lifecycles) != 1 || (*doc.Metadata.Lifecycles)[0].Phase != cyclonedx.LifecyclePhasePostBuild {
		t.Errorf("metadata lifecycles = %v, want post-build", doc.Metadata.Lifecycles)
	}
	if doc.Metadata.Tools == nil || doc.Metadata.Tools.Components == nil || len(*doc.Metadata.Tools.Components) != 1 {
		t.Fatal("metadata tools do not contain one component")
	}
	tool := (*doc.Metadata.Tools.Components)[0]
	if tool.Name != "releaseguard" || tool.Version != "2.3.4" || tool.Type != cyclonedx.ComponentTypeApplication {
		t.Errorf("tool component = %#v, want releaseguard application version 2.3.4", tool)
	}
	if doc.Metadata.Component == nil {
		t.Fatal("metadata component is nil")
	}
	project := doc.Metadata.Component
	if project.BOMRef != "release" || project.Type != cyclonedx.ComponentTypeApplication || project.Name != "storefront" {
		t.Errorf("metadata component = %#v, want release application storefront", project)
	}
	if doc.Compositions == nil || len(*doc.Compositions) != 1 {
		t.Fatal("compositions do not contain one entry")
	}
	composition := (*doc.Compositions)[0]
	if composition.Aggregate != cyclonedx.CompositionAggregateIncomplete || composition.Assemblies == nil || len(*composition.Assemblies) != 1 || string((*composition.Assemblies)[0]) != "release" {
		t.Errorf("composition = %#v, want incomplete aggregate of release", composition)
	}
	if doc.Dependencies != nil {
		t.Errorf("dependencies = %v, want omitted", doc.Dependencies)
	}
}

func TestWriteCycloneDX_TimestampFromSourceDateEpoch(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "1700000000")
	epoch, err := cdx.SourceDateEpochFromEnv()
	if err != nil {
		t.Fatalf("SourceDateEpochFromEnv(): %v", err)
	}
	doc := writeCycloneDXDocument(t, &model.SBOM{}, cdx.Meta{SourceDateEpoch: epoch})
	if doc.Metadata == nil {
		t.Fatal("metadata is nil")
	}
	if doc.Metadata.Timestamp != "2023-11-14T22:13:20Z" {
		t.Errorf("metadata timestamp = %q, want 2023-11-14T22:13:20Z", doc.Metadata.Timestamp)
	}
}

func TestWriteSPDX_WarnsOnce(t *testing.T) {
	var warning bytes.Buffer
	engine := &Engine{Warn: &warning}
	out := filepath.Join(t.TempDir(), "bill.spdx.json")
	if err := engine.Write(&model.SBOM{}, "spdx", out, cdx.Meta{}); err != nil {
		t.Fatalf("Write(): %v", err)
	}
	want := "warning: SPDX output is the tool's internal JSON, not a conformant SPDX document\n"
	if warning.String() != want {
		t.Fatalf("warning = %q, want %q", warning.String(), want)
	}
	if strings.Count(warning.String(), "\n") != 1 {
		t.Errorf("warning line count = %d, want 1", strings.Count(warning.String(), "\n"))
	}
}

func writeCycloneDXDocument(t *testing.T, bill *model.SBOM, meta cdx.Meta) *cyclonedx.BOM {
	t.Helper()
	out := filepath.Join(t.TempDir(), "bill.cdx.json")
	if err := NewEngine(nil).Write(bill, "cyclonedx", out, meta); err != nil {
		t.Fatalf("Write(): %v", err)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("ReadFile(): %v", err)
	}
	var doc cyclonedx.BOM
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("unmarshal CycloneDX document: %v", err)
	}
	return &doc
}
