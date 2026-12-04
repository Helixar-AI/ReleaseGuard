package cdx

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"testing"

	cyclonedx "github.com/CycloneDX/cyclonedx-go"
	"github.com/Helixar-AI/ReleaseGuard/internal/cdx/cdxtest"
)

func TestEncode_ValidatesAgainstCycloneDX16Schema(t *testing.T) {
	bom := testBOM()
	components := []cyclonedx.Component{{
		BOMRef: "pkg:example/library",
		Type:   cyclonedx.ComponentTypeLibrary,
		Name:   "library",
	}}
	bom.Components = &components

	doc := encodeTestBOM(t, bom, Meta{ToolVersion: "1.2.3", ProjectName: "releaseguard"})
	if err := cdxtest.Validate(t, doc); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}
}

func TestEncode_KeepsCryptographicAssetType(t *testing.T) {
	bom := testBOM()
	components := []cyclonedx.Component{{
		BOMRef: "crypto/algorithm",
		Type:   cyclonedx.ComponentTypeCryptographicAsset,
		Name:   "algorithm",
		CryptoProperties: &cyclonedx.CryptoProperties{
			AssetType: cyclonedx.CryptoAssetTypeAlgorithm,
		},
	}}
	bom.Components = &components

	var doc struct {
		Components []struct {
			Type string `json:"type"`
		} `json:"components"`
	}
	if err := json.Unmarshal(encodeTestBOM(t, bom, Meta{}), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Components) != 1 || doc.Components[0].Type != "cryptographic-asset" {
		t.Fatalf("component type = %#v, want cryptographic-asset", doc.Components)
	}
}

func TestEncode_KeepsNISTLevelZero(t *testing.T) {
	zero := 0
	bom := testBOM()
	components := []cyclonedx.Component{{
		BOMRef: "crypto/algorithm",
		Type:   cyclonedx.ComponentTypeCryptographicAsset,
		Name:   "algorithm",
		CryptoProperties: &cyclonedx.CryptoProperties{
			AssetType: cyclonedx.CryptoAssetTypeAlgorithm,
			AlgorithmProperties: &cyclonedx.CryptoAlgorithmProperties{
				NistQuantumSecurityLevel: &zero,
			},
		},
	}}
	bom.Components = &components

	var doc struct {
		Components []struct {
			CryptoProperties struct {
				AlgorithmProperties struct {
					NISTLevel *int `json:"nistQuantumSecurityLevel"`
				} `json:"algorithmProperties"`
			} `json:"cryptoProperties"`
		} `json:"components"`
	}
	if err := json.Unmarshal(encodeTestBOM(t, bom, Meta{}), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Components) != 1 || doc.Components[0].CryptoProperties.AlgorithmProperties.NISTLevel == nil {
		t.Fatalf("NIST quantum security level is missing: %#v", doc.Components)
	}
	if *doc.Components[0].CryptoProperties.AlgorithmProperties.NISTLevel != 0 {
		t.Fatalf("NIST quantum security level = %d, want 0", *doc.Components[0].CryptoProperties.AlgorithmProperties.NISTLevel)
	}
}

func TestEncode_TwoCallsByteIdentical(t *testing.T) {
	bom := testBOM()
	components := []cyclonedx.Component{
		{BOMRef: "z", Type: cyclonedx.ComponentTypeLibrary, Name: "z"},
		{BOMRef: "a", Type: cyclonedx.ComponentTypeLibrary, Name: "a"},
	}
	bom.Components = &components
	meta := Meta{ToolVersion: "1.2.3", ProjectName: "releaseguard"}

	first := encodeTestBOM(t, bom, meta)
	second := encodeTestBOM(t, bom, meta)
	if !bytes.Equal(first, second) {
		t.Fatalf("consecutive encodes differ:\n%s\n%s", first, second)
	}
}

func TestEncode_SortsComponentsAndDependencies(t *testing.T) {
	bom := testBOM()
	components := []cyclonedx.Component{
		{
			BOMRef: "z",
			Type:   cyclonedx.ComponentTypeLibrary,
			Name:   "z",
			Properties: &[]cyclonedx.Property{
				{Name: "z", Value: "last"},
				{Name: "a", Value: "first"},
			},
		},
		{BOMRef: "a", Type: cyclonedx.ComponentTypeLibrary, Name: "a"},
	}
	bom.Components = &components
	bom.Properties = &[]cyclonedx.Property{
		{Name: "z", Value: "last"},
		{Name: "a", Value: "second"},
		{Name: "a", Value: "first"},
	}
	bom.Dependencies = &[]cyclonedx.Dependency{
		{Ref: "z", Dependencies: stringRefs("z", "a")},
		{Ref: "a", Dependencies: stringRefs("z", "a")},
	}
	bom.Compositions = &[]cyclonedx.Composition{
		{BOMRef: "z", Aggregate: cyclonedx.CompositionAggregateIncomplete, Assemblies: bomRefs("z", "a")},
		{BOMRef: "a", Aggregate: cyclonedx.CompositionAggregateIncomplete, Assemblies: bomRefs("z", "a")},
	}

	var doc struct {
		Components []struct {
			BOMRef     string               `json:"bom-ref"`
			Properties []cyclonedx.Property `json:"properties"`
		} `json:"components"`
		Properties   []cyclonedx.Property `json:"properties"`
		Dependencies []struct {
			Ref          string   `json:"ref"`
			Dependencies []string `json:"dependsOn"`
		} `json:"dependencies"`
		Compositions []struct {
			BOMRef     string   `json:"bom-ref"`
			Assemblies []string `json:"assemblies"`
		} `json:"compositions"`
	}
	if err := json.Unmarshal(encodeTestBOM(t, bom, Meta{}), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Components) != 2 || len(doc.Properties) != 3 || len(doc.Dependencies) != 2 || len(doc.Compositions) != 2 {
		t.Fatalf("encoded lists have unexpected lengths: components=%d properties=%d dependencies=%d compositions=%d", len(doc.Components), len(doc.Properties), len(doc.Dependencies), len(doc.Compositions))
	}

	if got := []string{doc.Components[0].BOMRef, doc.Components[1].BOMRef}; !reflect.DeepEqual(got, []string{"a", "z"}) {
		t.Errorf("component refs = %v, want [a z]", got)
	}
	if got := []cyclonedx.Property{doc.Properties[0], doc.Properties[1], doc.Properties[2]}; !reflect.DeepEqual(got, []cyclonedx.Property{
		{Name: "a", Value: "first"},
		{Name: "a", Value: "second"},
		{Name: "z", Value: "last"},
	}) {
		t.Errorf("BOM properties = %#v", got)
	}
	if got := []string{doc.Components[1].Properties[0].Name, doc.Components[1].Properties[1].Name}; !reflect.DeepEqual(got, []string{"a", "z"}) {
		t.Errorf("component properties = %v, want [a z]", got)
	}
	if got := []string{doc.Dependencies[0].Ref, doc.Dependencies[1].Ref}; !reflect.DeepEqual(got, []string{"a", "z"}) {
		t.Errorf("dependency refs = %v, want [a z]", got)
	}
	if got := doc.Dependencies[0].Dependencies; !reflect.DeepEqual(got, []string{"a", "z"}) {
		t.Errorf("dependency list = %v, want [a z]", got)
	}
	if got := []string{doc.Compositions[0].BOMRef, doc.Compositions[1].BOMRef}; !reflect.DeepEqual(got, []string{"a", "z"}) {
		t.Errorf("composition refs = %v, want [a z]", got)
	}
	if got := doc.Compositions[0].Assemblies; !reflect.DeepEqual(got, []string{"a", "z"}) {
		t.Errorf("composition assemblies = %v, want [a z]", got)
	}
}

func TestEncode_NoSerialNumber(t *testing.T) {
	bom := testBOM()
	bom.SerialNumber = "urn:uuid:00000000-0000-0000-0000-000000000000"

	var doc map[string]json.RawMessage
	if err := json.Unmarshal(encodeTestBOM(t, bom, Meta{}), &doc); err != nil {
		t.Fatal(err)
	}
	if _, exists := doc["serialNumber"]; exists {
		t.Fatalf("serialNumber is present: %s", doc["serialNumber"])
	}
}

func TestEncode_NoTimestampWhenEpochUnset(t *testing.T) {
	bom := testBOM()
	bom.Metadata.Timestamp = "2025-01-01T00:00:00Z"

	var doc struct {
		Metadata struct {
			Timestamp string `json:"timestamp"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal(encodeTestBOM(t, bom, Meta{}), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Metadata.Timestamp != "" {
		t.Fatalf("timestamp = %q, want empty", doc.Metadata.Timestamp)
	}
}

func TestEncode_TimestampFromSourceDateEpoch(t *testing.T) {
	epoch := int64(1700000000)
	bom := testBOM()
	meta := Meta{SourceDateEpoch: &epoch}

	var doc struct {
		Metadata struct {
			Timestamp string `json:"timestamp"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal(encodeTestBOM(t, bom, meta), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Metadata.Timestamp != "2023-11-14T22:13:20Z" {
		t.Fatalf("timestamp = %q, want 2023-11-14T22:13:20Z", doc.Metadata.Timestamp)
	}
}

func TestSourceDateEpochFromEnv_Unset(t *testing.T) {
	unsetSourceDateEpoch(t)

	epoch, err := SourceDateEpochFromEnv()
	if err != nil {
		t.Fatalf("SourceDateEpochFromEnv() error = %v", err)
	}
	if epoch != nil {
		t.Fatalf("SourceDateEpochFromEnv() = %d, want nil", *epoch)
	}
}

func TestSourceDateEpochFromEnv_Valid(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "1700000000")

	epoch, err := SourceDateEpochFromEnv()
	if err != nil {
		t.Fatalf("SourceDateEpochFromEnv() error = %v", err)
	}
	if epoch == nil || *epoch != 1700000000 {
		t.Fatalf("SourceDateEpochFromEnv() = %v, want 1700000000", epoch)
	}
}

func TestSourceDateEpochFromEnv_InvalidIsError(t *testing.T) {
	for _, value := range []string{"-1", "1.5", "not-an-integer", ""} {
		t.Run(value, func(t *testing.T) {
			t.Setenv("SOURCE_DATE_EPOCH", value)
			if _, err := SourceDateEpochFromEnv(); err == nil {
				t.Fatalf("SourceDateEpochFromEnv() error = nil for %q", value)
			}
		})
	}
}

func TestBaseMetadata(t *testing.T) {
	metadata := BaseMetadata(Meta{ToolVersion: "1.2.3", ProjectName: "example"})
	if metadata.Lifecycles == nil || len(*metadata.Lifecycles) != 1 || (*metadata.Lifecycles)[0].Phase != cyclonedx.LifecyclePhasePostBuild {
		t.Fatalf("lifecycles = %#v, want post-build", metadata.Lifecycles)
	}
	if metadata.Tools == nil || metadata.Tools.Components == nil || len(*metadata.Tools.Components) != 1 {
		t.Fatalf("tools = %#v, want one tool component", metadata.Tools)
	}
	tool := (*metadata.Tools.Components)[0]
	if tool.BOMRef != "tool/releaseguard" || tool.Name != "releaseguard" || tool.Version != "1.2.3" || tool.Type != cyclonedx.ComponentTypeApplication {
		t.Fatalf("tool component = %#v", tool)
	}
	if metadata.Component == nil || metadata.Component.BOMRef != "release" || metadata.Component.Name != "example" || metadata.Component.Type != cyclonedx.ComponentTypeApplication {
		t.Fatalf("release component = %#v", metadata.Component)
	}
}

func testBOM() *cyclonedx.BOM {
	bom := cyclonedx.NewBOM()
	bom.Metadata = BaseMetadata(Meta{ToolVersion: "1.2.3", ProjectName: "releaseguard"})
	return bom
}

func encodeTestBOM(t *testing.T, bom *cyclonedx.BOM, meta Meta) []byte {
	t.Helper()
	var output bytes.Buffer
	if err := Encode(&output, bom, meta); err != nil {
		t.Fatalf("Encode() error = %v", err)
	}
	return output.Bytes()
}

func stringRefs(values ...string) *[]string {
	return &values
}

func bomRefs(values ...string) *[]cyclonedx.BOMReference {
	refs := make([]cyclonedx.BOMReference, len(values))
	for i, value := range values {
		refs[i] = cyclonedx.BOMReference(value)
	}
	return &refs
}

func unsetSourceDateEpoch(t *testing.T) {
	t.Helper()
	previous, existed := os.LookupEnv("SOURCE_DATE_EPOCH")
	if err := os.Unsetenv("SOURCE_DATE_EPOCH"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if existed {
			_ = os.Setenv("SOURCE_DATE_EPOCH", previous)
		} else {
			_ = os.Unsetenv("SOURCE_DATE_EPOCH")
		}
	})
}
