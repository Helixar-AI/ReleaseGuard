package sbom

import (
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Helixar-AI/ReleaseGuard/internal/cdx"
	"github.com/Helixar-AI/ReleaseGuard/internal/cdx/cdxtest"
	"github.com/Helixar-AI/ReleaseGuard/internal/config"
	"github.com/Helixar-AI/ReleaseGuard/internal/model"
)

func TestWriteReleaseGuardJSON_KeepsPreviousKeys(t *testing.T) {
	bill := legacyCharacterisationBill()
	out := filepath.Join(t.TempDir(), "bill.json")

	if err := NewEngine(nil).Write(bill, "releaseguard-json", out, cdx.Meta{}); err != nil {
		t.Fatalf("Write(): %v", err)
	}

	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("ReadFile(): %v", err)
	}

	wantCompact := `{"components":[{"ecosystem":"node","licenses":["Apache-2.0"],"name":"@s/y","purl":"pkg:npm/@s/y@2.0.0","version":"2.0.0"},{"ecosystem":"node","hashes":[{"algorithm":"SHA-256","value":"aabb"}],"licenses":["MIT"],"name":"duplicate","purl":"pkg:npm/duplicate@1.0.0","version":"1.0.0"},{"ecosystem":"node","hashes":[{"algorithm":"SHA-512","value":"ccdd"}],"licenses":["BSD-3-Clause"],"name":"duplicate","purl":"pkg:npm/duplicate@1.0.0","version":"1.0.0"},{"ecosystem":"node","licenses":["MIT"],"name":"parent/node_modules/x","purl":"pkg:npm/parent/node_modules/x@1.0.0","version":"1.0.0"}],"format":"cyclonedx","input_path":"input","total":4,"version":"1"}`
	assertLegacyContent(t, data, wantCompact)

	wantBytes := `{
  "format": "cyclonedx",
  "version": "1",
  "generated_at": "2024-01-02T03:04:05Z",
  "input_path": "input",
  "components": [
    {
      "name": "parent/node_modules/x",
      "version": "1.0.0",
      "purl": "pkg:npm/parent/node_modules/x@1.0.0",
      "licenses": [
        "MIT"
      ],
      "ecosystem": "node"
    },
    {
      "name": "@s/y",
      "version": "2.0.0",
      "purl": "pkg:npm/@s/y@2.0.0",
      "licenses": [
        "Apache-2.0"
      ],
      "ecosystem": "node"
    },
    {
      "name": "duplicate",
      "version": "1.0.0",
      "purl": "pkg:npm/duplicate@1.0.0",
      "licenses": [
        "MIT"
      ],
      "ecosystem": "node",
      "hashes": [
        {
          "algorithm": "SHA-256",
          "value": "aabb"
        }
      ]
    },
    {
      "name": "duplicate",
      "version": "1.0.0",
      "purl": "pkg:npm/duplicate@1.0.0",
      "licenses": [
        "BSD-3-Clause"
      ],
      "ecosystem": "node",
      "hashes": [
        {
          "algorithm": "SHA-512",
          "value": "ccdd"
        }
      ]
    }
  ],
  "total": 4
}`
	if string(data) != wantBytes {
		t.Fatalf("releaseguard-json bytes = %s, want %s", data, wantBytes)
	}
}

func TestWriteSPDX_ContentUnchanged(t *testing.T) {
	bill := legacyCharacterisationBill()
	out := filepath.Join(t.TempDir(), "bill.json")

	if err := NewEngine(nil).Write(bill, "spdx", out, cdx.Meta{}); err != nil {
		t.Fatalf("Write(): %v", err)
	}

	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("ReadFile(): %v", err)
	}
	wantCompact := `{"components":[{"ecosystem":"node","licenses":["Apache-2.0"],"name":"@s/y","purl":"pkg:npm/@s/y@2.0.0","version":"2.0.0"},{"ecosystem":"node","hashes":[{"algorithm":"SHA-256","value":"aabb"}],"licenses":["MIT"],"name":"duplicate","purl":"pkg:npm/duplicate@1.0.0","version":"1.0.0"},{"ecosystem":"node","hashes":[{"algorithm":"SHA-512","value":"ccdd"}],"licenses":["BSD-3-Clause"],"name":"duplicate","purl":"pkg:npm/duplicate@1.0.0","version":"1.0.0"},{"ecosystem":"node","licenses":["MIT"],"name":"parent/node_modules/x","purl":"pkg:npm/parent/node_modules/x@1.0.0","version":"1.0.0"}],"format":"spdx","input_path":"input","total":4,"version":"1"}`
	assertLegacyContent(t, data, wantCompact)

	wantBytes := `{
  "format": "spdx",
  "version": "1",
  "generated_at": "2024-01-02T03:04:05Z",
  "input_path": "input",
  "components": [
    {
      "name": "parent/node_modules/x",
      "version": "1.0.0",
      "purl": "pkg:npm/parent/node_modules/x@1.0.0",
      "licenses": [
        "MIT"
      ],
      "ecosystem": "node"
    },
    {
      "name": "@s/y",
      "version": "2.0.0",
      "purl": "pkg:npm/@s/y@2.0.0",
      "licenses": [
        "Apache-2.0"
      ],
      "ecosystem": "node"
    },
    {
      "name": "duplicate",
      "version": "1.0.0",
      "purl": "pkg:npm/duplicate@1.0.0",
      "licenses": [
        "MIT"
      ],
      "ecosystem": "node",
      "hashes": [
        {
          "algorithm": "SHA-256",
          "value": "aabb"
        }
      ]
    },
    {
      "name": "duplicate",
      "version": "1.0.0",
      "purl": "pkg:npm/duplicate@1.0.0",
      "licenses": [
        "BSD-3-Clause"
      ],
      "ecosystem": "node",
      "hashes": [
        {
          "algorithm": "SHA-512",
          "value": "ccdd"
        }
      ]
    }
  ],
  "total": 4
}`
	if string(data) != wantBytes {
		t.Fatalf("SPDX bytes = %s, want %s", data, wantBytes)
	}
}

func legacyCharacterisationBill() *model.SBOM {
	return &model.SBOM{
		Format:      model.SBOMFormatCycloneDX,
		Version:     "1",
		GeneratedAt: time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC),
		InputPath:   "input",
		Components: []model.SBOMComponent{
			{
				Name:       "parent/node_modules/x",
				Version:    "1.0.0",
				PackageURL: "pkg:npm/parent/node_modules/x@1.0.0",
				Licenses:   []string{"MIT"},
				Ecosystem:  "node",
			},
			{
				Name:       "@s/y",
				Version:    "2.0.0",
				PackageURL: "pkg:npm/@s/y@2.0.0",
				Licenses:   []string{"Apache-2.0"},
				Ecosystem:  "node",
			},
			{
				Name:       "duplicate",
				Version:    "1.0.0",
				PackageURL: "pkg:npm/duplicate@1.0.0",
				Licenses:   []string{"MIT"},
				Ecosystem:  "node",
				Hashes:     []model.Hash{{Algorithm: "SHA-256", Value: "aabb"}},
			},
			{
				Name:       "duplicate",
				Version:    "1.0.0",
				PackageURL: "pkg:npm/duplicate@1.0.0",
				Licenses:   []string{"BSD-3-Clause"},
				Ecosystem:  "node",
				Hashes:     []model.Hash{{Algorithm: "SHA-512", Value: "ccdd"}},
			},
		},
		Total: 4,
	}
}

func assertLegacyContent(t *testing.T, data []byte, want string) {
	t.Helper()
	var document map[string]any
	if err := json.Unmarshal(data, &document); err != nil {
		t.Fatalf("unmarshal document: %v", err)
	}
	delete(document, "generated_at")
	components := document["components"].([]any)
	sort.SliceStable(components, func(i, j int) bool {
		left := components[i].(map[string]any)["purl"].(string)
		right := components[j].(map[string]any)["purl"].(string)
		return left < right
	})
	document["components"] = components
	got, err := json.Marshal(document)
	if err != nil {
		t.Fatalf("marshal normalised document: %v", err)
	}
	if string(got) != want {
		t.Fatalf("legacy content = %s, want %s", got, want)
	}
}

func TestWriteCycloneDX_ValidatesAgainstSchema(t *testing.T) {
	engine, bill := generateNodeBill(t)
	out := filepath.Join(t.TempDir(), "bill.cdx.json")
	if err := engine.Write(bill, "cyclonedx", out, cdx.Meta{}); err != nil {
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
	var missing []string
	for _, key := range []string{"bomFormat", "specVersion"} {
		if _, ok := document[key]; !ok {
			missing = append(missing, key)
		}
	}
	if len(missing) > 0 {
		t.Errorf("CycloneDX document is missing required fields: %s", strings.Join(missing, ", "))
	}
	cdxtest.Validate(t, data)
}

func TestWriteCycloneDX_TwoRunsByteIdentical(t *testing.T) {
	engine, firstBill := generateNodeBill(t)
	_, secondBill := generateNodeBill(t)
	firstOut := filepath.Join(t.TempDir(), "first.cdx.json")
	secondOut := filepath.Join(t.TempDir(), "second.cdx.json")
	if err := engine.Write(firstBill, "cyclonedx", firstOut, cdx.Meta{}); err != nil {
		t.Fatalf("first Write(): %v", err)
	}
	if err := engine.Write(secondBill, "cyclonedx", secondOut, cdx.Meta{}); err != nil {
		t.Fatalf("second Write(): %v", err)
	}
	first, err := os.ReadFile(firstOut)
	if err != nil {
		t.Fatalf("ReadFile(first): %v", err)
	}
	second, err := os.ReadFile(secondOut)
	if err != nil {
		t.Fatalf("ReadFile(second): %v", err)
	}
	if string(first) != string(second) {
		t.Fatalf("two CycloneDX outputs differ:\nfirst: %s\nsecond: %s", first, second)
	}
}

func TestWriteCycloneDX_ComponentMapping(t *testing.T) {
	npmDigest := sha512.Sum512([]byte("npm-package"))
	goDigest := sha256.Sum256([]byte("go-module"))
	expectedHash := hex.EncodeToString(npmDigest[:])
	goH1 := base64.StdEncoding.EncodeToString(goDigest[:])
	bill := &model.SBOM{
		Components: []model.SBOMComponent{{
			Name:        "react",
			Version:     "18.2.0",
			PackageURL:  "pkg:npm/react@18.2.0",
			Description: "legacy component description",
			Licenses:    []string{"MIT"},
			Ecosystem:   "node",
			Hashes: []model.Hash{{
				Algorithm: "sha512",
				Value:     base64.StdEncoding.EncodeToString(npmDigest[:]),
			}},
		}, {
			Name:       "golang.org/x/crypto",
			Version:    "v0.1.0",
			PackageURL: "pkg:golang/golang.org/x/crypto@v0.1.0",
			Ecosystem:  "go",
			Hashes: []model.Hash{{
				Algorithm: "sha256-dirhash",
				Value:     goH1,
			}},
		}},
		Total: 2,
	}
	engine := NewEngine(nil)

	out := filepath.Join(t.TempDir(), "bill.cdx.json")
	if err := engine.Write(bill, "cyclonedx", out, cdx.Meta{}); err != nil {
		t.Fatalf("Write(): %v", err)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("ReadFile(): %v", err)
	}
	type componentOutput struct {
		Name        string          `json:"name"`
		Version     string          `json:"version"`
		PackageURL  string          `json:"purl"`
		Description string          `json:"description"`
		Licenses    json.RawMessage `json:"licenses"`
		Hashes      []struct {
			Algorithm string `json:"alg"`
			Content   string `json:"content"`
		} `json:"hashes"`
		Properties []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		} `json:"properties"`
	}
	var document struct {
		Components []componentOutput `json:"components"`
	}
	if err := json.Unmarshal(data, &document); err != nil {
		t.Fatalf("unmarshal document: %v", err)
	}
	var react *componentOutput
	for i := range document.Components {
		if document.Components[i].Name == "react" {
			react = &document.Components[i]
			break
		}
	}
	if react == nil {
		t.Fatal("react component not found in CycloneDX document")
	}
	if react.PackageURL != "pkg:npm/react@18.2.0" {
		t.Errorf("react purl = %q, want %q", react.PackageURL, "pkg:npm/react@18.2.0")
	}
	if react.Version != "18.2.0" {
		t.Errorf("react version = %q, want %q", react.Version, "18.2.0")
	}
	if react.Description != "" {
		t.Errorf("react description = %q, want omitted", react.Description)
	}
	var licenses []struct {
		License struct {
			Name string `json:"name"`
		} `json:"license"`
	}
	if err := json.Unmarshal(react.Licenses, &licenses); err != nil {
		t.Errorf("unmarshal react licenses: %v", err)
	}
	if len(licenses) != 1 || licenses[0].License.Name != "MIT" {
		t.Errorf("react license name = %v, want MIT", licenses)
	}
	if len(react.Hashes) != 1 || react.Hashes[0].Algorithm != "SHA-512" || react.Hashes[0].Content != expectedHash {
		t.Errorf("react hashes = %v, want SHA-512 %s", react.Hashes, expectedHash)
	}
	var ecosystem string
	for _, property := range react.Properties {
		if property.Name == "releaseguard:ecosystem" {
			ecosystem = property.Value
			break
		}
	}
	if ecosystem != "node" {
		t.Errorf("react ecosystem property = %q, want node", ecosystem)
	}
	var goComponent *componentOutput
	for i := range document.Components {
		if document.Components[i].Name == "golang.org/x/crypto" {
			goComponent = &document.Components[i]
			break
		}
	}
	if goComponent == nil {
		t.Fatal("Go component not found in CycloneDX document")
	}
	var goHash string
	for _, property := range goComponent.Properties {
		if property.Name == "releaseguard:go:h1" {
			goHash = property.Value
			break
		}
	}
	wantGoH1 := "h1:" + goH1
	if goHash != wantGoH1 {
		t.Errorf("Go h1 property = %q, want %q", goHash, wantGoH1)
	}
	if len(goComponent.Hashes) != 0 {
		t.Errorf("Go hashes = %v, want h1 value in a property", goComponent.Hashes)
	}
	cdxtest.Validate(t, data)
}

func generateNodeBill(t *testing.T) (*Engine, *model.SBOM) {
	t.Helper()
	cfg := config.DefaultConfig()
	cfg.SBOM.Ecosystems = []string{"node"}
	engine := NewEngine(cfg)
	bill, err := engine.Generate(filepath.Join("..", "..", "test", "fixtures", "react-dist"))
	if err != nil {
		t.Fatalf("Generate(): %v", err)
	}
	return engine, bill
}
