package cbom

import (
	"encoding/json"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Helixar-AI/ReleaseGuard/internal/model"
)

func TestCatalogue_Loads(t *testing.T) {
	catalogue, err := LoadCatalogue()
	if err != nil {
		t.Fatalf("LoadCatalogue() error = %v", err)
	}
	if catalogue.Version() == "" {
		t.Fatal("catalogue version is empty")
	}
}

func TestCatalogue_RuleIDsUniqueAndVersioned(t *testing.T) {
	catalogue := loadCatalogueForTest(t)
	data := readCatalogueJSON(t, "rules.json")
	rows, ok := data["rules"].([]any)
	if !ok {
		t.Fatal("rules data is not an array")
	}
	seen := make(map[string]bool)
	for _, value := range rows {
		row := value.(map[string]any)
		id, _ := row["id"].(string)
		version := int(row["version"].(float64))
		if id == "" {
			t.Error("rule has an empty ID")
		}
		if seen[id] {
			t.Errorf("duplicate rule ID %q", id)
		}
		seen[id] = true
		if version < 1 {
			t.Errorf("rule %q has invalid version %d", id, version)
		}
		if rule, ok := catalogue.Rule(id); !ok || rule.Version != version {
			t.Errorf("Rule(%q) = %+v, %v; JSON version is %d", id, rule, ok, version)
		}
	}
	if len(seen) == 0 {
		t.Fatal("catalogue contains no rules")
	}
}

func TestCatalogue_EveryClassHasARule(t *testing.T) {
	catalogue := loadCatalogueForTest(t)
	classes := make(map[model.CryptoClass]bool)
	for _, algorithm := range catalogue.algorithms {
		classes[algorithm.Class] = true
	}
	for _, band := range catalogue.rsaSizeBands {
		classes[band.Class] = true
	}
	for _, band := range catalogue.dhSizeBands {
		classes[band.Class] = true
	}
	for class := range classes {
		if class == "" {
			t.Error("algorithm data has an empty class")
			continue
		}
		found := false
		for _, rule := range catalogue.rules {
			if rule.Class == class {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("class %q has no rule", class)
		}
	}
}

func TestCatalogue_ListedExamplesPresent(t *testing.T) {
	catalogue := loadCatalogueForTest(t)
	for _, name := range []string{
		"ML-KEM-768", "ML-KEM-1024", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
		"SLH-DSA", "LMS", "XMSS", "P-256", "P-384", "P-521", "X25519",
		"Ed25519", "DSA", "SecP256r1MLKEM768", "X25519MLKEM768", "SecP384r1MLKEM1024",
	} {
		if _, ok := catalogue.AlgorithmByName(name); !ok {
			t.Errorf("AlgorithmByName(%q) did not find a catalogue entry", name)
		}
	}

	for oid, name := range map[string]string{
		"2.16.840.1.101.3.4.4.1":     "ML-KEM-512",
		"2.16.840.1.101.3.4.4.2":     "ML-KEM-768",
		"2.16.840.1.101.3.4.4.3":     "ML-KEM-1024",
		"2.16.840.1.101.3.4.3.17":    "ML-DSA-44",
		"2.16.840.1.101.3.4.3.18":    "ML-DSA-65",
		"2.16.840.1.101.3.4.3.19":    "ML-DSA-87",
		"2.16.840.1.101.3.4.3.32":    "ML-DSA-44-with-SHA512",
		"2.16.840.1.101.3.4.3.33":    "ML-DSA-65-with-SHA512",
		"2.16.840.1.101.3.4.3.34":    "ML-DSA-87-with-SHA512",
		"2.16.840.1.101.3.4.3.20":    "SLH-DSA-SHA2-128s",
		"2.16.840.1.101.3.4.3.21":    "SLH-DSA-SHA2-128f",
		"2.16.840.1.101.3.4.3.22":    "SLH-DSA-SHA2-192s",
		"2.16.840.1.101.3.4.3.23":    "SLH-DSA-SHA2-192f",
		"2.16.840.1.101.3.4.3.24":    "SLH-DSA-SHA2-256s",
		"2.16.840.1.101.3.4.3.25":    "SLH-DSA-SHA2-256f",
		"2.16.840.1.101.3.4.3.26":    "SLH-DSA-SHAKE-128s",
		"2.16.840.1.101.3.4.3.27":    "SLH-DSA-SHAKE-128f",
		"2.16.840.1.101.3.4.3.28":    "SLH-DSA-SHAKE-192s",
		"2.16.840.1.101.3.4.3.29":    "SLH-DSA-SHAKE-192f",
		"2.16.840.1.101.3.4.3.30":    "SLH-DSA-SHAKE-256s",
		"2.16.840.1.101.3.4.3.31":    "SLH-DSA-SHAKE-256f",
		"2.16.840.1.101.3.4.3.35":    "SLH-DSA-SHA2-128s-with-SHA256",
		"2.16.840.1.101.3.4.3.36":    "SLH-DSA-SHA2-128f-with-SHA256",
		"2.16.840.1.101.3.4.3.37":    "SLH-DSA-SHA2-192s-with-SHA512",
		"2.16.840.1.101.3.4.3.38":    "SLH-DSA-SHA2-192f-with-SHA512",
		"2.16.840.1.101.3.4.3.39":    "SLH-DSA-SHA2-256s-with-SHA512",
		"2.16.840.1.101.3.4.3.40":    "SLH-DSA-SHA2-256f-with-SHA512",
		"2.16.840.1.101.3.4.3.41":    "SLH-DSA-SHAKE-128s-with-SHAKE128",
		"2.16.840.1.101.3.4.3.42":    "SLH-DSA-SHAKE-128f-with-SHAKE128",
		"2.16.840.1.101.3.4.3.43":    "SLH-DSA-SHAKE-192s-with-SHAKE256",
		"2.16.840.1.101.3.4.3.44":    "SLH-DSA-SHAKE-192f-with-SHAKE256",
		"2.16.840.1.101.3.4.3.45":    "SLH-DSA-SHAKE-256s-with-SHAKE256",
		"2.16.840.1.101.3.4.3.46":    "SLH-DSA-SHAKE-256f-with-SHAKE256",
		"1.2.840.113549.1.9.16.3.17": "LMS",
		"1.3.6.1.5.5.7.6.34":         "XMSS",
		"1.3.6.1.5.5.7.6.35":         "XMSS^MT",
		"1.3.101.110":                "X25519",
		"1.3.101.111":                "X448",
		"1.3.101.112":                "Ed25519",
		"1.3.101.113":                "Ed448",
		"1.3.132.0.33":               "P-224",
		"1.2.840.10045.3.1.7":        "P-256",
		"1.3.132.0.34":               "P-384",
		"1.3.132.0.35":               "P-521",
		"1.3.132.0.10":               "secp256k1",
		"1.3.36.3.3.2.8.1.1.7":       "brainpoolP256r1",
		"1.3.36.3.3.2.8.1.1.11":      "brainpoolP384r1",
		"1.3.36.3.3.2.8.1.1.13":      "brainpoolP512r1",
		"1.3.6.1.5.5.7.6.37":         "ML-DSA-44+RSA-2048-PSS-SHA256",
		"1.3.6.1.5.5.7.6.38":         "ML-DSA-44+RSA-2048-PKCS15-SHA256",
		"1.3.6.1.5.5.7.6.39":         "ML-DSA-44+Ed25519-SHA512",
		"1.3.6.1.5.5.7.6.40":         "ML-DSA-44+ECDSA-P256-SHA256",
		"1.3.6.1.5.5.7.6.41":         "ML-DSA-65+RSA-3072-PSS-SHA512",
		"1.3.6.1.5.5.7.6.42":         "ML-DSA-65+RSA-3072-PKCS15-SHA512",
		"1.3.6.1.5.5.7.6.43":         "ML-DSA-65+RSA-4096-PSS-SHA512",
		"1.3.6.1.5.5.7.6.44":         "ML-DSA-65+RSA-4096-PKCS15-SHA512",
		"1.3.6.1.5.5.7.6.45":         "ML-DSA-65+ECDSA-P256-SHA512",
		"1.3.6.1.5.5.7.6.46":         "ML-DSA-65+ECDSA-P384-SHA512",
		"1.3.6.1.5.5.7.6.47":         "ML-DSA-65+ECDSA-brainpoolP256r1-SHA512",
		"1.3.6.1.5.5.7.6.48":         "ML-DSA-65+Ed25519-SHA512",
		"1.3.6.1.5.5.7.6.49":         "ML-DSA-87+ECDSA-P384-SHA512",
		"1.3.6.1.5.5.7.6.50":         "ML-DSA-87+ECDSA-brainpoolP384r1-SHA512",
		"1.3.6.1.5.5.7.6.51":         "ML-DSA-87+Ed448-SHAKE256",
		"1.3.6.1.5.5.7.6.52":         "ML-DSA-87+RSA-3072-PSS-SHA512",
		"1.3.6.1.5.5.7.6.53":         "ML-DSA-87+RSA-4096-PSS-SHA512",
		"1.3.6.1.5.5.7.6.54":         "ML-DSA-87+ECDSA-P521-SHA512",
	} {
		algorithm, ok := catalogue.AlgorithmByOID(oid)
		if !ok {
			t.Errorf("AlgorithmByOID(%q) did not find %s", oid, name)
			continue
		}
		if algorithm.Name != name {
			t.Errorf("AlgorithmByOID(%q) name = %q, want %q", oid, algorithm.Name, name)
		}
	}
	for name, wantGroup := range map[string]int{
		"SecP256r1MLKEM768":  4587,
		"X25519MLKEM768":     4588,
		"SecP384r1MLKEM1024": 4589,
	} {
		row, ok := catalogue.algorithms[normalize(name)]
		if !ok || row.IANAGroup != wantGroup {
			t.Errorf("hybrid group %q has IANA group %d, want %d", name, row.IANAGroup, wantGroup)
		}
	}
}

func TestCatalogue_LookupsUseEmbeddedRows(t *testing.T) {
	catalogue := loadCatalogueForTest(t)
	if rule, ok := catalogue.Rule("CRYPTO-001"); !ok || rule.Version != 1 {
		t.Errorf("Rule(%q) = %+v, %v", "CRYPTO-001", rule, ok)
	}
	library, ok := catalogue.Library("cargo", "ml-kem")
	if !ok || len(library.Capabilities) == 0 || library.Capabilities[0].Version != "0.2.0" {
		t.Errorf("Library(cargo, ml-kem) = %+v, %v", library, ok)
	}
	signing, ok := catalogue.Signing("keyless")
	if !ok || !signing.ProducesSignature || len(signing.Schemes) != 1 {
		t.Errorf("Signing(keyless) = %+v, %v", signing, ok)
	}
	if got := catalogue.NoteText(string(model.CryptoNoteDetectionNotImplemented)); got == "" {
		t.Error("detection note is empty")
	}
	if !catalogue.SignatureHashDeprecated("SHA-1") {
		t.Error("SHA-1 is not marked deprecated")
	}
	if got := catalogue.SignatureAlgorithm("SHA1-RSA"); got.Class != model.CryptoClassDeprecated {
		t.Errorf("SHA1-RSA class = %q, want %q", got.Class, model.CryptoClassDeprecated)
	}
}

func TestCatalogue_DynamicAlgorithmLookups(t *testing.T) {
	catalogue := loadCatalogueForTest(t)
	if got := catalogue.RSA(2048); got.Name != "RSA-2048" || got.Class == model.CryptoClassUnclassified {
		t.Errorf("RSA(2048) = %+v", got)
	}
	if got := catalogue.DH(2048); got.Name != "DH-2048" || got.Class == model.CryptoClassUnclassified {
		t.Errorf("DH(2048) = %+v", got)
	}
	if got, ok := catalogue.EC("P-256"); !ok || got.OID != "1.2.840.10045.3.1.7" {
		t.Errorf("EC(P-256) = %+v, %v", got, ok)
	}
	if got, ok := catalogue.EC("1.2.840.10045.3.1.7"); !ok || got.Curve != "P-256" {
		t.Errorf("EC(named-curve OID) = %+v, %v", got, ok)
	}
}

func TestCatalogue_UndetectedEntriesAreMarked(t *testing.T) {
	catalogue := loadCatalogueForTest(t)
	found := false
	for _, algorithm := range catalogue.algorithms {
		if algorithm.Detection == "not-implemented" {
			found = true
			if algorithm.DetectionNote == "" {
				t.Errorf("undetected algorithm %q has no explanatory note", algorithm.Name)
			}
		} else if algorithm.Detection != "implemented" {
			t.Errorf("algorithm %q has unknown detection state %q", algorithm.Name, algorithm.Detection)
		}
	}
	if !found {
		t.Fatal("catalogue has no explicitly marked undetected entries")
	}
}

func TestCatalogue_TransitionSelection(t *testing.T) {
	catalogue := loadCatalogueForTest(t)
	data := readCatalogueJSON(t, "transition.json")
	bands, ok := data["bands"].([]any)
	if !ok || len(bands) == 0 {
		t.Fatal("transition data has no bands")
	}
	for _, value := range bands {
		band := value.(map[string]any)
		bandBits := []int{int(band["min_bits"].(float64))}
		if maxBits := int(band["max_bits"].(float64)); maxBits > 0 {
			bandBits = append(bandBits, maxBits)
		}
		wantDeprecated := int(band["deprecated_after"].(float64))
		wantDisallowed := int(band["disallowed_after"].(float64))
		for _, bits := range bandBits {
			for _, usage := range []model.CryptoUsage{
				model.CryptoUsageSignature, model.CryptoUsageKeyExchange, model.CryptoUsageUndetermined,
			} {
				dates := catalogue.Transition(bits, usage, model.CryptoClassClassicalPriority)
				if dates == nil {
					t.Errorf("Transition(%d, %q) returned nil", bits, usage)
					continue
				}
				if dates.DeprecatedAfter != wantDeprecated || dates.DisallowedAfter != wantDisallowed {
					t.Errorf("Transition(%d, %q) = %d/%d, want %d/%d from data", bits, usage, dates.DeprecatedAfter, dates.DisallowedAfter, wantDeprecated, wantDisallowed)
				}
			}
		}
	}
	if dates := catalogue.Transition(111, model.CryptoUsageSignature, model.CryptoClassClassicalPriority); dates != nil {
		t.Errorf("Transition below the lowest band = %+v, want nil", dates)
	}
	for _, class := range []model.CryptoClass{
		model.CryptoClassPostQuantum, model.CryptoClassHybrid, model.CryptoClassUnclassified, model.CryptoClassNone,
	} {
		if dates := catalogue.Transition(256, model.CryptoUsageSignature, class); dates != nil {
			t.Errorf("Transition for class %q = %+v, want nil", class, dates)
		}
	}
	if dates := catalogue.Transition(80, model.CryptoUsageSignature, model.CryptoClassDeprecated); dates != nil {
		t.Errorf("Transition below the lowest band for deprecated class = %+v, want nil", dates)
	}
}

func TestCatalogue_ExternalFactsHaveSourceAndDate(t *testing.T) {
	for _, name := range []string{"rules.json", "algorithms.json", "transition.json", "libraries.json", "signing.json"} {
		data := readCatalogueJSON(t, name)
		walkDataRows(t, name, data, false)
	}
}

func TestCatalogue_NoForbiddenPhrases(t *testing.T) {
	phrases := []string{
		"quantum" + "-" + "proof",
		"quantum" + " " + "proof",
		"quantum" + "-" + "safe" + " " + "guarantee",
		"post" + "-" + "AI" + " " + "encryption",
		"immut" + "able",
		"fail" + "-" + "open",
		"fail" + " " + "open",
	}
	err := filepath.WalkDir("data", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() || filepath.Ext(path) != ".json" {
			return nil
		}
		contents, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		lower := strings.ToLower(string(contents))
		for _, phrase := range phrases {
			if strings.Contains(lower, strings.ToLower(phrase)) {
				t.Errorf("%s contains wording that is not permitted", path)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk catalogue data: %v", err)
	}
}

func TestCatalogue_BundleSettingsAndScopeListsPresent(t *testing.T) {
	catalogue := loadCatalogueForTest(t)
	bundle := catalogue.Bundle()
	if bundle.MinCertificates < 1 {
		t.Errorf("minimum certificate count = %d, want positive", bundle.MinCertificates)
	}
	if bundle.MinCAFraction <= 0 || bundle.MinCAFraction > 1 {
		t.Errorf("minimum CA fraction = %v, want in (0, 1]", bundle.MinCAFraction)
	}
	scope := catalogue.ScopeLists()
	for name, entries := range map[string][]string{
		"checked": scope.Checked, "recorded_not_parsed": scope.RecordedNotParsed,
		"not_checked": scope.NotChecked, "limits": scope.Limits, "does_not_prove": scope.DoesNotProve,
	} {
		if len(entries) == 0 {
			t.Errorf("scope list %s is empty", name)
		}
	}
	if !strings.Contains(scope.TransitionSentence, "{transition_source}") {
		t.Error("transition sentence has no source placeholder")
	}
	if catalogue.TransitionSource() == "" {
		t.Error("transition source is empty")
	}
}

func TestCatalogue_PackageDoesNotImportNetwork(t *testing.T) {
	for _, root := range []string{".", "../cdx"} {
		err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if entry.IsDir() || filepath.Ext(path) != ".go" || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
			if err != nil {
				return err
			}
			for _, spec := range file.Imports {
				path, err := strconv.Unquote(spec.Path.Value)
				if err != nil {
					return err
				}
				if path == "net" || path == "net/http" || path == "os/exec" {
					t.Errorf("%s imports %q", file.Name.Name, path)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("parse source files under %s: %v", root, err)
		}
	}
}

func loadCatalogueForTest(t *testing.T) *Catalogue {
	t.Helper()
	catalogue, err := LoadCatalogue()
	if err != nil {
		t.Fatalf("LoadCatalogue() error = %v", err)
	}
	return catalogue
}

func readCatalogueJSON(t *testing.T, name string) map[string]any {
	t.Helper()
	contents, err := os.ReadFile(filepath.Join("data", name))
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	var value map[string]any
	if err := json.Unmarshal(contents, &value); err != nil {
		t.Fatalf("decode %s: %v", name, err)
	}
	return value
}

func walkDataRows(t *testing.T, file string, value any, inArray bool) {
	t.Helper()
	switch typed := value.(type) {
	case []any:
		for _, item := range typed {
			walkDataRows(t, file, item, true)
		}
	case map[string]any:
		if inArray {
			source, _ := typed["source"].(string)
			confirmed, _ := typed["confirmed_on"].(string)
			if strings.TrimSpace(source) == "" {
				t.Errorf("%s has a data row without a source", file)
			}
			if _, err := time.Parse("2006-01-02", confirmed); err != nil {
				t.Errorf("%s has a data row with invalid confirmed_on %q", file, confirmed)
			}
		}
		for _, child := range typed {
			walkDataRows(t, file, child, false)
		}
	}
}
