package cbom

import (
	"encoding/json"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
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

func TestCatalogue_RuleContract(t *testing.T) {
	catalogue := loadCatalogueForTest(t)
	data := readCatalogueJSON(t, "rules.json")
	if data["catalogue_version"] != "1.0.0" {
		t.Errorf("catalogue_version = %v, want 1.0.0", data["catalogue_version"])
	}
	if _, exists := data["version"]; exists {
		t.Error("rules.json uses version instead of catalogue_version")
	}

	type expectedRule struct {
		class     string
		appliesTo []string
		usage     []string
		severity  string
	}
	expected := map[string]expectedRule{
		"RG-CRYPTO-001": {"post-quantum", []string{"certificate", "private-key", "public-key"}, []string{"any"}, "post_quantum"},
		"RG-CRYPTO-002": {"hybrid", []string{"certificate", "private-key", "public-key"}, []string{"any"}, "hybrid"},
		"RG-CRYPTO-010": {"classical-interim", []string{"certificate", "private-key", "public-key"}, []string{"any"}, "classical_interim"},
		"RG-CRYPTO-020": {"classical-priority", []string{"certificate", "private-key", "public-key"}, []string{"signature", "undetermined"}, "classical_priority_signature"},
		"RG-CRYPTO-021": {"classical-priority", []string{"certificate", "private-key", "public-key", "parameters"}, []string{"key-exchange"}, "classical_priority_key_exchange"},
		"RG-CRYPTO-030": {"deprecated", []string{"certificate", "private-key", "public-key"}, []string{"any"}, "deprecated"},
		"RG-CRYPTO-031": {"deprecated", []string{"certificate", "private-key", "public-key"}, []string{"any"}, "deprecated"},
		"RG-CRYPTO-032": {"deprecated", []string{"certificate"}, []string{"any"}, "deprecated"},
		"RG-CRYPTO-033": {"deprecated", []string{"protocol"}, []string{"not-applicable"}, "deprecated"},
		"RG-CRYPTO-034": {"deprecated", []string{"protocol"}, []string{"not-applicable"}, "none"},
		"RG-CRYPTO-035": {"deprecated", []string{"parameters"}, []string{"key-exchange"}, "deprecated"},
		"RG-CRYPTO-040": {"none", []string{"certificate-bundle"}, []string{"not-applicable"}, "ca_bundle"},
		"RG-CRYPTO-090": {"unclassified", []string{"certificate", "private-key", "public-key"}, []string{"undetermined"}, "unclassified"},
		"RG-CRYPTO-100": {"none", []string{"library"}, []string{"not-applicable"}, "none"},
		"RG-CRYPTO-110": {"none", []string{"signing-scheme"}, []string{"not-applicable"}, "none"},
	}
	rows, ok := data["rules"].([]any)
	if !ok {
		t.Fatal("rules data is not an array")
	}
	seen := make(map[string]bool, len(rows))
	for _, value := range rows {
		row := value.(map[string]any)
		id, _ := row["id"].(string)
		want, exists := expected[id]
		if !exists {
			t.Errorf("unexpected rule ID %q", id)
			continue
		}
		seen[id] = true
		if int(row["version"].(float64)) != 1 {
			t.Errorf("rule %q version = %v, want 1", id, row["version"])
		}
		if row["class"] != want.class {
			t.Errorf("rule %q class = %v, want %q", id, row["class"], want.class)
		}
		if got := sortedStrings(row["applies_to"]); !equalStrings(got, sortedStrings(want.appliesTo)) {
			t.Errorf("rule %q applies_to = %v, want %v", id, got, sortedStrings(want.appliesTo))
		}
		if got := sortedStrings(row["usage"]); !equalStrings(got, sortedStrings(want.usage)) {
			t.Errorf("rule %q usage = %v, want %v", id, got, sortedStrings(want.usage))
		}
		if row["severity_key"] != want.severity {
			t.Errorf("rule %q severity_key = %v, want %q", id, row["severity_key"], want.severity)
		}
		if id == "RG-CRYPTO-034" && row["intended_default"] != "critical" {
			t.Errorf("rule %q intended_default = %v, want critical", id, row["intended_default"])
		}
		if id == "RG-CRYPTO-034" {
			loaded, ok := catalogue.Rule(id)
			if !ok || loaded.IntendedDefault != "critical" {
				t.Errorf("Rule(%q).IntendedDefault = %q, %v; want critical", id, loaded.IntendedDefault, ok)
			}
		}
		if title, _ := row["title"].(string); strings.TrimSpace(title) == "" {
			t.Errorf("rule %q has no neutral title", id)
		}
		if _, ok := catalogue.Rule(id); !ok {
			t.Errorf("Rule(%q) did not load", id)
		}
	}
	if len(seen) != len(expected) {
		t.Errorf("rule ID set has %d entries, want %d", len(seen), len(expected))
	}
	for id := range expected {
		if !seen[id] {
			t.Errorf("missing rule ID %q", id)
		}
	}
}

func TestCatalogue_ClassesMatchInventoryPolicy(t *testing.T) {
	catalogue := loadCatalogueForTest(t)
	for _, test := range []struct {
		name  string
		class model.CryptoClass
	}{
		{"RSA-2048", model.CryptoClassClassicalPriority},
		{"RSA-3072", model.CryptoClassClassicalInterim},
		{"DH-2048", model.CryptoClassClassicalPriority},
		{"P-256", model.CryptoClassClassicalPriority},
		{"P-384", model.CryptoClassClassicalInterim},
		{"Ed25519", model.CryptoClassClassicalPriority},
	} {
		got, ok := catalogue.AlgorithmByName(test.name)
		if !ok || got.Class != test.class {
			t.Errorf("AlgorithmByName(%q) = %+v, %v; want class %q", test.name, got, ok, test.class)
		}
	}
	if got := catalogue.RSA(2048); got.Primitive != "pke" {
		t.Errorf("RSA(2048) primitive = %q, want pke", got.Primitive)
	}
	wantCurveClasses := map[string]model.CryptoClass{
		"P-224": model.CryptoClassClassicalPriority, "P-256": model.CryptoClassClassicalPriority,
		"P-384": model.CryptoClassClassicalInterim, "P-521": model.CryptoClassClassicalInterim,
		"secp256k1":       model.CryptoClassClassicalPriority,
		"brainpoolP256r1": model.CryptoClassClassicalPriority,
		"brainpoolP384r1": model.CryptoClassClassicalInterim,
		"brainpoolP512r1": model.CryptoClassClassicalInterim,
		"X25519":          model.CryptoClassClassicalPriority, "X448": model.CryptoClassClassicalPriority,
		"Ed25519": model.CryptoClassClassicalPriority, "Ed448": model.CryptoClassClassicalPriority,
	}
	for _, row := range algorithmRowsForTest(t) {
		if row.Curve == "" {
			continue
		}
		want, exists := wantCurveClasses[row.Name]
		if !exists {
			t.Errorf("curve %q has no pinned class", row.Name)
			continue
		}
		if row.Class != want {
			t.Errorf("curve %q class = %q, want %q", row.Name, row.Class, want)
		}
		delete(wantCurveClasses, row.Name)
	}
	for name := range wantCurveClasses {
		t.Errorf("curve %q is missing", name)
	}
	assertBands := func(name string, bands []sizeBand, want []struct {
		min, max int
		class    model.CryptoClass
	}) {
		t.Helper()
		if len(bands) != len(want) {
			t.Errorf("%s band count = %d, want %d", name, len(bands), len(want))
			return
		}
		for i, band := range bands {
			if band.MinKeyBits != want[i].min || band.MaxKeyBits != want[i].max || band.Class != want[i].class {
				t.Errorf("%s band %d = %d..%d %q, want %d..%d %q", name, i, band.MinKeyBits, band.MaxKeyBits, band.Class,
					want[i].min, want[i].max, want[i].class)
			}
		}
	}
	assertBands("RSA", catalogue.rsaSizeBands, []struct {
		min, max int
		class    model.CryptoClass
	}{
		{0, 1023, model.CryptoClassDeprecated}, {1024, 2047, model.CryptoClassDeprecated},
		{2048, 3071, model.CryptoClassClassicalPriority}, {3072, 4095, model.CryptoClassClassicalInterim},
		{4096, 7679, model.CryptoClassClassicalInterim}, {7680, 15359, model.CryptoClassClassicalInterim},
		{15360, 0, model.CryptoClassClassicalInterim},
	})
	assertBands("DH", catalogue.dhSizeBands, []struct {
		min, max int
		class    model.CryptoClass
	}{
		{0, 1023, model.CryptoClassDeprecated}, {1024, 2047, model.CryptoClassDeprecated},
		{2048, 3071, model.CryptoClassClassicalPriority}, {3072, 7679, model.CryptoClassClassicalPriority},
		{7680, 15359, model.CryptoClassClassicalPriority}, {15360, 0, model.CryptoClassClassicalPriority},
	})
}

func TestCatalogue_PrimitivesMatchCycloneDX16(t *testing.T) {
	contents, err := os.ReadFile(filepath.Join("..", "cdx", "cdxtest", "schema", "bom-1.6.schema.json"))
	if err != nil {
		t.Fatalf("read CycloneDX schema: %v", err)
	}
	var schema map[string]any
	if err := json.Unmarshal(contents, &schema); err != nil {
		t.Fatalf("decode CycloneDX schema: %v", err)
	}
	enum := primitiveEnum(schema)
	if len(enum) == 0 {
		t.Fatal("CycloneDX schema has no algorithmProperties.primitive enum")
	}
	allowed := make(map[string]bool, len(enum))
	for _, value := range enum {
		allowed[value] = true
	}
	algorithms := readCatalogueJSON(t, "algorithms.json")
	rows := algorithms["algorithms"].([]any)
	for _, value := range rows {
		row := value.(map[string]any)
		primitive, _ := row["primitive"].(string)
		if !allowed[primitive] {
			t.Errorf("algorithm %q primitive %q is not in the CycloneDX 1.6 enum", row["name"], primitive)
		}
	}
	catalogue := loadCatalogueForTest(t)
	for _, descriptor := range []model.AlgorithmDescriptor{catalogue.RSA(2048), catalogue.DH(2048)} {
		if !allowed[descriptor.Primitive] {
			t.Errorf("dynamic algorithm %q primitive %q is not in the CycloneDX 1.6 enum", descriptor.Name, descriptor.Primitive)
		}
	}
}

func TestCatalogue_OIDPathEntriesAreImplemented(t *testing.T) {
	data := readCatalogueJSON(t, "algorithms.json")
	rows := data["algorithms"].([]any)
	wantNotImplemented := map[string]bool{
		"SLH-DSA": true, "SecP256r1MLKEM768": true, "X25519MLKEM768": true, "SecP384r1MLKEM1024": true,
		"X-Wing": true, "mlkem768x25519-sha256": true,
	}
	gotNotImplemented := make(map[string]bool)
	for _, value := range rows {
		row := value.(map[string]any)
		name, _ := row["name"].(string)
		oid, _ := row["oid"].(string)
		detection, _ := row["detection"].(string)
		if oid != "" && detection != "implemented" {
			t.Errorf("OID algorithm %q has detection %q, want implemented", name, detection)
		}
		if detection == "not-implemented" {
			gotNotImplemented[name] = true
			if !wantNotImplemented[name] {
				t.Errorf("algorithm %q is not an allowed undetected family or TLS group", name)
			}
		}
	}
	for name := range wantNotImplemented {
		if !gotNotImplemented[name] {
			t.Errorf("algorithm %q should remain not-implemented", name)
		}
	}
	for _, row := range algorithmRowsForTest(t) {
		switch row.Name {
		case "X-Wing":
			if row.Class != model.CryptoClassHybrid || row.Detection != "not-implemented" || row.DetectionNote == "" ||
				row.Primitive != "combiner" || row.ClassicalSecurityBits != 128 || row.NISTQuantumLevel != 3 {
				t.Errorf("X-Wing descriptor = %+v, want undetected hybrid combiner at 128 bits and level 3", row.AlgorithmDescriptor)
			}
		case "mlkem768x25519-sha256":
			if row.Class != model.CryptoClassHybrid || row.Detection != "not-implemented" || row.DetectionNote == "" || row.Primitive != "key-agree" {
				t.Errorf("SSH ML-KEM key exchange descriptor = %+v, want undetected hybrid key-agreement", row.AlgorithmDescriptor)
			}
		}
	}
}

func TestCatalogue_LibraryCapabilityDataIsWellFormed(t *testing.T) {
	algorithms := readCatalogueJSON(t, "algorithms.json")
	canonical := make(map[string]string)
	for _, value := range algorithms["algorithms"].([]any) {
		row := value.(map[string]any)
		name, _ := row["name"].(string)
		canonical[normalize(name)] = name
	}
	libraries := readCatalogueJSON(t, "libraries.json")
	for _, value := range libraries["libraries"].([]any) {
		row := value.(map[string]any)
		name, _ := row["name"].(string)
		capabilities := row["capabilities"].([]any)
		for _, capabilityValue := range capabilities {
			capability := capabilityValue.(map[string]any)
			version, _ := capability["version"].(string)
			if version == "" {
				t.Errorf("library %q has a capability without a lower version bound", name)
			}
			status, _ := capability["pq_capable"].(string)
			if status != "yes" && status != "no" && status != "unknown" {
				t.Errorf("library %q has invalid pq_capable %q", name, status)
			}
			if status == "no" {
				if upper, _ := capability["version_upper"].(string); upper == "" {
					t.Errorf("negative capability for %q has no confirmed upper version", name)
				}
			}
			if status == "yes" && len(stringValues(capability["provides"])) == 0 {
				t.Errorf("positive capability for %q lists no provided algorithms", name)
			}
			for _, provided := range stringValues(capability["provides"]) {
				if canonical[normalize(provided)] == "" {
					t.Errorf("library %q provides non-catalogue algorithm %q", name, provided)
				}
			}
		}
	}
	for _, capability := range libraryCapabilities(t, libraries, "pyopenssl") {
		if capability["pq_capable"] != "unknown" || !strings.Contains(stringField(capability, "evidence"), "linked through cryptography") {
			t.Errorf("pyopenssl capability = %v, evidence %q; want unknown based on linked OpenSSL", capability["pq_capable"], capability["evidence"])
		}
	}
	for _, capability := range libraryCapabilities(t, libraries, "cryptography") {
		if capability["version"] == "48.0.0" && (capability["pq_capable"] != "unknown" ||
			!strings.Contains(stringField(capability, "evidence"), "Published wheels link OpenSSL 3.5 or later; source builds depend on the linked OpenSSL.")) {
			t.Errorf("cryptography 48.0.0 capability = %v, evidence %q; want unknown with build-specific evidence", capability["pq_capable"], capability["evidence"])
		}
	}
	for _, capability := range libraryCapabilities(t, libraries, "stdlib") {
		if capability["version"] == "1.24.0" &&
			stringField(capability, "evidence") != "Go 1.24 adds ML-KEM-768 and ML-KEM-1024 in crypto/mlkem, and X25519MLKEM768 in crypto/tls." {
			t.Errorf("Go 1.24 evidence = %q, want package-specific locations", capability["evidence"])
		}
	}
	for _, capability := range libraryCapabilities(t, libraries, "golang.org/x/crypto") {
		provided := stringValues(capability["provides"])
		if !containsString(provided, "mlkem768x25519-sha256") || containsString(provided, "X25519MLKEM768") {
			t.Errorf("x/crypto %s provides %v; want the SSH key exchange name", capability["version"], provided)
		}
	}
	for _, capability := range libraryCapabilities(t, libraries, "jose") {
		if capability["version"] == "6.1.0" && !equalStrings(stringValues(capability["provides"]), []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}) {
			t.Errorf("jose 6.1.0 provides %v, want all ML-DSA parameter sets", capability["provides"])
		}
	}
}

func TestCatalogue_LibraryRangesAndVersionExtraction(t *testing.T) {
	libraries := readCatalogueJSON(t, "libraries.json")
	rows := libraries["libraries"].([]any)
	var openssl map[string]any
	var stdlib map[string]any
	for _, value := range rows {
		row := value.(map[string]any)
		switch row["name"] {
		case "openssl-src":
			openssl = row
		case "stdlib":
			stdlib = row
		}
	}
	if openssl == nil {
		t.Fatal("openssl-src row is missing")
	}
	pattern, _ := openssl["version_extract"].(string)
	compiled, err := regexp.Compile(pattern)
	if err != nil {
		t.Fatalf("compile openssl-src version_extract %q: %v", pattern, err)
	}
	match := compiled.FindStringSubmatch("300.5.0+3.5.0")
	if len(match) < 2 || match[1] != "3.5.0" {
		t.Errorf("openssl-src version_extract %q on crate version did not return OpenSSL version 3.5.0: %v", pattern, match)
	}
	var stdlibCapabilities []map[string]any
	for _, value := range stdlib["capabilities"].([]any) {
		stdlibCapabilities = append(stdlibCapabilities, value.(map[string]any))
	}
	if len(stdlibCapabilities) != 3 {
		t.Fatalf("Go stdlib capability rows = %d, want 3 complete version rows", len(stdlibCapabilities))
	}
	expected := [][]string{
		{"ML-KEM-768", "ML-KEM-1024", "X25519MLKEM768"},
		{"ML-KEM-768", "ML-KEM-1024", "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"},
		{"ML-KEM-768", "ML-KEM-1024", "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"},
	}
	for i, capability := range stdlibCapabilities {
		got := stringValues(capability["provides"])
		if !equalStrings(got, expected[i]) {
			t.Errorf("Go stdlib row %d provides = %v, want complete list %v", i, got, expected[i])
		}
	}
	for _, capability := range libraryCapabilities(t, libraries, "ring") {
		if capability["version"] != "0.0.0" || capability["version_upper"] != "0.17.14" {
			t.Errorf("ring negative range = %v..%v, want inclusive 0.0.0..0.17.14", capability["version"], capability["version_upper"])
		}
	}
	for _, capability := range libraryCapabilities(t, libraries, "libsodium-wrappers") {
		if capability["version"] == "0.7.0" && !strings.Contains(stringField(capability, "source"), "tree/0.8.2/wrapper/symbols") {
			t.Errorf("libsodium-wrappers negative row source = %q, want the 0.8.2 symbols tree", capability["source"])
		}
	}
}

func TestCatalogue_LibraryCapabilityForVersion(t *testing.T) {
	catalogue := loadCatalogueForTest(t)
	for _, test := range []struct {
		purlType string
		name     string
		version  string
		status   string
		provides []string
	}{
		{"golang", "stdlib", "1.24.0", "yes", []string{"ML-KEM-768", "ML-KEM-1024", "X25519MLKEM768"}},
		{"golang", "stdlib", "1.26.0", "yes", []string{"ML-KEM-768", "ML-KEM-1024", "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"}},
		{"golang", "stdlib", "1.27.0", "yes", []string{"ML-KEM-768", "ML-KEM-1024", "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}},
		{"cargo", "openssl-src", "300.5.0+3.5.0", "yes", []string{
			"ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
			"SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128f", "SLH-DSA-SHA2-192s", "SLH-DSA-SHA2-192f",
			"SLH-DSA-SHA2-256s", "SLH-DSA-SHA2-256f", "SLH-DSA-SHAKE-128s", "SLH-DSA-SHAKE-128f",
			"SLH-DSA-SHAKE-192s", "SLH-DSA-SHAKE-192f", "SLH-DSA-SHAKE-256s", "SLH-DSA-SHAKE-256f",
		}},
		{"cargo", "openssl-src", "300.4.2+3.4.1", "no", []string{}},
		{"cargo", "ring", "0.17.14", "no", []string{}},
		{"npm", "libsodium-wrappers", "0.8.2", "no", []string{}},
		{"npm", "libsodium-wrappers", "0.8.3", "yes", []string{"ML-KEM-768", "X-Wing"}},
		{"pypi", "cryptography", "48.0.0", "unknown", []string{}},
	} {
		row, ok := catalogue.Library(test.purlType, test.name)
		if !ok {
			t.Errorf("Library(%q, %q) was not found", test.purlType, test.name)
			continue
		}
		capability, ok := row.CapabilityForVersion(test.version)
		if !ok {
			t.Errorf("%s %s has no capability for version %s", test.purlType, test.name, test.version)
			continue
		}
		if capability.PQCapable != test.status || !equalStrings(capability.Provides, test.provides) {
			t.Errorf("%s %s at %s = %q %v, want %q %v", test.purlType, test.name, test.version, capability.PQCapable, capability.Provides, test.status, test.provides)
		}
	}
	for _, test := range []struct{ purlType, name, version string }{
		{"cargo", "ring", "0.17.15"},
		{"npm", "libsodium-wrappers", "0.8.4"},
	} {
		row, _ := catalogue.Library(test.purlType, test.name)
		if _, ok := row.CapabilityForVersion(test.version); ok {
			t.Errorf("%s %s unexpectedly has a confirmed row for version %s", test.purlType, test.name, test.version)
		}
	}
}

func TestCatalogue_PrimaryLibrarySourcesAreVersionSpecific(t *testing.T) {
	data := readCatalogueJSON(t, "libraries.json")
	for name, source := range map[string]string{
		"openssl-src":        "https://crates.io/crates/openssl-src/versions",
		"ml-dsa":             "https://crates.io/crates/ml-dsa/0.0.4",
		"libsodium-wrappers": "https://github.com/jedisct1/libsodium.js/tree/0.8.3/wrapper/symbols",
	} {
		found := false
		for _, value := range data["libraries"].([]any) {
			row := value.(map[string]any)
			if row["name"] != name {
				continue
			}
			found = strings.Contains(stringField(row, "source"), source)
			for _, capabilityValue := range row["capabilities"].([]any) {
				capability := capabilityValue.(map[string]any)
				found = found || strings.Contains(stringField(capability, "source"), source)
			}
		}
		if !found {
			t.Errorf("library %q has no version-specific primary source %q", name, source)
		}
	}
}

func TestCatalogue_SSHKeyExchangeHasVersionedSource(t *testing.T) {
	rows := algorithmRowsForTest(t)
	catalogue := loadCatalogueForTest(t)
	for _, row := range rows {
		if row.Name != "mlkem768x25519-sha256" {
			continue
		}
		for _, version := range []string{"v0.38.0", "v0.58.0"} {
			want := "https://go.googlesource.com/crypto/+/refs/tags/" + version + "/ssh/mlkem.go"
			if !strings.Contains(row.Source, want) {
				t.Errorf("SSH key exchange source %q does not include %q", row.Source, want)
			}
		}
		if descriptor, ok := catalogue.AlgorithmByName(row.Name); !ok || descriptor.Class != model.CryptoClassHybrid || descriptor.Primitive != "key-agree" {
			t.Errorf("AlgorithmByName(%q) = %+v, %v; want the hybrid SSH key exchange", row.Name, descriptor, ok)
		}
		return
	}
	t.Error("SSH key exchange algorithm row is missing")
}

func TestCatalogue_LoadRejectsInvalidLibraryValues(t *testing.T) {
	doc, algorithms, transition, libraries, signing := catalogueDocumentsForTest(t)
	libraries.Libraries[2].Capabilities[0].PQCapable = "conditional"
	if _, err := newCatalogue(doc, algorithms, transition, libraries, signing); err == nil {
		t.Error("newCatalogue accepted an unsupported pq_capable value")
	}

	doc, algorithms, transition, libraries, signing = catalogueDocumentsForTest(t)
	libraries.Libraries[2].Capabilities[0].Provides = []string{"ML-KEM"}
	if _, err := newCatalogue(doc, algorithms, transition, libraries, signing); err == nil {
		t.Error("newCatalogue accepted a provided algorithm outside the catalogue")
	}

	doc, algorithms, transition, libraries, signing = catalogueDocumentsForTest(t)
	for i := range libraries.Libraries {
		if libraries.Libraries[i].Name == "jose" {
			libraries.Libraries[i].Capabilities[0].Provides = nil
		}
	}
	if _, err := newCatalogue(doc, algorithms, transition, libraries, signing); err == nil {
		t.Error("newCatalogue accepted a positive capability without a provided algorithm")
	}
}

func TestCatalogue_LoadRequiresEvidenceOrPolicyBasis(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func(*catalogueDocument, *signingDocument)
	}{
		{"signing mode", func(_ *catalogueDocument, signing *signingDocument) {
			signing.Signing[0].Source = ""
			signing.Signing[0].ConfirmedOn = ""
		}},
		{"signing scheme", func(_ *catalogueDocument, signing *signingDocument) {
			signing.Signing[0].Schemes[0].Source = ""
			signing.Signing[0].Schemes[0].ConfirmedOn = ""
		}},
		{"rule", func(doc *catalogueDocument, _ *signingDocument) {
			for i := range doc.Rules {
				if doc.Rules[i].ID == "RG-CRYPTO-032" {
					doc.Rules[i].Source = ""
					doc.Rules[i].ConfirmedOn = ""
				}
			}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			doc, algorithms, transition, libraries, signing := catalogueDocumentsForTest(t)
			test.mutate(&doc, &signing)
			if _, err := newCatalogue(doc, algorithms, transition, libraries, signing); err == nil {
				t.Errorf("newCatalogue accepted %s without required source and date", test.name)
			}
		})
	}
}

func TestCatalogue_SigningSchemeRequiresAlgorithmDescriptor(t *testing.T) {
	doc, algorithms, transition, libraries, signing := catalogueDocumentsForTest(t)
	signing.Signing[0].Schemes[0].Algorithm = "scheme-without-descriptor"
	if _, err := newCatalogue(doc, algorithms, transition, libraries, signing); err == nil {
		t.Fatal("newCatalogue accepted a signing scheme without an algorithm descriptor")
	}
}

func TestCatalogue_RulesDoNotUsePolicyPlaceholdersAsSources(t *testing.T) {
	data := readCatalogueJSON(t, "rules.json")
	for _, value := range data["rules"].([]any) {
		row := value.(map[string]any)
		if source := stringField(row, "source"); strings.Contains(source, "inventory ") {
			t.Errorf("rule %q has placeholder source %q", row["id"], source)
		}
	}
	for _, value := range data["notes"].([]any) {
		row := value.(map[string]any)
		if source := stringField(row, "source"); strings.Contains(source, "inventory ") {
			t.Errorf("note %q has placeholder source %q", row["code"], source)
		}
	}
	for _, key := range []string{"bundle", "scope"} {
		row := data[key].(map[string]any)
		if source := stringField(row, "source"); source != "" {
			t.Errorf("%s policy data has source %q", key, source)
		}
	}
}

func TestCatalogue_HashMatchingPrefersTheMostSpecificName(t *testing.T) {
	rows := []hashRow{
		{Name: "SHA-2", Class: model.CryptoClassDeprecated},
		{Name: "SHA-256", Class: model.CryptoClassClassicalPriority},
	}
	catalogue := &Catalogue{hashOrder: orderHashRows(rows)}
	for i := 0; i < 100; i++ {
		if got := catalogue.SignatureAlgorithm("SHA256-RSA"); got.Class != model.CryptoClassClassicalPriority {
			t.Fatalf("SignatureAlgorithm(SHA256-RSA) class = %q, want class from SHA-256", got.Class)
		}
	}
}

func TestCatalogue_SigningModesDoNotClaimSignatures(t *testing.T) {
	data := readCatalogueJSON(t, "signing.json")
	rows, ok := data["signing"].([]any)
	if !ok {
		t.Fatal("signing data is not an array")
	}
	wantNotes := map[string]string{
		"keyless": "Signing mode: keyless. Configured: {configured}. This version of ReleaseGuard does not produce a signature. The scheme the mode specifies is {algorithm} with {hash}, a classical, quantum-vulnerable algorithm.",
		"local":   "Signing mode: local. Configured: {configured}. This version of ReleaseGuard does not produce a signature. The algorithm depends on the key supplied and is not determined.",
	}
	seen := make(map[string]bool)
	for _, value := range rows {
		row := value.(map[string]any)
		mode, _ := row["mode"].(string)
		seen[mode] = true
		if row["produces_signature"] != false {
			t.Errorf("signing mode %q produces_signature = %v, want false", mode, row["produces_signature"])
		}
		if row["note_template"] != wantNotes[mode] {
			t.Errorf("signing mode %q note_template = %v, want the published signing note", mode, row["note_template"])
		}
		for _, schemeValue := range row["schemes"].([]any) {
			scheme := schemeValue.(map[string]any)
			if role, _ := scheme["role"].(string); role == "" {
				t.Errorf("signing mode %q scheme has no role", mode)
			}
		}
	}
	for mode := range wantNotes {
		if !seen[mode] {
			t.Errorf("signing mode %q is missing", mode)
		}
		if _, ok := loadCatalogueForTest(t).Signing(mode); !ok {
			t.Errorf("Signing(%q) did not load", mode)
		}
	}
}

func TestCatalogue_RequiredHashRowsAndNotes(t *testing.T) {
	catalogue := loadCatalogueForTest(t)
	for _, hash := range []string{"MD2", "MD5", "SHA-1"} {
		if !catalogue.SignatureHashDeprecated(hash) {
			t.Errorf("%s is not marked as a deprecated signature hash", hash)
		}
		if got := catalogue.SignatureAlgorithm(hash + "-RSA"); got.Class != model.CryptoClassDeprecated {
			t.Errorf("SignatureAlgorithm(%q) class = %q, want deprecated", hash+"-RSA", got.Class)
		}
	}
	if _, ok := catalogue.AlgorithmByName("SHA-1"); ok {
		t.Error("SHA-1 appears as an algorithm descriptor as well as a hash row")
	}
	hashes := readCatalogueJSON(t, "algorithms.json")["hashes"].([]any)
	wantSources := map[string]string{
		"MD2": "https://www.rfc-editor.org/rfc/rfc6149.txt",
		"MD5": "https://www.rfc-editor.org/rfc/rfc6151.txt",
	}
	for _, value := range hashes {
		row := value.(map[string]any)
		name, _ := row["name"].(string)
		if source, exists := wantSources[name]; exists {
			if !strings.Contains(stringField(row, "source"), source) {
				t.Errorf("hash %q source %q does not include %q", name, row["source"], source)
			}
			delete(wantSources, name)
		}
	}
	for name := range wantSources {
		t.Errorf("hash %q is missing its required RFC source", name)
	}
	data := readCatalogueJSON(t, "rules.json")
	want := map[string]string{
		"self-signed-signature-not-rated": "The signature hash of a self-signed certificate is not rated.",
		"encrypted":                       "For legacy encrypted PEM, the block type identifies the key family. Encrypted PKCS#8 leaves the key family unknown because its contents were not parsed.",
		"not-parsed":                      "The object was recorded, but its contents were not parsed.",
		"container-not-read":              "The file is a key or certificate container (PKCS#12 or Java keystore); its contents were not read.",
	}
	notes, ok := data["notes"].([]any)
	if !ok {
		t.Fatal("notes data is not an array")
	}
	for _, value := range notes {
		row := value.(map[string]any)
		code, _ := row["code"].(string)
		if text, exists := want[code]; exists && row["text"] != text {
			t.Errorf("note %q = %v, want %q", code, row["text"], text)
		}
		delete(want, code)
	}
	if model.CryptoNoteContainerNotRead != model.CryptoNoteCode("container-not-read") {
		t.Errorf("CryptoNoteContainerNotRead = %q", model.CryptoNoteContainerNotRead)
	}
	for code := range want {
		t.Errorf("required note %q is missing", code)
	}
	if strings.Contains(strings.ToLower(catalogue.NoteText("not-parsed")), "container") {
		t.Error("not-parsed note refers to a container")
	}
	if got := catalogue.NoteText("container-not-read"); got == "" {
		t.Error("container note code has no public text")
	}
}

func TestCatalogue_EveryClassHasARule(t *testing.T) {
	catalogue := loadCatalogueForTest(t)
	classes := make(map[model.CryptoClass]bool)
	for _, algorithm := range algorithmRowsForTest(t) {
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
	algorithmGroups := make(map[string]int)
	for _, row := range algorithmRowsForTest(t) {
		algorithmGroups[normalize(row.Name)] = row.IANAGroup
	}
	for name, wantGroup := range map[string]int{
		"SecP256r1MLKEM768":  4587,
		"X25519MLKEM768":     4588,
		"SecP384r1MLKEM1024": 4589,
	} {
		if got := algorithmGroups[normalize(name)]; got != wantGroup {
			t.Errorf("hybrid group %q has IANA group %d, want %d", name, got, wantGroup)
		}
	}
}

func TestCatalogue_LookupsUseEmbeddedRows(t *testing.T) {
	catalogue := loadCatalogueForTest(t)
	if rule, ok := catalogue.Rule("RG-CRYPTO-001"); !ok || rule.Version != 1 {
		t.Errorf("Rule(%q) = %+v, %v", "RG-CRYPTO-001", rule, ok)
	}
	library, ok := catalogue.Library("cargo", "ml-kem")
	if !ok || len(library.Capabilities) == 0 || library.Capabilities[0].Version != "0.2.0" {
		t.Errorf("Library(cargo, ml-kem) = %+v, %v", library, ok)
	}
	signing, ok := catalogue.Signing("keyless")
	if !ok || signing.ProducesSignature || len(signing.Schemes) != 1 {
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
	found := false
	for _, algorithm := range algorithmRowsForTest(t) {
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

func TestCatalogue_TransitionSelectionWithConstructedBands(t *testing.T) {
	transition := transitionDocument{
		Source: "NIST IR 8547", SourceStatus: "final",
		AppliesToClasses: []model.CryptoClass{model.CryptoClassClassicalPriority},
		Bands: []transitionBand{
			{ID: "key-exchange", MinBits: 112, MaxBits: 127, Usage: "key-exchange", DeprecatedAfter: 2030, DisallowedAfter: 2035},
			{ID: "signature", MinBits: 112, MaxBits: 127, Usage: "signature", DeprecatedAfter: 2029, DisallowedAfter: 2034},
			{ID: "zero", MinBits: 128, Usage: "any"},
		},
	}
	catalogue := &Catalogue{transition: transition}
	for _, test := range []struct {
		usage           model.CryptoUsage
		deprecatedAfter int
		disallowedAfter int
	}{
		{model.CryptoUsageSignature, 2029, 2034},
		{model.CryptoUsageKeyExchange, 2030, 2035},
	} {
		dates := catalogue.Transition(112, test.usage, model.CryptoClassClassicalPriority)
		if dates == nil || dates.DeprecatedAfter != test.deprecatedAfter || dates.DisallowedAfter != test.disallowedAfter {
			t.Errorf("Transition(112, %q) = %+v, want %d/%d", test.usage, dates, test.deprecatedAfter, test.disallowedAfter)
		}
	}
	if dates := catalogue.Transition(112, model.CryptoUsageUndetermined, model.CryptoClassClassicalPriority); dates == nil || dates.DisallowedAfter != 2034 {
		t.Errorf("undetermined usage without any band = %+v, want earlier disallowed date 2034", dates)
	}
	if dates := catalogue.Transition(128, model.CryptoUsageSignature, model.CryptoClassClassicalPriority); dates != nil {
		t.Errorf("zero-date band = %+v, want nil", dates)
	}
}

func TestCatalogue_ExternalFactsHaveSourceAndDate(t *testing.T) {
	for _, name := range []string{"rules.json", "algorithms.json", "transition.json", "libraries.json", "signing.json"} {
		data := readCatalogueJSON(t, name)
		walkExternalFactRows(t, name, data)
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
	if bundle.MinCertificates != 5 {
		t.Errorf("minimum certificate count = %d, want 5", bundle.MinCertificates)
	}
	if bundle.MinCAFraction != 0.8 {
		t.Errorf("minimum CA fraction = %v, want 0.8", bundle.MinCAFraction)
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
			for _, importSpec := range file.Imports {
				importPath, err := strconv.Unquote(importSpec.Path.Value)
				if err != nil {
					return err
				}
				if importPath == "net" || importPath == "net/http" || importPath == "os/exec" {
					t.Errorf("%s imports %q", path, importPath)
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

func catalogueDocumentsForTest(t *testing.T) (catalogueDocument, algorithmDocument, transitionDocument, libraryDocument, signingDocument) {
	t.Helper()
	var doc catalogueDocument
	var algorithms algorithmDocument
	var transition transitionDocument
	var libraries libraryDocument
	var signing signingDocument
	for name, target := range map[string]any{
		"rules.json": &doc, "algorithms.json": &algorithms, "transition.json": &transition,
		"libraries.json": &libraries, "signing.json": &signing,
	} {
		contents, err := os.ReadFile(filepath.Join("data", name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if err := json.Unmarshal(contents, target); err != nil {
			t.Fatalf("decode %s: %v", name, err)
		}
	}
	return doc, algorithms, transition, libraries, signing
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

func walkExternalFactRows(t *testing.T, file string, data map[string]any) {
	t.Helper()
	var rows []any
	switch file {
	case "rules.json":
		policyRules := map[string]bool{
			"RG-CRYPTO-034": true, "RG-CRYPTO-040": true, "RG-CRYPTO-090": true,
			"RG-CRYPTO-100": true, "RG-CRYPTO-110": true,
		}
		for _, key := range []string{"rules", "notes"} {
			for _, value := range data[key].([]any) {
				row := value.(map[string]any)
				label := stringField(row, "id")
				wantPolicy := policyRules[label]
				if label == "" {
					label = stringField(row, "code")
					wantPolicy = true
				}
				if (stringField(row, "basis") == "policy") != wantPolicy {
					t.Errorf("%s %q has basis %q, want policy=%t", file, label, stringField(row, "basis"), wantPolicy)
				}
				checkEvidenceOrPolicyRow(t, file, label, row, true)
			}
		}
		for _, key := range []string{"bundle", "scope"} {
			row := data[key].(map[string]any)
			if stringField(row, "basis") != "policy" || stringField(row, "source") != "" || stringField(row, "confirmed_on") != "" {
				t.Errorf("%s %s must be explicitly marked as policy data", file, key)
			}
		}
	case "algorithms.json":
		for _, key := range []string{"algorithms", "rsa_size_bands", "dh_size_bands", "hashes"} {
			if values, ok := data[key].([]any); ok {
				rows = append(rows, values...)
			}
		}
	case "transition.json":
		if bands, ok := data["bands"].([]any); ok {
			rows = append(rows, bands...)
		}
		if strings.TrimSpace(stringField(data, "source_url")) == "" {
			t.Errorf("%s has no source_url", file)
		}
		if _, err := time.Parse("2006-01-02", stringField(data, "confirmed_on")); err != nil {
			t.Errorf("%s has invalid confirmed_on %q", file, data["confirmed_on"])
		}
	case "libraries.json":
		for _, value := range data["libraries"].([]any) {
			row := value.(map[string]any)
			rows = append(rows, row)
			if capabilities, ok := row["capabilities"].([]any); ok {
				rows = append(rows, capabilities...)
			}
		}
	case "signing.json":
		for _, value := range data["signing"].([]any) {
			row := value.(map[string]any)
			schemes := row["schemes"].([]any)
			label := stringField(row, "mode")
			if (stringField(row, "basis") == "policy") != (label == "local") {
				t.Errorf("%s %q has basis %q, want policy=%t", file, label, stringField(row, "basis"), label == "local")
			}
			checkEvidenceOrPolicyRow(t, file, label, row, len(schemes) == 0)
			for _, schemeValue := range schemes {
				scheme := schemeValue.(map[string]any)
				checkEvidenceOrPolicyRow(t, file, label+" scheme", scheme, false)
			}
		}
	}
	for _, value := range rows {
		row, ok := value.(map[string]any)
		if !ok {
			t.Errorf("%s has an external fact row with type %T", file, value)
			continue
		}
		label := stringField(row, "name")
		if label == "" {
			label = stringField(row, "id")
		}
		checkEvidenceOrPolicyRow(t, file, label, row, false)
	}
}

func checkEvidenceOrPolicyRow(t *testing.T, file, label string, row map[string]any, allowPolicy bool) {
	t.Helper()
	basis := stringField(row, "basis")
	source := strings.TrimSpace(stringField(row, "source"))
	confirmedOn := stringField(row, "confirmed_on")
	if basis == "policy" {
		if !allowPolicy {
			t.Errorf("%s %q is policy data where external evidence is required", file, label)
		}
		if source != "" || confirmedOn != "" {
			t.Errorf("%s %q has source metadata and a policy basis", file, label)
		}
		return
	}
	if basis != "" {
		t.Errorf("%s %q has unsupported basis %q", file, label, basis)
	}
	if source == "" {
		t.Errorf("%s %q has no source", file, label)
	}
	if _, err := time.Parse("2006-01-02", confirmedOn); err != nil {
		t.Errorf("%s %q has invalid confirmed_on %q", file, label, confirmedOn)
	}
}

func stringField(value map[string]any, field string) string {
	result, _ := value[field].(string)
	return result
}

func stringValues(value any) []string {
	switch typed := value.(type) {
	case []any:
		result := make([]string, 0, len(typed))
		for _, item := range typed {
			if text, ok := item.(string); ok {
				result = append(result, text)
			}
		}
		return result
	case []string:
		return append([]string(nil), typed...)
	case string:
		return []string{typed}
	default:
		return nil
	}
}

func sortedStrings(value any) []string {
	values := stringValues(value)
	sort.Strings(values)
	return values
}

func equalStrings(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if left[i] != right[i] {
			return false
		}
	}
	return true
}

func containsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func primitiveEnum(value any) []string {
	var result []string
	var walk func(any)
	walk = func(value any) {
		switch typed := value.(type) {
		case map[string]any:
			for key, child := range typed {
				if key == "primitive" {
					if property, ok := child.(map[string]any); ok {
						result = stringValues(property["enum"])
					}
				}
				walk(child)
			}
		case []any:
			for _, child := range typed {
				walk(child)
			}
		}
	}
	walk(value)
	return result
}

func libraryCapabilities(t *testing.T, data map[string]any, name string) []map[string]any {
	t.Helper()
	for _, value := range data["libraries"].([]any) {
		row := value.(map[string]any)
		if row["name"] != name {
			continue
		}
		var result []map[string]any
		for _, capability := range row["capabilities"].([]any) {
			result = append(result, capability.(map[string]any))
		}
		return result
	}
	t.Fatalf("library %q is missing", name)
	return nil
}

func algorithmRowsForTest(t *testing.T) []algorithmRow {
	t.Helper()
	contents, err := os.ReadFile(filepath.Join("data", "algorithms.json"))
	if err != nil {
		t.Fatalf("read algorithms.json: %v", err)
	}
	var document algorithmDocument
	if err := json.Unmarshal(contents, &document); err != nil {
		t.Fatalf("decode algorithms.json: %v", err)
	}
	return document.Algorithms
}
