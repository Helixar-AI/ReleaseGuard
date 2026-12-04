package model

import (
	"encoding/json"
	"reflect"
	"sort"
	"strings"
	"testing"
)

func TestCryptoTypes_NoByteSliceFields(t *testing.T) {
	assertNoByteSlice(t, reflect.TypeOf(CryptoInventory{}), make(map[reflect.Type]bool))
}

func TestCryptoTypes_WalkerFlagsUnsupportedFieldKinds(t *testing.T) {
	tests := []struct {
		name string
		typ  reflect.Type
	}{
		{
			name: "byte array",
			typ: reflect.TypeOf(struct {
				Seed [32]byte
			}{}),
		},
		{
			name: "map",
			typ: reflect.TypeOf(struct {
				Values map[string]string
			}{}),
		},
		{
			name: "interface",
			typ: reflect.TypeOf(struct {
				Value interface{}
			}{}),
		},
		{
			name: "byte slice",
			typ: reflect.TypeOf(struct {
				Bytes []uint8
			}{}),
		},
		{
			name: "byte array behind slice",
			typ: reflect.TypeOf(struct {
				A []struct {
					Seed [32]byte
				}
			}{}),
		},
		{
			name: "map behind pointer",
			typ: reflect.TypeOf(struct {
				P *struct {
					M map[string]string
				}
			}{}),
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if !containsForbiddenModelField(test.typ, make(map[reflect.Type]bool)) {
				t.Errorf("walker did not flag %s field in %s", test.name, test.typ)
			}
		})
	}
}

func TestCryptoTypes_ForbiddenFieldReportsPath(t *testing.T) {
	typ := reflect.TypeOf(struct {
		Assets []struct {
			Key *struct {
				Seed [32]byte
			}
		}
	}{})

	got := forbiddenModelFieldPath(typ, "CryptoInventory", make(map[reflect.Type]bool))
	const want = "CryptoInventory.Assets[].Key.Seed"
	if got != want {
		t.Fatalf("forbidden field path = %q, want %q", got, want)
	}
}

func assertNoByteSlice(t *testing.T, typ reflect.Type, seen map[reflect.Type]bool) {
	t.Helper()
	path := typ.Name()
	if path == "" {
		path = typ.String()
	}
	if fieldPath := forbiddenModelFieldPath(typ, path, seen); fieldPath != "" {
		t.Errorf("%s contains a byte slice or unsupported field kind at %s", typ, fieldPath)
	}
}

func containsForbiddenModelField(typ reflect.Type, seen map[reflect.Type]bool) bool {
	return forbiddenModelFieldPath(typ, typ.Name(), seen) != ""
}

func forbiddenModelFieldPath(typ reflect.Type, path string, seen map[reflect.Type]bool) string {
	if seen[typ] {
		return ""
	}
	seen[typ] = true

	switch typ.Kind() {
	case reflect.Slice:
		if typ.Elem().Kind() == reflect.Uint8 {
			return path
		}
		return forbiddenModelFieldPath(typ.Elem(), path+"[]", seen)
	case reflect.Array:
		if typ.Elem().Kind() == reflect.Uint8 {
			return path
		}
		return forbiddenModelFieldPath(typ.Elem(), path+"[]", seen)
	case reflect.Pointer:
		return forbiddenModelFieldPath(typ.Elem(), path, seen)
	case reflect.Map, reflect.Interface:
		return path
	case reflect.Struct:
		for i := 0; i < typ.NumField(); i++ {
			field := typ.Field(i)
			fieldPath := path
			if fieldPath != "" {
				fieldPath += "."
			}
			fieldPath += field.Name
			if forbiddenPath := forbiddenModelFieldPath(field.Type, fieldPath, seen); forbiddenPath != "" {
				return forbiddenPath
			}
		}
	}
	return ""
}

func TestCryptoInventory_JSONTags(t *testing.T) {
	transition := &TransitionDates{
		Source:          "guidance",
		SourceStatus:    "published",
		DeprecatedAfter: 2030,
		DisallowedAfter: 2035,
	}
	rule := &RuleRef{ID: "RG-CRYPTO-010", Version: 1}
	algorithm := &AlgorithmDescriptor{
		Name:                  "RSA-2048",
		Family:                "RSA",
		ParameterSet:          "2048",
		Curve:                 "P-256",
		KeyBits:               2048,
		OID:                   "1.2.3",
		Primitive:             "pke",
		ClassicalSecurityBits: 112,
		NISTQuantumLevel:      0,
		Class:                 CryptoClassClassicalInterim,
	}
	backend := BackendInfo{Name: "go-stdlib", Version: "go1.24.0"}
	inventory := CryptoInventory{
		CatalogueVersion: "1.0.0",
		Backend:          backend,
		Scope: ScopeStatement{
			Checked:            []string{"certificates"},
			RecordedNotParsed:  []string{"encrypted keys"},
			NotChecked:         []string{"archives"},
			Limits:             []string{"Limit one."},
			DoesNotProve:       []string{"No proof."},
			TransitionSentence: "Transition: {transition_source}.",
			TransitionSource:   "guidance, published, 2026-01-01",
			CatalogueVersion:   "1.0.0",
			Backend:            backend,
		},
		Assets: []CryptoAsset{{
			Ref:                "asset/1",
			Kind:               CryptoAssetCertificate,
			Name:               "certificate",
			Algorithm:          algorithm,
			SignatureAlgorithm: "RSA-with-SHA256",
			Fingerprint: Fingerprint{
				Scheme: FingerprintSchemeSHA256Cert,
				Value:  "abcd",
				Reason: CryptoNoteUsageUndetermined,
			},
			Certificate: &CertificateInfo{
				Subject:         "subject",
				Issuer:          "issuer",
				NotBefore:       "2026-01-01T00:00:00Z",
				NotAfter:        "2027-01-01T00:00:00Z",
				IsCA:            true,
				SelfSigned:      false,
				KeyUsage:        []string{"key-encipherment"},
				Format:          "pem",
				SPKIFingerprint: "spki",
			},
			Key: &KeyInfo{
				Type:      "private",
				Format:    "PKCS#8",
				Encrypted: false,
				SizeBits:  2048,
			},
			Bundle: &BundleInfo{
				Count:             1,
				Unparsed:          0,
				ByAlgorithm:       []NameCount{{Name: "RSA-2048", Count: 1}},
				ByClass:           []NameCount{{Name: "classical-interim", Count: 1}},
				DeprecatedMembers: 0,
				EarliestNotAfter:  "2027-01-01T00:00:00Z",
				FileSHA256:        "bundlehash",
			},
			Library: &LibraryInfo{
				PURL:      "pkg:golang/example",
				Version:   "1.0.0",
				PQCapable: "no",
				Provides:  []string{"RSA-2048"},
				Evidence:  "lockfile",
			},
			Signing: &SigningInfo{
				Mode:       "disabled",
				Configured: true,
				Performed:  false,
				Schemes:    []AlgorithmHash{{Algorithm: "RSA-2048", Hash: "SHA-256"}},
				Note:       "not signed",
			},
			Classification: Classification{
				Class:       CryptoClassClassicalInterim,
				Usage:       CryptoUsageSignature,
				Rule:        rule,
				Severity:    "medium",
				Transition:  transition,
				AlsoMatched: []RuleRef{{ID: "RG-CRYPTO-020", Version: 1}},
				Notes:       []CryptoNoteCode{CryptoNoteUsageUndetermined},
			},
			Occurrences: []Occurrence{{Path: "cert.pem", Line: 1}},
			Detection:   CryptoDetectionParsed,
		}},
		Skipped: []SkippedFile{{Path: "large.pem", Reason: SkippedFileReasonOverSizeLimit}},
	}

	data, err := json.Marshal(inventory)
	if err != nil {
		t.Fatalf("marshal inventory: %v", err)
	}
	root := jsonObject(t, json.RawMessage(data))
	assertJSONKeys(t, root,
		"assets", "backend", "catalogue_version", "scope", "skipped",
	)
	assertJSONKeys(t, jsonObjectField(t, root, "backend"), "name", "version")

	scope := jsonObjectField(t, root, "scope")
	assertJSONKeys(t, scope,
		"backend", "catalogue_version", "checked", "does_not_prove", "limits",
		"not_checked", "recorded_not_parsed", "transition_sentence", "transition_source",
	)
	assertJSONKeys(t, jsonObjectField(t, scope, "backend"), "name", "version")

	asset := jsonObject(t, jsonArrayField(t, root, "assets")[0])
	assertJSONKeys(t, asset,
		"algorithm", "bundle", "certificate", "classification", "detection", "fingerprint",
		"key", "kind", "library", "name", "occurrences", "ref", "signature_algorithm", "signing",
	)
	assertJSONKeys(t, jsonObjectField(t, asset, "algorithm"),
		"class", "classical_security_bits", "curve", "family", "key_bits", "name", "nist_quantum_level",
		"oid", "parameter_set", "primitive",
	)
	assertJSONKeys(t, jsonObjectField(t, asset, "fingerprint"), "reason", "scheme", "value")
	assertJSONKeys(t, jsonObjectField(t, asset, "certificate"),
		"format", "is_ca", "issuer", "key_usage", "not_after", "not_before", "self_signed", "spki_fingerprint", "subject",
	)
	assertJSONKeys(t, jsonObjectField(t, asset, "key"), "encrypted", "format", "size_bits", "type")
	bundle := jsonObjectField(t, asset, "bundle")
	assertJSONKeys(t, bundle,
		"by_algorithm", "by_class", "count", "deprecated_members", "earliest_not_after", "file_sha256", "unparsed",
	)
	assertJSONKeys(t, jsonObject(t, jsonArrayField(t, bundle, "by_algorithm")[0]), "count", "name")
	assertJSONKeys(t, jsonObject(t, jsonArrayField(t, bundle, "by_class")[0]), "count", "name")
	assertJSONKeys(t, jsonObjectField(t, asset, "library"), "evidence", "pq_capable", "provides", "purl", "version")
	assertJSONKeys(t, jsonObjectField(t, asset, "signing"), "configured", "mode", "note", "performed", "schemes")
	assertJSONKeys(t, jsonObject(t, jsonArrayField(t, jsonObjectField(t, asset, "signing"), "schemes")[0]), "algorithm", "hash")
	classification := jsonObjectField(t, asset, "classification")
	assertJSONKeys(t, classification,
		"also_matched", "class", "notes", "rule", "severity", "transition", "usage",
	)
	assertJSONKeys(t, jsonObjectField(t, classification, "rule"), "id", "version")
	assertJSONKeys(t, jsonObjectField(t, classification, "transition"),
		"deprecated_after", "disallowed_after", "source", "source_status",
	)
	assertJSONKeys(t, jsonObject(t, jsonArrayField(t, classification, "also_matched")[0]), "id", "version")
	assertJSONKeys(t, jsonObject(t, jsonArrayField(t, asset, "occurrences")[0]), "line", "path")
	assertJSONKeys(t, jsonObject(t, jsonArrayField(t, root, "skipped")[0]), "path", "reason")
}

func TestCryptoInventory_EmptyAssetsIsArray(t *testing.T) {
	data, err := json.Marshal(CryptoInventory{})
	if err != nil {
		t.Fatalf("marshal empty inventory: %v", err)
	}
	root := jsonObject(t, json.RawMessage(data))
	assets, ok := root["assets"]
	if !ok {
		t.Fatal("assets field is missing")
	}
	if string(assets) != "[]" {
		t.Fatalf("empty assets must be an array, got %s", assets)
	}
}

func TestCryptoJSON_NilAlwaysPresentSlicesAreArrays(t *testing.T) {
	inventoryData, err := json.Marshal(CryptoInventory{})
	if err != nil {
		t.Fatalf("marshal empty inventory: %v", err)
	}
	inventory := jsonObject(t, json.RawMessage(inventoryData))
	assertJSONEmptyArray(t, inventory, "assets")
	scope := jsonObjectField(t, inventory, "scope")
	for _, field := range []string{"checked", "recorded_not_parsed", "not_checked", "limits", "does_not_prove"} {
		assertJSONEmptyArray(t, scope, field)
	}

	bundleData, err := json.Marshal(BundleInfo{})
	if err != nil {
		t.Fatalf("marshal empty bundle info: %v", err)
	}
	bundle := jsonObject(t, json.RawMessage(bundleData))
	assertJSONEmptyArray(t, bundle, "by_algorithm")
	assertJSONEmptyArray(t, bundle, "by_class")
}

func TestCryptoJSON_ZeroValuesIncludeRequiredFields(t *testing.T) {
	tests := []struct {
		name  string
		value interface{}
		keys  []string
	}{
		{"inventory", CryptoInventory{}, []string{"assets", "backend", "catalogue_version", "scope"}},
		{"backend", BackendInfo{}, []string{"name", "version"}},
		{"scope", ScopeStatement{}, []string{"backend", "catalogue_version", "checked", "does_not_prove", "limits", "not_checked", "recorded_not_parsed", "transition_sentence", "transition_source"}},
		{"skipped file", SkippedFile{}, []string{"path", "reason"}},
		{"asset", CryptoAsset{}, []string{"classification", "detection", "fingerprint", "kind", "name", "ref"}},
		{"algorithm", AlgorithmDescriptor{}, []string{"class", "family", "name", "nist_quantum_level", "primitive"}},
		{"classification", Classification{}, []string{"class", "usage"}},
		{"rule reference", RuleRef{}, []string{"id", "version"}},
		{"transition dates", TransitionDates{}, []string{"source", "source_status"}},
		{"fingerprint", Fingerprint{}, []string{"scheme"}},
		{"occurrence", Occurrence{}, []string{"path"}},
		{"certificate info", CertificateInfo{}, []string{"format", "is_ca", "issuer", "not_after", "not_before", "self_signed", "subject"}},
		{"key info", KeyInfo{}, []string{"encrypted", "format", "type"}},
		{"bundle info", BundleInfo{}, []string{"by_algorithm", "by_class", "count", "deprecated_members", "file_sha256", "unparsed"}},
		{"library info", LibraryInfo{}, []string{"evidence", "pq_capable", "purl", "version"}},
		{"signing info", SigningInfo{}, []string{"configured", "mode", "note", "performed"}},
		{"name count", NameCount{}, []string{"count", "name"}},
		{"algorithm hash", AlgorithmHash{}, []string{"algorithm", "hash"}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			data, err := json.Marshal(test.value)
			if err != nil {
				t.Fatalf("marshal zero value: %v", err)
			}
			assertJSONKeys(t, jsonObject(t, json.RawMessage(data)), test.keys...)

			switch test.value.(type) {
			case CryptoInventory:
				object := jsonObject(t, json.RawMessage(data))
				assertJSONKeys(t, jsonObjectField(t, object, "backend"), "name", "version")
				assertJSONKeys(t, jsonObjectField(t, object, "scope"), "backend", "catalogue_version", "checked", "does_not_prove", "limits", "not_checked", "recorded_not_parsed", "transition_sentence", "transition_source")
			case CryptoAsset:
				object := jsonObject(t, json.RawMessage(data))
				assertJSONKeys(t, jsonObjectField(t, object, "fingerprint"), "scheme")
				assertJSONKeys(t, jsonObjectField(t, object, "classification"), "class", "usage")
			case ScopeStatement:
				object := jsonObject(t, json.RawMessage(data))
				assertJSONKeys(t, jsonObjectField(t, object, "backend"), "name", "version")
			}
		})
	}
}

func TestScopeStatement_TextSevenLines(t *testing.T) {
	statement := ScopeStatement{
		Checked:            []string{"certificates"},
		RecordedNotParsed:  []string{"encrypted keys"},
		NotChecked:         []string{"archives"},
		Limits:             []string{"Limit one.", "Limit two."},
		DoesNotProve:       []string{"No proof one.", "No proof two."},
		TransitionSentence: "Transition: {transition_source}.",
		TransitionSource:   "guidance, published, 2026-01-01",
		CatalogueVersion:   "1.0.0",
		Backend:            BackendInfo{Name: "go-stdlib", Version: "go1.24.0"},
	}

	lines := strings.Split(statement.Text(), "\n")
	want := []string{
		"Checked: certificates.",
		"Recorded, not parsed: encrypted keys. These are listed with the algorithm not determined.",
		"Not checked: archives.",
		"Limit one. Limit two.",
		"No proof one. No proof two.",
		"Transition: guidance, published, 2026-01-01.",
		"Rule catalogue 1.0.0. Parsing backend: Go standard library go1.24.0.",
	}
	if len(lines) != len(want) {
		t.Fatalf("scope text has %d lines, want %d: %q", len(lines), len(want), lines)
	}
	for i := range want {
		if lines[i] != want[i] {
			t.Errorf("scope text line %d = %q, want %q", i+1, lines[i], want[i])
		}
	}
}

func jsonObject(t *testing.T, raw json.RawMessage) map[string]json.RawMessage {
	t.Helper()
	var object map[string]json.RawMessage
	if err := json.Unmarshal(raw, &object); err != nil {
		t.Fatalf("decode JSON object: %v", err)
	}
	return object
}

func jsonObjectField(t *testing.T, object map[string]json.RawMessage, field string) map[string]json.RawMessage {
	t.Helper()
	raw, ok := object[field]
	if !ok {
		t.Fatalf("JSON field %q is missing", field)
	}
	return jsonObject(t, raw)
}

func jsonArrayField(t *testing.T, object map[string]json.RawMessage, field string) []json.RawMessage {
	t.Helper()
	raw, ok := object[field]
	if !ok {
		t.Fatalf("JSON field %q is missing", field)
	}
	var values []json.RawMessage
	if err := json.Unmarshal(raw, &values); err != nil {
		t.Fatalf("decode JSON array %q: %v", field, err)
	}
	if len(values) == 0 {
		t.Fatalf("JSON array %q is empty", field)
	}
	return values
}

func assertJSONKeys(t *testing.T, object map[string]json.RawMessage, want ...string) {
	t.Helper()
	got := make([]string, 0, len(object))
	for key := range object {
		got = append(got, key)
	}
	sort.Strings(got)
	sort.Strings(want)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("JSON keys = %v, want %v", got, want)
	}
}

func assertJSONEmptyArray(t *testing.T, object map[string]json.RawMessage, field string) {
	t.Helper()
	raw, ok := object[field]
	if !ok {
		t.Errorf("JSON field %q is missing", field)
		return
	}
	if string(raw) != "[]" {
		t.Errorf("JSON field %q = %s, want []", field, raw)
	}
}
