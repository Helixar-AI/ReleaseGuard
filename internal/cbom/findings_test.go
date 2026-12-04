package cbom

import (
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Helixar-AI/ReleaseGuard/internal/cbom/cbomtest"
	"github.com/Helixar-AI/ReleaseGuard/internal/model"
	"github.com/Helixar-AI/ReleaseGuard/internal/report"
)

func TestFindings_OnlyCertificatesKeysParametersBundles(t *testing.T) {
	assets := []model.CryptoAsset{
		findingsTestAsset(model.CryptoAssetCertificate, "cert.pem", 1, "RG-CRYPTO-021", 1, model.SeverityHigh, "RSA-2048", model.Fingerprint{Scheme: model.FingerprintSchemeSHA256Cert, Value: "cert-digest"}),
		findingsTestAsset(model.CryptoAssetPrivateKey, "private.pem", 1, "RG-CRYPTO-020", 1, model.SeverityMedium, "P-256", model.Fingerprint{Scheme: model.FingerprintSchemeSHA256SPKI, Value: "key-digest"}),
		findingsTestAsset(model.CryptoAssetPublicKey, "public.pem", 1, "RG-CRYPTO-020", 1, model.SeverityMedium, "P-256", model.Fingerprint{Scheme: model.FingerprintSchemeSHA256SPKI, Value: "public-digest"}),
		findingsTestAsset(model.CryptoAssetParameters, "parameters.pem", 1, "RG-CRYPTO-035", 1, model.SeverityHigh, "DH-2048", model.Fingerprint{Scheme: model.FingerprintSchemeSHA256Params, Value: "params-digest"}),
		findingsTestAsset(model.CryptoAssetCertificateBundle, "bundle.pem", 1, "RG-CRYPTO-040", 1, model.SeverityHigh, "", model.Fingerprint{Scheme: model.FingerprintSchemeSHA256Bundle, Value: "bundle-digest"}),
		findingsTestAsset(model.CryptoAssetLibrary, "library.txt", 1, "RG-CRYPTO-100", 1, model.SeverityHigh, "", model.Fingerprint{}),
		findingsTestAsset(model.CryptoAssetSigningScheme, "signing.txt", 1, "RG-CRYPTO-110", 1, model.SeverityHigh, "", model.Fingerprint{}),
		findingsTestAsset(model.CryptoAssetProtocol, "protocol.txt", 1, "RG-CRYPTO-033", 1, model.SeverityHigh, "TLS", model.Fingerprint{}),
	}
	derived := findingsTestAsset(model.CryptoAssetPublicKey, "", 0, "RG-CRYPTO-020", 1, model.SeverityMedium, "P-256", model.Fingerprint{Scheme: model.FingerprintSchemeSHA256SPKI, Value: "derived-digest"})
	derived.Occurrences = nil
	assets = append(assets, derived)
	assets[4].Bundle = &model.BundleInfo{Count: 12, DeprecatedMembers: 2}

	got := Findings(&model.CryptoInventory{Assets: assets})
	if len(got) != 5 {
		t.Fatalf("Findings() returned %d findings, want 5", len(got))
	}
	wantPaths := map[string]bool{
		"cert.pem":       true,
		"private.pem":    true,
		"public.pem":     true,
		"parameters.pem": true,
		"bundle.pem":     true,
	}
	for _, finding := range got {
		if !wantPaths[finding.Path] {
			t.Errorf("finding path = %q, want an eligible asset path", finding.Path)
		}
		delete(wantPaths, finding.Path)
	}
	if len(wantPaths) != 0 {
		t.Errorf("missing findings for paths: %v", wantPaths)
	}
}

func TestFindings_OnePerOccurrence(t *testing.T) {
	asset := findingsTestAsset(model.CryptoAssetCertificate, "first.pem", 3, "RG-CRYPTO-021", 1, model.SeverityHigh, "RSA-2048", model.Fingerprint{Scheme: model.FingerprintSchemeSHA256Cert, Value: "shared-digest"})
	asset.Occurrences = []model.Occurrence{
		{Path: "second.pem", Line: 7},
		{Path: "first.pem", Line: 3},
	}

	got := Findings(&model.CryptoInventory{Assets: []model.CryptoAsset{asset}})
	if len(got) != 2 {
		t.Fatalf("Findings() returned %d findings, want 2", len(got))
	}
	if got[0].Path != "first.pem" || got[0].Line != 3 || got[1].Path != "second.pem" || got[1].Line != 7 {
		t.Errorf("finding occurrences = %+v, want first.pem:3 and second.pem:7", got)
	}
}

func TestFindings_PassProducesNone(t *testing.T) {
	asset := findingsTestAsset(model.CryptoAssetCertificate, "pass.pem", 1, "RG-CRYPTO-001", 1, "pass", "RSA-2048", model.Fingerprint{Scheme: model.FingerprintSchemeSHA256Cert, Value: "pass-digest"})

	got := Findings(&model.CryptoInventory{Assets: []model.CryptoAsset{asset}})
	if len(got) != 0 {
		t.Fatalf("Findings() returned %d findings for pass severity, want none", len(got))
	}
}

func TestFindings_CiteRuleIDAndVersion(t *testing.T) {
	asset := findingsTestAsset(model.CryptoAssetPrivateKey, "key.pem", 2, "RG-CRYPTO-030", 4, model.SeverityHigh, "RSA-1024", model.Fingerprint{Scheme: model.FingerprintSchemeSHA256SPKI, Value: "key-digest"})

	got := Findings(&model.CryptoInventory{Assets: []model.CryptoAsset{asset}})
	if len(got) != 1 {
		t.Fatalf("Findings() returned %d findings, want 1", len(got))
	}
	if got[0].ID != "RG-CRYPTO-030" || got[0].RuleID != "RG-CRYPTO-030" || got[0].RuleVersion != 4 {
		t.Errorf("finding rule citation = %+v, want RG-CRYPTO-030 version 4", got[0])
	}
	if got[0].Category != model.CategoryCrypto || got[0].Autofixable {
		t.Errorf("finding category or autofixable flag = %q, %t; want crypto and false", got[0].Category, got[0].Autofixable)
	}
}

func TestFindings_EvidenceIsFingerprintString(t *testing.T) {
	fingerprinted := findingsTestAsset(model.CryptoAssetCertificate, "cert.pem", 1, "RG-CRYPTO-021", 1, model.SeverityHigh, "RSA-2048", model.Fingerprint{Scheme: model.FingerprintSchemeSHA256Cert, Value: "abcd1234"})
	unfingerprinted := findingsTestAsset(model.CryptoAssetPrivateKey, "encrypted.pem", 1, "RG-CRYPTO-090", 1, model.SeverityLow, "", model.Fingerprint{Scheme: model.FingerprintSchemeNone})

	got := Findings(&model.CryptoInventory{Assets: []model.CryptoAsset{fingerprinted, unfingerprinted}})
	if len(got) != 2 {
		t.Fatalf("Findings() returned %d findings, want 2", len(got))
	}
	byPath := make(map[string]model.Finding, len(got))
	for _, finding := range got {
		byPath[finding.Path] = finding
	}
	if byPath["cert.pem"].Evidence != "sha256-cert:abcd1234" {
		t.Errorf("fingerprinted evidence = %q, want sha256-cert:abcd1234", byPath["cert.pem"].Evidence)
	}
	if byPath["encrypted.pem"].Evidence != "" {
		t.Errorf("unfingerprinted evidence = %q, want empty evidence", byPath["encrypted.pem"].Evidence)
	}
}

func TestFindings_EmptyEvidenceOmitsSARIFCryptoFingerprint(t *testing.T) {
	asset := findingsTestAsset(model.CryptoAssetPrivateKey, "encrypted.p12", 1, "RG-CRYPTO-090", 1, model.SeverityHigh, "", model.Fingerprint{Scheme: model.FingerprintSchemeNone})
	findings := Findings(&model.CryptoInventory{Assets: []model.CryptoAsset{asset}})
	if len(findings) != 1 {
		t.Fatalf("findings = %+v, want one finding", findings)
	}

	outputPath := filepath.Join(t.TempDir(), "result.sarif")
	if err := report.NewReporter("sarif", outputPath).Write(&model.ScanResult{Findings: findings}); err != nil {
		t.Fatalf("write SARIF: %v", err)
	}
	data, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatalf("read SARIF: %v", err)
	}
	var document struct {
		Runs []struct {
			Results []struct {
				PartialFingerprints map[string]string `json:"partialFingerprints"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(data, &document); err != nil {
		t.Fatalf("decode SARIF: %v", err)
	}
	if len(document.Runs) != 1 || len(document.Runs[0].Results) != 1 {
		t.Fatalf("SARIF results = %#v, want one result", document.Runs)
	}
	if _, ok := document.Runs[0].Results[0].PartialFingerprints["releaseguardCryptoFingerprint/v1"]; ok {
		t.Error("SARIF contains a crypto fingerprint for a finding without fingerprint evidence")
	}
}

func TestFindings_PanicsWhenRuleIsMissing(t *testing.T) {
	asset := findingsTestAsset(model.CryptoAssetCertificate, "input-marker.pem", 1, "RG-CRYPTO-021", 1, model.SeverityHigh, "RSA-2048", model.Fingerprint{Scheme: model.FingerprintSchemeSHA256Cert, Value: "digest"})
	asset.Classification.Rule = nil
	asset.Occurrences = nil
	if got := Findings(&model.CryptoInventory{Assets: []model.CryptoAsset{asset}}); len(got) != 0 {
		t.Fatalf("Findings() without occurrences = %v, want no findings", got)
	}
	asset.Occurrences = []model.Occurrence{{Path: "input-marker.pem", Line: 1}}

	assertFindingsPanic(t, &model.CryptoInventory{Assets: []model.CryptoAsset{asset}}, "crypto finding classification requires a rule")
}

func TestFindings_PanicsWhenSeverityIsMissing(t *testing.T) {
	asset := findingsTestAsset(model.CryptoAssetPrivateKey, "input-marker.pem", 1, "RG-CRYPTO-020", 1, "", "P-256", model.Fingerprint{Scheme: model.FingerprintSchemeSHA256SPKI, Value: "digest"})

	assertFindingsPanic(t, &model.CryptoInventory{Assets: []model.CryptoAsset{asset}}, "crypto finding classification requires a severity")
}

func TestFindings_NilInventoryReturnsNone(t *testing.T) {
	if got := Findings(nil); len(got) != 0 {
		t.Fatalf("Findings(nil) = %v, want no findings", got)
	}
}

func TestFindings_MessageRendersBothTransitionYears(t *testing.T) {
	asset := findingsTestAsset(model.CryptoAssetCertificate, "dated.pem", 1, "RG-CRYPTO-021", 1, model.SeverityHigh, "RSA-2048", model.Fingerprint{Scheme: model.FingerprintSchemeSHA256Cert, Value: "digest"})
	asset.Classification.Transition = &model.TransitionDates{DeprecatedAfter: 2030, DisallowedAfter: 2035}

	got := Findings(&model.CryptoInventory{Assets: []model.CryptoAsset{asset}})
	want := "certificate RSA-2048: classical-priority (key-exchange), RG-CRYPTO-021@1, deprecated after 2030, disallowed after 2035"
	if len(got) != 1 || got[0].Message != want {
		t.Fatalf("dated message = %+v, want %q", got, want)
	}
}

func TestFindings_MessageRendersOnlyDisallowedYear(t *testing.T) {
	asset := findingsTestAsset(model.CryptoAssetCertificate, "dated.pem", 1, "RG-CRYPTO-021", 1, model.SeverityHigh, "RSA-2048", model.Fingerprint{Scheme: model.FingerprintSchemeSHA256Cert, Value: "digest"})
	asset.Classification.Transition = &model.TransitionDates{DisallowedAfter: 2035}

	got := Findings(&model.CryptoInventory{Assets: []model.CryptoAsset{asset}})
	want := "certificate RSA-2048: classical-priority (key-exchange), RG-CRYPTO-021@1, disallowed after 2035"
	if len(got) != 1 || got[0].Message != want {
		t.Fatalf("dated message = %+v, want %q", got, want)
	}
}

func TestFindings_EmptyUsageRendersUndetermined(t *testing.T) {
	asset := findingsTestAsset(model.CryptoAssetCertificate, "unknown-use.pem", 1, "RG-CRYPTO-020", 1, model.SeverityMedium, "RSA-2048", model.Fingerprint{Scheme: model.FingerprintSchemeSHA256Cert, Value: "digest"})
	asset.Classification.Usage = ""

	got := Findings(&model.CryptoInventory{Assets: []model.CryptoAsset{asset}})
	want := "certificate RSA-2048: classical-priority (undetermined), RG-CRYPTO-020@1"
	if len(got) != 1 || got[0].Message != want {
		t.Fatalf("empty-usage message = %+v, want %q", got, want)
	}
}

func TestFindings_MessageMatchesAllowedFormats(t *testing.T) {
	const marker = "subject-marker-7f2a"
	root := t.TempDir()
	key := cbomtest.GenRSA(t, 2048)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: marker},
		NotBefore:             time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(2040, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		BasicConstraintsValid: true,
	}
	certificateDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create generated certificate: %v", err)
	}
	artifact := writeInventoryArtifact(t, root, "cert.pem", encodePEMForInventoryTest("CERTIFI"+"CATE", certificateDER), "text/plain")
	inventory := inventoryForTest(t, root, []model.Artifact{artifact})
	assets := append([]model.CryptoAsset(nil), inventory.Assets...)

	parameters := findingsTestAsset(model.CryptoAssetParameters, "parameters.pem", 1, "RG-CRYPTO-035", 2, model.SeverityHigh, "DH-2048", model.Fingerprint{Scheme: model.FingerprintSchemeSHA256Params, Value: "params-digest"})
	parameters.Classification.Class = model.CryptoClassDeprecated
	parameters.Classification.Usage = model.CryptoUsageNotApplicable
	assets = append(assets, parameters)

	unclassified := findingsTestAsset(model.CryptoAssetPublicKey, "unknown.pem", 1, "RG-CRYPTO-090", 1, model.SeverityLow, "", model.Fingerprint{Scheme: model.FingerprintSchemeNone})
	unclassified.Algorithm = nil
	unclassified.Classification.Class = model.CryptoClassUnclassified
	unclassified.Classification.Usage = model.CryptoUsageUndetermined
	for _, asset := range inventory.Assets {
		if asset.Kind == model.CryptoAssetCertificate {
			unclassified.Classification.Transition = asset.Classification.Transition
			break
		}
	}
	if unclassified.Classification.Transition == nil || (unclassified.Classification.Transition.DeprecatedAfter == 0 && unclassified.Classification.Transition.DisallowedAfter == 0) {
		t.Fatal("generated certificate classification has no transition dates to exercise suppression")
	}
	assets = append(assets, unclassified)

	bundle := findingsTestAsset(model.CryptoAssetCertificateBundle, "roots.pem", 1, "RG-CRYPTO-040", 1, model.SeverityMedium, "", model.Fingerprint{Scheme: model.FingerprintSchemeSHA256Bundle, Value: "bundle-digest"})
	bundle.Bundle = &model.BundleInfo{Count: 12, DeprecatedMembers: 3}
	assets = append(assets, bundle)

	got := Findings(&model.CryptoInventory{Assets: assets})
	normalFormat := regexp.MustCompile(`^(?:certificate|private-key|public-key|parameters) [^:]+: [a-z-]+(?: \((?:signature|key-exchange|undetermined)\))?, RG-CRYPTO-[0-9]{3}@[0-9]+(?:, deprecated after [0-9]{4})?(?:, disallowed after [0-9]{4})?$`)
	bundleFormat := regexp.MustCompile(`^certificate-bundle: [0-9]+ certificates, [0-9]+ deprecated, RG-CRYPTO-[0-9]{3}@[0-9]+$`)
	if len(got) != 4 {
		t.Fatalf("Findings() returned %d findings, want 4", len(got))
	}
	for _, finding := range got {
		pattern := normalFormat
		if finding.Path == "roots.pem" {
			pattern = bundleFormat
		}
		if !pattern.MatchString(finding.Message) {
			t.Errorf("message for %s = %q, does not match its allowed format", finding.Path, finding.Message)
		}
		if strings.Contains(finding.Message, marker) {
			t.Errorf("message for %s contains certificate subject text", finding.Path)
		}
		if finding.Path == "unknown.pem" && (strings.Contains(finding.Message, "deprecated after") || strings.Contains(finding.Message, "disallowed after")) {
			t.Errorf("unclassified message contains transition dates: %q", finding.Message)
		}
		if finding.Path == "parameters.pem" && strings.Contains(finding.Message, "(") {
			t.Errorf("not-applicable usage appears in message: %q", finding.Message)
		}
	}
	if gotByPath(t, got, "roots.pem").Message != "certificate-bundle: 12 certificates, 3 deprecated, RG-CRYPTO-040@1" {
		t.Errorf("bundle message = %q, want its inventory counts and rule", gotByPath(t, got, "roots.pem").Message)
	}
}

func TestFindings_RSACertAndECKeyFixtureSet(t *testing.T) {
	root := t.TempDir()
	rsaKey := cbomtest.GenRSA(t, 2048)
	_, _, certificateDER := cbomtest.SelfSignedCert(t, rsaKey)
	certificateArtifact := writeInventoryArtifact(t, root, "certs/server.pem", encodePEMForInventoryTest("CERTIFI"+"CATE", certificateDER), "text/plain")

	ecdsaKey := cbomtest.GenECDSA(t, elliptic.P256())
	privateDER, err := x509.MarshalECPrivateKey(ecdsaKey)
	if err != nil {
		t.Fatalf("marshal generated EC key: %v", err)
	}
	keyArtifact := writeInventoryArtifact(t, root, "keys/signing.pem", encodePEMForInventoryTest("EC "+"PRIVATE KEY", privateDER), "text/plain")

	inventory := inventoryForTest(t, root, []model.Artifact{certificateArtifact, keyArtifact})
	got := Findings(inventory)
	if len(got) != 2 {
		t.Fatalf("Findings() returned %d findings, want 2", len(got))
	}
	if got[0].ID != "RG-CRYPTO-021" || got[0].RuleID != "RG-CRYPTO-021" || got[0].Severity != model.SeverityHigh || got[0].Path != "certs/server.pem" || got[0].Line != 1 || !strings.HasPrefix(got[0].Evidence, "sha256-cert:") {
		t.Errorf("RSA certificate finding = %+v, want high RG-CRYPTO-021 at certs/server.pem with certificate fingerprint", got[0])
	}
	if got[1].ID != "RG-CRYPTO-020" || got[1].RuleID != "RG-CRYPTO-020" || got[1].Severity != model.SeverityMedium || got[1].Path != "keys/signing.pem" || got[1].Line != 1 || !strings.HasPrefix(got[1].Evidence, "sha256-spki:") {
		t.Errorf("EC key finding = %+v, want medium RG-CRYPTO-020 at keys/signing.pem with SPKI fingerprint", got[1])
	}
}

func TestFindings_OnePerBundle_MessageHasCounts(t *testing.T) {
	asset := findingsTestAsset(model.CryptoAssetCertificateBundle, "roots-a.pem", 0, "RG-CRYPTO-040", 1, model.SeverityHigh, "", model.Fingerprint{Scheme: model.FingerprintSchemeSHA256Bundle, Value: "bundle-digest"})
	asset.Bundle = &model.BundleInfo{Count: 17, DeprecatedMembers: 4}
	asset.Occurrences = []model.Occurrence{{Path: "roots-b.pem"}, {Path: "roots-a.pem"}}

	got := Findings(&model.CryptoInventory{Assets: []model.CryptoAsset{asset}})
	if len(got) != 2 {
		t.Fatalf("Findings() returned %d findings, want one for each bundle occurrence", len(got))
	}
	wantMessage := "certificate-bundle: 17 certificates, 4 deprecated, RG-CRYPTO-040@1"
	for _, finding := range got {
		if finding.Message != wantMessage {
			t.Errorf("bundle message = %q, want %q", finding.Message, wantMessage)
		}
	}
	if got[0].Path != "roots-a.pem" || got[1].Path != "roots-b.pem" {
		t.Errorf("bundle paths = [%s, %s], want sorted occurrences", got[0].Path, got[1].Path)
	}
}

func TestFindings_Sorted(t *testing.T) {
	assets := []model.CryptoAsset{
		findingsTestAsset(model.CryptoAssetCertificate, "z.pem", 1, "RG-CRYPTO-021", 1, model.SeverityHigh, "Zulu-2048", model.Fingerprint{Scheme: model.FingerprintSchemeSHA256Cert, Value: "z"}),
		findingsTestAsset(model.CryptoAssetCertificate, "a.pem", 2, "RG-CRYPTO-021", 1, model.SeverityHigh, "RSA-2048", model.Fingerprint{Scheme: model.FingerprintSchemeSHA256Cert, Value: "b"}),
		findingsTestAsset(model.CryptoAssetCertificate, "a.pem", 1, "RG-CRYPTO-021", 1, model.SeverityHigh, "RSA-2048", model.Fingerprint{Scheme: model.FingerprintSchemeSHA256Cert, Value: "c"}),
		findingsTestAsset(model.CryptoAssetPrivateKey, "a.pem", 1, "RG-CRYPTO-020", 1, model.SeverityMedium, "P-256", model.Fingerprint{Scheme: model.FingerprintSchemeSHA256SPKI, Value: "a"}),
		findingsTestAsset(model.CryptoAssetCertificate, "a.pem", 1, "RG-CRYPTO-021", 1, model.SeverityHigh, "Zulu-2048", model.Fingerprint{Scheme: model.FingerprintSchemeSHA256Cert, Value: "same"}),
		findingsTestAsset(model.CryptoAssetCertificate, "a.pem", 1, "RG-CRYPTO-021", 1, model.SeverityHigh, "Alpha-2048", model.Fingerprint{Scheme: model.FingerprintSchemeSHA256Cert, Value: "same"}),
	}

	got := Findings(&model.CryptoInventory{Assets: assets})
	want := []string{
		"a.pem:1:RG-CRYPTO-020:sha256-spki:a",
		"a.pem:1:RG-CRYPTO-021:sha256-cert:c",
		"a.pem:1:RG-CRYPTO-021:sha256-cert:same",
		"a.pem:1:RG-CRYPTO-021:sha256-cert:same",
		"a.pem:2:RG-CRYPTO-021:sha256-cert:b",
		"z.pem:1:RG-CRYPTO-021:sha256-cert:z",
	}
	if len(got) != len(want) {
		t.Fatalf("Findings() returned %d findings, want %d", len(got), len(want))
	}
	for index, finding := range got {
		key := finding.Path + ":" + strconv.Itoa(finding.Line) + ":" + finding.ID + ":" + finding.Evidence
		if key != want[index] {
			t.Errorf("finding %d sort key = %q, want %q", index, key, want[index])
		}
	}
	if !strings.Contains(got[2].Message, "Alpha-2048") || !strings.Contains(got[3].Message, "Zulu-2048") {
		t.Errorf("findings with equal primary sort keys are not deterministic: %q, %q", got[2].Message, got[3].Message)
	}
}

func findingsTestAsset(kind model.CryptoAssetKind, path string, line int, ruleID string, version int, severity, algorithm string, fingerprint model.Fingerprint) model.CryptoAsset {
	ref := "occurrence/" + path
	if fingerprint.Scheme != "" && fingerprint.Scheme != model.FingerprintSchemeNone && fingerprint.Value != "" {
		ref = "crypto/" + string(kind) + "/" + string(fingerprint.Scheme) + ":" + fingerprint.Value
	}
	asset := model.CryptoAsset{
		Ref:         ref,
		Kind:        kind,
		Fingerprint: fingerprint,
		Classification: model.Classification{
			Class:    model.CryptoClassClassicalPriority,
			Usage:    model.CryptoUsageKeyExchange,
			Rule:     &model.RuleRef{ID: ruleID, Version: version},
			Severity: severity,
		},
		Occurrences: []model.Occurrence{{Path: path, Line: line}},
	}
	if algorithm != "" {
		asset.Algorithm = &model.AlgorithmDescriptor{Name: algorithm}
	}
	return asset
}

func gotByPath(t *testing.T, findings []model.Finding, path string) model.Finding {
	t.Helper()
	for _, finding := range findings {
		if finding.Path == path {
			return finding
		}
	}
	t.Fatalf("no finding for %q", path)
	return model.Finding{}
}

func assertFindingsPanic(t *testing.T, inventory *model.CryptoInventory, want string) {
	t.Helper()
	defer func() {
		got := recover()
		message, ok := got.(string)
		if !ok || message != want {
			t.Fatalf("panic = %#v, want fixed message %q", got, want)
		}
	}()
	Findings(inventory)
}
