package cbom

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"strings"
	"testing"
	"time"

	cyclonedx "github.com/CycloneDX/cyclonedx-go"
	"github.com/Helixar-AI/ReleaseGuard/internal/cbom/cbomtest"
	"github.com/Helixar-AI/ReleaseGuard/internal/cdx"
	"github.com/Helixar-AI/ReleaseGuard/internal/cdx/cdxtest"
	"github.com/Helixar-AI/ReleaseGuard/internal/config"
	"github.com/Helixar-AI/ReleaseGuard/internal/model"
)

func TestBOM_ValidatesAgainstSchema(t *testing.T) {
	inventory, catalogue := bomTestInventory(t)
	inventory.Assets[0].Fingerprint.Value = strings.Repeat("a", 64)
	doc := encodeBOMWithMetaTest(t, BuildBOM(inventory, catalogue, cdx.Meta{
		ToolVersion: "1.2.3",
		ProjectName: "example",
	}), cdx.Meta{})
	cdxtest.Validate(t, doc)
}

func TestBOM_CryptoComponentsHaveTypeCryptographicAsset(t *testing.T) {
	inventory, catalogue := bomTestInventory(t)
	bom := BuildBOM(inventory, catalogue, cdx.Meta{})
	for _, component := range *bom.Components {
		if component.Type != cyclonedx.ComponentTypeLibrary && component.Type != cyclonedx.ComponentTypeCryptographicAsset {
			t.Errorf("component %q type = %q, want cryptographic-asset", component.BOMRef, component.Type)
		}
	}
	if len(*bom.Components) == 0 {
		t.Fatal("BuildBOM() emitted no components")
	}
}

func TestBOM_CertificateProperties(t *testing.T) {
	inventory, catalogue := bomTestInventory(t)
	bom := BuildBOM(inventory, catalogue, cdx.Meta{})
	certificate := componentByRef(t, bom, "crypto/certificate/sha256:cert-digest")
	properties := certificate.CryptoProperties.CertificateProperties
	if properties == nil {
		t.Fatal("certificate properties are missing")
	}
	if properties.SubjectName != "CN=generated certificate" || properties.IssuerName != "CN=generated issuer" {
		t.Errorf("certificate names = (%q, %q)", properties.SubjectName, properties.IssuerName)
	}
	if properties.NotValidBefore != "2025-01-02T03:04:05Z" || properties.NotValidAfter != "2035-06-07T08:09:10Z" {
		t.Errorf("certificate dates = (%q, %q)", properties.NotValidBefore, properties.NotValidAfter)
	}
	if properties.CertificateFormat != "X.509" || properties.CertificateExtension != "pem" {
		t.Errorf("certificate format and extension = (%q, %q)", properties.CertificateFormat, properties.CertificateExtension)
	}
	if properties.SignatureAlgorithmRef != "crypto/algorithm/sha1-rsa" {
		t.Errorf("signatureAlgorithmRef = %q", properties.SignatureAlgorithmRef)
	}
	if properties.SubjectPublicKeyRef != "crypto/key/public/sha256:spki-digest" {
		t.Errorf("subjectPublicKeyRef = %q", properties.SubjectPublicKeyRef)
	}
	if certificate.Hashes == nil || len(*certificate.Hashes) != 1 || (*certificate.Hashes)[0] != (cyclonedx.Hash{Algorithm: cyclonedx.HashAlgoSHA256, Value: "cert-digest"}) {
		t.Errorf("certificate hashes = %#v", certificate.Hashes)
	}
	if certificate.Evidence == nil || certificate.Evidence.Occurrences == nil || len(*certificate.Evidence.Occurrences) != 1 {
		t.Fatalf("certificate occurrences = %#v", certificate.Evidence)
	}
	occurrence := (*certificate.Evidence.Occurrences)[0]
	if occurrence.Location != "certs/certificate.pem" || occurrence.Line == nil || *occurrence.Line != 4 {
		t.Errorf("certificate occurrence = %#v", occurrence)
	}
}

func TestBOM_CertificateKeyRef(t *testing.T) {
	inventory, catalogue := bomTestInventory(t)
	bom := BuildBOM(inventory, catalogue, cdx.Meta{})
	certificate := componentByRef(t, bom, "crypto/certificate/sha256:cert-digest")
	publicKeyRef := string(certificate.CryptoProperties.CertificateProperties.SubjectPublicKeyRef)
	publicKey := componentByRef(t, bom, publicKeyRef)
	if publicKey.CryptoProperties == nil || publicKey.CryptoProperties.AssetType != cyclonedx.CryptoAssetTypeRelatedCryptoMaterial {
		t.Fatalf("derived public key crypto properties = %#v", publicKey.CryptoProperties)
	}
	if publicKey.CryptoProperties.RelatedCryptoMaterialProperties.Type != cyclonedx.RelatedCryptoMaterialTypePublicKey {
		t.Errorf("derived key type = %q", publicKey.CryptoProperties.RelatedCryptoMaterialProperties.Type)
	}
}

func TestBOM_KeyProperties_ValueNeverSet(t *testing.T) {
	inventory, catalogue := bomTestInventory(t)
	bom := BuildBOM(inventory, catalogue, cdx.Meta{})
	doc := encodeBOMTest(t, bom)
	var encoded struct {
		Components []struct {
			CryptoProperties struct {
				Related map[string]json.RawMessage `json:"relatedCryptoMaterialProperties"`
			} `json:"cryptoProperties"`
		} `json:"components"`
	}
	if err := json.Unmarshal(doc, &encoded); err != nil {
		t.Fatal(err)
	}
	for _, component := range encoded.Components {
		if len(component.CryptoProperties.Related) == 0 {
			continue
		}
		if _, exists := component.CryptoProperties.Related["value"]; exists {
			t.Fatal("related crypto material includes a value")
		}
	}
	privateKey := componentByRef(t, bom, "crypto/private-key/none:keys/private.pem#1")
	privateProperties := privateKey.CryptoProperties.RelatedCryptoMaterialProperties
	if privateProperties == nil || privateProperties.Type != cyclonedx.RelatedCryptoMaterialTypePrivateKey || privateProperties.Size == nil || *privateProperties.Size != 2048 || privateProperties.Format != "PEM" {
		t.Fatalf("private key properties = %#v", privateProperties)
	}
	if privateProperties.AlgorithmRef != "crypto/algorithm/rsa-2048" || privateProperties.SecuredBy == nil || privateProperties.SecuredBy.Mechanism != "Software" {
		t.Errorf("private key algorithm/security = (%q, %#v)", privateProperties.AlgorithmRef, privateProperties.SecuredBy)
	}
	publicKey := componentByRef(t, bom, "crypto/key/public/sha256:spki-digest")
	publicProperties := publicKey.CryptoProperties.RelatedCryptoMaterialProperties
	if publicProperties == nil || publicProperties.ID != "sha256:spki-digest" || publicProperties.AlgorithmRef != "crypto/algorithm/p-256" {
		t.Errorf("public key properties = %#v", publicProperties)
	}
}

func TestBOM_EncodedDocumentContainsNoPrivateKeyMaterial(t *testing.T) {
	key := cbomtest.GenRSA(t, 1024)
	material, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal("marshal generated test key")
	}
	inventory, catalogue := bomTestInventory(t)
	doc := encodeBOMTest(t, BuildBOM(inventory, catalogue, cdx.Meta{}))
	if cbomtest.ScanForNeedles(string(doc), cbomtest.LeakNeedles(material)) {
		t.Fatal("encoded BOM contains generated private key material")
	}
}

func TestBOM_UnfingerprintedAssetsKeepOccurrenceReferences(t *testing.T) {
	inventory, catalogue := bomTestInventory(t)
	bom := BuildBOM(inventory, catalogue, cdx.Meta{})
	component := componentByRef(t, bom, "crypto/private-key/none:keys/private.pem#1")
	if component.BOMRef != inventory.Assets[1].Ref {
		t.Errorf("unfingerprinted key bom-ref = %q, want occurrence reference %q", component.BOMRef, inventory.Assets[1].Ref)
	}
}

func TestBOM_AlgorithmComponentsFromAllFiveSources(t *testing.T) {
	inventory, catalogue := bomTestInventory(t)
	bom := BuildBOM(inventory, catalogue, cdx.Meta{})
	for _, ref := range []string{
		"crypto/algorithm/x25519",
		"crypto/algorithm/sha1-rsa",
		"crypto/algorithm/ml-dsa-65",
		"crypto/algorithm/ml-kem-768",
		"crypto/algorithm/ecdsa-sha2-256-nistp256",
	} {
		componentByRef(t, bom, ref)
	}
}

func TestBOM_AlgorithmProperties_NoCryptoFunctions(t *testing.T) {
	inventory, catalogue := bomTestInventory(t)
	bom := BuildBOM(inventory, catalogue, cdx.Meta{})
	component := componentByRef(t, bom, "crypto/algorithm/rsa-2048")
	algorithm := component.CryptoProperties.AlgorithmProperties
	if algorithm == nil {
		t.Fatal("algorithm properties are missing")
	}
	if algorithm.CryptoFunctions != nil {
		t.Errorf("algorithm crypto functions = %v, want none", *algorithm.CryptoFunctions)
	}
	if algorithm.Primitive != cyclonedx.CryptoPrimitiveSignature {
		t.Errorf("RSA primitive from signature usage = %q, want signature", algorithm.Primitive)
	}
}

func TestBOM_AlgorithmPrimitiveUsesCatalogueWhenUsageUndetermined(t *testing.T) {
	inventory, catalogue := bomTestInventory(t)
	descriptor, ok := catalogue.AlgorithmByName("ML-KEM-768")
	if !ok {
		t.Fatal("catalogue has no ML-KEM-768 descriptor")
	}
	inventory.Assets = append(inventory.Assets, model.CryptoAsset{
		Ref: "crypto/private-key/none:keys/kem.pem#1", Kind: model.CryptoAssetPrivateKey,
		Name: descriptor.Name, Algorithm: &descriptor,
		Key:            &model.KeyInfo{Type: "PRIVATE KEY", Format: "PEM"},
		Classification: model.Classification{Class: descriptor.Class, Usage: model.CryptoUsageUndetermined},
		Detection:      model.CryptoDetectionParsed,
	})
	bom := BuildBOM(inventory, catalogue, cdx.Meta{})
	component := componentByRef(t, bom, "crypto/algorithm/ml-kem-768")
	if got := component.CryptoProperties.AlgorithmProperties.Primitive; got != cyclonedx.CryptoPrimitiveKEM {
		t.Errorf("undetermined usage primitive = %q, want catalogue primitive kem", got)
	}
}

func TestBOM_AlgorithmPrimitiveUsesKeyExchangeUsage(t *testing.T) {
	inventory, catalogue := bomTestInventory(t)
	curve, ok := catalogue.EC("P-384")
	if !ok {
		t.Fatal("catalogue has no P-384 descriptor")
	}
	inventory.Assets = append(inventory.Assets, model.CryptoAsset{
		Ref: "crypto/private-key/none:keys/exchange.pem#1", Kind: model.CryptoAssetPrivateKey,
		Name: curve.Name, Algorithm: &curve,
		Key:            &model.KeyInfo{Type: "PRIVATE KEY", Format: "PEM"},
		Classification: model.Classification{Class: curve.Class, Usage: model.CryptoUsageKeyExchange},
		Detection:      model.CryptoDetectionParsed,
	})
	bom := BuildBOM(inventory, catalogue, cdx.Meta{})
	component := componentByRef(t, bom, "crypto/algorithm/p-384")
	if got := component.CryptoProperties.AlgorithmProperties.Primitive; got != cyclonedx.CryptoPrimitiveKeyAgree {
		t.Errorf("key-exchange usage primitive = %q, want key-agree", got)
	}
}

func TestBOM_ConflictingAlgorithmUsagesKeepCataloguePrimitive(t *testing.T) {
	inventory, catalogue := bomTestInventory(t)
	curve, ok := catalogue.EC("P-256")
	if !ok {
		t.Fatal("catalogue has no P-256 descriptor")
	}
	inventory.Assets = append(inventory.Assets, model.CryptoAsset{
		Ref: "crypto/private-key/none:keys/exchange-p256.pem#1", Kind: model.CryptoAssetPrivateKey,
		Name: curve.Name, Algorithm: &curve,
		Key:            &model.KeyInfo{Type: "PRIVATE KEY", Format: "PEM"},
		Classification: model.Classification{Class: curve.Class, Usage: model.CryptoUsageKeyExchange},
		Detection:      model.CryptoDetectionParsed,
	})
	bom := BuildBOM(inventory, catalogue, cdx.Meta{})
	component := componentByRef(t, bom, "crypto/algorithm/p-256")
	if got := component.CryptoProperties.AlgorithmProperties.Primitive; got != cyclonedx.CryptoPrimitiveOther {
		t.Errorf("primitive for conflicting usages = %q, want catalogue primitive other", got)
	}
}

func TestBOM_UnknownAlgorithmUsesUnknownPrimitive(t *testing.T) {
	inventory, catalogue := bomTestInventory(t)
	bundle := *inventory.Assets[4].Bundle
	bundle.ByAlgorithm = append(bundle.ByAlgorithm, model.NameCount{Name: "vendor-unknown", Count: 1})
	inventory.Assets[4].Bundle = &bundle
	bom := BuildBOM(inventory, catalogue, cdx.Meta{})
	component := componentByRef(t, bom, "crypto/algorithm/vendor-unknown")
	if got := component.CryptoProperties.AlgorithmProperties.Primitive; got != cyclonedx.CryptoPrimitiveUnknown {
		t.Errorf("unknown algorithm primitive = %q, want unknown", got)
	}
	assertHasProperty(t, component.Properties, "releaseguard:cbom:class", string(model.CryptoClassUnclassified))
}

func TestBOM_SignatureAlgorithmClassifiedByHashOnly(t *testing.T) {
	inventory, catalogue := bomTestInventory(t)
	certificate := inventory.Assets[0]
	certificate.Ref = "crypto/certificate/sha256:second-cert-digest"
	certificate.Fingerprint.Value = "second-cert-digest"
	certificate.SignatureAlgorithm = "SHA256-RSA"
	certificate.Certificate = &model.CertificateInfo{Subject: "CN=second certificate", Format: "DER"}
	inventory.Assets = append(inventory.Assets, certificate)
	bom := BuildBOM(inventory, catalogue, cdx.Meta{})
	if got := propertyValues(componentByRef(t, bom, "crypto/algorithm/sha1-rsa"), "releaseguard:cbom:class"); !bomContainsString(got, string(model.CryptoClassDeprecated)) {
		t.Errorf("SHA-1 signature class property = %v, want deprecated", got)
	}
	sha256 := componentByRef(t, bom, "crypto/algorithm/sha256-rsa")
	if got := propertyValues(sha256, "releaseguard:cbom:class"); !bomContainsString(got, string(model.CryptoClassUnclassified)) {
		t.Errorf("SHA-256 signature class property = %v, want unclassified", got)
	}
	if got := propertyValues(sha256, "releaseguard:cbom:note"); !bomContainsString(got, string(model.CryptoNoteSignerKeySizeUnknown)) {
		t.Errorf("SHA-256 signature notes = %v, want signer-key-size-unknown", got)
	}
}

func TestBOM_ParametersComponent(t *testing.T) {
	inventory, catalogue := bomTestInventory(t)
	bom := BuildBOM(inventory, catalogue, cdx.Meta{})
	component := componentByRef(t, bom, "crypto/parameters/sha256:parameters-digest")
	properties := component.CryptoProperties.RelatedCryptoMaterialProperties
	if properties == nil || properties.Type != cyclonedx.RelatedCryptoMaterialTypeOther || properties.Size == nil || *properties.Size != 2048 {
		t.Fatalf("parameters properties = %#v", properties)
	}
	if properties.Format != "PEM (DH parameters)" || properties.AlgorithmRef != "crypto/algorithm/dh-2048" {
		t.Errorf("parameters format/ref = (%q, %q)", properties.Format, properties.AlgorithmRef)
	}
}

func TestBOM_BundleComponent_CountsInProperties(t *testing.T) {
	inventory, catalogue := bomTestInventory(t)
	bom := BuildBOM(inventory, catalogue, cdx.Meta{})
	component := componentByRef(t, bom, "crypto/bundle/sha256:bundle-digest")
	for _, want := range []struct{ name, value string }{
		{"releaseguard:cbom:bundle:count", "5"},
		{"releaseguard:cbom:bundle:unparsed", "1"},
		{"releaseguard:cbom:bundle:deprecatedMembers", "1"},
		{"releaseguard:cbom:bundle:algorithm", "ML-DSA-65:3"},
		{"releaseguard:cbom:bundle:class", "classical-priority:4"},
	} {
		assertHasProperty(t, component.Properties, want.name, want.value)
	}
}

func TestBOM_LibraryProvidesAlgorithms(t *testing.T) {
	inventory, catalogue := bomTestInventory(t)
	bom := BuildBOM(inventory, catalogue, cdx.Meta{})
	library := "pkg:golang/example.org/crypto@1.2.3"
	dependency := dependencyByRef(t, bom, library)
	if dependency.Provides == nil || !bomContainsString(*dependency.Provides, "crypto/algorithm/ml-kem-768") {
		t.Errorf("library provides = %v, want ML-KEM-768", dependency.Provides)
	}
	if dependency.Dependencies != nil && len(*dependency.Dependencies) != 0 {
		t.Errorf("library dependsOn = %v, want capability-only provides", *dependency.Dependencies)
	}
	kem := componentByRef(t, bom, "crypto/algorithm/ml-kem-768")
	kemProperties := kem.CryptoProperties.AlgorithmProperties
	if kemProperties.ParameterSetIdentifier != "ML-KEM-768" || kemProperties.NistQuantumSecurityLevel == nil || *kemProperties.NistQuantumSecurityLevel != 3 {
		t.Errorf("ML-KEM-768 algorithm properties = %#v", kemProperties)
	}
	if kem.CryptoProperties.OID != "2.16.840.1.101.3.4.4.2" {
		t.Errorf("ML-KEM-768 OID = %q", kem.CryptoProperties.OID)
	}
}

func TestBOM_CompositeDependsOnConstituents(t *testing.T) {
	inventory, catalogue := bomTestInventory(t)
	descriptor, ok := catalogue.AlgorithmByName("ML-DSA-44+RSA-2048-PSS-SHA256")
	if !ok || descriptor.OID == "" || descriptor.Primitive != "combiner" {
		t.Fatal("catalogue composite algorithm entry is missing its implemented descriptor")
	}
	bom := BuildBOM(inventory, catalogue, cdx.Meta{})
	dependency := dependencyByRef(t, bom, "crypto/algorithm/ml-dsa-44+rsa-2048-pss-sha256")
	if dependency.Dependencies == nil {
		t.Fatal("composite dependency list is missing")
	}
	want := []string{"crypto/algorithm/ml-dsa-44", "crypto/algorithm/rsa-2048"}
	component := componentByRef(t, bom, "crypto/algorithm/ml-dsa-44+rsa-2048-pss-sha256")
	if component.CryptoProperties.AlgorithmProperties.Primitive != cyclonedx.CryptoPrimitiveCombiner {
		t.Errorf("composite primitive = %q, want combiner", component.CryptoProperties.AlgorithmProperties.Primitive)
	}
	for _, ref := range want {
		if !bomContainsString(*dependency.Dependencies, ref) {
			t.Errorf("composite dependencies = %v, missing %q", *dependency.Dependencies, ref)
		}
	}
}

func TestBOM_EveryReferenceResolves(t *testing.T) {
	inventory, catalogue := bomTestInventory(t)
	bom := BuildBOM(inventory, catalogue, cdx.Meta{})
	known := map[string]bool{"release": true}
	if bom.Metadata != nil && bom.Metadata.Tools != nil && bom.Metadata.Tools.Components != nil {
		for _, component := range *bom.Metadata.Tools.Components {
			known[component.BOMRef] = true
		}
	}
	if bom.Metadata != nil && bom.Metadata.Component != nil {
		known[bom.Metadata.Component.BOMRef] = true
	}
	for _, component := range *bom.Components {
		known[component.BOMRef] = true
	}
	check := func(source, ref string) {
		t.Helper()
		if ref != "" && !known[ref] {
			t.Errorf("%s references unresolved bom-ref %q", source, ref)
		}
	}
	for _, component := range *bom.Components {
		if component.CryptoProperties == nil {
			continue
		}
		properties := component.CryptoProperties
		if properties.CertificateProperties != nil {
			check(component.BOMRef, string(properties.CertificateProperties.SignatureAlgorithmRef))
			check(component.BOMRef, string(properties.CertificateProperties.SubjectPublicKeyRef))
		}
		if properties.RelatedCryptoMaterialProperties != nil {
			check(component.BOMRef, string(properties.RelatedCryptoMaterialProperties.AlgorithmRef))
		}
	}
	if bom.Dependencies != nil {
		for _, dependency := range *bom.Dependencies {
			check("dependency", dependency.Ref)
			if dependency.Dependencies != nil {
				for _, ref := range *dependency.Dependencies {
					check(dependency.Ref, ref)
				}
			}
			if dependency.Provides != nil {
				for _, ref := range *dependency.Provides {
					check(dependency.Ref, ref)
				}
			}
		}
	}
	if bom.Compositions != nil {
		for _, composition := range *bom.Compositions {
			if composition.Assemblies != nil {
				for _, ref := range *composition.Assemblies {
					check("composition", string(ref))
				}
			}
		}
	}
}

func TestBOM_BomRefsUnique(t *testing.T) {
	inventory, catalogue := bomTestInventory(t)
	bom := BuildBOM(inventory, catalogue, cdx.Meta{})
	seen := map[string]bool{}
	add := func(ref string) {
		t.Helper()
		if ref == "" {
			t.Fatal("component has an empty bom-ref")
		}
		if seen[ref] {
			t.Errorf("duplicate bom-ref %q", ref)
		}
		seen[ref] = true
	}
	if bom.Metadata.Component != nil {
		add(bom.Metadata.Component.BOMRef)
	}
	if bom.Metadata.Tools != nil && bom.Metadata.Tools.Components != nil {
		for _, component := range *bom.Metadata.Tools.Components {
			add(component.BOMRef)
		}
	}
	for _, component := range *bom.Components {
		add(component.BOMRef)
	}
}

func TestBOM_ReleaseDependsOnTopLevelAssetsOnly(t *testing.T) {
	inventory, catalogue := bomTestInventory(t)
	bom := BuildBOM(inventory, catalogue, cdx.Meta{})
	dependency := dependencyByRef(t, bom, "release")
	got := dependencyStrings(dependency.Dependencies)
	want := []string{
		"crypto/certificate/sha256:cert-digest",
		"crypto/private-key/none:keys/private.pem#1",
		"crypto/parameters/sha256:parameters-digest",
		"crypto/bundle/sha256:bundle-digest",
		"pkg:golang/example.org/crypto@1.2.3",
		"crypto/private-key/none:keys/composite.pem#1",
		"crypto/private-key/none:keys/x25519.pem#1",
	}
	for _, ref := range want {
		if !bomContainsString(got, ref) {
			t.Errorf("release dependsOn = %v, missing top-level asset %q", got, ref)
		}
	}
	for _, ref := range got {
		if strings.HasPrefix(ref, "crypto/algorithm/") || ref == "crypto/key/public/sha256:spki-digest" {
			t.Errorf("release depends on non-top-level component %q", ref)
		}
	}
}

func TestBOM_ScopeCatalogueVersionAndBackendPresent(t *testing.T) {
	inventory, catalogue := bomTestInventory(t)
	bom := BuildBOM(inventory, catalogue, cdx.Meta{})
	properties := bom.Metadata.Properties
	assertHasProperty(t, properties, "releaseguard:cbom:scope", inventory.Scope.Text())
	assertHasProperty(t, properties, "releaseguard:cbom:catalogueVersion", inventory.CatalogueVersion)
	assertHasProperty(t, properties, "releaseguard:cbom:backend", inventory.Backend.Name+" "+inventory.Backend.Version)
	assertHasProperty(t, properties, "releaseguard:cbom:transitionSource", inventory.Scope.TransitionSource)
	assertHasProperty(t, properties, "releaseguard:cbom:skipped", "not-recognised:ignored.pem")
}

func TestBOM_CompositionsIncomplete(t *testing.T) {
	inventory, catalogue := bomTestInventory(t)
	bom := BuildBOM(inventory, catalogue, cdx.Meta{})
	if bom.Compositions == nil || len(*bom.Compositions) != 1 {
		t.Fatalf("compositions = %#v, want one incomplete composition", bom.Compositions)
	}
	composition := (*bom.Compositions)[0]
	if composition.Aggregate != cyclonedx.CompositionAggregateIncomplete || composition.Assemblies == nil || len(*composition.Assemblies) != 1 || (*composition.Assemblies)[0] != cyclonedx.BOMReference("release") {
		t.Errorf("composition = %#v", composition)
	}
}

func TestBOM_SigningPropertiesOnToolComponent(t *testing.T) {
	inventory, catalogue := bomTestInventory(t)
	bom := BuildBOM(inventory, catalogue, cdx.Meta{})
	if bom.Metadata.Tools == nil || bom.Metadata.Tools.Components == nil || len(*bom.Metadata.Tools.Components) != 1 {
		t.Fatal("tool metadata component is missing")
	}
	tool := (*bom.Metadata.Tools.Components)[0]
	if tool.BOMRef != "tool/releaseguard" {
		t.Fatalf("tool bom-ref = %q", tool.BOMRef)
	}
	assertHasProperty(t, tool.Properties, "releaseguard:signing:mode", "keyless")
	assertHasProperty(t, tool.Properties, "releaseguard:signing:configured", "true")
	assertHasProperty(t, tool.Properties, "releaseguard:signing:performed", "false")
	assertHasProperty(t, tool.Properties, "releaseguard:signing:hash", "SHA-256")
	assertHasProperty(t, tool.Properties, "releaseguard:signing:note", inventory.Assets[7].Signing.Note)
	assertHasProperty(t, tool.Properties, "releaseguard:cbom:rule", "RG-CRYPTO-110@1")
	signingAlgorithm := componentByRef(t, bom, "crypto/algorithm/ecdsa-sha2-256-nistp256")
	if signingAlgorithm.CryptoProperties.AlgorithmProperties.Primitive != cyclonedx.CryptoPrimitiveSignature {
		t.Errorf("signing scheme primitive = %q, want signature", signingAlgorithm.CryptoProperties.AlgorithmProperties.Primitive)
	}
	if dependencyByRef(t, bom, "tool/releaseguard").Dependencies == nil {
		t.Fatal("tool signing algorithm dependency is missing")
	}
}

func TestBOM_RatedAssetsCiteRuleAndVersion(t *testing.T) {
	inventory, catalogue := bomTestInventory(t)
	bom := BuildBOM(inventory, catalogue, cdx.Meta{})
	for _, want := range []struct{ ref, rule string }{
		{"crypto/certificate/sha256:cert-digest", "RG-CRYPTO-020@1"},
		{"crypto/private-key/none:keys/private.pem#1", "RG-CRYPTO-020@1"},
		{"crypto/parameters/sha256:parameters-digest", "RG-CRYPTO-035@1"},
		{"crypto/bundle/sha256:bundle-digest", "RG-CRYPTO-040@1"},
	} {
		assertHasProperty(t, componentByRef(t, bom, want.ref).Properties, "releaseguard:cbom:rule", want.rule)
	}
}

func TestBOM_AlsoMatchedAndNotesAsProperties(t *testing.T) {
	inventory, catalogue := bomTestInventory(t)
	inventory.Assets[1].Classification.AlsoMatched = []model.RuleRef{{ID: "RG-CRYPTO-021", Version: 2}}
	inventory.Assets[1].Classification.Notes = []model.CryptoNoteCode{
		model.CryptoNoteUsageUndetermined,
		model.CryptoNoteSizeUnknown,
	}
	bom := BuildBOM(inventory, catalogue, cdx.Meta{})
	component := componentByRef(t, bom, "crypto/private-key/none:keys/private.pem#1")
	assertHasProperty(t, component.Properties, "releaseguard:cbom:alsoMatched", "RG-CRYPTO-021@2")
	assertHasProperty(t, component.Properties, "releaseguard:cbom:note", string(model.CryptoNoteUsageUndetermined))
	assertHasProperty(t, component.Properties, "releaseguard:cbom:note", string(model.CryptoNoteSizeUnknown))
}

func TestBOM_UnclassifiedAssetsHaveNoTransitionDateProperties(t *testing.T) {
	inventory, catalogue := bomTestInventory(t)
	asset := inventory.Assets[1]
	asset.Classification.Class = model.CryptoClassUnclassified
	asset.Classification.Transition = &model.TransitionDates{DeprecatedAfter: 2030, DisallowedAfter: 2035}
	inventory.Assets[1] = asset
	bom := BuildBOM(inventory, catalogue, cdx.Meta{})
	component := componentByRef(t, bom, asset.Ref)
	for _, property := range *component.Properties {
		if property.Name == "releaseguard:cbom:transition:deprecatedAfter" || property.Name == "releaseguard:cbom:transition:disallowedAfter" {
			t.Errorf("unclassified component has transition property %q", property.Name)
		}
	}
}

func TestBOM_NoProtocolComponents(t *testing.T) {
	inventory, catalogue := bomTestInventory(t)
	bom := BuildBOM(inventory, catalogue, cdx.Meta{})
	for _, component := range *bom.Components {
		if component.CryptoProperties != nil && component.CryptoProperties.AssetType == cyclonedx.CryptoAssetTypeProtocol {
			t.Errorf("protocol component %q was emitted", component.BOMRef)
		}
		if strings.Contains(component.BOMRef, "protocol") {
			t.Errorf("protocol inventory reference %q was emitted", component.BOMRef)
		}
	}
}

func TestBOM_EncodingIsDeterministicAndUsesSuppliedTime(t *testing.T) {
	inventory, catalogue := bomTestInventory(t)
	inventory.Assets[0].Occurrences = []model.Occurrence{
		{Path: "z-certificate.pem", Line: 2},
		{Path: "a-certificate.pem", Line: 1},
	}
	duplicate := inventory.Assets[0]
	duplicate.Occurrences = []model.Occurrence{{Path: "middle-certificate.pem", Line: 3}}
	inventory.Assets = append(inventory.Assets, duplicate)
	reordered := *inventory
	reordered.Assets = append([]model.CryptoAsset(nil), inventory.Assets...)
	for left, right := 0, len(reordered.Assets)-1; left < right; left, right = left+1, right-1 {
		reordered.Assets[left], reordered.Assets[right] = reordered.Assets[right], reordered.Assets[left]
	}
	epoch := int64(1700000000)
	meta := cdx.Meta{ToolVersion: "1.2.3", ProjectName: "example", SourceDateEpoch: &epoch}
	first := encodeBOMWithMetaTest(t, BuildBOM(inventory, catalogue, meta), meta)
	second := encodeBOMWithMetaTest(t, BuildBOM(&reordered, catalogue, meta), meta)
	if !bytes.Equal(first, second) {
		t.Fatal("equivalent BOMs encoded differently")
	}
	var document struct {
		SerialNumber string `json:"serialNumber"`
		Metadata     struct {
			Timestamp string `json:"timestamp"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal(first, &document); err != nil {
		t.Fatal(err)
	}
	if document.SerialNumber != "" || strings.Contains(string(first), `"serialNumber"`) {
		t.Error("encoded BOM includes serialNumber")
	}
	wantTimestamp := time.Date(2023, time.November, 14, 22, 13, 20, 0, time.UTC).Format(time.RFC3339)
	if document.Metadata.Timestamp != wantTimestamp {
		t.Errorf("timestamp = %q", document.Metadata.Timestamp)
	}
}

func bomTestInventory(t *testing.T) (*model.CryptoInventory, *Catalogue) {
	t.Helper()
	catalogue, err := LoadCatalogue()
	if err != nil {
		t.Fatalf("LoadCatalogue() error = %v", err)
	}
	rsa := catalogue.RSA(2048)
	p256, ok := catalogue.EC("P-256")
	if !ok {
		t.Fatal("catalogue has no P-256 descriptor")
	}
	dh := catalogue.DH(2048)
	composite, ok := catalogue.AlgorithmByName("ML-DSA-44+RSA-2048-PSS-SHA256")
	if !ok {
		t.Fatal("catalogue has no composite algorithm descriptor")
	}
	x25519, ok := catalogue.AlgorithmByName("X25519")
	if !ok {
		t.Fatal("catalogue has no X25519 descriptor")
	}
	signing := SigningAsset(config.SigningConfig{Enabled: true, Mode: "keyless"}, catalogue)

	assets := []model.CryptoAsset{
		{
			Ref: "crypto/certificate/sha256-cert:cert-digest", Kind: model.CryptoAssetCertificate,
			Name: p256.Name, Algorithm: &p256, SignatureAlgorithm: "SHA1-RSA",
			Fingerprint: model.Fingerprint{Scheme: model.FingerprintSchemeSHA256Cert, Value: "cert-digest"},
			Certificate: &model.CertificateInfo{
				Subject: "CN=generated certificate", Issuer: "CN=generated issuer",
				NotBefore: "2025-01-02T03:04:05Z", NotAfter: "2035-06-07T08:09:10Z",
				Format: "PEM", SPKIFingerprint: "spki-digest",
			},
			Classification: bomTestClassification(model.CryptoClassClassicalPriority, model.CryptoUsageSignature, "RG-CRYPTO-020"),
			Occurrences:    []model.Occurrence{{Path: "certs/certificate.pem", Line: 4}}, Detection: model.CryptoDetectionParsed,
		},
		{
			Ref: "crypto/private-key/none:keys/private.pem#1", Kind: model.CryptoAssetPrivateKey,
			Name: rsa.Name, Algorithm: &rsa, Key: &model.KeyInfo{Type: "RSA PRIVATE KEY", Format: "PEM", SizeBits: 2048},
			Fingerprint:    model.Fingerprint{Scheme: model.FingerprintSchemeNone},
			Classification: bomTestClassification(model.CryptoClassClassicalPriority, model.CryptoUsageSignature, "RG-CRYPTO-020"),
			Occurrences:    []model.Occurrence{{Path: "keys/private.pem", Line: 1}}, Detection: model.CryptoDetectionParsed,
		},
		{
			Ref: "crypto/public-key/sha256-spki:spki-digest", Kind: model.CryptoAssetPublicKey,
			Name: p256.Name, Algorithm: &p256, Key: &model.KeyInfo{Type: "ECDSA", Format: "PKIX", SizeBits: 256},
			Fingerprint:    model.Fingerprint{Scheme: model.FingerprintSchemeSHA256SPKI, Value: "spki-digest"},
			Classification: bomTestClassification(model.CryptoClassClassicalPriority, model.CryptoUsageUndetermined, "RG-CRYPTO-020"),
			Detection:      model.CryptoDetectionParsed,
		},
		{
			Ref: "crypto/parameters/sha256-params:parameters-digest", Kind: model.CryptoAssetParameters,
			Name: dh.Name, Algorithm: &dh, Fingerprint: model.Fingerprint{Scheme: model.FingerprintSchemeSHA256Params, Value: "parameters-digest"},
			Classification: bomTestClassification(model.CryptoClassClassicalPriority, model.CryptoUsageKeyExchange, "RG-CRYPTO-035"),
			Occurrences:    []model.Occurrence{{Path: "keys/dh-params.pem", Line: 1}}, Detection: model.CryptoDetectionParsed,
		},
		{
			Ref: "crypto/certificate-bundle/sha256-bundle:bundle-digest", Kind: model.CryptoAssetCertificateBundle,
			Name: "CA certificate bundle", Fingerprint: model.Fingerprint{Scheme: model.FingerprintSchemeSHA256Bundle, Value: "bundle-digest"},
			Bundle: &model.BundleInfo{
				Count: 5, Unparsed: 1,
				ByAlgorithm:       []model.NameCount{{Name: "ML-DSA-65", Count: 3}},
				ByClass:           []model.NameCount{{Name: "classical-priority", Count: 4}},
				DeprecatedMembers: 1, EarliestNotAfter: "2030-01-01T00:00:00Z",
			},
			Classification: model.Classification{
				Class: model.CryptoClassClassicalPriority, Usage: model.CryptoUsageNotApplicable,
				Rule: &model.RuleRef{ID: "RG-CRYPTO-040", Version: 1},
			},
			Occurrences: []model.Occurrence{{Path: "certs/ca-bundle.pem"}}, Detection: model.CryptoDetectionParsed,
		},
		{
			Ref: "pkg:golang/example.org/crypto@1.2.3", Kind: model.CryptoAssetLibrary,
			Name: "example.org/crypto", Library: &model.LibraryInfo{
				PURL: "pkg:golang/example.org/crypto@1.2.3", Version: "1.2.3", PQCapable: "yes",
				Provides: []string{"ML-KEM-768"}, Evidence: "go.sum",
			}, Classification: model.Classification{Class: model.CryptoClassNone, Usage: model.CryptoUsageNotApplicable},
			Detection: model.CryptoDetectionLibraryCapability,
		},
		{
			Ref: "crypto/private-key/none:keys/composite.pem#1", Kind: model.CryptoAssetPrivateKey,
			Name: composite.Name, Algorithm: &composite, Key: &model.KeyInfo{Type: "PRIVATE KEY", Format: "PEM"},
			Fingerprint:    model.Fingerprint{Scheme: model.FingerprintSchemeNone},
			Classification: bomTestClassification(model.CryptoClassHybrid, model.CryptoUsageSignature, "RG-CRYPTO-020"),
			Occurrences:    []model.Occurrence{{Path: "keys/composite.pem", Line: 1}}, Detection: model.CryptoDetectionParsed,
		},
		signing,
		{
			Ref: "protocol/tls", Kind: model.CryptoAssetProtocol, Name: "TLS",
			Classification: model.Classification{Class: model.CryptoClassNone, Usage: model.CryptoUsageNotApplicable},
		},
		{
			Ref: "crypto/private-key/none:keys/x25519.pem#1", Kind: model.CryptoAssetPrivateKey,
			Name: x25519.Name, Algorithm: &x25519, Key: &model.KeyInfo{Type: "X25519 PRIVATE KEY", Format: "PKCS#8", SizeBits: 256},
			Fingerprint:    model.Fingerprint{Scheme: model.FingerprintSchemeNone},
			Classification: bomTestClassification(model.CryptoClassClassicalPriority, model.CryptoUsageKeyExchange, "RG-CRYPTO-020"),
			Occurrences:    []model.Occurrence{{Path: "keys/x25519.pem", Line: 1}}, Detection: model.CryptoDetectionParsed,
		},
	}
	return &model.CryptoInventory{
		CatalogueVersion: catalogue.Version(), Backend: model.BackendInfo{Name: "Go standard library", Version: "go1.27.4"},
		Scope: buildScope(catalogue), Assets: assets,
		Skipped: []model.SkippedFile{{Path: "ignored.pem", Reason: model.SkippedFileReasonNotRecognised}},
	}, catalogue
}

func bomTestClassification(class model.CryptoClass, usage model.CryptoUsage, rule string) model.Classification {
	return model.Classification{
		Class: class, Usage: usage, Rule: &model.RuleRef{ID: rule, Version: 1},
		Transition: &model.TransitionDates{DeprecatedAfter: 2030, DisallowedAfter: 2035},
	}
}

func encodeBOMTest(t *testing.T, bom *cyclonedx.BOM) []byte {
	return encodeBOMWithMetaTest(t, bom, cdx.Meta{})
}

func encodeBOMWithMetaTest(t *testing.T, bom *cyclonedx.BOM, meta cdx.Meta) []byte {
	t.Helper()
	var output bytes.Buffer
	if err := cdx.Encode(&output, bom, meta); err != nil {
		t.Fatalf("cdx.Encode() error = %v", err)
	}
	return output.Bytes()
}

func componentByRef(t *testing.T, bom *cyclonedx.BOM, ref string) cyclonedx.Component {
	t.Helper()
	if bom.Components != nil {
		for _, component := range *bom.Components {
			if component.BOMRef == ref {
				return component
			}
		}
	}
	t.Fatalf("component %q is missing", ref)
	return cyclonedx.Component{}
}

func dependencyByRef(t *testing.T, bom *cyclonedx.BOM, ref string) cyclonedx.Dependency {
	t.Helper()
	if bom.Dependencies != nil {
		for _, dependency := range *bom.Dependencies {
			if dependency.Ref == ref {
				return dependency
			}
		}
	}
	t.Fatalf("dependency %q is missing", ref)
	return cyclonedx.Dependency{}
}

func propertyValues(component cyclonedx.Component, name string) []string {
	var values []string
	if component.Properties != nil {
		for _, property := range *component.Properties {
			if property.Name == name {
				values = append(values, property.Value)
			}
		}
	}
	return values
}

func assertHasProperty(t *testing.T, properties *[]cyclonedx.Property, name, value string) {
	t.Helper()
	if properties != nil {
		for _, property := range *properties {
			if property.Name == name && property.Value == value {
				return
			}
		}
	}
	t.Errorf("property %q = %q is missing", name, value)
}

func dependencyStrings(values *[]string) []string {
	if values == nil {
		return nil
	}
	return *values
}

func bomContainsString(values []string, value string) bool {
	for _, candidate := range values {
		if candidate == value {
			return true
		}
	}
	return false
}
