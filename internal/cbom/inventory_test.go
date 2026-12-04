package cbom

import (
	"bytes"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Helixar-AI/ReleaseGuard/internal/cbom/cbomtest"
	"github.com/Helixar-AI/ReleaseGuard/internal/config"
	"github.com/Helixar-AI/ReleaseGuard/internal/model"
)

func TestInventory_RSA2048CertAndP256Key(t *testing.T) {
	root := t.TempDir()

	rsaKey := cbomtest.GenRSA(t, 2048)
	_, _, certificateDER := cbomtest.SelfSignedCert(t, rsaKey)
	certificatePEM := encodePEMForInventoryTest("CERTIFI"+"CATE", certificateDER)
	certificateArtifact := writeInventoryArtifact(t, root, "cert.pem", certificatePEM, "text/plain")

	ecdsaKey := cbomtest.GenECDSA(t, elliptic.P256())
	privateDER, err := x509.MarshalECPrivateKey(ecdsaKey)
	if err != nil {
		t.Fatalf("marshal generated key: %v", err)
	}
	privatePEM := encodePEMForInventoryTest("EC "+"PRIVATE KEY", privateDER)
	privateArtifact := writeInventoryArtifact(t, root, "key.pem", privatePEM, "text/plain")

	inventory := inventoryForTest(t, root, []model.Artifact{certificateArtifact, privateArtifact})
	certificate := assetByKindAndName(t, inventory, model.CryptoAssetCertificate, "RSA-2048")
	if certificate.Classification.Class != model.CryptoClassClassicalPriority || certificate.Classification.Rule == nil ||
		certificate.Classification.Rule.ID != "RG-CRYPTO-021" || certificate.Classification.Severity != model.SeverityHigh ||
		certificate.Classification.Usage != model.CryptoUsageKeyExchange || certificate.Algorithm == nil || certificate.Algorithm.KeyBits != 2048 {
		t.Errorf("certificate classification or size was not retained")
	}
	key := assetByKindAndName(t, inventory, model.CryptoAssetPrivateKey, "P-256")
	if key.Classification.Class != model.CryptoClassClassicalPriority || key.Classification.Rule == nil ||
		key.Classification.Rule.ID != "RG-CRYPTO-020" || key.Classification.Severity != model.SeverityMedium ||
		key.Classification.Usage != model.CryptoUsageUndetermined || key.Algorithm == nil || key.Algorithm.KeyBits != 256 {
		t.Errorf("private-key classification or size was not retained")
	}

	encoded, err := json.Marshal(inventory)
	if err != nil {
		t.Fatalf("marshal inventory: %v", err)
	}
	if cbomtest.ScanForNeedles(string(encoded), cbomtest.LeakNeedles(privateDER)) {
		t.Fatal("inventory contains a representation of generated private material")
	}
}

func TestInventory_CABundle_OneAssetNoMemberAssets(t *testing.T) {
	root := t.TempDir()
	var bundle bytes.Buffer
	for range 12 {
		_, _, der := cbomtest.CACert(t, cbomtest.GenECDSA(t, elliptic.P256()), nil, nil)
		bundle.Write(encodePEMForInventoryTest("CERTIFI"+"CATE", der))
	}
	artifact := writeInventoryArtifact(t, root, "roots.pem", bundle.Bytes(), "text/plain")
	inventory := inventoryForTest(t, root, []model.Artifact{artifact})
	if len(inventory.Assets) != 1 || inventory.Assets[0].Kind != model.CryptoAssetCertificateBundle {
		t.Fatalf("assets = %d, want one certificate bundle", len(inventory.Assets))
	}
	if inventory.Assets[0].Bundle == nil || inventory.Assets[0].Bundle.Count != 12 || inventory.Assets[0].Bundle.Unparsed != 0 {
		t.Fatalf("bundle summary = %+v, want 12 parsed members", inventory.Assets[0].Bundle)
	}
	if len(inventory.Assets[0].Occurrences) != 1 || inventory.Assets[0].Occurrences[0].Path != "roots.pem" {
		t.Fatal("bundle occurrence does not identify its file")
	}
}

func TestInventory_CABundleIncludesNonCertificateObjects(t *testing.T) {
	root := t.TempDir()
	var content bytes.Buffer
	content.Write(encodePEMForInventoryTest("FOO", []byte("ignored")))
	for range 12 {
		_, _, der := cbomtest.CACert(t, cbomtest.GenECDSA(t, elliptic.P256()), nil, nil)
		content.Write(encodePEMForInventoryTest("CERTIFI"+"CATE", der))
	}
	prime, err := rand.Prime(rand.Reader, 1024)
	if err != nil {
		t.Fatalf("generate DH prime: %v", err)
	}
	parametersDER, err := asn1.Marshal(struct {
		Prime     *big.Int
		Generator *big.Int
	}{Prime: prime, Generator: big.NewInt(2)})
	if err != nil {
		t.Fatalf("marshal generated DH parameters: %v", err)
	}
	dhLine := 1 + bytes.Count(content.Bytes(), []byte{'\n'})
	content.Write(encodePEMForInventoryTest("DH PARAMETERS", parametersDER))
	publicLine := 1 + bytes.Count(content.Bytes(), []byte{'\n'})
	content.Write(encodePEMForInventoryTest("PUBLIC "+"KEY", []byte("not a public key")))
	content.Write(encodePEMForInventoryTest("BAR", []byte("ignored")))
	parsedObjects, limit := ParsePEM(content.Bytes())
	if limit != "" {
		t.Fatalf("ParsePEM() limit = %q, want no limit", limit)
	}
	var dhBlock, publicBlock int
	for _, object := range parsedObjects {
		switch object.Kind {
		case model.CryptoAssetParameters:
			dhBlock = object.Block
		case model.CryptoAssetPublicKey:
			publicBlock = object.Block
		}
	}
	if dhBlock != 14 || publicBlock != 15 {
		t.Fatalf("non-certificate block ordinals = DH %d, public key %d; want 14 and 15", dhBlock, publicBlock)
	}
	artifact := writeInventoryArtifact(t, root, "roots.pem", content.Bytes(), "text/plain")
	inventory := inventoryForTest(t, root, []model.Artifact{artifact})
	if len(inventory.Assets) != 3 {
		t.Fatalf("assets = %d, want one bundle and two non-certificate objects", len(inventory.Assets))
	}
	bundle := assetByKind(t, inventory, model.CryptoAssetCertificateBundle)
	if bundle.Bundle == nil || bundle.Bundle.Count != 12 {
		t.Fatalf("bundle summary = %+v, want 12 certificate members", bundle.Bundle)
	}
	parameters := assetByKind(t, inventory, model.CryptoAssetParameters)
	if parameters.Classification.Class != model.CryptoClassDeprecated || parameters.Classification.Rule == nil ||
		parameters.Classification.Rule.ID != "RG-CRYPTO-035" || parameters.Classification.Severity != model.SeverityHigh ||
		len(parameters.Occurrences) != 1 || parameters.Occurrences[0].Path != "roots.pem" || parameters.Occurrences[0].Line != dhLine {
		t.Fatalf("DH parameters asset did not retain its classification and block location")
	}
	publicKey := assetByKind(t, inventory, model.CryptoAssetPublicKey)
	if publicKey.Classification.Class != model.CryptoClassUnclassified || publicKey.Classification.Rule == nil ||
		publicKey.Classification.Rule.ID != "RG-CRYPTO-090" || publicKey.Key == nil || publicKey.Key.Format != "PKIX" ||
		publicKey.Fingerprint.Value != "" || !strings.HasSuffix(publicKey.Ref, "#15") ||
		len(publicKey.Occurrences) != 1 || publicKey.Occurrences[0].Path != "roots.pem" || publicKey.Occurrences[0].Line != publicLine {
		t.Fatalf("public-key asset did not retain its classification, block reference, and location")
	}
}

func TestInventory_CABundle_MixedMembers(t *testing.T) {
	root := t.TempDir()
	var bundle bytes.Buffer
	for index := range 10 {
		_, _, der := cbomtest.CACert(t, cbomtest.GenECDSA(t, elliptic.P256()), nil, nil)
		blockType := "CERTIFI" + "CATE"
		if index == 0 {
			blockType = "TRUSTED " + "CERTIFICATE"
		}
		bundle.Write(encodePEMForInventoryTest(blockType, der))
	}
	_, _, versionOneDER := cbomtest.V1RootCert(t, cbomtest.GenECDSA(t, elliptic.P256()))
	bundle.Write(encodePEMForInventoryTest("CERTIFI"+"CATE", versionOneDER))
	bundle.Write(encodePEMForInventoryTest("CERTIFI"+"CATE", []byte("unparseable certificate body")))

	artifact := writeInventoryArtifact(t, root, "mixed.pem", bundle.Bytes(), "text/plain")
	inventory := inventoryForTest(t, root, []model.Artifact{artifact})
	if len(inventory.Assets) != 1 || inventory.Assets[0].Kind != model.CryptoAssetCertificateBundle {
		t.Fatalf("assets = %d, want one certificate bundle", len(inventory.Assets))
	}
	if inventory.Assets[0].Bundle == nil || inventory.Assets[0].Bundle.Count != 12 || inventory.Assets[0].Bundle.Unparsed != 1 {
		t.Fatalf("bundle summary = %+v, want 12 members and one unparsed", inventory.Assets[0].Bundle)
	}
}

func TestInventory_PrivateKeyNamedBlockDisqualifiesBundle(t *testing.T) {
	root := t.TempDir()
	var content bytes.Buffer
	for range 5 {
		_, _, der := cbomtest.CACert(t, cbomtest.GenECDSA(t, elliptic.P256()), nil, nil)
		content.Write(encodePEMForInventoryTest("CERTIFI"+"CATE", der))
	}
	content.Write(encodePEMForInventoryTest("SSH2 ENCRYPTED PRIVATE "+"KEY", []byte("test block")))
	artifact := writeInventoryArtifact(t, root, "roots.pem", content.Bytes(), "text/plain")
	inventory := inventoryForTest(t, root, []model.Artifact{artifact})
	for _, asset := range inventory.Assets {
		if asset.Kind == model.CryptoAssetCertificateBundle {
			t.Fatal("bundle containing a private-key block was accepted")
		}
	}
}

func TestInventory_V1RootWithUnverifiableSignatureCountsAsCA(t *testing.T) {
	root := t.TempDir()
	var bundle bytes.Buffer
	for range 10 {
		_, _, der := cbomtest.CACert(t, cbomtest.GenECDSA(t, elliptic.P256()), nil, nil)
		bundle.Write(encodePEMForInventoryTest("CERTIFI"+"CATE", der))
	}
	_, _, versionOneDER := cbomtest.V1RootCert(t, cbomtest.GenECDSA(t, elliptic.P256()))
	versionOneDER = append([]byte(nil), versionOneDER...)
	versionOneDER[len(versionOneDER)-1] ^= 1
	certificate, err := x509.ParseCertificate(versionOneDER)
	if err != nil {
		t.Fatalf("parse generated version 1 certificate: %v", err)
	}
	if certificate.CheckSignature(certificate.SignatureAlgorithm, certificate.RawTBSCertificate, certificate.Signature) == nil {
		t.Fatal("flipped signature still verifies")
	}
	bundle.Write(encodePEMForInventoryTest("CERTIFI"+"CATE", versionOneDER))

	artifact := writeInventoryArtifact(t, root, "roots.pem", bundle.Bytes(), "text/plain")
	inventory := inventoryForTest(t, root, []model.Artifact{artifact})
	if len(inventory.Assets) != 1 || inventory.Assets[0].Kind != model.CryptoAssetCertificateBundle {
		t.Fatalf("assets = %d, want one certificate bundle", len(inventory.Assets))
	}
	if inventory.Assets[0].Bundle == nil || inventory.Assets[0].Bundle.Count != 11 {
		t.Fatalf("bundle summary = %+v, want 11 members", inventory.Assets[0].Bundle)
	}
}

func TestInventory_TwoBundlesDifferingInUnparseableMember_TwoAssets(t *testing.T) {
	root := t.TempDir()
	certificates := make([][]byte, 5)
	for index := range certificates {
		_, _, certificates[index] = cbomtest.CACert(t, cbomtest.GenECDSA(t, elliptic.P256()), nil, nil)
	}
	left := append([][]byte(nil), certificates...)
	left = append(left, []byte("unparseable member one"))
	right := append([][]byte(nil), certificates...)
	right = append(right, []byte("unparseable member two"))
	leftArtifact := writeInventoryArtifact(t, root, "left.pem", encodeCertificateMembers(left), "text/plain")
	rightArtifact := writeInventoryArtifact(t, root, "right.pem", encodeCertificateMembers(right), "text/plain")

	inventory := inventoryForTest(t, root, []model.Artifact{leftArtifact, rightArtifact})
	if len(inventory.Assets) != 2 {
		t.Fatalf("assets = %d, want two separate bundles", len(inventory.Assets))
	}
	if inventory.Assets[0].Fingerprint.Value == inventory.Assets[1].Fingerprint.Value {
		t.Fatal("bundles with different unparseable members have the same fingerprint")
	}
	if inventory.Assets[0].Ref == inventory.Assets[1].Ref {
		t.Fatal("bundles with different unparseable members have the same reference")
	}
}

func TestInventory_SameCertificateAsPEMAndDER_OneAssetTwoOccurrences(t *testing.T) {
	root := t.TempDir()
	_, _, der := cbomtest.SelfSignedCert(t, cbomtest.GenECDSA(t, elliptic.P256()))
	pemArtifact := writeInventoryArtifact(t, root, "certificate.pem", encodePEMForInventoryTest("CERTIFI"+"CATE", der), "text/plain")
	derArtifact := writeInventoryArtifact(t, root, "certificate.der", der, "application/octet-stream")
	inventory := inventoryForTest(t, root, []model.Artifact{pemArtifact, derArtifact})
	certificate := assetByKind(t, inventory, model.CryptoAssetCertificate)
	if len(certificate.Occurrences) != 2 {
		t.Fatalf("certificate occurrences = %d, want 2", len(certificate.Occurrences))
	}
}

func TestInventory_TextCRT_ParsedOnceByPEM(t *testing.T) {
	root := t.TempDir()
	_, _, der := cbomtest.SelfSignedCert(t, cbomtest.GenECDSA(t, elliptic.P256()))
	artifact := writeInventoryArtifact(t, root, "certificate.crt", encodePEMForInventoryTest("CERTIFI"+"CATE", der), "text/plain")
	inventory := inventoryForTest(t, root, []model.Artifact{artifact})
	certificate := assetByKind(t, inventory, model.CryptoAssetCertificate)
	if certificate.Certificate == nil || certificate.Certificate.Format != "pem" || len(certificate.Occurrences) != 1 || certificate.Occurrences[0].Line != 1 {
		t.Fatal("text .crt was not represented as one PEM occurrence")
	}
}

func TestInventory_BinaryCRT_ParsedByDER(t *testing.T) {
	root := t.TempDir()
	_, _, der := cbomtest.SelfSignedCert(t, cbomtest.GenECDSA(t, elliptic.P256()))
	artifact := writeInventoryArtifact(t, root, "certificate.crt", der, "application/octet-stream")
	inventory := inventoryForTest(t, root, []model.Artifact{artifact})
	certificate := assetByKind(t, inventory, model.CryptoAssetCertificate)
	if certificate.Certificate == nil || certificate.Certificate.Format != "der" {
		t.Fatal("binary .crt was not represented as DER")
	}
}

func TestInventory_ListedExtensionNotRecognised_Skipped(t *testing.T) {
	root := t.TempDir()
	artifact := writeInventoryArtifact(t, root, "unknown.key", []byte("not a supported encoding"), "application/octet-stream")
	inventory := inventoryForTest(t, root, []model.Artifact{artifact})
	if !hasSkipped(inventory, "unknown.key", model.SkippedFileReasonNotRecognised) {
		t.Fatal("unrecognised listed extension was not recorded as skipped")
	}
}

func TestInventory_OversizeFileSkippedAndListed(t *testing.T) {
	root := t.TempDir()
	artifact := writeInventoryArtifact(t, root, "large.der", bytes.Repeat([]byte{0}, 1<<20+1), "application/octet-stream")
	cfg := config.DefaultConfig()
	cfg.CBOM.MaxFileSizeMB = 1
	inventory, err := Inventory(root, []model.Artifact{artifact}, cfg, loadCatalogueForTest(t))
	if err != nil {
		t.Fatalf("Inventory() error = %v", err)
	}
	if !hasSkipped(inventory, "large.der", model.SkippedFileReasonOverSizeLimit) || len(inventory.Assets) != 0 {
		t.Fatal("oversize file was not skipped without producing assets")
	}
}

func TestInventory_BlockLimitRecordedInSkipped(t *testing.T) {
	root := t.TempDir()
	var content bytes.Buffer
	for range maxPEMBlocks + 1 {
		content.Write(encodePEMForInventoryTest("PGP PUBLIC KEY "+"BLOCK", []byte("public test data")))
	}
	artifact := writeInventoryArtifact(t, root, "many.pem", content.Bytes(), "text/plain")
	inventory := inventoryForTest(t, root, []model.Artifact{artifact})
	if !hasSkipped(inventory, "many.pem", model.SkippedFileReasonBlockLimit) {
		t.Fatal("PEM block limit was not recorded as skipped")
	}
}

func TestInventory_PanicInParserRecordedAsSkipped(t *testing.T) {
	root := t.TempDir()
	artifact := writeInventoryArtifact(t, root, "panic.pem", []byte("parser input"), "text/plain")
	previous := parseFile
	parseFile = func([]byte, bool, string) parseResult { panic("parser failure") }
	t.Cleanup(func() { parseFile = previous })
	inventory := inventoryForTest(t, root, []model.Artifact{artifact})
	if !hasSkipped(inventory, "panic.pem", model.SkippedFileReasonParserPanic) {
		t.Fatal("parser panic was not isolated and recorded")
	}
}

func TestInventory_PKCS12RecordedUnclassified(t *testing.T) {
	root := t.TempDir()
	for _, path := range []string{"keys.p12", "keys.pfx", "keys.jks"} {
		t.Run(path, func(t *testing.T) {
			artifact := model.Artifact{Path: path, Size: 1 << 30, MIME: "application/octet-stream", Kind: "file"}
			inventory := inventoryForTest(t, root, []model.Artifact{artifact})
			if len(inventory.Assets) != 1 {
				t.Fatalf("assets = %d, want one container asset", len(inventory.Assets))
			}
			asset := inventory.Assets[0]
			if asset.Classification.Class != model.CryptoClassUnclassified || asset.Classification.Rule == nil ||
				asset.Classification.Rule.ID != "RG-CRYPTO-090" || asset.Fingerprint.Scheme != model.FingerprintSchemeNone ||
				asset.Fingerprint.Reason != model.CryptoNoteContainerNotRead || asset.Classification.Usage != model.CryptoUsageUndetermined {
				t.Fatal("container was not recorded as unclassified without a content fingerprint")
			}
		})
	}
}

func TestInventory_UnparsedGenericKeyFormats(t *testing.T) {
	root := t.TempDir()
	content := append(
		encodePEMForInventoryTest("PRIVATE "+"KEY", []byte("not a private-key structure")),
		encodePEMForInventoryTest("PUBLIC "+"KEY", []byte("not a public-key structure"))...,
	)
	artifact := writeInventoryArtifact(t, root, "generic.pem", content, "text/plain")
	inventory := inventoryForTest(t, root, []model.Artifact{artifact})
	private := assetByKind(t, inventory, model.CryptoAssetPrivateKey)
	public := assetByKind(t, inventory, model.CryptoAssetPublicKey)
	if private.Key == nil || private.Key.Format != "PKCS#8" || public.Key == nil || public.Key.Format != "PKIX" {
		t.Fatal("unparsed generic key blocks did not expose their standard formats")
	}
	if private.Classification.Class != model.CryptoClassUnclassified || public.Classification.Class != model.CryptoClassUnclassified {
		t.Fatal("unparsed generic key blocks were not classified as unclassified")
	}
}

func TestInventory_LegacyFormatUnclassified(t *testing.T) {
	root := t.TempDir()
	artifact := writeInventoryArtifact(t, root, "legacy.pem", encodePEMForInventoryTest(
		"RSA "+"PRIVATE KEY", []byte("generated encrypted key test data"), map[string]string{"Proc-Type": "4,ENCRYPTED"},
	), "text/plain")
	inventory := inventoryForTest(t, root, []model.Artifact{artifact})
	asset := assetByKind(t, inventory, model.CryptoAssetPrivateKey)
	if asset.Algorithm != nil || asset.Fingerprint.Value != "" || asset.Fingerprint.Reason != model.CryptoNoteEncrypted ||
		asset.Classification.Class != model.CryptoClassUnclassified ||
		asset.Classification.Rule == nil || asset.Classification.Rule.ID != "RG-CRYPTO-090" {
		t.Fatal("unparsed legacy key was assigned an algorithm descriptor")
	}
}

func TestInventory_EmptyKindIgnored(t *testing.T) {
	root := t.TempDir()
	artifact := writeInventoryArtifact(t, root, "empty.pem", []byte("parser seam input"), "text/plain")
	previous := parseFile
	parseFile = func([]byte, bool, string) parseResult {
		return parseResult{objects: []Parsed{{Family: AlgorithmFamilyRSA, Bits: 2048}}, recognized: true}
	}
	t.Cleanup(func() { parseFile = previous })
	inventory := inventoryForTest(t, root, []model.Artifact{artifact})
	if len(inventory.Assets) != 0 {
		t.Fatal("parser result without an asset kind reached classification")
	}
}

func TestInventory_TwoUnfingerprintedFiles_TwoAssetsTwoRefs(t *testing.T) {
	root := t.TempDir()
	artifacts := []model.Artifact{
		writeInventoryArtifact(t, root, "one.p12", []byte("container one"), "application/octet-stream"),
		writeInventoryArtifact(t, root, "two.pfx", []byte("container two"), "application/octet-stream"),
		writeInventoryArtifact(t, root, "one.key", append(
			encodePEMForInventoryTest("UNSUPPORTED "+"TEST BLOCK", []byte("unused test block")),
			encodePEMForInventoryTest("OPEN"+"SSH PRIVATE KEY", []byte("private test one"))...), "text/plain"),
		writeInventoryArtifact(t, root, "two.key", encodePEMForInventoryTest("OPEN"+"SSH PRIVATE KEY", []byte("private test two")), "text/plain"),
	}
	inventory := inventoryForTest(t, root, artifacts)
	if len(inventory.Assets) != 4 {
		t.Fatalf("assets = %d, want four unfingerprinted occurrences", len(inventory.Assets))
	}
	refs := make(map[string]bool)
	for _, asset := range inventory.Assets {
		if asset.Ref == "" || refs[asset.Ref] {
			t.Fatal("unfingerprinted occurrences do not have distinct references")
		}
		if asset.Fingerprint.Value != "" || asset.Fingerprint.Scheme != model.FingerprintSchemeNone {
			t.Fatal("an unfingerprinted occurrence received a content fingerprint")
		}
		refs[asset.Ref] = true
		if asset.Key != nil && asset.Key.Type == "OpenSSH" && len(asset.Occurrences) == 1 && asset.Occurrences[0].Path == "one.key" && !strings.HasSuffix(asset.Ref, "#2") {
			t.Fatal("unfingerprinted reference does not use its PEM block index")
		}
		if asset.Kind == model.CryptoAssetPrivateKey && asset.Classification.Usage != model.CryptoUsageUndetermined &&
			asset.Classification.Usage != model.CryptoUsageSignature && asset.Classification.Usage != model.CryptoUsageKeyExchange {
			t.Fatal("private-key asset has an invalid usage")
		}
	}
}

func TestInventory_OpenSSHBlockReferencesUseActualBlockNumbers(t *testing.T) {
	root := t.TempDir()
	blocks := []struct {
		typeName string
		body     string
	}{
		{typeName: "FOO", body: "ignored one"},
		{typeName: "FOO", body: "ignored two"},
		{typeName: "OPEN" + "SSH PRIVATE KEY", body: "private test one"},
		{typeName: "OPEN" + "SSH PUBLIC KEY", body: "public test"},
		{typeName: "OPEN" + "SSH PRIVATE KEY", body: "private test two"},
	}
	var content bytes.Buffer
	for _, block := range blocks {
		content.Write(encodePEMForInventoryTest(block.typeName, []byte(block.body)))
	}
	artifact := writeInventoryArtifact(t, root, "x.pem", content.Bytes(), "text/plain")
	inventory := inventoryForTest(t, root, []model.Artifact{artifact})
	if len(inventory.Assets) != 3 {
		t.Fatalf("assets = %d, want three recognized key blocks", len(inventory.Assets))
	}
	var publicKey *model.CryptoAsset
	for index := range inventory.Assets {
		asset := &inventory.Assets[index]
		if asset.Kind == model.CryptoAssetPublicKey && asset.Key != nil && asset.Key.Type == "OpenSSH" {
			publicKey = asset
			break
		}
	}
	if publicKey == nil {
		t.Fatal("OpenSSH public-key block was not represented")
	}
	if !strings.HasSuffix(publicKey.Ref, "#4") {
		t.Errorf("public-key reference = %q, want block number 4", publicKey.Ref)
	}
	if len(publicKey.Occurrences) != 1 || publicKey.Occurrences[0].Path != "x.pem" || publicKey.Occurrences[0].Line != 10 {
		t.Errorf("public-key occurrence = %+v, want x.pem line 10", publicKey.Occurrences)
	}
}

func TestInventory_OpenSSHRSAUnparsedReferencesUseBlockNumbers(t *testing.T) {
	root := t.TempDir()
	var content bytes.Buffer
	for range 2 {
		content.Write(encodePEMForInventoryTest("OPEN"+"SSH RSA PRIVATE "+"KEY", []byte("not a key")))
	}
	artifact := writeInventoryArtifact(t, root, "rsa.pem", content.Bytes(), "text/plain")
	inventory := inventoryForTest(t, root, []model.Artifact{artifact})
	if len(inventory.Assets) != 2 {
		t.Fatalf("assets = %d, want two private-key blocks", len(inventory.Assets))
	}
	expected := map[int]string{1: "#1", 4: "#2"}
	for _, asset := range inventory.Assets {
		if asset.Kind != model.CryptoAssetPrivateKey || len(asset.Occurrences) != 1 {
			t.Fatalf("asset = %+v, want one private-key occurrence", asset)
		}
		line := asset.Occurrences[0].Line
		want, ok := expected[line]
		if !ok || !strings.HasSuffix(asset.Ref, want) {
			t.Errorf("reference at line %d = %q, want block %q", line, asset.Ref, want)
		}
	}
}

func TestInventory_OpenSSHFamilyBlocksKeepTheirBlockNumbers(t *testing.T) {
	root := t.TempDir()
	blocks := []struct {
		typeName string
		body     string
	}{
		{typeName: "FOO", body: "ignored"},
		{typeName: "OPEN" + "SSH EC PRIVATE " + "KEY", body: "not a key"},
		{typeName: "OPEN" + "SSH PRIVATE KEY", body: "not a key"},
		{typeName: "OPEN" + "SSH DSA PRIVATE " + "KEY", body: "not a key"},
	}
	var content bytes.Buffer
	for _, block := range blocks {
		content.Write(encodePEMForInventoryTest(block.typeName, []byte(block.body)))
	}
	artifact := writeInventoryArtifact(t, root, "families.pem", content.Bytes(), "text/plain")
	inventory := inventoryForTest(t, root, []model.Artifact{artifact})
	if len(inventory.Assets) != 3 {
		t.Fatalf("assets = %d, want three private-key blocks", len(inventory.Assets))
	}
	expected := map[int]string{4: "#2", 7: "#3", 10: "#4"}
	for _, asset := range inventory.Assets {
		if asset.Kind != model.CryptoAssetPrivateKey || len(asset.Occurrences) != 1 {
			t.Fatalf("asset = %+v, want one private-key occurrence", asset)
		}
		line := asset.Occurrences[0].Line
		want, ok := expected[line]
		if !ok || !strings.HasSuffix(asset.Ref, want) {
			t.Errorf("reference at line %d = %q, want block %q", line, asset.Ref, want)
		}
	}
}

func TestInventoryReferenceSuffixesResolveConstructedCollisions(t *testing.T) {
	path := "collision.pem"
	assets := []inventoryFileAsset{
		{asset: model.CryptoAsset{Kind: model.CryptoAssetPrivateKey, Occurrences: []model.Occurrence{{Path: path, Line: 9}}}, blockIndex: 2},
		{asset: model.CryptoAsset{Kind: model.CryptoAssetPrivateKey, Occurrences: []model.Occurrence{{Path: path, Line: 3}}}, blockIndex: 2},
		{asset: model.CryptoAsset{Kind: model.CryptoAssetPrivateKey, Occurrences: []model.Occurrence{{Path: path, Line: 5}}}, blockIndex: 2},
	}
	assignOccurrenceReferenceSuffixes(path, assets)
	expected := map[int]string{3: "#2", 5: "#2-2", 9: "#2-3"}
	inventory := &model.CryptoInventory{}
	entries := make([]inventoryAsset, 0, len(assets))
	indexed := make(map[string]int)
	for _, item := range assets {
		addInventoryAsset(&entries, indexed, item.asset, path, item.blockIndex, true, item.referenceSuffix)
	}
	for _, entry := range entries {
		asset := entry.asset
		asset.Ref = inventoryAssetReference(entry)
		line := asset.Occurrences[0].Line
		want, ok := expected[line]
		if !ok || !strings.HasSuffix(asset.Ref, want) {
			t.Errorf("reference at line %d = %q, want suffix %q", line, asset.Ref, want)
		}
		inventory.Assets = append(inventory.Assets, asset)
	}
	assertUniqueRefs(t, inventory)
}

func TestInventory_TwoCertsSameKey_OnePublicKeyComponent(t *testing.T) {
	root := t.TempDir()
	key := cbomtest.GenECDSA(t, elliptic.P256())
	_, _, first := cbomtest.SelfSignedCert(t, key)
	_, _, second := cbomtest.SelfSignedCert(t, key)
	firstArtifact := writeInventoryArtifact(t, root, "first.pem", encodePEMForInventoryTest("CERTIFI"+"CATE", first), "text/plain")
	secondArtifact := writeInventoryArtifact(t, root, "second.pem", encodePEMForInventoryTest("CERTIFI"+"CATE", second), "text/plain")
	inventory := inventoryForTest(t, root, []model.Artifact{firstArtifact, secondArtifact})
	certificateCount := 0
	publicKeyCount := 0
	for _, asset := range inventory.Assets {
		switch asset.Kind {
		case model.CryptoAssetCertificate:
			certificateCount++
		case model.CryptoAssetPublicKey:
			publicKeyCount++
		}
	}
	if certificateCount != 2 || publicKeyCount != 1 {
		t.Fatalf("certificate assets = %d, derived public-key components = %d; want 2 and 1", certificateCount, publicKeyCount)
	}
}

func TestInventory_ShuffledArtifactOrder_SameResult(t *testing.T) {
	root := t.TempDir()
	_, _, certificateDER := cbomtest.SelfSignedCert(t, cbomtest.GenECDSA(t, elliptic.P256()))
	var caBundle bytes.Buffer
	for range 5 {
		_, _, der := cbomtest.CACert(t, cbomtest.GenECDSA(t, elliptic.P256()), nil, nil)
		caBundle.Write(encodePEMForInventoryTest("CERTIFI"+"CATE", der))
	}
	artifacts := []model.Artifact{
		writeInventoryArtifact(t, root, "a.pem", encodePEMForInventoryTest("CERTIFI"+"CATE", certificateDER), "text/plain"),
		writeInventoryArtifact(t, root, "b.der", certificateDER, "application/octet-stream"),
		writeInventoryArtifact(t, root, "notes.txt", []byte("no crypto objects"), "text/plain"),
		writeInventoryArtifact(t, root, "z-roots.pem", caBundle.Bytes(), "text/plain"),
		writeInventoryArtifact(t, root, "a-roots.pem", append([]byte("root bundle\n"), caBundle.Bytes()...), "text/plain"),
		writeInventoryArtifact(t, root, "one.key", append(
			encodePEMForInventoryTest("UNSUPPORTED "+"TEST BLOCK", []byte("unused test block")),
			encodePEMForInventoryTest("OPEN"+"SSH PRIVATE KEY", []byte("private test one"))...), "text/plain"),
		writeInventoryArtifact(t, root, "two.key", encodePEMForInventoryTest("OPEN"+"SSH PRIVATE KEY", []byte("private test two")), "text/plain"),
		writeInventoryArtifact(t, root, "container.p12", []byte("not read"), "application/octet-stream"),
	}
	expectedBundleFileSHA := artifacts[4].SHA256
	var baseline []byte
	orders := [][]model.Artifact{
		append([]model.Artifact(nil), artifacts...),
		{artifacts[7], artifacts[5], artifacts[4], artifacts[2], artifacts[6], artifacts[0], artifacts[3], artifacts[1]},
		{artifacts[3], artifacts[6], artifacts[1], artifacts[5], artifacts[0], artifacts[7], artifacts[2], artifacts[4]},
	}
	for index, order := range orders {
		inventory := inventoryForTest(t, root, order)
		bundle := assetByKind(t, inventory, model.CryptoAssetCertificateBundle)
		if bundle.Bundle == nil || bundle.Bundle.FileSHA256 != expectedBundleFileSHA || len(bundle.Occurrences) != 2 ||
			bundle.Occurrences[0] != (model.Occurrence{Path: "a-roots.pem"}) || bundle.Occurrences[1] != (model.Occurrence{Path: "z-roots.pem"}) {
			t.Fatalf("bundle file digest = %+v, want digest from a-roots.pem", bundle.Bundle)
		}
		unfingerprinted := 0
		for _, asset := range inventory.Assets {
			if asset.Fingerprint.Value == "" {
				unfingerprinted++
			}
		}
		if unfingerprinted != 3 {
			t.Fatalf("unfingerprinted assets = %d, want two key blocks and one container", unfingerprinted)
		}
		encoded, err := json.Marshal(inventory)
		if err != nil {
			t.Fatalf("marshal inventory %d: %v", index, err)
		}
		if index == 0 {
			baseline = encoded
			continue
		}
		if !bytes.Equal(baseline, encoded) {
			t.Fatalf("inventory changed for artifact walk order %d", index)
		}
	}
}

func TestInventory_ScopeStatementFilled(t *testing.T) {
	inventory := inventoryForTest(t, t.TempDir(), nil)
	if inventory.Scope.CatalogueVersion == "" || inventory.Scope.TransitionSource == "" || inventory.Scope.Backend.Version != runtime.Version() {
		t.Fatal("scope statement is missing catalogue or backend data")
	}
	if inventory.Scope.Text() == "" || !strings.Contains(inventory.Scope.Text(), "does not prove") {
		t.Fatal("scope statement does not render its public limits")
	}
}

func inventoryForTest(t *testing.T, root string, artifacts []model.Artifact) *model.CryptoInventory {
	t.Helper()
	inventory, err := Inventory(root, artifacts, config.DefaultConfig(), loadCatalogueForTest(t))
	if err != nil {
		t.Fatalf("Inventory() error = %v", err)
	}
	assertUniqueRefs(t, inventory)
	return inventory
}

func assertUniqueRefs(t *testing.T, inventory *model.CryptoInventory) {
	t.Helper()
	refs := make(map[string]struct{}, len(inventory.Assets))
	for _, asset := range inventory.Assets {
		if asset.Ref == "" {
			t.Errorf("%q asset has an empty bom-ref", asset.Kind)
			continue
		}
		if _, exists := refs[asset.Ref]; exists {
			t.Errorf("inventory has duplicate bom-ref %q", asset.Ref)
			continue
		}
		refs[asset.Ref] = struct{}{}
	}
}

func writeInventoryArtifact(t *testing.T, root, relPath string, content []byte, mime string) model.Artifact {
	t.Helper()
	absolute := filepath.Join(root, filepath.FromSlash(relPath))
	if err := os.MkdirAll(filepath.Dir(absolute), 0o700); err != nil {
		t.Fatalf("create artifact directory: %v", err)
	}
	if err := os.WriteFile(absolute, content, 0o600); err != nil {
		t.Fatalf("write generated artifact: %v", err)
	}
	digest := sha256.Sum256(content)
	return model.Artifact{
		Path: relPath, SHA256: hex.EncodeToString(digest[:]), Size: int64(len(content)),
		MIME: mime, Kind: "file",
	}
}

func encodePEMForInventoryTest(blockType string, body []byte, headers ...map[string]string) []byte {
	block := &pem.Block{Type: blockType, Bytes: body}
	if len(headers) > 0 {
		block.Headers = headers[0]
	}
	return pem.EncodeToMemory(block)
}

func encodeCertificateMembers(members [][]byte) []byte {
	var content bytes.Buffer
	for _, member := range members {
		content.Write(encodePEMForInventoryTest("CERTIFI"+"CATE", member))
	}
	return content.Bytes()
}

func assetByKind(t *testing.T, inventory *model.CryptoInventory, kind model.CryptoAssetKind) *model.CryptoAsset {
	t.Helper()
	for index := range inventory.Assets {
		if inventory.Assets[index].Kind == kind {
			return &inventory.Assets[index]
		}
	}
	t.Fatalf("no asset of kind %q", kind)
	return nil
}

func assetByKindAndName(t *testing.T, inventory *model.CryptoInventory, kind model.CryptoAssetKind, name string) *model.CryptoAsset {
	t.Helper()
	for index := range inventory.Assets {
		asset := &inventory.Assets[index]
		if asset.Kind == kind && asset.Name == name {
			return asset
		}
	}
	t.Fatalf("no %q asset named %q", kind, name)
	return nil
}

func hasSkipped(inventory *model.CryptoInventory, path string, reason model.SkippedFileReason) bool {
	for _, skipped := range inventory.Skipped {
		if skipped.Path == path && skipped.Reason == reason {
			return true
		}
	}
	return false
}
