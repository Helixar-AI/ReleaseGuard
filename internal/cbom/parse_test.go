package cbom

import (
	"bytes"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"runtime"
	"strings"
	"testing"

	"github.com/Helixar-AI/ReleaseGuard/internal/cbom/cbomtest"
	"github.com/Helixar-AI/ReleaseGuard/internal/model"
)

func TestParse_RSA2048Certificate(t *testing.T) {
	key := cbomtest.GenRSA(t, 2048)
	certificate, _, der := cbomtest.SelfSignedCert(t, key)
	got := parseOnePEM(t, writePEMBytes(t, "CERTIFICATE", der))
	if got.Kind != model.CryptoAssetCertificate || got.Family != AlgorithmFamilyRSA || got.Bits != 2048 {
		t.Fatalf("certificate shape = kind %q, family %q, bits %d", got.Kind, got.Family, got.Bits)
	}
	if got.Certificate == nil || got.Certificate.Subject != certificate.Subject.String() || !got.Certificate.SelfSigned || got.Certificate.Format != "pem" {
		t.Fatal("certificate metadata is incomplete")
	}
	if got.KeyUsage != certificate.KeyUsage || got.SigAlgorithm == "" || got.SigHash != "SHA-256" {
		t.Fatalf("certificate signature or key usage was not recorded")
	}
	if got.Fingerprint != fingerprint(model.FingerprintSchemeSHA256Cert, certificate.Raw) {
		t.Fatal("certificate fingerprint does not match its DER")
	}
	if got.Certificate.SPKIFingerprint != fingerprint(model.FingerprintSchemeSHA256SPKI, certificate.RawSubjectPublicKeyInfo).Value {
		t.Fatal("certificate SPKI fingerprint does not match its public key")
	}
}

func TestParse_P256PrivateKey_SEC1(t *testing.T) {
	key := cbomtest.GenECDSA(t, elliptic.P256())
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal generated ECDSA key: %v", err)
	}
	got := parseOnePEM(t, writePEMBytes(t, "EC "+"PRIVATE KEY", der))
	assertKeyShape(t, got, AlgorithmFamilyECDSA, "P-256", 256, "SEC1")
	assertSPKIFingerprint(t, got, key.Public())
}

func TestParse_P256PrivateKey_PKCS8(t *testing.T) {
	key := cbomtest.GenECDSA(t, elliptic.P256())
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal generated ECDSA key: %v", err)
	}
	got := parseOnePEM(t, writePEMBytes(t, "PRIVATE "+"KEY", der))
	assertKeyShape(t, got, AlgorithmFamilyECDSA, "P-256", 256, "PKCS#8")
	assertSPKIFingerprint(t, got, key.Public())
}

func TestParse_RSAPrivateKey_PKCS1(t *testing.T) {
	key := cbomtest.GenRSA(t, 2048)
	got := parseOnePEM(t, writePEMBytes(t, "RSA "+"PRIVATE KEY", x509.MarshalPKCS1PrivateKey(key)))
	assertKeyShape(t, got, AlgorithmFamilyRSA, "", 2048, "PKCS#1")
	assertSPKIFingerprint(t, got, key.Public())
}

func TestParse_Ed25519PrivateKey(t *testing.T) {
	_, key := cbomtest.GenEd25519(t)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal generated Ed25519 key: %v", err)
	}
	got := parseOnePEM(t, writePEMBytes(t, "PRIVATE "+"KEY", der))
	assertKeyShape(t, got, AlgorithmFamilyEd25519, "Ed25519", ed25519.SeedSize*8, "PKCS#8")
	assertSPKIFingerprint(t, got, key.Public())
}

func TestParse_X25519PrivateKey(t *testing.T) {
	key := cbomtest.GenX25519(t)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal generated X25519 key: %v", err)
	}
	descriptor, ok := loadCatalogueForTest(t).AlgorithmByName("X25519")
	if !ok {
		t.Fatal("catalogue does not contain X25519")
	}
	got := parseOnePEM(t, writePEMBytes(t, "PRIVATE "+"KEY", der))
	assertKeyShape(t, got, descriptor.Family, "Curve25519", 256, "PKCS#8")
	assertSPKIFingerprint(t, got, key.PublicKey())
}

func TestParse_PublicKey_PKIX(t *testing.T) {
	key := cbomtest.GenRSA(t, 2048)
	der, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		t.Fatalf("marshal generated public key: %v", err)
	}
	got := parseOnePEM(t, writePEMBytes(t, "PUBLIC "+"KEY", der))
	assertKeyShape(t, got, AlgorithmFamilyRSA, "", 2048, "PKIX")
	assertSPKIFingerprint(t, got, key.Public())
}

func TestParse_PrivateKeyAndItsCertificateShareSPKIFingerprint(t *testing.T) {
	key := cbomtest.GenECDSA(t, elliptic.P256())
	certificate, _, der := cbomtest.SelfSignedCert(t, key)
	privateDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal generated ECDSA key: %v", err)
	}
	private := parseOnePEM(t, writePEMBytes(t, "PRIVATE "+"KEY", privateDER))
	cert := parseOnePEM(t, writePEMBytes(t, "CERTIFICATE", der))
	if private.Fingerprint != fingerprint(model.FingerprintSchemeSHA256SPKI, certificate.RawSubjectPublicKeyInfo) ||
		cert.Certificate == nil || cert.Certificate.SPKIFingerprint != private.Fingerprint.Value {
		t.Fatal("private key and certificate do not share an SPKI fingerprint")
	}
}

func TestParse_EncryptedPKCS8_NoteEncrypted(t *testing.T) {
	got := parseOnePEM(t, writePEMBytes(t, "ENCRYPTED "+"PRIVATE KEY", []byte("opaque encrypted data")))
	if got.Kind != model.CryptoAssetPrivateKey || got.Note != model.CryptoNoteEncrypted || got.Key == nil || !got.Key.Encrypted || got.Key.Format != "PKCS#8" {
		t.Fatal("encrypted PKCS#8 block was not recorded as encrypted")
	}
	if got.Fingerprint.Scheme != model.FingerprintSchemeNone || got.Fingerprint.Value != "" {
		t.Fatal("encrypted key received a content fingerprint")
	}
}

func TestParse_LegacyEncryptedPEM_FamilyFromBlockType(t *testing.T) {
	headers := map[string]string{"Proc-Type": "4,ENCRYPTED"}
	got := parseOnePEM(t, writePEMBytes(t, "RSA "+"PRIVATE KEY", []byte("opaque encrypted data"), headers))
	if got.Kind != model.CryptoAssetPrivateKey || got.Family != AlgorithmFamilyRSA || got.Note != model.CryptoNoteEncrypted {
		t.Fatalf("encrypted legacy block = kind %q, family %q, note %q", got.Kind, got.Family, got.Note)
	}
	if got.Key == nil || !got.Key.Encrypted || got.Fingerprint.Scheme != model.FingerprintSchemeNone {
		t.Fatal("encrypted legacy key metadata is incomplete")
	}
}

func TestParse_LegacyEncryptedCertificateIsNotPrivateKey(t *testing.T) {
	_, key := cbomtest.GenEd25519(t)
	_, _, der := cbomtest.SelfSignedCert(t, key)
	headers := map[string]string{"Proc-Type": "4,ENCRYPTED"}
	got := parseOnePEM(t, writePEMBytes(t, "CERTIFICATE", der, headers))
	if got.Kind != model.CryptoAssetCertificate || got.Certificate == nil || got.Note != "" {
		t.Fatalf("encrypted-header certificate = kind %q, certificate %v, note %q", got.Kind, got.Certificate != nil, got.Note)
	}
}

func TestParse_CorruptRecognizedKeyBlocksAreRecorded(t *testing.T) {
	cases := []struct {
		blockType string
		kind      model.CryptoAssetKind
		family    string
	}{
		{"RSA " + "PRIVATE KEY", model.CryptoAssetPrivateKey, AlgorithmFamilyRSA},
		{"EC " + "PRIVATE KEY", model.CryptoAssetPrivateKey, AlgorithmFamilyECDSA},
		{"DSA " + "PRIVATE KEY", model.CryptoAssetPrivateKey, AlgorithmFamilyDSA},
		{"PRIVATE " + "KEY", model.CryptoAssetPrivateKey, ""},
		{"PUBLIC " + "KEY", model.CryptoAssetPublicKey, ""},
		{"RSA PUBLIC " + "KEY", model.CryptoAssetPublicKey, AlgorithmFamilyRSA},
	}
	for _, test := range cases {
		t.Run(test.blockType, func(t *testing.T) {
			objects, limit := ParsePEM(writePEMBytes(t, test.blockType, []byte("corrupt")))
			if limit != "" || len(objects) != 1 {
				t.Fatalf("corrupt key block produced %d objects, limit %q", len(objects), limit)
			}
			got := objects[0]
			if got.Kind != test.kind || got.Family != test.family || got.Note != model.CryptoNoteNotParsed ||
				got.Fingerprint.Scheme != model.FingerprintSchemeNone || got.Fingerprint.Value != "" || got.Key == nil {
				t.Fatalf("corrupt key metadata = kind %q, family %q, note %q, fingerprint %q", got.Kind, got.Family, got.Note, got.Fingerprint.Scheme)
			}
		})
	}
}

func TestParse_UnsupportedSEC1CurveIsRecorded(t *testing.T) {
	descriptor, ok := loadCatalogueForTest(t).AlgorithmByName("brainpoolP256r1")
	if !ok || descriptor.OID == "" {
		t.Fatal("catalogue does not contain the unsupported test curve")
	}
	der, err := asn1.Marshal(struct {
		Version       int
		PrivateKey    []byte
		NamedCurveOID asn1.ObjectIdentifier `asn1:"optional,explicit,tag:0"`
	}{Version: 1, PrivateKey: []byte{1}, NamedCurveOID: mustOID(t, descriptor.OID)})
	if err != nil {
		t.Fatalf("marshal unsupported SEC1 key: %v", err)
	}
	got := parseOnePEM(t, writePEMBytes(t, "EC "+"PRIVATE KEY", der))
	if got.Kind != model.CryptoAssetPrivateKey || got.Family != AlgorithmFamilyECDSA || got.Note != model.CryptoNoteNotParsed || got.Fingerprint.Scheme != model.FingerprintSchemeNone {
		t.Fatalf("unsupported SEC1 key = kind %q, family %q, note %q", got.Kind, got.Family, got.Note)
	}
}

func TestParse_PKCS8UnknownOID_MLDSA65_ByOID(t *testing.T) {
	catalogue := loadCatalogueForTest(t)
	descriptor, ok := catalogue.AlgorithmByName("ML-DSA-65")
	if !ok || descriptor.OID == "" {
		t.Fatal("catalogue does not contain the expected algorithm")
	}
	der := marshalPKCS8ForTest(t, descriptor.OID)
	got, ok := ParseDER(der)
	if !ok || got.Kind != model.CryptoAssetPrivateKey || got.Family != descriptor.Family || got.OID != descriptor.OID {
		t.Fatalf("OID algorithm was not resolved through the catalogue")
	}
	if got.Fingerprint.Scheme != model.FingerprintSchemeNone || got.Note == "" {
		t.Fatal("unsupported private key did not receive a non-content fingerprint and note")
	}
}

func TestParse_PKCS8OIDFamiliesResolveThroughCatalogue(t *testing.T) {
	catalogue := loadCatalogueForTest(t)
	names := []string{
		"ML-KEM-512",
		"ML-DSA-44",
		"SLH-DSA-SHA2-128s",
		"LMS",
		"XMSS",
		"XMSS^MT",
		"ML-DSA-44+RSA-2048-PSS-SHA256",
	}
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			descriptor, ok := catalogue.AlgorithmByName(name)
			if !ok || descriptor.OID == "" {
				t.Fatal("catalogue does not contain the expected algorithm")
			}
			got, ok := ParseDER(marshalPKCS8ForTest(t, descriptor.OID))
			if !ok || got.OID != descriptor.OID || got.Family != descriptor.Family {
				t.Fatal("PKCS#8 algorithm was not resolved through the catalogue")
			}
		})
	}
}

func TestParse_OpenSSHBlock_RecordedNotParsed(t *testing.T) {
	got := parseOnePEM(t, writePEMBytes(t, "OPENSSH "+"PRIVATE KEY", []byte("opaque data")))
	if got.Kind != model.CryptoAssetPrivateKey || got.Note != model.CryptoNoteNotParsed || got.Key == nil || got.Family != "" || got.Key.Format != "OpenSSH" {
		t.Fatal("OpenSSH block was not recorded as an unparsed private key")
	}
	if got.Fingerprint.Scheme != model.FingerprintSchemeNone || got.Fingerprint.Value != "" {
		t.Fatal("OpenSSH block received a content fingerprint")
	}
}

func TestParsePEM_BlockOrdinalsIncludeUnknownBlocks(t *testing.T) {
	var content bytes.Buffer
	content.Write(writePEMBytes(t, "FOO", []byte("ignored")))
	content.Write(writePEMBytes(t, "OPENSSH "+"PRIVATE KEY", []byte("not a key")))
	content.Write(writePEMBytes(t, "BAR", []byte("ignored")))
	content.Write(writePEMBytes(t, "OPENSSH "+"PUBLIC KEY", []byte("not a key")))
	objects, limit := ParsePEM(content.Bytes())
	if limit != "" || len(objects) != 2 {
		t.Fatalf("ParsePEM() returned %d objects with limit %q, want two objects", len(objects), limit)
	}
	if objects[0].Block != 2 || objects[0].Kind != model.CryptoAssetPrivateKey ||
		objects[1].Block != 4 || objects[1].Kind != model.CryptoAssetPublicKey {
		t.Fatalf("PEM objects = block/kind %d/%q and %d/%q, want 2/private and 4/public", objects[0].Block, objects[0].Kind, objects[1].Block, objects[1].Kind)
	}
	_, _, certificateDER := cbomtest.SelfSignedCert(t, cbomtest.GenECDSA(t, elliptic.P256()))
	derObject, ok := ParseDER(certificateDER)
	if !ok || derObject.Block != 0 {
		t.Fatalf("ParseDER() block = %d, parsed = %t, want block zero", derObject.Block, ok)
	}
}

func TestParse_OpenPGPBlock_RecordedNotParsed(t *testing.T) {
	got := parseOnePEM(t, writePEMBytes(t, "PGP PRIVATE "+"KEY BLOCK", []byte("opaque data")))
	if got.Kind != model.CryptoAssetPrivateKey || got.Note != model.CryptoNoteNotParsed || got.Family != "" || got.Key == nil || got.Key.Format != "OpenPGP" {
		t.Fatal("OpenPGP block was not recorded as an unparsed private key")
	}
}

func TestParse_OpenPGPPublicBlock_RecordedNotParsed(t *testing.T) {
	got := parseOnePEM(t, writePEMBytes(t, "PGP PUBLIC KEY BLOCK", []byte("opaque data")))
	if got.Kind != model.CryptoAssetPublicKey || got.Note != model.CryptoNoteNotParsed || got.Family != "" || got.Key == nil || got.Key.Format != "OpenPGP" {
		t.Fatal("OpenPGP public block was not recorded as an unparsed public key")
	}
}

func TestParse_OnlyOpenPGPKeyBlocksAreRecorded(t *testing.T) {
	for _, blockType := range []string{"PGP SIGNATURE", "PGP MESSAGE"} {
		t.Run(blockType, func(t *testing.T) {
			objects, limit := ParsePEM(writePEMBytes(t, blockType, []byte("opaque data")))
			if limit != "" || len(objects) != 0 {
				t.Fatalf("non-key OpenPGP block produced %d objects, limit %q", len(objects), limit)
			}
		})
	}
}

func TestParse_TrustedCertificateBlock_FirstElementOnly(t *testing.T) {
	_, key := cbomtest.GenEd25519(t)
	certificate, _, der := cbomtest.SelfSignedCert(t, key)
	trailer, err := asn1.Marshal([]asn1.RawValue{{Class: asn1.ClassUniversal, Tag: asn1.TagUTF8String, Bytes: []byte("auxiliary data")}})
	if err != nil {
		t.Fatalf("marshal certificate trailer: %v", err)
	}
	trusted := append(append([]byte(nil), der...), trailer...)
	got := parseOnePEM(t, writePEMBytes(t, "TRUSTED CERTIFICATE", trusted))
	if got.Fingerprint != fingerprint(model.FingerprintSchemeSHA256Cert, certificate.Raw) {
		t.Fatal("trusted certificate fingerprint includes trailing auxiliary data")
	}
}

func TestParse_DHParameters_SizeAndFingerprint(t *testing.T) {
	prime := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 2048), big.NewInt(159))
	der, err := asn1.Marshal(struct {
		P *big.Int
		G *big.Int
	}{P: prime, G: big.NewInt(2)})
	if err != nil {
		t.Fatalf("marshal DH parameters: %v", err)
	}
	got := parseOnePEM(t, writePEMBytes(t, "DH PARAMETERS", der))
	if got.Kind != model.CryptoAssetParameters || got.Family != AlgorithmFamilyDiffieHellman || got.Bits != 2048 {
		t.Fatalf("DH parameter shape = kind %q, family %q, bits %d", got.Kind, got.Family, got.Bits)
	}
	if got.Fingerprint != fingerprint(model.FingerprintSchemeSHA256Params, der) {
		t.Fatal("DH parameter fingerprint does not match its DER")
	}
}

func TestParse_PEMInsideOtherText_LineNumbers(t *testing.T) {
	_, key := cbomtest.GenEd25519(t)
	_, _, der := cbomtest.SelfSignedCert(t, key)
	raw := append([]byte("first line\nsecond line\n"), writePEMBytes(t, "CERTIFICATE", der)...)
	objects, limit := ParsePEM(raw)
	if limit != "" || len(objects) != 1 || objects[0].Line != 3 {
		t.Fatalf("PEM location = %d objects, line %d, limit %q", len(objects), lineOf(objects), limit)
	}
}

func TestParse_EscapedPEM_FallbackOnly_LineOfContainingString(t *testing.T) {
	_, key := cbomtest.GenEd25519(t)
	_, _, der := cbomtest.SelfSignedCert(t, key)
	encoded := base64.StdEncoding.EncodeToString(der)
	raw := []byte(`{"value":"-----BEGIN ` + "CERTIFICATE-----\\n" + encoded + `\n-----END ` + "CERTIFICATE-----" + `"}`)
	objects, limit := ParsePEM(raw)
	if limit != "" || len(objects) != 1 || objects[0].Line != 1 {
		t.Fatalf("escaped PEM location = %d objects, line %d, limit %q", len(objects), lineOf(objects), limit)
	}
}

func TestParse_EscapedPassNotRunWhenRawPassFindsBlocks(t *testing.T) {
	_, key := cbomtest.GenEd25519(t)
	_, _, der := cbomtest.SelfSignedCert(t, key)
	rawBlock := writePEMBytes(t, "CERTIFICATE", der)
	escaped := []byte(`-----BEGIN ` + "CERTIFICATE-----\\n" + base64.StdEncoding.EncodeToString(der) + `\n-----END ` + "CERTIFICATE-----")
	prefix := []byte("prefix\n")
	wantLine := 1 + bytes.Count(prefix, []byte{'\n'})
	data := append(append([]byte(nil), prefix...), rawBlock...)
	data = append(data, '\n')
	data = append(data, escaped...)
	objects, limit := ParsePEM(data)
	if limit != "" || len(objects) != 1 || objects[0].Line != wantLine {
		gotLine := 0
		if len(objects) > 0 {
			gotLine = objects[0].Line
		}
		t.Fatalf("fallback pass produced %d objects at line %d, want line %d, limit %q", len(objects), gotLine, wantLine, limit)
	}
}

func TestParse_EscapedFallbackAllocationIsBounded(t *testing.T) {
	const bodySize = 2 << 20
	data := make([]byte, 0, bodySize+64)
	data = append(data, []byte("-----BEGIN UNKNOWN-----")...)
	data = append(data, bytes.Repeat([]byte("x"), bodySize)...)
	data = append(data, []byte(`\n`)...)
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	ParsePEM(data)
	runtime.ReadMemStats(&after)
	allocated := after.TotalAlloc - before.TotalAlloc
	if allocated > uint64(len(data))*8 {
		t.Fatalf("escaped fallback allocated %d bytes for %d input bytes", allocated, len(data))
	}
}

func TestParseDER_Certificate(t *testing.T) {
	key := cbomtest.GenRSA(t, 2048)
	certificate, _, der := cbomtest.SelfSignedCert(t, key)
	got, ok := ParseDER(der)
	if !ok || got.Kind != model.CryptoAssetCertificate || got.Fingerprint != fingerprint(model.FingerprintSchemeSHA256Cert, certificate.Raw) {
		t.Fatal("DER certificate was not parsed")
	}
}

func TestParseDER_PKCS8RSAFormat(t *testing.T) {
	key := cbomtest.GenRSA(t, 2048)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal generated RSA key: %v", err)
	}
	got, ok := ParseDER(der)
	if !ok || got.Kind != model.CryptoAssetPrivateKey || got.Key == nil || got.Key.Format != "PKCS#8" {
		t.Fatal("PKCS#8 RSA key was not parsed with its format recorded")
	}
}

func TestParseDER_Garbage_False(t *testing.T) {
	if _, ok := ParseDER([]byte{0x02, 0x01, 0x00, 0x00}); ok {
		t.Fatal("garbage DER was recognized")
	}
}

func TestParseDER_EncryptedPKCS8_NoteEncrypted(t *testing.T) {
	descriptor, ok := loadCatalogueForTest(t).AlgorithmByName("ML-DSA-65")
	if !ok || descriptor.OID == "" {
		t.Fatal("catalogue does not contain an algorithm identifier")
	}
	der, err := asn1.Marshal(encryptedPrivateKeyInfo{
		Algorithm:     pkix.AlgorithmIdentifier{Algorithm: mustOID(t, descriptor.OID)},
		EncryptedData: []byte{1, 2, 3},
	})
	if err != nil {
		t.Fatalf("marshal encrypted key envelope: %v", err)
	}
	got, ok := ParseDER(writeDERBytes(t, der))
	if !ok || got.Kind != model.CryptoAssetPrivateKey || got.Note != model.CryptoNoteEncrypted || got.Key == nil || !got.Key.Encrypted || got.Key.Format != "PKCS#8" {
		t.Fatal("encrypted DER key was not recorded with an encrypted note")
	}
}

func TestParse_BlockLimit(t *testing.T) {
	var data bytes.Buffer
	_, key := cbomtest.GenEd25519(t)
	_, _, der := cbomtest.SelfSignedCert(t, key)
	block := &pem.Block{Type: "CERTIFICATE", Bytes: der}
	for range 1001 {
		if err := pem.Encode(&data, block); err != nil {
			t.Fatalf("encode test block: %v", err)
		}
	}
	objects, limit := ParsePEM(data.Bytes())
	if len(objects) != 1000 || limit != "block-limit" {
		t.Fatalf("block limit = %d objects, %q", len(objects), limit)
	}
}

func TestParserCatalogueIsLoaded(t *testing.T) {
	if getParserCatalogue() == nil {
		t.Fatal("parser catalogue is nil")
	}
}

func TestParse_BlockTooLarge(t *testing.T) {
	data := writePEMBytes(t, "NOTICE", bytes.Repeat([]byte("x"), (1<<20)+1))
	objects, limit := ParsePEM(data)
	if len(objects) != 0 || limit != "block-too-large" {
		t.Fatalf("large block = %d objects, %q", len(objects), limit)
	}
}

func TestParse_ResultContainsNoPrivateBytes(t *testing.T) {
	key := cbomtest.GenRSA(t, 2048)
	privateDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal generated RSA key: %v", err)
	}
	objects, _ := ParsePEM(writePEMBytes(t, "PRIVATE "+"KEY", privateDER))
	if len(objects) != 1 {
		t.Fatalf("parsed %d key objects", len(objects))
	}
	needles := cbomtest.LeakNeedles(
		privateDER,
		key.D.Bytes(),
		key.Primes[0].Bytes(),
		key.Primes[1].Bytes(),
		[]byte(fmt.Sprintf("%#v", key)),
		[]byte(fmt.Sprintf("%#v", key.D)),
		[]byte(fmt.Sprintf("%#v", key.Primes[0])),
		[]byte(fmt.Sprintf("%#v", key.Primes[1])),
	)
	rendered := fmt.Sprintf("%#v", objects[0])
	if cbomtest.ScanForNeedles(rendered, needles) {
		t.Fatal("parsed result contains private key material")
	}

	_, edKey := cbomtest.GenEd25519(t)
	edPrivateDER, err := x509.MarshalPKCS8PrivateKey(edKey)
	if err != nil {
		t.Fatalf("marshal generated Ed25519 key: %v", err)
	}
	edObjects, _ := ParsePEM(writePEMBytes(t, "PRIVATE "+"KEY", edPrivateDER))
	if len(edObjects) != 1 || cbomtest.ScanForNeedles(
		fmt.Sprintf("%#v", edObjects[0]),
		cbomtest.LeakNeedles(edPrivateDER, edKey, []byte(fmt.Sprintf("%#v", edKey))),
	) {
		t.Fatal("parsed Ed25519 result contains private key material")
	}
}

func TestParse_PKIXOIDCatalogueResolution(t *testing.T) {
	catalogue := loadCatalogueForTest(t)
	descriptor, ok := catalogue.AlgorithmByName("ML-DSA-65")
	if !ok || descriptor.OID == "" {
		t.Fatal("catalogue does not contain the expected algorithm")
	}
	der, err := asn1.Marshal(subjectInfo{
		Algorithm:        pkix.AlgorithmIdentifier{Algorithm: mustOID(t, descriptor.OID)},
		SubjectPublicKey: asn1.BitString{Bytes: []byte{1, 2, 3}, BitLength: 24},
	})
	if err != nil {
		t.Fatalf("marshal public key structure: %v", err)
	}
	got, ok := ParseDER(der)
	if !ok || got.Kind != model.CryptoAssetPublicKey || got.OID != descriptor.OID || got.Family != descriptor.Family {
		t.Fatal("public key OID was not resolved through the catalogue")
	}
	if got.Fingerprint != fingerprint(model.FingerprintSchemeSHA256SPKI, der) {
		t.Fatal("public key fingerprint does not match its SPKI")
	}
}

func parseOnePEM(t *testing.T, data []byte) Parsed {
	t.Helper()
	objects, limit := ParsePEM(data)
	if limit != "" {
		t.Fatalf("PEM parser returned limit %q", limit)
	}
	if len(objects) != 1 {
		t.Fatalf("PEM parser returned %d objects", len(objects))
	}
	return objects[0]
}

func writePEMBytes(t testing.TB, blockType string, body []byte, headers ...map[string]string) []byte {
	t.Helper()
	_, data := cbomtest.WritePEM(t, blockType, body, headers...)
	return data
}

func writeDERBytes(t testing.TB, data []byte) []byte {
	t.Helper()
	_, copyOfData := cbomtest.WriteDER(t, data)
	return copyOfData
}

func assertKeyShape(t *testing.T, got Parsed, family, curve string, bits int, format string) {
	t.Helper()
	if got.Kind != model.CryptoAssetPrivateKey && got.Kind != model.CryptoAssetPublicKey {
		t.Fatalf("key kind = %q", got.Kind)
	}
	if got.Family != family || got.Curve != curve || got.Bits != bits {
		t.Fatalf("key shape = family %q, curve %q, bits %d", got.Family, got.Curve, got.Bits)
	}
	if got.Key == nil || got.Key.Format != format || got.Key.Encrypted {
		t.Fatalf("key format = %v", got.Key)
	}
	if got.Fingerprint.Scheme != model.FingerprintSchemeSHA256SPKI || got.Fingerprint.Value == "" {
		t.Fatal("key fingerprint is not an SPKI fingerprint")
	}
}

func assertSPKIFingerprint(t *testing.T, got Parsed, publicKey any) {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		t.Fatalf("marshal public key: %v", err)
	}
	if got.Fingerprint != fingerprint(model.FingerprintSchemeSHA256SPKI, der) {
		t.Fatal("key fingerprint does not match its public key")
	}
}

func fingerprint(scheme model.FingerprintScheme, data []byte) model.Fingerprint {
	sum := sha256.Sum256(data)
	return model.Fingerprint{Scheme: scheme, Value: hex.EncodeToString(sum[:])}
}

func marshalPKCS8ForTest(t *testing.T, oid string) []byte {
	t.Helper()
	der, err := asn1.Marshal(struct {
		Version    int
		Algorithm  pkix.AlgorithmIdentifier
		PrivateKey []byte
	}{Version: 0, Algorithm: pkix.AlgorithmIdentifier{Algorithm: mustOID(t, oid)}, PrivateKey: []byte{1, 2, 3}})
	if err != nil {
		t.Fatalf("marshal PKCS#8 envelope: %v", err)
	}
	return der
}

func mustOID(t *testing.T, dotted string) asn1.ObjectIdentifier {
	t.Helper()
	var oid asn1.ObjectIdentifier
	for _, part := range strings.Split(dotted, ".") {
		value, ok := new(big.Int).SetString(part, 10)
		if !ok || !value.IsInt64() {
			t.Fatal("catalogue OID could not be encoded")
		}
		oid = append(oid, int(value.Int64()))
	}
	return oid
}

func lineOf(objects []Parsed) int {
	if len(objects) == 0 {
		return 0
	}
	return objects[0].Line
}
