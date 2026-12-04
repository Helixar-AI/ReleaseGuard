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
	"strings"
	"testing"

	"github.com/Helixar-AI/ReleaseGuard/internal/cbom/cbomtest"
	"github.com/Helixar-AI/ReleaseGuard/internal/model"
)

func TestParse_RSA2048Certificate(t *testing.T) {
	key := cbomtest.GenRSA(t, 2048)
	certificate, der := cbomtest.SelfSignedCert(t, key)
	got := parseOnePEM(t, cbomtest.WritePEM(t, "CERTIFICATE", der))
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
	got := parseOnePEM(t, cbomtest.WritePEM(t, "EC "+"PRIVATE KEY", der))
	assertKeyShape(t, got, AlgorithmFamilyECDSA, "P-256", 256, "SEC1")
	assertSPKIFingerprint(t, got, key.Public())
}

func TestParse_P256PrivateKey_PKCS8(t *testing.T) {
	key := cbomtest.GenECDSA(t, elliptic.P256())
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal generated ECDSA key: %v", err)
	}
	got := parseOnePEM(t, cbomtest.WritePEM(t, "PRIVATE "+"KEY", der))
	assertKeyShape(t, got, AlgorithmFamilyECDSA, "P-256", 256, "PKCS#8")
	assertSPKIFingerprint(t, got, key.Public())
}

func TestParse_RSAPrivateKey_PKCS1(t *testing.T) {
	key := cbomtest.GenRSA(t, 2048)
	got := parseOnePEM(t, cbomtest.WritePEM(t, "RSA "+"PRIVATE KEY", x509.MarshalPKCS1PrivateKey(key)))
	assertKeyShape(t, got, AlgorithmFamilyRSA, "", 2048, "PKCS#1")
	assertSPKIFingerprint(t, got, key.Public())
}

func TestParse_Ed25519PrivateKey(t *testing.T) {
	_, key := cbomtest.GenEd25519(t)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal generated Ed25519 key: %v", err)
	}
	got := parseOnePEM(t, cbomtest.WritePEM(t, "PRIVATE "+"KEY", der))
	assertKeyShape(t, got, AlgorithmFamilyEd25519, "Ed25519", ed25519.SeedSize*8, "PKCS#8")
	assertSPKIFingerprint(t, got, key.Public())
}

func TestParse_X25519PrivateKey(t *testing.T) {
	key := cbomtest.GenX25519(t)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal generated X25519 key: %v", err)
	}
	got := parseOnePEM(t, cbomtest.WritePEM(t, "PRIVATE "+"KEY", der))
	assertKeyShape(t, got, "x25519", "Curve25519", 256, "PKCS#8")
	assertSPKIFingerprint(t, got, key.PublicKey())
}

func TestParse_PublicKey_PKIX(t *testing.T) {
	key := cbomtest.GenRSA(t, 2048)
	der, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		t.Fatalf("marshal generated public key: %v", err)
	}
	got := parseOnePEM(t, cbomtest.WritePEM(t, "PUBLIC "+"KEY", der))
	assertKeyShape(t, got, AlgorithmFamilyRSA, "", 2048, "PKIX")
	assertSPKIFingerprint(t, got, key.Public())
}

func TestParse_PrivateKeyAndItsCertificateShareSPKIFingerprint(t *testing.T) {
	key := cbomtest.GenECDSA(t, elliptic.P256())
	certificate, der := cbomtest.SelfSignedCert(t, key)
	privateDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal generated ECDSA key: %v", err)
	}
	private := parseOnePEM(t, cbomtest.WritePEM(t, "PRIVATE "+"KEY", privateDER))
	cert := parseOnePEM(t, cbomtest.WritePEM(t, "CERTIFICATE", der))
	if private.Fingerprint != fingerprint(model.FingerprintSchemeSHA256SPKI, certificate.RawSubjectPublicKeyInfo) ||
		cert.Certificate == nil || cert.Certificate.SPKIFingerprint != private.Fingerprint.Value {
		t.Fatal("private key and certificate do not share an SPKI fingerprint")
	}
}

func TestParse_EncryptedPKCS8_NoteEncrypted(t *testing.T) {
	got := parseOnePEM(t, cbomtest.WritePEM(t, "ENCRYPTED "+"PRIVATE KEY", []byte("opaque encrypted data")))
	if got.Kind != model.CryptoAssetPrivateKey || got.Note != model.CryptoNoteEncrypted || got.Key == nil || !got.Key.Encrypted || got.Key.Format != "PKCS#8" {
		t.Fatal("encrypted PKCS#8 block was not recorded as encrypted")
	}
	if got.Fingerprint.Scheme != model.FingerprintSchemeNone || got.Fingerprint.Value != "" {
		t.Fatal("encrypted key received a content fingerprint")
	}
}

func TestParse_LegacyEncryptedPEM_FamilyFromBlockType(t *testing.T) {
	headers := map[string]string{"Proc-Type": "4,ENCRYPTED"}
	got := parseOnePEM(t, cbomtest.WritePEM(t, "RSA "+"PRIVATE KEY", []byte("opaque encrypted data"), headers))
	if got.Kind != model.CryptoAssetPrivateKey || got.Family != AlgorithmFamilyRSA || got.Note != model.CryptoNoteEncrypted {
		t.Fatalf("encrypted legacy block = kind %q, family %q, note %q", got.Kind, got.Family, got.Note)
	}
	if got.Key == nil || !got.Key.Encrypted || got.Fingerprint.Scheme != model.FingerprintSchemeNone {
		t.Fatal("encrypted legacy key metadata is incomplete")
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
	got := parseOnePEM(t, cbomtest.WritePEM(t, "OPENSSH PRIVATE KEY", []byte("opaque data")))
	if got.Kind != model.CryptoAssetPrivateKey || got.Note != model.CryptoNoteNotParsed || got.Key == nil {
		t.Fatal("OpenSSH block was not recorded as an unparsed private key")
	}
	if got.Fingerprint.Scheme != model.FingerprintSchemeNone || got.Fingerprint.Value != "" {
		t.Fatal("OpenSSH block received a content fingerprint")
	}
}

func TestParse_OpenPGPBlock_RecordedNotParsed(t *testing.T) {
	got := parseOnePEM(t, cbomtest.WritePEM(t, "PGP PRIVATE KEY BLOCK", []byte("opaque data")))
	if got.Kind != model.CryptoAssetPrivateKey || got.Note != model.CryptoNoteNotParsed {
		t.Fatal("OpenPGP block was not recorded as an unparsed private key")
	}
}

func TestParse_OpenPGPPublicBlock_RecordedNotParsed(t *testing.T) {
	got := parseOnePEM(t, cbomtest.WritePEM(t, "PGP PUBLIC KEY BLOCK", []byte("opaque data")))
	if got.Kind != model.CryptoAssetPublicKey || got.Note != model.CryptoNoteNotParsed {
		t.Fatal("OpenPGP public block was not recorded as an unparsed public key")
	}
}

func TestParse_TrustedCertificateBlock_FirstElementOnly(t *testing.T) {
	_, key := cbomtest.GenEd25519(t)
	certificate, der := cbomtest.SelfSignedCert(t, key)
	trailer, err := asn1.Marshal([]asn1.RawValue{{Class: asn1.ClassUniversal, Tag: asn1.TagUTF8String, Bytes: []byte("auxiliary data")}})
	if err != nil {
		t.Fatalf("marshal certificate trailer: %v", err)
	}
	trusted := append(append([]byte(nil), der...), trailer...)
	got := parseOnePEM(t, cbomtest.WritePEM(t, "TRUSTED CERTIFICATE", trusted))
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
	got := parseOnePEM(t, cbomtest.WritePEM(t, "DH PARAMETERS", der))
	if got.Kind != model.CryptoAssetParameters || got.Family != AlgorithmFamilyDiffieHellman || got.Bits != 2048 {
		t.Fatalf("DH parameter shape = kind %q, family %q, bits %d", got.Kind, got.Family, got.Bits)
	}
	if got.Fingerprint != fingerprint(model.FingerprintSchemeSHA256Params, der) {
		t.Fatal("DH parameter fingerprint does not match its DER")
	}
}

func TestParse_PEMInsideOtherText_LineNumbers(t *testing.T) {
	_, key := cbomtest.GenEd25519(t)
	_, der := cbomtest.SelfSignedCert(t, key)
	raw := append([]byte("first line\nsecond line\n"), cbomtest.WritePEM(t, "CERTIFICATE", der)...)
	objects, limit := ParsePEM(raw)
	if limit != "" || len(objects) != 1 || objects[0].Line != 3 {
		t.Fatalf("PEM location = %d objects, line %d, limit %q", len(objects), lineOf(objects), limit)
	}
}

func TestParse_EscapedPEM_FallbackOnly_LineOfContainingString(t *testing.T) {
	_, key := cbomtest.GenEd25519(t)
	_, der := cbomtest.SelfSignedCert(t, key)
	encoded := base64.StdEncoding.EncodeToString(der)
	raw := []byte(`{"value":"-----BEGIN ` + "CERTIFICATE-----\\n" + encoded + `\n-----END ` + "CERTIFICATE-----" + `"}`)
	objects, limit := ParsePEM(raw)
	if limit != "" || len(objects) != 1 || objects[0].Line != 1 {
		t.Fatalf("escaped PEM location = %d objects, line %d, limit %q", len(objects), lineOf(objects), limit)
	}
}

func TestParse_EscapedPassNotRunWhenRawPassFindsBlocks(t *testing.T) {
	_, key := cbomtest.GenEd25519(t)
	_, der := cbomtest.SelfSignedCert(t, key)
	rawBlock := cbomtest.WritePEM(t, "CERTIFICATE", der)
	escaped := []byte(`-----BEGIN ` + "CERTIFICATE-----\\n" + base64.StdEncoding.EncodeToString(der) + `\\n-----END ` + "CERTIFICATE-----")
	objects, limit := ParsePEM(append(append(rawBlock, '\n'), escaped...))
	if limit != "" || len(objects) != 1 {
		t.Fatalf("fallback pass produced %d objects, limit %q", len(objects), limit)
	}
}

func TestParseDER_Certificate(t *testing.T) {
	key := cbomtest.GenRSA(t, 2048)
	certificate, der := cbomtest.SelfSignedCert(t, key)
	got, ok := ParseDER(der)
	if !ok || got.Kind != model.CryptoAssetCertificate || got.Fingerprint != fingerprint(model.FingerprintSchemeSHA256Cert, certificate.Raw) {
		t.Fatal("DER certificate was not parsed")
	}
}

func TestParseDER_TryOrder_PKCS8BeforePKCS1(t *testing.T) {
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
	got, ok := ParseDER(cbomtest.WriteDER(t, der))
	if !ok || got.Kind != model.CryptoAssetPrivateKey || got.Note != model.CryptoNoteEncrypted || got.Key == nil || !got.Key.Encrypted || got.Key.Format != "PKCS#8" {
		t.Fatal("encrypted DER key was not recorded with an encrypted note")
	}
}

func TestParse_BlockLimit(t *testing.T) {
	var data bytes.Buffer
	block := &pem.Block{Type: "NOTICE", Bytes: []byte("x")}
	for range 1001 {
		if err := pem.Encode(&data, block); err != nil {
			t.Fatalf("encode test block: %v", err)
		}
	}
	objects, limit := ParsePEM(data.Bytes())
	if len(objects) != 0 || limit != "block-limit" {
		t.Fatalf("block limit = %d objects, %q", len(objects), limit)
	}
}

func TestParse_BlockTooLarge(t *testing.T) {
	data := cbomtest.WritePEM(t, "NOTICE", bytes.Repeat([]byte("x"), (1<<20)+1))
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
	objects, _ := ParsePEM(cbomtest.WritePEM(t, "PRIVATE "+"KEY", privateDER))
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
	edObjects, _ := ParsePEM(cbomtest.WritePEM(t, "PRIVATE "+"KEY", edPrivateDER))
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
