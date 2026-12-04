package cbomtest

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// GenRSA returns a newly generated RSA private key for a test.
func GenRSA(t testing.TB, bits int) *rsa.PrivateKey {
	t.Helper()
	switch bits {
	case 1024, 2048, 3072:
	default:
		t.Fatalf("unsupported RSA test key size: %d", bits)
	}
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	return key
}

// GenECDSA returns a newly generated ECDSA private key for a test.
func GenECDSA(t testing.TB, curve elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatalf("generate ECDSA key: %v", err)
	}
	return key
}

// GenEd25519 returns a newly generated Ed25519 key pair for a test.
func GenEd25519(t testing.TB) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate Ed25519 key: %v", err)
	}
	return publicKey, privateKey
}

// GenX25519 returns a newly generated X25519 private key for a test.
func GenX25519(t testing.TB) *ecdh.PrivateKey {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate X25519 key: %v", err)
	}
	return key
}

// SelfSignedCert creates a self-signed certificate and returns its parsed form, path and DER.
func SelfSignedCert(t testing.TB, key crypto.Signer) (*x509.Certificate, string, []byte) {
	t.Helper()
	return createCert(t, certificateTemplate(key, false), nil, key)
}

// CACert creates a CA certificate, self-signed when no parent pair is supplied.
func CACert(t testing.TB, key crypto.Signer, parent *x509.Certificate, parentKey crypto.Signer) (*x509.Certificate, string, []byte) {
	t.Helper()
	if (parent == nil) != (parentKey == nil) {
		t.Fatal("CA certificate requires both a parent certificate and signer")
	}
	if parent == nil {
		parentKey = key
	}
	return createCert(t, certificateTemplate(key, true), parent, parentKey)
}

// V1RootCert creates a version 1 self-signed root certificate.
func V1RootCert(t testing.TB, key crypto.Signer) (*x509.Certificate, string, []byte) {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "generated version one root"},
		NotBefore:    time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2040, 1, 1, 0, 0, 0, 0, time.UTC),
	}
	switch key.Public().(type) {
	case *rsa.PublicKey:
		template.SignatureAlgorithm = x509.SHA256WithRSA
	case *ecdsa.PublicKey:
		template.SignatureAlgorithm = x509.ECDSAWithSHA256
	case ed25519.PublicKey:
		template.SignatureAlgorithm = x509.PureEd25519
	default:
		t.Fatal("unsupported signer for version one certificate")
	}
	generated, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatalf("create version one certificate: %v", err)
	}
	var certificate struct {
		TBS                asn1.RawValue
		SignatureAlgorithm pkix.AlgorithmIdentifier
		SignatureValue     asn1.BitString
	}
	remaining, err := asn1.Unmarshal(generated, &certificate)
	if err != nil || len(remaining) != 0 {
		t.Fatal("read generated certificate structure")
	}
	version, rest, err := firstRawValue(certificate.TBS.Bytes)
	if err != nil || version.Class != asn1.ClassContextSpecific || version.Tag != 0 {
		t.Fatal("generated certificate does not contain a version field")
	}
	tbsDER, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: rest})
	if err != nil {
		t.Fatalf("marshal version one certificate body: %v", err)
	}
	signature, err := signV1Certificate(rand.Reader, key, template.SignatureAlgorithm, tbsDER)
	if err != nil {
		t.Fatalf("sign version one certificate: %v", err)
	}
	der, err := asn1.Marshal(struct {
		TBS                asn1.RawValue
		SignatureAlgorithm pkix.AlgorithmIdentifier
		SignatureValue     asn1.BitString
	}{
		TBS:                asn1.RawValue{FullBytes: tbsDER},
		SignatureAlgorithm: certificate.SignatureAlgorithm,
		SignatureValue:     asn1.BitString{Bytes: signature, BitLength: len(signature) * 8},
	})
	if err != nil {
		t.Fatalf("marshal version one certificate: %v", err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse generated version one certificate: %v", err)
	}
	path := writeTemp(t, "generated-v1-root.der", der)
	return parsed, path, der
}

func certificateTemplate(key crypto.Signer, ca bool) *x509.Certificate {
	keyUsage := x509.KeyUsageDigitalSignature
	if _, ok := key.Public().(*rsa.PublicKey); ok {
		keyUsage |= x509.KeyUsageKeyEncipherment
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "generated test certificate"},
		NotBefore:             time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(2040, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage:              keyUsage,
		BasicConstraintsValid: true,
		IsCA:                  ca,
	}
	if ca {
		template.KeyUsage |= x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	}
	return template
}

func createCert(t testing.TB, template, parent *x509.Certificate, signer crypto.Signer) (*x509.Certificate, string, []byte) {
	t.Helper()
	if parent == nil {
		parent = template
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, signer.Public(), signer)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse generated certificate: %v", err)
	}
	path := writeTemp(t, "generated-certificate.der", der)
	return certificate, path, der
}

func firstRawValue(data []byte) (asn1.RawValue, []byte, error) {
	var value asn1.RawValue
	remaining, err := asn1.Unmarshal(data, &value)
	if err != nil || len(value.FullBytes) == 0 || len(remaining) >= len(data) {
		return asn1.RawValue{}, nil, err
	}
	return value, remaining, nil
}

func signV1Certificate(randomSource io.Reader, signer crypto.Signer, algorithm x509.SignatureAlgorithm, tbsDER []byte) ([]byte, error) {
	if algorithm == x509.PureEd25519 {
		return signer.Sign(randomSource, tbsDER, crypto.Hash(0))
	}
	digest := sha256.Sum256(tbsDER)
	return signer.Sign(randomSource, digest[:], crypto.SHA256)
}

// WritePEM encodes a PEM block, writes it under a temporary test directory and returns its path and bytes.
func WritePEM(t testing.TB, blockType string, body []byte, headers ...map[string]string) (string, []byte) {
	t.Helper()
	block := &pem.Block{Type: blockType, Bytes: body}
	if len(headers) > 0 {
		block.Headers = headers[0]
	}
	encoded := pem.EncodeToMemory(block)
	path := writeTemp(t, "generated.pem", encoded)
	return path, encoded
}

// WriteDER writes DER data under a temporary test directory and returns its path and a copy.
func WriteDER(t testing.TB, data []byte) (string, []byte) {
	t.Helper()
	copyOfData := append([]byte(nil), data...)
	path := writeTemp(t, "generated.der", copyOfData)
	return path, copyOfData
}

func writeTemp(t testing.TB, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write generated test data: %v", err)
	}
	return path
}
