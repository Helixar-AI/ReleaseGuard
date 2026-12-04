package cbomtest

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"os"
	"testing"
)

func TestLeakNeedles_FindPlantedEncodings(t *testing.T) {
	material := []byte("generated private material")
	needles := LeakNeedles(material)
	outputs := []string{
		"test output: " + string(material),
		"test output: " + base64.StdEncoding.EncodeToString(material),
		"test output: " + hex.EncodeToString(material),
	}
	for _, output := range outputs {
		if !ScanForNeedles(output, needles) {
			t.Fatal("leak scanner did not detect planted generated material")
		}
	}
	if ScanForNeedles("clean test output", needles) {
		t.Fatal("leak scanner reported material in clean output")
	}
}

func TestGeneratedHelpersReturnWrittenPaths(t *testing.T) {
	pemPath, pemData := WritePEM(t, "TEST DATA", []byte("generated test data"))
	assertWrittenFile(t, pemPath, pemData)
	derPath, derData := WriteDER(t, []byte{1, 2, 3})
	assertWrittenFile(t, derPath, derData)

	_, key := GenEd25519(t)
	certificate, selfSignedPath, selfSignedDER := SelfSignedCert(t, key)
	assertWrittenFile(t, selfSignedPath, selfSignedDER)
	if !bytes.Equal(certificate.Raw, selfSignedDER) {
		t.Fatal("self-signed certificate bytes do not match the returned DER")
	}
	caCertificate, caPath, caDER := CACert(t, key, nil, nil)
	assertWrittenFile(t, caPath, caDER)
	if !bytes.Equal(caCertificate.Raw, caDER) {
		t.Fatal("CA certificate bytes do not match the returned DER")
	}
	v1Certificate, v1Path, v1DER := V1RootCert(t, key)
	assertWrittenFile(t, v1Path, v1DER)
	if !bytes.Equal(v1Certificate.Raw, v1DER) {
		t.Fatal("version one certificate bytes do not match the returned DER")
	}
}

func assertWrittenFile(t *testing.T, path string, want []byte) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal("generated helper path is not readable")
	}
	if !bytes.Equal(data, want) {
		t.Fatal("generated helper path does not contain the returned data")
	}
}

func TestV1RootCertIsVersionOne(t *testing.T) {
	_, key := GenEd25519(t)
	certificate, _, der := V1RootCert(t, key)
	if certificate.Version != 1 || !bytes.Equal(certificate.Raw, der) {
		t.Fatal("generated root certificate is not version one")
	}
	if err := certificate.CheckSignature(certificate.SignatureAlgorithm, certificate.RawTBSCertificate, certificate.Signature); err != nil {
		t.Fatal("generated root certificate signature is invalid")
	}
}

func TestCACertIsAuthority(t *testing.T) {
	_, key := GenEd25519(t)
	certificate, _, der := CACert(t, key, nil, nil)
	if !certificate.IsCA || !certificate.BasicConstraintsValid || certificate.KeyUsage&x509.KeyUsageCertSign == 0 {
		t.Fatal("generated CA certificate is missing authority fields")
	}
	if !bytes.Equal(certificate.Raw, der) {
		t.Fatal("generated CA certificate DER does not match its parsed form")
	}
}
