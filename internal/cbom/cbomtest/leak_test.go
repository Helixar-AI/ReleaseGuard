package cbomtest

import (
	"bytes"
	"crypto/x509"
	"testing"
)

func TestLeakNeedles_FindPlantedBytes(t *testing.T) {
	material := []byte("generated private material")
	needles := LeakNeedles(material)
	if !ScanForNeedles("test output: "+string(material), needles) {
		t.Fatal("leak scanner did not detect planted generated material")
	}
}

func TestV1RootCertIsVersionOne(t *testing.T) {
	_, key := GenEd25519(t)
	certificate, der := V1RootCert(t, key)
	if certificate.Version != 1 || !bytes.Equal(certificate.Raw, der) {
		t.Fatal("generated root certificate is not version one")
	}
	if err := certificate.CheckSignature(certificate.SignatureAlgorithm, certificate.RawTBSCertificate, certificate.Signature); err != nil {
		t.Fatal("generated root certificate signature is invalid")
	}
}

func TestCACertIsAuthority(t *testing.T) {
	_, key := GenEd25519(t)
	certificate, der := CACert(t, key, nil, nil)
	if !certificate.IsCA || !certificate.BasicConstraintsValid || certificate.KeyUsage&x509.KeyUsageCertSign == 0 {
		t.Fatal("generated CA certificate is missing authority fields")
	}
	if !bytes.Equal(certificate.Raw, der) {
		t.Fatal("generated CA certificate DER does not match its parsed form")
	}
}
