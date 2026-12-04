package cbom

import (
	"crypto/sha256"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"sync"

	"github.com/Helixar-AI/ReleaseGuard/internal/model"
)

var (
	parserCatalogueOnce sync.Once
	parserCatalogue     *Catalogue
)

type pkcs8PrivateKeyInfo struct {
	Version    int
	Algorithm  pkix.AlgorithmIdentifier
	PrivateKey []byte
	Attributes []asn1.RawValue `asn1:"optional,tag:0"`
}

type encryptedPrivateKeyInfo struct {
	Algorithm     pkix.AlgorithmIdentifier
	EncryptedData []byte
}

type subjectInfo struct {
	Algorithm        pkix.AlgorithmIdentifier
	SubjectPublicKey asn1.BitString
}

type certificateOIDInfo struct {
	PublicKeyAlgorithm pkix.AlgorithmIdentifier
	SPKIDER            []byte
	SignatureAlgorithm pkix.AlgorithmIdentifier
}

func getParserCatalogue() *Catalogue {
	parserCatalogueOnce.Do(func() {
		loaded, err := LoadCatalogue()
		if err != nil || loaded == nil {
			panic("embedded parser catalogue is unavailable")
		}
		parserCatalogue = loaded
	})
	return parserCatalogue
}

func descriptorForAlgorithmIdentifier(identifier pkix.AlgorithmIdentifier) (model.AlgorithmDescriptor, bool) {
	if len(identifier.Algorithm) == 0 {
		return model.AlgorithmDescriptor{}, false
	}
	catalogue := getParserCatalogue()
	if catalogue == nil {
		return model.AlgorithmDescriptor{}, false
	}
	if descriptor, ok := catalogue.AlgorithmByOID(identifier.Algorithm.String()); ok && descriptorUsable(descriptor) {
		return completeOIDDescriptor(catalogue, descriptor), true
	}
	if len(identifier.Parameters.FullBytes) == 0 {
		return model.AlgorithmDescriptor{}, false
	}
	var parameterOID asn1.ObjectIdentifier
	rest, err := asn1.Unmarshal(identifier.Parameters.FullBytes, &parameterOID)
	if err != nil || len(rest) != 0 || len(parameterOID) == 0 {
		return model.AlgorithmDescriptor{}, false
	}
	descriptor, ok := catalogue.AlgorithmByOID(parameterOID.String())
	if !ok || !descriptorUsable(descriptor) {
		return model.AlgorithmDescriptor{}, false
	}
	return completeOIDDescriptor(catalogue, descriptor), true
}

func descriptorUsable(descriptor model.AlgorithmDescriptor) bool {
	return descriptor.Name != "" || descriptor.Family != "" || descriptor.ParameterSet != "" || descriptor.Curve != ""
}

func completeOIDDescriptor(catalogue *Catalogue, descriptor model.AlgorithmDescriptor) model.AlgorithmDescriptor {
	if descriptor.Family == "" && descriptor.Curve != "" {
		if curveDescriptor, ok := catalogue.EC(descriptor.Curve); ok {
			if curveDescriptor.OID == "" {
				curveDescriptor.OID = descriptor.OID
			}
			return curveDescriptor
		}
	}
	return descriptor
}

func pkcs8AlgorithmIdentifier(data []byte) (pkix.AlgorithmIdentifier, bool) {
	var info pkcs8PrivateKeyInfo
	remaining, err := asn1.Unmarshal(data, &info)
	if err != nil || len(remaining) != 0 || info.Version != 0 || len(info.Algorithm.Algorithm) == 0 || len(info.PrivateKey) == 0 {
		return pkix.AlgorithmIdentifier{}, false
	}
	return info.Algorithm, true
}

func encryptedPKCS8(data []byte) bool {
	var info encryptedPrivateKeyInfo
	remaining, err := asn1.Unmarshal(data, &info)
	return err == nil && len(remaining) == 0 && len(info.Algorithm.Algorithm) > 0 && len(info.EncryptedData) > 0
}

func subjectPublicKeyInfo(data []byte) (pkix.AlgorithmIdentifier, bool) {
	var info subjectInfo
	remaining, err := asn1.Unmarshal(data, &info)
	if err != nil || len(remaining) != 0 || len(info.Algorithm.Algorithm) == 0 || info.SubjectPublicKey.BitLength == 0 {
		return pkix.AlgorithmIdentifier{}, false
	}
	return info.Algorithm, true
}

func certificateOIDs(data []byte) (certificateOIDInfo, bool) {
	var certificate struct {
		TBS                asn1.RawValue
		SignatureAlgorithm pkix.AlgorithmIdentifier
		SignatureValue     asn1.BitString
	}
	remaining, err := asn1.Unmarshal(data, &certificate)
	if err != nil || len(remaining) != 0 || certificate.TBS.Class != asn1.ClassUniversal || certificate.TBS.Tag != asn1.TagSequence {
		return certificateOIDInfo{}, false
	}
	fields := certificate.TBS.Bytes
	first, rest, ok := nextRawValue(fields)
	if !ok {
		return certificateOIDInfo{}, false
	}
	if first.Class == asn1.ClassContextSpecific && first.Tag == 0 {
		fields = rest
	}
	for range 5 {
		_, fields, ok = nextRawValue(fields)
		if !ok {
			return certificateOIDInfo{}, false
		}
	}
	spkiValue, _, ok := nextRawValue(fields)
	if !ok || spkiValue.Class != asn1.ClassUniversal || spkiValue.Tag != asn1.TagSequence {
		return certificateOIDInfo{}, false
	}
	var spki subjectInfo
	spkiRemaining, err := asn1.Unmarshal(spkiValue.FullBytes, &spki)
	if err != nil || len(spkiRemaining) != 0 || len(spki.Algorithm.Algorithm) == 0 || spki.SubjectPublicKey.BitLength == 0 {
		return certificateOIDInfo{}, false
	}
	return certificateOIDInfo{
		PublicKeyAlgorithm: spki.Algorithm,
		SPKIDER:            append([]byte(nil), spkiValue.FullBytes...),
		SignatureAlgorithm: certificate.SignatureAlgorithm,
	}, true
}

func nextRawValue(data []byte) (asn1.RawValue, []byte, bool) {
	var value asn1.RawValue
	remaining, err := asn1.Unmarshal(data, &value)
	if err != nil || len(value.FullBytes) == 0 || len(remaining) >= len(data) {
		return asn1.RawValue{}, nil, false
	}
	return value, remaining, true
}

func firstASN1Element(data []byte) []byte {
	var value asn1.RawValue
	_, err := asn1.Unmarshal(data, &value)
	if err != nil || value.Class != asn1.ClassUniversal || value.Tag != asn1.TagSequence || len(value.FullBytes) == 0 {
		return nil
	}
	return append([]byte(nil), value.FullBytes...)
}

func spkiFingerprint(data []byte) model.Fingerprint {
	sum := sha256.Sum256(data)
	return model.Fingerprint{Scheme: model.FingerprintSchemeSHA256SPKI, Value: hex.EncodeToString(sum[:])}
}

func fingerprintFromBytes(scheme model.FingerprintScheme, data []byte) model.Fingerprint {
	sum := sha256.Sum256(data)
	return model.Fingerprint{Scheme: scheme, Value: hex.EncodeToString(sum[:])}
}
