package cbom

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"strings"
	"time"

	"github.com/Helixar-AI/ReleaseGuard/internal/model"
)

const (
	maxPEMBlocks    = 1000
	maxPEMBlockSize = 1 << 20
)

// Parsed describes a key, certificate, or parameter block without retaining its bytes.
type Parsed struct {
	Kind         model.CryptoAssetKind
	Family       string
	Bits         int
	Curve        string
	OID          string
	SigAlgorithm string
	SigHash      string
	Fingerprint  model.Fingerprint
	Certificate  *model.CertificateInfo
	Key          *model.KeyInfo
	KeyUsage     x509.KeyUsage
	Line         int
	Block        int // 1-based PEM block ordinal; 0 for DER objects.
	Note         model.CryptoNoteCode
}

// ParsePEM extracts supported PEM objects and reports a file-level decoding limit.
func ParsePEM(data []byte) (objects []Parsed, limit string) {
	objects, found, limit := parsePEMBlocks(data, nil, data)
	if found || !hasEscapedPEM(data) {
		return objects, limit
	}
	decoded, beginOffsets := unescapeNewlines(data)
	decoded, beginOffsets = ensurePEMLineBoundaries(decoded, beginOffsets)
	objects, _, limit = parsePEMBlocks(decoded, beginOffsets, data)
	return objects, limit
}

func parsePEMBlocks(data []byte, beginOffsets map[int]int, source []byte) ([]Parsed, bool, string) {
	remaining := data
	offset := 0
	blockCount := 0
	found := false
	var objects []Parsed
	limit := ""
	for len(remaining) > 0 {
		block, rest := pem.Decode(remaining)
		if block == nil {
			break
		}
		found = true
		consumed := len(remaining) - len(rest)
		if consumed <= 0 {
			break
		}
		blockCount++
		blockStart := offset
		if start := bytes.Index(remaining[:consumed], []byte("-----"+"BEGIN ")); start >= 0 {
			blockStart += start
		}
		sourcePosition := blockStart
		if beginOffsets != nil {
			if originalPosition, ok := beginOffsets[blockStart]; ok {
				sourcePosition = originalPosition
			} else {
				sourcePosition = len(source)
			}
		}
		line := 1 + bytes.Count(source[:sourcePosition], []byte{'\n'})
		if blockCount > maxPEMBlocks {
			return objects, found, "block-limit"
		}
		if len(block.Bytes) > maxPEMBlockSize {
			if limit == "" {
				limit = "block-too-large"
			}
		} else if parsed, ok := parsePEMBlock(block, line); ok {
			parsed.Block = blockCount
			objects = append(objects, parsed)
		}
		offset += consumed
		remaining = rest
	}
	return objects, found, limit
}

func hasEscapedPEM(data []byte) bool {
	return bytes.Contains(data, []byte("-----"+"BEGIN ")) && bytes.Contains(data, []byte{'\\', 'n'})
}

func unescapeNewlines(data []byte) ([]byte, map[int]int) {
	decoded := make([]byte, 0, len(data))
	beginOffsets := make(map[int]int)
	beginMarker := []byte("-----" + "BEGIN ")
	for index := 0; index < len(data); index++ {
		if bytes.HasPrefix(data[index:], beginMarker) {
			beginOffsets[len(decoded)] = index
		}
		if data[index] == '\\' && index+1 < len(data) && data[index+1] == 'n' {
			decoded = append(decoded, '\n')
			index++
			continue
		}
		decoded = append(decoded, data[index])
	}
	return decoded, beginOffsets
}

func ensurePEMLineBoundaries(data []byte, sourceBeginOffsets map[int]int) ([]byte, map[int]int) {
	beginMarker := []byte("-----" + "BEGIN ")
	endMarker := []byte("-----" + "END ")
	endDashes := []byte("-----")
	result := make([]byte, 0, len(data)+2)
	resultBeginOffsets := make(map[int]int, len(sourceBeginOffsets))
	for index := 0; index < len(data); {
		if bytes.HasPrefix(data[index:], beginMarker) {
			if index > 0 && data[index-1] != '\n' {
				result = append(result, '\n')
			}
			if sourcePosition, ok := sourceBeginOffsets[index]; ok {
				resultBeginOffsets[len(result)] = sourcePosition
			}
			result = append(result, data[index:index+len(beginMarker)]...)
			index += len(beginMarker)
			continue
		}
		if bytes.HasPrefix(data[index:], endMarker) {
			closing := bytes.Index(data[index+len(endMarker):], endDashes)
			if closing >= 0 {
				markerEnd := index + len(endMarker) + closing + len(endDashes)
				result = append(result, data[index:markerEnd]...)
				if markerEnd < len(data) && data[markerEnd] != '\n' {
					result = append(result, '\n')
				}
				index = markerEnd
				continue
			}
		}
		result = append(result, data[index])
		index++
	}
	return result, resultBeginOffsets
}

func parsePEMBlock(block *pem.Block, line int) (Parsed, bool) {
	typeName := strings.ToUpper(strings.TrimSpace(block.Type))
	if privateKeyPEMType(typeName) && strings.Contains(strings.ToUpper(block.Headers["Proc-Type"]), "ENCRYPTED") {
		return unparsedPEMKey(typeName, line, true), true
	}
	switch typeName {
	case "CERTIFICATE":
		return parseCertificate(block.Bytes, line, "pem")
	case "TRUSTED CERTIFICATE":
		first := firstASN1Element(block.Bytes)
		if len(first) == 0 {
			return Parsed{}, false
		}
		return parseCertificate(first, line, "pem")
	case "RSA " + "PRIVATE KEY":
		key, err := x509.
			ParsePKCS1PrivateKey(block.Bytes)
		if err != nil {
			return unparsedPEMKey(typeName, line, false), true
		}
		return parsedPrivateKey(key, line, "PKCS#1"), true
	case "EC " + "PRIVATE KEY":
		key, err := x509.
			ParseECPrivateKey(block.Bytes)
		if err != nil {
			return unparsedPEMKey(typeName, line, false), true
		}
		return parsedPrivateKey(key, line, "SEC1"), true
	case "PRIVATE " + "KEY":
		if parsed, ok := parsePKCS8PrivateKey(block.Bytes, line); ok {
			return parsed, true
		}
		if encryptedPKCS8(block.Bytes) {
			return encryptedPKCS8Parsed(line), true
		}
		return unparsedPEMKey(typeName, line, false), true
	case "ENCRYPTED " + "PRIVATE KEY":
		return encryptedPKCS8Parsed(line), true
	case "PUBLIC KEY":
		if parsed, ok := parsePKIXPublicKey(block.Bytes, line); ok {
			return parsed, true
		}
		return unparsedPEMBlock(typeName, line, false), true
	case "RSA PUBLIC KEY":
		key, err := x509.
			ParsePKCS1PublicKey(block.Bytes)
		if err != nil {
			return unparsedPEMBlock(typeName, line, false), true
		}
		return parsedPublicKey(key, nil, line, "PKCS#1"), true
	case "DH PARAMETERS":
		return parseDHParameters(block.Bytes, line)
	case "DSA " + "PRIVATE KEY":
		return unparsedPEMKey(typeName, line, false), true
	case "PGP PRIVATE " + "KEY BLOCK", "PGP PUBLIC KEY " + "BLOCK":
		return unparsedPEMBlock(typeName, line, false), true
	}

	if strings.Contains(typeName, "OPENSSH") && strings.Contains(typeName, "KEY") {
		return unparsedPEMBlock(typeName, line, false), true
	}
	return Parsed{}, false
}

func privateKeyPEMType(typeName string) bool {
	switch typeName {
	case "RSA " + "PRIVATE KEY", "EC " + "PRIVATE KEY", "DSA " + "PRIVATE KEY", "PRIVATE " + "KEY", "ENCRYPTED " + "PRIVATE KEY", "OPENSSH " + "PRIVATE KEY", "PGP PRIVATE " + "KEY BLOCK":
		return true
	default:
		return false
	}
}

// ParseDER identifies the first supported DER object in parser-precedence order.
func ParseDER(data []byte) (Parsed, bool) {
	if parsed, ok := parseCertificate(data, 0, "der"); ok {
		return parsed, true
	}
	if key, err := x509.ParsePKCS8PrivateKey(data); err == nil {
		return parsedPrivateKey(key, 0, "PKCS#8"), true
	}
	if key, err := x509.ParsePKIXPublicKey(data); err == nil {
		return parsedPublicKey(key, data, 0, "PKIX"), true
	}
	if key, err := x509.ParseECPrivateKey(data); err == nil {
		return parsedPrivateKey(key, 0, "SEC1"), true
	}
	if key, err := x509.ParsePKCS1PrivateKey(data); err == nil {
		return parsedPrivateKey(key, 0, "PKCS#1"), true
	}
	if key, err := x509.ParsePKCS1PublicKey(data); err == nil {
		return parsedPublicKey(key, nil, 0, "PKCS#1"), true
	}
	if algorithm, ok := pkcs8AlgorithmIdentifier(data); ok {
		return unparsedPKCS8PrivateKey(algorithm, 0, "DER"), true
	}
	if encryptedPKCS8(data) {
		return encryptedPKCS8Parsed(0), true
	}
	if parsed, ok := parsePKIXPublicKey(data, 0); ok {
		return parsed, true
	}
	return Parsed{}, false
}

func parseCertificate(data []byte, line int, format string) (Parsed, bool) {
	certificate, err := x509.ParseCertificate(data)
	if err == nil {
		return parsedCertificate(certificate, line, format), true
	}
	details, ok := certificateOIDs(data)
	if !ok {
		return Parsed{}, false
	}
	descriptor, known := descriptorForAlgorithmIdentifier(details.PublicKeyAlgorithm)
	parsed := Parsed{
		Kind:        model.CryptoAssetCertificate,
		Fingerprint: fingerprintFromBytes(model.FingerprintSchemeSHA256Cert, data),
		Line:        line,
		Certificate: &model.CertificateInfo{
			Format:          format,
			SPKIFingerprint: spkiFingerprint(details.SPKIDER).Value,
		},
	}
	if known {
		applyDescriptor(&parsed, descriptor)
		parsed.Note = model.CryptoNoteDetectionNotImplemented
	} else {
		parsed.Note = model.CryptoNoteNotParsed
	}
	if signature, ok := descriptorForAlgorithmIdentifier(details.SignatureAlgorithm); ok {
		parsed.SigAlgorithm = signature.Name
		parsed.SigHash = signatureHashName(signature.Name)
	}
	return parsed, true
}

func parsedCertificate(certificate *x509.Certificate, line int, format string) Parsed {
	spkiDER := certificate.RawSubjectPublicKeyInfo
	identifier, _ := subjectPublicKeyInfo(spkiDER)
	descriptor, known := descriptorForAlgorithmIdentifier(identifier)
	_, keyDescriptor, bits, curve := describePublicKey(certificate.PublicKey)
	if !known {
		descriptor = keyDescriptor
	}
	selfSigned := bytes.Equal(certificate.RawIssuer, certificate.RawSubject) &&
		certificate.CheckSignature(certificate.SignatureAlgorithm, certificate.RawTBSCertificate, certificate.Signature) == nil
	signatureAlgorithm := certificate.SignatureAlgorithm.String()
	if details, ok := certificateOIDs(certificate.Raw); ok {
		if signature, ok := descriptorForAlgorithmIdentifier(details.SignatureAlgorithm); ok && signature.Name != "" {
			signatureAlgorithm = signature.Name
		}
	}
	info := &model.CertificateInfo{
		Subject:         certificate.Subject.String(),
		Issuer:          certificate.Issuer.String(),
		NotBefore:       certificate.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:        certificate.NotAfter.UTC().Format(time.RFC3339),
		IsCA:            certificate.IsCA,
		SelfSigned:      selfSigned,
		KeyUsage:        keyUsageNames(certificate.KeyUsage),
		Format:          format,
		SPKIFingerprint: spkiFingerprint(spkiDER).Value,
	}
	parsed := Parsed{
		Kind:         model.CryptoAssetCertificate,
		Fingerprint:  fingerprintFromBytes(model.FingerprintSchemeSHA256Cert, certificate.Raw),
		Certificate:  info,
		KeyUsage:     certificate.KeyUsage,
		SigAlgorithm: signatureAlgorithm,
		SigHash:      signatureHashName(signatureAlgorithm),
		Line:         line,
	}
	applyDescriptor(&parsed, descriptor)
	if bits > parsed.Bits {
		parsed.Bits = bits
	}
	if parsed.Curve == "" {
		parsed.Curve = curve
	}
	return parsed
}

func parsePKCS8PrivateKey(data []byte, line int) (Parsed, bool) {
	key, err := x509.ParsePKCS8PrivateKey(data)
	if err == nil {
		return parsedPrivateKey(key, line, "PKCS#8"), true
	}
	algorithm, ok := pkcs8AlgorithmIdentifier(data)
	if !ok {
		return Parsed{}, false
	}
	return unparsedPKCS8PrivateKey(algorithm, line, "PKCS#8"), true
}

func unparsedPKCS8PrivateKey(algorithm pkix.AlgorithmIdentifier, line int, format string) Parsed {
	descriptor, known := descriptorForAlgorithmIdentifier(algorithm)
	note := model.CryptoNoteNotParsed
	if known {
		note = model.CryptoNoteDetectionNotImplemented
	}
	parsed := Parsed{
		Kind:        model.CryptoAssetPrivateKey,
		Fingerprint: noContentFingerprint(note),
		Key:         &model.KeyInfo{Type: keyTypeForDescriptor(descriptor), Format: format},
		Line:        line,
		Note:        note,
	}
	if known {
		applyDescriptor(&parsed, descriptor)
	}
	return parsed
}

func parsePKIXPublicKey(data []byte, line int) (Parsed, bool) {
	key, err := x509.ParsePKIXPublicKey(data)
	if err == nil {
		return parsedPublicKey(key, data, line, "PKIX"), true
	}
	algorithm, ok := subjectPublicKeyInfo(data)
	if !ok {
		return Parsed{}, false
	}
	descriptor, ok := descriptorForAlgorithmIdentifier(algorithm)
	if !ok {
		return Parsed{}, false
	}
	parsed := Parsed{
		Kind:        model.CryptoAssetPublicKey,
		Fingerprint: spkiFingerprint(data),
		Key:         &model.KeyInfo{Type: keyTypeForDescriptor(descriptor), Format: "PKIX"},
		Line:        line,
		Note:        model.CryptoNoteDetectionNotImplemented,
	}
	applyDescriptor(&parsed, descriptor)
	parsed.Key.SizeBits = parsed.Bits
	return parsed, true
}

func parsedPrivateKey(privateKey any, line int, format string) Parsed {
	var publicKey any
	switch key := privateKey.(type) {
	case crypto.Signer:
		publicKey = key.Public()
	case *ecdh.PrivateKey:
		publicKey = key.PublicKey()
	}
	if publicKey == nil {
		note := model.CryptoNoteDetectionNotImplemented
		return Parsed{
			Kind:        model.CryptoAssetPrivateKey,
			Fingerprint: noContentFingerprint(note),
			Key:         &model.KeyInfo{Type: "unknown", Format: format},
			Line:        line,
			Note:        note,
		}
	}
	keyType, descriptor, bits, curve := describePublicKey(publicKey)
	spkiDER, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		note := model.CryptoNoteDetectionNotImplemented
		return Parsed{
			Kind:        model.CryptoAssetPrivateKey,
			Family:      descriptor.Family,
			Bits:        bits,
			Curve:       curve,
			OID:         descriptor.OID,
			Fingerprint: noContentFingerprint(note),
			Key:         &model.KeyInfo{Type: keyType, Format: format, SizeBits: bits},
			Line:        line,
			Note:        note,
		}
	}
	parsed := Parsed{
		Kind:        model.CryptoAssetPrivateKey,
		Fingerprint: spkiFingerprint(spkiDER),
		Key:         &model.KeyInfo{Type: keyType, Format: format, SizeBits: bits},
		Line:        line,
	}
	applyDescriptor(&parsed, descriptor)
	if bits > parsed.Bits {
		parsed.Bits = bits
	}
	if parsed.Curve == "" {
		parsed.Curve = curve
	}
	return parsed
}

func parsedPublicKey(publicKey any, spkiDER []byte, line int, format string) Parsed {
	keyType, keyDescriptor, bits, curve := describePublicKey(publicKey)
	descriptor := keyDescriptor
	if len(spkiDER) > 0 {
		if identifier, ok := subjectPublicKeyInfo(spkiDER); ok {
			if oidDescriptor, ok := descriptorForAlgorithmIdentifier(identifier); ok {
				descriptor = oidDescriptor
			}
		}
	}
	if len(spkiDER) == 0 {
		var err error
		spkiDER, err = x509.MarshalPKIXPublicKey(publicKey)
		if err != nil {
			note := model.CryptoNoteDetectionNotImplemented
			return Parsed{
				Kind:        model.CryptoAssetPublicKey,
				Fingerprint: noContentFingerprint(note),
				Key:         &model.KeyInfo{Type: keyType, Format: format, SizeBits: bits},
				Line:        line,
				Note:        note,
			}
		}
	}
	parsed := Parsed{
		Kind:        model.CryptoAssetPublicKey,
		Fingerprint: spkiFingerprint(spkiDER),
		Key:         &model.KeyInfo{Type: keyType, Format: format, SizeBits: bits},
		Line:        line,
	}
	applyDescriptor(&parsed, descriptor)
	if bits > parsed.Bits {
		parsed.Bits = bits
	}
	if parsed.Curve == "" {
		parsed.Curve = curve
	}
	return parsed
}

func describePublicKey(key any) (string, model.AlgorithmDescriptor, int, string) {
	catalogue := getParserCatalogue()
	switch publicKey := key.(type) {
	case *rsa.PublicKey:
		bits := 0
		if publicKey.N != nil {
			bits = publicKey.N.BitLen()
		}
		if catalogue != nil {
			return "RSA", catalogue.RSA(bits), bits, ""
		}
		return "RSA", model.AlgorithmDescriptor{Family: AlgorithmFamilyRSA, KeyBits: bits}, bits, ""
	case *ecdsa.PublicKey:
		bits := 0
		curve := ""
		if publicKey.Curve != nil && publicKey.Curve.Params() != nil {
			bits = publicKey.Curve.Params().BitSize
			curve = publicKey.Curve.Params().Name
		}
		if catalogue != nil {
			if descriptor, ok := catalogue.EC(curve); ok {
				return "ECDSA", descriptor, bits, descriptor.Curve
			}
		}
		return "ECDSA", model.AlgorithmDescriptor{Family: AlgorithmFamilyECDSA, KeyBits: bits}, bits, curve
	case ed25519.PublicKey:
		descriptor := model.AlgorithmDescriptor{Family: AlgorithmFamilyEd25519, Curve: "Ed25519"}
		if catalogue != nil {
			if found, ok := catalogue.AlgorithmByName("Ed25519"); ok {
				descriptor = found
			}
		}
		return "Ed25519", descriptor, ed25519.PublicKeySize * 8, descriptor.Curve
	case *ecdh.PublicKey:
		descriptor, _ := catalogue.AlgorithmByName("X25519")
		return "X25519", descriptor, len(publicKey.Bytes()) * 8, descriptor.Curve
	}
	return "unknown", model.AlgorithmDescriptor{}, 0, ""
}

func parseDHParameters(data []byte, line int) (Parsed, bool) {
	var parameters struct {
		Prime              *big.Int
		Generator          *big.Int
		PrivateValueLength int `asn1:"optional"`
	}
	remaining, err := asn1.Unmarshal(data, &parameters)
	if err != nil || len(remaining) != 0 || parameters.Prime == nil || parameters.Prime.Sign() <= 0 || parameters.Generator == nil || parameters.Generator.Sign() <= 0 {
		return Parsed{}, false
	}
	bits := parameters.Prime.BitLen()
	var descriptor model.AlgorithmDescriptor
	if catalogue := getParserCatalogue(); catalogue != nil {
		descriptor = catalogue.DH(bits)
	}
	parsed := Parsed{
		Kind:        model.CryptoAssetParameters,
		Fingerprint: fingerprintFromBytes(model.FingerprintSchemeSHA256Params, data),
		Line:        line,
	}
	if descriptor.Family == "" {
		descriptor.Family = AlgorithmFamilyDiffieHellman
	}
	applyDescriptor(&parsed, descriptor)
	if parsed.Bits == 0 {
		parsed.Bits = bits
	}
	return parsed, true
}

func unparsedPEMKey(blockType string, line int, encrypted bool) Parsed {
	family, keyType, format := familyFromPEMType(blockType)
	note := model.CryptoNoteNotParsed
	if encrypted {
		note = model.CryptoNoteEncrypted
	}
	return Parsed{
		Kind:        model.CryptoAssetPrivateKey,
		Family:      family,
		Fingerprint: noContentFingerprint(note),
		Key:         &model.KeyInfo{Type: keyType, Format: format, Encrypted: encrypted},
		Line:        line,
		Note:        note,
	}
}

func unparsedPEMBlock(blockType string, line int, encrypted bool) Parsed {
	parsed := unparsedPEMKey(blockType, line, encrypted)
	if strings.Contains(strings.ToUpper(blockType), "PUBLIC") {
		parsed.Kind = model.CryptoAssetPublicKey
	}
	return parsed
}

func familyFromPEMType(blockType string) (string, string, string) {
	typeName := strings.ToUpper(strings.TrimSpace(blockType))
	switch {
	case strings.Contains(typeName, "RSA"):
		return AlgorithmFamilyRSA, "RSA", "PKCS#1"
	case strings.Contains(typeName, "EC "):
		return AlgorithmFamilyECDSA, "ECDSA", "SEC1"
	case strings.Contains(typeName, "DSA"):
		return AlgorithmFamilyDSA, "DSA", "DSA"
	case strings.Contains(typeName, "OPENSSH"):
		return "", "OpenSSH", "OpenSSH"
	case strings.Contains(typeName, "PGP") || strings.Contains(typeName, "OPENPGP"):
		return "", "OpenPGP", "OpenPGP"
	default:
		return "", blockType, blockType
	}
}

func encryptedPKCS8Parsed(line int) Parsed {
	note := model.CryptoNoteEncrypted
	return Parsed{
		Kind:        model.CryptoAssetPrivateKey,
		Fingerprint: noContentFingerprint(note),
		Key:         &model.KeyInfo{Type: "unknown", Format: "PKCS#8", Encrypted: true},
		Line:        line,
		Note:        note,
	}
}

func noContentFingerprint(note model.CryptoNoteCode) model.Fingerprint {
	return model.Fingerprint{Scheme: model.FingerprintSchemeNone, Reason: note}
}

func applyDescriptor(parsed *Parsed, descriptor model.AlgorithmDescriptor) {
	parsed.Family = descriptor.Family
	parsed.Bits = descriptor.KeyBits
	parsed.Curve = descriptor.Curve
	parsed.OID = descriptor.OID
}

func keyTypeForDescriptor(descriptor model.AlgorithmDescriptor) string {
	if descriptor.Name != "" {
		return descriptor.Name
	}
	return descriptor.Family
}

func signatureHashName(algorithm string) string {
	normalized := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(algorithm), "-", ""))
	for _, hash := range []string{"SHA3-512", "SHA3-384", "SHA3-256", "SHA3-224", "SHA-512", "SHA-384", "SHA-256", "SHA-224", "SHA-1", "MD5", "MD2"} {
		if strings.Contains(normalized, strings.ReplaceAll(hash, "-", "")) {
			return hash
		}
	}
	return ""
}

func keyUsageNames(usage x509.KeyUsage) []string {
	names := []struct {
		flag x509.KeyUsage
		name string
	}{
		{x509.KeyUsageDigitalSignature, "digital-signature"},
		{x509.KeyUsageContentCommitment, "content-commitment"},
		{x509.KeyUsageKeyEncipherment, "key-encipherment"},
		{x509.KeyUsageDataEncipherment, "data-encipherment"},
		{x509.KeyUsageKeyAgreement, "key-agreement"},
		{x509.KeyUsageCertSign, "certificate-signing"},
		{x509.KeyUsageCRLSign, "crl-signing"},
		{x509.KeyUsageEncipherOnly, "encipher-only"},
		{x509.KeyUsageDecipherOnly, "decipher-only"},
	}
	var result []string
	for _, item := range names {
		if usage&item.flag != 0 {
			result = append(result, item.name)
		}
	}
	return result
}
