package cbom

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"sort"
	"strings"
	"time"

	"github.com/Helixar-AI/ReleaseGuard/internal/config"
	"github.com/Helixar-AI/ReleaseGuard/internal/model"
)

const ruleIDCertificateBundle = "RG-CRYPTO-040"

type bundleMember struct {
	Parsed       bool
	IsCA         bool
	V1SelfSigned bool
	SelfSigned   bool
	KeyUsage     x509.KeyUsage
	Algorithm    model.AlgorithmDescriptor
	SigHash      string
	NotAfter     time.Time
	Digest       string
}

func evaluateBundle(members []bundleMember, hasPrivateKey bool, settings BundleSettings, cat *Catalogue, severities config.CBOMSeverities) (model.BundleInfo, string, bool) {
	info := model.BundleInfo{Count: len(members)}
	algorithms := make(map[string]int)
	classes := make(map[string]int)
	caCount := 0
	disqualified := hasPrivateKey

	for _, member := range members {
		algorithmName := "algorithm not determined"
		className := string(model.CryptoClassUnclassified)
		if !member.Parsed {
			info.Unparsed++
		} else {
			if member.IsCA || member.V1SelfSigned {
				caCount++
			} else {
				disqualified = true
			}
			usage := UsageFromCertificate(member.KeyUsage, member.Algorithm.Family)
			classification := Classify(model.CryptoAssetCertificate, member.Algorithm, usage, member.SigHash, member.SelfSigned, cat, severities)
			className = string(classification.Class)
			if member.Algorithm.Name != "" {
				algorithmName = member.Algorithm.Name
			}
			if classificationHasRule(classification, ruleIDDeprecatedRSA) ||
				classificationHasRule(classification, ruleIDDeprecatedDSA) ||
				classificationHasRule(classification, ruleIDDeprecatedSignature) {
				info.DeprecatedMembers++
			}
			if !member.NotAfter.IsZero() && (earliestBundleExpiry(info.EarliestNotAfter).IsZero() || member.NotAfter.Before(earliestBundleExpiry(info.EarliestNotAfter))) {
				info.EarliestNotAfter = member.NotAfter.UTC().Format(time.RFC3339)
			}
		}
		algorithms[algorithmName]++
		classes[className]++
	}

	info.ByAlgorithm = sortedNameCounts(algorithms)
	info.ByClass = sortedNameCounts(classes)
	if hasPrivateKey || len(members) < settings.MinCertificates || disqualified {
		return info, "", false
	}
	if len(members) == 0 || float64(caCount)/float64(len(members)) < settings.MinCAFraction {
		return info, "", false
	}
	severity := severities.CABundle
	if info.DeprecatedMembers > 0 {
		severity = severities.Deprecated
	}
	return info, severity, true
}

func pemBundleAsset(data []byte, parsed parseResult, fileSHA256, path string, cat *Catalogue, severities config.CBOMSeverities) (model.CryptoAsset, bool) {
	if parsed.limit == "block-limit" {
		return model.CryptoAsset{}, false
	}
	certificateBlockCount, complete := countPEMCertificateBlocks(data)
	if !complete || certificateBlockCount < cat.Bundle().MinCertificates {
		return model.CryptoAsset{}, false
	}
	members, hasPrivateKey, complete := bundleMembersFromPEM(data, parsed.objects, cat)
	if !complete {
		return model.CryptoAsset{}, false
	}
	info, severity, accepted := evaluateBundle(members, hasPrivateKey, cat.Bundle(), cat, severities)
	if !accepted {
		return model.CryptoAsset{}, false
	}
	if fileSHA256 == "" {
		sum := sha256.Sum256(data)
		fileSHA256 = hex.EncodeToString(sum[:])
	}
	info.FileSHA256 = fileSHA256
	fingerprint := bundleFingerprint(members)
	rule, _ := cat.Rule(ruleIDCertificateBundle)
	classification := model.Classification{
		Class:    rule.Class,
		Usage:    model.CryptoUsageNotApplicable,
		Rule:     &model.RuleRef{ID: rule.ID, Version: rule.Version},
		Severity: severity,
	}
	return model.CryptoAsset{
		Kind:           model.CryptoAssetCertificateBundle,
		Name:           "CA certificate bundle",
		Fingerprint:    fingerprint,
		Bundle:         &info,
		Classification: classification,
		Occurrences:    []model.Occurrence{{Path: path}},
		Detection:      model.CryptoDetectionParsed,
	}, true
}

func bundleMembersFromPEM(data []byte, parsed []Parsed, cat *Catalogue) ([]bundleMember, bool, bool) {
	pemData, valid := bundlePEMData(data)
	if !valid {
		return nil, false, true
	}

	parsedCertificates := make(map[string][]int)
	for index, object := range parsed {
		if object.Kind == model.CryptoAssetCertificate && object.Fingerprint.Value != "" {
			parsedCertificates[object.Fingerprint.Value] = append(parsedCertificates[object.Fingerprint.Value], index)
		}
	}
	used := make(map[int]bool)
	remaining := pemData
	blockCount := 0
	var members []bundleMember
	hasPrivateKey := false
	for len(remaining) > 0 {
		block, rest := pem.Decode(remaining)
		if block == nil {
			break
		}
		consumed := len(remaining) - len(rest)
		if consumed <= 0 {
			break
		}
		blockCount++
		if blockCount > maxPEMBlocks {
			return nil, hasPrivateKey, false
		}
		typeName := strings.ToUpper(strings.TrimSpace(block.Type))
		if strings.Contains(typeName, "PRIVATE KEY") {
			hasPrivateKey = true
		}
		if typeName == "CERTIFICATE" || typeName == "TRUSTED CERTIFICATE" {
			members = append(members, bundleMemberFromBlock(block, parsed, parsedCertificates, used, cat))
		}
		remaining = rest
	}
	return members, hasPrivateKey, true
}

func countPEMCertificateBlocks(data []byte) (int, bool) {
	pemData, valid := bundlePEMData(data)
	if !valid {
		return 0, true
	}
	count := 0
	remaining := pemData
	blockCount := 0
	for len(remaining) > 0 {
		block, rest := pem.Decode(remaining)
		if block == nil {
			break
		}
		consumed := len(remaining) - len(rest)
		if consumed <= 0 {
			break
		}
		blockCount++
		if blockCount > maxPEMBlocks {
			return count, false
		}
		typeName := strings.ToUpper(strings.TrimSpace(block.Type))
		if typeName == "CERTIFICATE" || typeName == "TRUSTED CERTIFICATE" {
			count++
		}
		remaining = rest
	}
	return count, true
}

func bundlePEMData(data []byte) ([]byte, bool) {
	firstBlock, _ := pem.Decode(data)
	if firstBlock != nil {
		return data, true
	}
	if !hasEscapedPEM(data) {
		return nil, false
	}
	decoded, beginOffsets := unescapeNewlines(data)
	pemData, _ := ensurePEMLineBoundaries(decoded, beginOffsets)
	return pemData, true
}

func bundleMemberFromBlock(block *pem.Block, parsed []Parsed, parsedCertificates map[string][]int, used map[int]bool, cat *Catalogue) bundleMember {
	certificateDER := block.Bytes
	if strings.EqualFold(strings.TrimSpace(block.Type), "TRUSTED CERTIFICATE") {
		certificateDER = firstASN1Element(block.Bytes)
	}
	digest := fingerprintFromBytes(model.FingerprintSchemeSHA256Cert, block.Bytes).Value
	if len(certificateDER) == 0 {
		return bundleMember{Digest: digest}
	}
	certificateFingerprint := fingerprintFromBytes(model.FingerprintSchemeSHA256Cert, certificateDER).Value
	indexes := parsedCertificates[certificateFingerprint]
	var object Parsed
	found := false
	for _, index := range indexes {
		if !used[index] {
			used[index] = true
			object = parsed[index]
			found = true
			break
		}
	}
	if !found || object.Note == model.CryptoNoteNotParsed || len(block.Bytes) > maxPEMBlockSize {
		return bundleMember{Digest: digest}
	}
	certificate, err := x509.ParseCertificate(certificateDER)
	if err != nil {
		return bundleMember{Digest: digest}
	}
	issuerEqualsSubject := bytes.Equal(certificate.RawIssuer, certificate.RawSubject)
	return bundleMember{
		Parsed:       true,
		IsCA:         certificate.BasicConstraintsValid && certificate.IsCA,
		V1SelfSigned: certificate.Version == 1 && issuerEqualsSubject,
		SelfSigned:   issuerEqualsSubject,
		KeyUsage:     certificate.KeyUsage,
		Algorithm:    resolvedDescriptor(object, cat),
		SigHash:      object.SigHash,
		NotAfter:     certificate.NotAfter,
		Digest:       certificateFingerprint,
	}
}

func resolvedDescriptor(parsed Parsed, cat *Catalogue) model.AlgorithmDescriptor {
	descriptor, ok := descriptorForParsed(parsed, cat)
	if !ok {
		return model.AlgorithmDescriptor{}
	}
	return descriptor
}

func bundleFingerprint(members []bundleMember) model.Fingerprint {
	digests := make([]string, len(members))
	for index, member := range members {
		digests[index] = strings.ToLower(member.Digest)
	}
	sort.Strings(digests)
	var content bytes.Buffer
	for _, digest := range digests {
		content.WriteString(digest)
		content.WriteByte('\n')
	}
	sum := sha256.Sum256(content.Bytes())
	return model.Fingerprint{Scheme: model.FingerprintSchemeSHA256Bundle, Value: hex.EncodeToString(sum[:])}
}

func classificationHasRule(classification model.Classification, ruleID string) bool {
	if classification.Rule != nil && classification.Rule.ID == ruleID {
		return true
	}
	for _, rule := range classification.AlsoMatched {
		if rule.ID == ruleID {
			return true
		}
	}
	return false
}

func earliestBundleExpiry(value string) time.Time {
	if value == "" {
		return time.Time{}
	}
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return time.Time{}
	}
	return parsed
}

func sortedNameCounts(counts map[string]int) []model.NameCount {
	names := make([]string, 0, len(counts))
	for name := range counts {
		names = append(names, name)
	}
	sort.Strings(names)
	result := make([]model.NameCount, 0, len(names))
	for _, name := range names {
		result = append(result, model.NameCount{Name: name, Count: counts[name]})
	}
	return result
}
