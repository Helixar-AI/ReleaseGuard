package cbom

import (
	"crypto/x509"
	"fmt"
	"sort"
	"strings"

	"github.com/Helixar-AI/ReleaseGuard/internal/config"
	"github.com/Helixar-AI/ReleaseGuard/internal/model"
)

const (
	ruleIDDeprecatedRSA       = "RG-CRYPTO-030"
	ruleIDDeprecatedDSA       = "RG-CRYPTO-031"
	ruleIDDeprecatedSignature = "RG-CRYPTO-032"
	ruleIDUnclassified        = "RG-CRYPTO-090"
)

const signingKeyUsages = x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign | x509.KeyUsageCRLSign

type matchedRule struct {
	rule     Rule
	severity string
}

// Classify assigns rules by catalogue class, asset kind, and usage. Signature hashes may be
// supplied as a hash name or as a full signature-algorithm name. Transition dates use the
// descriptor's class and strength even when a different rule wins. The usage-undetermined note
// applies to every matching classical-priority signature rule with undetermined usage.
func Classify(kind model.CryptoAssetKind, alg model.AlgorithmDescriptor, usage model.CryptoUsage, sigHash string, selfSigned bool, cat *Catalogue, sev config.CBOMSeverities) model.Classification {
	class := alg.Class
	if class == "" || class == model.CryptoClassUnclassified {
		class = model.CryptoClassUnclassified
		usage = model.CryptoUsageUndetermined
	} else if alg.Primitive == AlgorithmPrimitiveKeyAgreement {
		usage = model.CryptoUsageKeyExchange
	}
	result := model.Classification{Class: class, Usage: usage}
	if cat == nil {
		if isKeyShapedAsset(kind) {
			panic("catalogue is required to classify key-shaped assets")
		}
		return result
	}

	var matches []matchedRule
	algorithmRuleMatched := false
	for _, rule := range cat.RulesForClass(class) {
		if rule.ID == ruleIDDeprecatedSignature || !deprecatedRuleMatchesFamily(rule, alg) || !ruleApplies(rule, kind, usage) {
			continue
		}
		matches = appendMatchedRule(matches, rule, sev)
		algorithmRuleMatched = true
		if rule.Class == model.CryptoClassClassicalPriority && usage == model.CryptoUsageUndetermined {
			result.Notes = append(result.Notes, model.CryptoNoteUsageUndetermined)
		}
	}

	deprecatedHash := kind == model.CryptoAssetCertificate && signatureHashDeprecated(cat, sigHash)
	if deprecatedHash {
		if selfSigned {
			result.Notes = append(result.Notes, model.CryptoNoteSelfSignedSignatureNotRated)
		} else {
			for _, rule := range cat.RulesForClass(model.CryptoClassDeprecated) {
				if rule.ID == ruleIDDeprecatedSignature && ruleApplies(rule, kind, usage) {
					matches = appendMatchedRule(matches, rule, sev)
					break
				}
			}
		}
	}

	if isKeyShapedAsset(kind) && !algorithmRuleMatched {
		class = model.CryptoClassUnclassified
		usage = model.CryptoUsageUndetermined
		result.Class = class
		result.Usage = usage
		matches = appendMatchedRule(matches, unclassifiedFallback(cat), sev)
	}
	if alg.ClassicalSecurityBits > 0 {
		result.Transition = cat.Transition(alg.ClassicalSecurityBits, usage, alg.Class)
	}

	if len(matches) == 0 {
		return result
	}
	sort.Slice(matches, func(i, j int) bool {
		left, right := severityRank(matches[i].severity), severityRank(matches[j].severity)
		if left != right {
			return left > right
		}
		return matches[i].rule.ID < matches[j].rule.ID
	})

	winner := matches[0]
	result.Class = winner.rule.Class
	result.Rule = &model.RuleRef{ID: winner.rule.ID, Version: winner.rule.Version}
	result.Severity = winner.severity
	for _, match := range matches[1:] {
		result.AlsoMatched = append(result.AlsoMatched, model.RuleRef{ID: match.rule.ID, Version: match.rule.Version})
	}
	return result
}

// UsageFromCertificate infers key use from X.509 key-usage bits and algorithm family.
// A certificate without key-usage bits defaults to signature for EC and EdDSA families.
func UsageFromCertificate(ku x509.KeyUsage, family string) model.CryptoUsage {
	family = strings.ToLower(strings.TrimSpace(family))
	signingUsage := ku&signingKeyUsages != 0
	if family == AlgorithmFamilyRSA && ku&x509.KeyUsageKeyEncipherment != 0 {
		return model.CryptoUsageKeyExchange
	}
	if ku&x509.KeyUsageKeyAgreement != 0 && !signingUsage {
		return model.CryptoUsageKeyExchange
	}
	if signingUsage {
		return model.CryptoUsageSignature
	}
	if ku == 0 {
		switch family {
		case AlgorithmFamilyECDSA, AlgorithmFamilyEd25519, AlgorithmFamilyEd448:
			return model.CryptoUsageSignature
		}
	}
	return model.CryptoUsageUndetermined
}

func deprecatedRuleMatchesFamily(rule Rule, alg model.AlgorithmDescriptor) bool {
	if rule.Class != model.CryptoClassDeprecated {
		return true
	}
	switch rule.ID {
	case ruleIDDeprecatedRSA:
		return alg.Family == AlgorithmFamilyRSA
	case ruleIDDeprecatedDSA:
		return alg.Family == AlgorithmFamilyDSA
	case ruleIDDeprecatedSignature:
		return false
	default:
		return true
	}
}

func ruleApplies(rule Rule, kind model.CryptoAssetKind, usage model.CryptoUsage) bool {
	kindApplies := false
	for _, candidate := range rule.AppliesTo {
		if candidate == kind {
			kindApplies = true
			break
		}
	}
	if !kindApplies {
		return false
	}
	for _, candidate := range rule.Usage {
		if candidate == usage || candidate == usageAny {
			return true
		}
	}
	return false
}

func appendMatchedRule(matches []matchedRule, rule Rule, sev config.CBOMSeverities) []matchedRule {
	for _, match := range matches {
		if match.rule.ID == rule.ID {
			return matches
		}
	}
	severity, ok := ruleSeverity(rule, sev)
	if !ok {
		panic(fmt.Sprintf("unknown CBOM severity key %q for rule %q", rule.SeverityKey, rule.ID))
	}
	return append(matches, matchedRule{rule: rule, severity: severity})
}

func unclassifiedFallback(cat *Catalogue) Rule {
	for _, rule := range cat.RulesForClass(model.CryptoClassUnclassified) {
		if rule.ID == ruleIDUnclassified {
			return rule
		}
	}
	panic("unclassified fallback rule is missing from the catalogue")
}

func isKeyShapedAsset(kind model.CryptoAssetKind) bool {
	switch kind {
	case model.CryptoAssetCertificate, model.CryptoAssetPrivateKey, model.CryptoAssetPublicKey, model.CryptoAssetParameters:
		return true
	default:
		return false
	}
}

func ruleSeverity(rule Rule, sev config.CBOMSeverities) (string, bool) {
	switch rule.SeverityKey {
	case "post_quantum":
		return configuredSeverity(sev.PostQuantum)
	case "hybrid":
		return configuredSeverity(sev.Hybrid)
	case "classical_interim":
		return configuredSeverity(sev.ClassicalInterim)
	case "classical_priority_signature":
		return configuredSeverity(sev.ClassicalPrioritySignature)
	case "classical_priority_key_exchange":
		return configuredSeverity(sev.ClassicalPriorityKeyExchange)
	case "deprecated":
		return configuredSeverity(sev.Deprecated)
	case "ca_bundle":
		return configuredSeverity(sev.CABundle)
	case "unclassified":
		return configuredSeverity(sev.Unclassified)
	case "none":
		if rule.IntendedDefault == "" {
			return "", true
		}
		if validCatalogueSeverity(rule.IntendedDefault) {
			return rule.IntendedDefault, true
		}
	}
	return "", false
}

func configuredSeverity(severity string) (string, bool) {
	if severity == "" {
		return "", false
	}
	return severity, true
}

func severityRank(severity string) int {
	switch severity {
	case model.SeverityCritical:
		return 5
	case model.SeverityHigh:
		return 4
	case model.SeverityMedium:
		return 3
	case model.SeverityLow:
		return 2
	case model.SeverityInfo:
		return 1
	case severityPass:
		return 0
	default:
		return -1
	}
}

// signatureHashDeprecated accepts a hash name or a full signature-algorithm name.
func signatureHashDeprecated(cat *Catalogue, sigHash string) bool {
	if strings.TrimSpace(sigHash) == "" {
		return false
	}
	if cat.SignatureHashDeprecated(sigHash) {
		return true
	}
	return cat.SignatureAlgorithm(sigHash).Class == model.CryptoClassDeprecated
}
