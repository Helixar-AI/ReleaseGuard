package cbom

import (
	"crypto/x509"
	"sort"
	"strings"

	"github.com/Helixar-AI/ReleaseGuard/internal/config"
	"github.com/Helixar-AI/ReleaseGuard/internal/model"
)

type matchedRule struct {
	rule     Rule
	severity string
}

// Classify assigns the catalogue rule and configured severity for an algorithm use.
func Classify(alg model.AlgorithmDescriptor, usage model.CryptoUsage, sigHash string, selfSigned bool, cat *Catalogue, sev config.CBOMSeverities) model.Classification {
	class := alg.Class
	if class == "" {
		class = model.CryptoClassUnclassified
	}
	result := model.Classification{Class: class, Usage: usage}
	if cat == nil {
		return result
	}

	var matches []matchedRule
	if id, kind, ok := algorithmRule(alg, usage); ok {
		matches = appendMatchingRule(matches, id, kind, usage, cat, sev)
		if id == "RG-CRYPTO-020" && usage == model.CryptoUsageUndetermined {
			result.Notes = append(result.Notes, model.CryptoNoteUsageUndetermined)
		}
	}

	if signatureHashDeprecated(cat, sigHash) {
		if selfSigned {
			result.Notes = append(result.Notes, model.CryptoNoteSelfSignedSignatureNotRated)
		} else {
			matches = appendMatchingRule(matches, "RG-CRYPTO-032", model.CryptoAssetCertificate, usage, cat, sev)
		}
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
func UsageFromCertificate(ku x509.KeyUsage, family string) model.CryptoUsage {
	signingUsage := ku&(x509.KeyUsageDigitalSignature|x509.KeyUsageCertSign|x509.KeyUsageCRLSign) != 0
	if strings.EqualFold(strings.TrimSpace(family), "rsa") && ku&x509.KeyUsageKeyEncipherment != 0 {
		return model.CryptoUsageKeyExchange
	}
	if ku&x509.KeyUsageKeyAgreement != 0 && !signingUsage {
		return model.CryptoUsageKeyExchange
	}
	if signingUsage {
		return model.CryptoUsageSignature
	}
	return model.CryptoUsageUndetermined
}

func algorithmRule(alg model.AlgorithmDescriptor, usage model.CryptoUsage) (string, model.CryptoAssetKind, bool) {
	kind := model.CryptoAssetPrivateKey
	switch alg.Class {
	case model.CryptoClassPostQuantum:
		return "RG-CRYPTO-001", kind, true
	case model.CryptoClassHybrid:
		return "RG-CRYPTO-002", kind, true
	case model.CryptoClassClassicalInterim:
		return "RG-CRYPTO-010", kind, true
	case model.CryptoClassClassicalPriority:
		switch usage {
		case model.CryptoUsageSignature, model.CryptoUsageUndetermined:
			return "RG-CRYPTO-020", kind, true
		case model.CryptoUsageKeyExchange:
			return "RG-CRYPTO-021", kind, true
		}
	case model.CryptoClassDeprecated:
		if alg.Family == "diffie-hellman" {
			return "RG-CRYPTO-035", model.CryptoAssetParameters, true
		}
		if strings.EqualFold(alg.Name, "DSA") || strings.EqualFold(alg.Family, "dsa") {
			return "RG-CRYPTO-031", kind, true
		}
		return "RG-CRYPTO-030", kind, true
	case model.CryptoClassUnclassified, "":
		return "RG-CRYPTO-090", kind, true
	}
	return "", "", false
}

func appendMatchingRule(matches []matchedRule, id string, kind model.CryptoAssetKind, usage model.CryptoUsage, cat *Catalogue, sev config.CBOMSeverities) []matchedRule {
	rule, ok := cat.Rule(id)
	if !ok || !ruleApplies(rule, kind, usage) {
		return matches
	}
	for _, match := range matches {
		if match.rule.ID == rule.ID {
			return matches
		}
	}
	matches = append(matches, matchedRule{rule: rule, severity: ruleSeverity(rule, sev)})
	return matches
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
		if candidate == usage || candidate == model.CryptoUsage("any") {
			return true
		}
	}
	return false
}

func ruleSeverity(rule Rule, sev config.CBOMSeverities) string {
	switch rule.SeverityKey {
	case "post_quantum":
		return sev.PostQuantum
	case "hybrid":
		return sev.Hybrid
	case "classical_interim":
		return sev.ClassicalInterim
	case "classical_priority_signature":
		return sev.ClassicalPrioritySignature
	case "classical_priority_key_exchange":
		return sev.ClassicalPriorityKeyExchange
	case "deprecated":
		return sev.Deprecated
	case "ca_bundle":
		return sev.CABundle
	case "unclassified":
		return sev.Unclassified
	case "none":
		return rule.IntendedDefault
	default:
		return rule.IntendedDefault
	}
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
	case "pass":
		return 0
	default:
		return -1
	}
}

func signatureHashDeprecated(cat *Catalogue, sigHash string) bool {
	if strings.TrimSpace(sigHash) == "" {
		return false
	}
	if cat.SignatureHashDeprecated(sigHash) {
		return true
	}
	return cat.SignatureAlgorithm(sigHash).Class == model.CryptoClassDeprecated
}
