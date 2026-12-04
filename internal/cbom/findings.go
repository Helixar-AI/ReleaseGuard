package cbom

import (
	"fmt"
	"sort"
	"strconv"

	"github.com/Helixar-AI/ReleaseGuard/internal/model"
)

// Findings converts classified crypto inventory entries into occurrence-level findings.
func Findings(inventory *model.CryptoInventory) []model.Finding {
	findings := make([]model.Finding, 0)
	if inventory == nil {
		return findings
	}

	for _, asset := range inventory.Assets {
		if !findingAssetKind(asset.Kind) ||
			len(asset.Occurrences) == 0 {
			continue
		}
		if asset.Classification.Severity == severityPass {
			continue
		}
		if asset.Classification.Rule == nil {
			panic("crypto finding classification requires a rule")
		}
		if asset.Classification.Severity == "" {
			panic("crypto finding classification requires a severity")
		}

		rule := asset.Classification.Rule
		message := findingMessage(asset)
		evidence := findingEvidence(asset)
		for _, occurrence := range asset.Occurrences {
			findings = append(findings, model.Finding{
				ID:          rule.ID,
				Category:    model.CategoryCrypto,
				Severity:    asset.Classification.Severity,
				Path:        occurrence.Path,
				Line:        occurrence.Line,
				Message:     message,
				Evidence:    evidence,
				Autofixable: false,
				RuleID:      rule.ID,
				RuleVersion: rule.Version,
			})
		}
	}

	sort.Slice(findings, func(i, j int) bool {
		return findingLess(findings[i], findings[j])
	})
	return findings
}

func findingAssetKind(kind model.CryptoAssetKind) bool {
	// This deliberate allowlist mirrors the inventory kinds that produce findings.
	switch kind {
	case model.CryptoAssetCertificate,
		model.CryptoAssetPrivateKey,
		model.CryptoAssetPublicKey,
		model.CryptoAssetParameters,
		model.CryptoAssetCertificateBundle:
		return true
	default:
		return false
	}
}

func findingEvidence(asset model.CryptoAsset) string {
	if asset.Fingerprint.Scheme == "" || asset.Fingerprint.Scheme == model.FingerprintSchemeNone || asset.Fingerprint.Value == "" {
		return ""
	}
	return string(asset.Fingerprint.Scheme) + ":" + asset.Fingerprint.Value
}

func findingMessage(asset model.CryptoAsset) string {
	rule := asset.Classification.Rule
	if asset.Kind == model.CryptoAssetCertificateBundle {
		count, deprecated := 0, 0
		if asset.Bundle != nil {
			count = asset.Bundle.Count
			deprecated = asset.Bundle.DeprecatedMembers
		}
		return fmt.Sprintf("certificate-bundle: %d certificates, %d deprecated, %s@%d", count, deprecated, rule.ID, rule.Version)
	}

	algorithm := "algorithm not determined"
	if asset.Algorithm != nil && asset.Algorithm.Name != "" {
		algorithm = asset.Algorithm.Name
	}
	message := fmt.Sprintf("%s %s: %s", asset.Kind, algorithm, asset.Classification.Class)
	usage := asset.Classification.Usage
	if usage == "" {
		usage = model.CryptoUsageUndetermined
	}
	switch usage {
	case model.CryptoUsageSignature, model.CryptoUsageKeyExchange, model.CryptoUsageUndetermined:
		message += " (" + string(usage) + ")"
	}
	message += fmt.Sprintf(", %s@%d", rule.ID, rule.Version)

	if dates := asset.Classification.Transition; dates != nil && asset.Classification.Class != model.CryptoClassUnclassified {
		if dates.DeprecatedAfter > 0 {
			message += ", deprecated after " + strconv.Itoa(dates.DeprecatedAfter)
		}
		if dates.DisallowedAfter > 0 {
			message += ", disallowed after " + strconv.Itoa(dates.DisallowedAfter)
		}
	}
	return message
}

func findingLess(left, right model.Finding) bool {
	if left.Path != right.Path {
		return left.Path < right.Path
	}
	if left.Line != right.Line {
		return left.Line < right.Line
	}
	if left.ID != right.ID {
		return left.ID < right.ID
	}
	if left.Evidence != right.Evidence {
		return left.Evidence < right.Evidence
	}
	if left.Category != right.Category {
		return left.Category < right.Category
	}
	if left.Severity != right.Severity {
		return left.Severity < right.Severity
	}
	if left.RuleID != right.RuleID {
		return left.RuleID < right.RuleID
	}
	if left.RuleVersion != right.RuleVersion {
		return left.RuleVersion < right.RuleVersion
	}
	if left.Message != right.Message {
		return left.Message < right.Message
	}
	if left.Autofixable != right.Autofixable {
		return !left.Autofixable
	}
	return left.RecommendedFix < right.RecommendedFix
}
