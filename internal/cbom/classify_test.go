package cbom

import (
	"crypto/x509"
	"testing"

	"github.com/Helixar-AI/ReleaseGuard/internal/config"
	"github.com/Helixar-AI/ReleaseGuard/internal/model"
)

func TestClassify_Table(t *testing.T) {
	catalogue := loadCatalogueForTest(t)
	tests := []struct {
		name         string
		kind         model.CryptoAssetKind
		algorithm    model.AlgorithmDescriptor
		usage        model.CryptoUsage
		wantClass    model.CryptoClass
		wantRule     string
		wantSeverity string
	}{
		{name: "post-quantum", kind: model.CryptoAssetPrivateKey, algorithm: catalogueAlgorithm(t, catalogue, "ML-KEM-768"), usage: model.CryptoUsageUndetermined, wantClass: model.CryptoClassPostQuantum, wantRule: "RG-CRYPTO-001", wantSeverity: severityPass},
		{name: "ML-DSA", kind: model.CryptoAssetPrivateKey, algorithm: catalogueAlgorithm(t, catalogue, "ML-DSA-44"), usage: model.CryptoUsageSignature, wantClass: model.CryptoClassPostQuantum, wantRule: "RG-CRYPTO-001", wantSeverity: severityPass},
		{name: "SLH-DSA", kind: model.CryptoAssetPrivateKey, algorithm: catalogueAlgorithm(t, catalogue, "SLH-DSA-SHA2-128s"), usage: model.CryptoUsageSignature, wantClass: model.CryptoClassPostQuantum, wantRule: "RG-CRYPTO-001", wantSeverity: severityPass},
		{name: "LMS", kind: model.CryptoAssetPrivateKey, algorithm: catalogueAlgorithm(t, catalogue, "LMS"), usage: model.CryptoUsageSignature, wantClass: model.CryptoClassPostQuantum, wantRule: "RG-CRYPTO-001", wantSeverity: severityPass},
		{name: "XMSS", kind: model.CryptoAssetPrivateKey, algorithm: catalogueAlgorithm(t, catalogue, "XMSS"), usage: model.CryptoUsageSignature, wantClass: model.CryptoClassPostQuantum, wantRule: "RG-CRYPTO-001", wantSeverity: severityPass},
		{name: "hybrid", kind: model.CryptoAssetPublicKey, algorithm: catalogueAlgorithm(t, catalogue, "X25519MLKEM768"), usage: model.CryptoUsageUndetermined, wantClass: model.CryptoClassHybrid, wantRule: "RG-CRYPTO-002", wantSeverity: severityPass},
		{name: "composite ML-DSA", kind: model.CryptoAssetCertificate, algorithm: catalogueAlgorithm(t, catalogue, "ML-DSA-44+ECDSA-P256-SHA256"), usage: model.CryptoUsageSignature, wantClass: model.CryptoClassHybrid, wantRule: "RG-CRYPTO-002", wantSeverity: severityPass},
		{name: "P-384", kind: model.CryptoAssetPrivateKey, algorithm: catalogueAlgorithm(t, catalogue, "P-384"), usage: model.CryptoUsageSignature, wantClass: model.CryptoClassClassicalInterim, wantRule: "RG-CRYPTO-010", wantSeverity: "low"},
		{name: "P-521", kind: model.CryptoAssetPrivateKey, algorithm: catalogueAlgorithm(t, catalogue, "P-521"), usage: model.CryptoUsageSignature, wantClass: model.CryptoClassClassicalInterim, wantRule: "RG-CRYPTO-010", wantSeverity: "low"},
		{name: "RSA-3072", kind: model.CryptoAssetPrivateKey, algorithm: catalogue.RSA(3072), usage: model.CryptoUsageSignature, wantClass: model.CryptoClassClassicalInterim, wantRule: "RG-CRYPTO-010", wantSeverity: "low"},
		{name: "RSA-4096 key-exchange", kind: model.CryptoAssetPrivateKey, algorithm: catalogue.RSA(4096), usage: model.CryptoUsageKeyExchange, wantClass: model.CryptoClassClassicalInterim, wantRule: "RG-CRYPTO-010", wantSeverity: "low"},
		{name: "P-256", kind: model.CryptoAssetPrivateKey, algorithm: catalogueAlgorithm(t, catalogue, "P-256"), usage: model.CryptoUsageSignature, wantClass: model.CryptoClassClassicalPriority, wantRule: "RG-CRYPTO-020", wantSeverity: "medium"},
		{name: "P-224", kind: model.CryptoAssetPrivateKey, algorithm: catalogueAlgorithm(t, catalogue, "P-224"), usage: model.CryptoUsageSignature, wantClass: model.CryptoClassClassicalPriority, wantRule: "RG-CRYPTO-020", wantSeverity: "medium"},
		{name: "Ed25519", kind: model.CryptoAssetPrivateKey, algorithm: catalogueAlgorithm(t, catalogue, "Ed25519"), usage: model.CryptoUsageSignature, wantClass: model.CryptoClassClassicalPriority, wantRule: "RG-CRYPTO-020", wantSeverity: "medium"},
		{name: "Ed448", kind: model.CryptoAssetPrivateKey, algorithm: catalogueAlgorithm(t, catalogue, "Ed448"), usage: model.CryptoUsageSignature, wantClass: model.CryptoClassClassicalPriority, wantRule: "RG-CRYPTO-020", wantSeverity: "medium"},
		{name: "X25519", kind: model.CryptoAssetPublicKey, algorithm: catalogueAlgorithm(t, catalogue, "X25519"), usage: model.CryptoUsageUndetermined, wantClass: model.CryptoClassClassicalPriority, wantRule: "RG-CRYPTO-021", wantSeverity: "high"},
		{name: "RSA-2047", kind: model.CryptoAssetPrivateKey, algorithm: catalogue.RSA(2047), usage: model.CryptoUsageSignature, wantClass: model.CryptoClassDeprecated, wantRule: "RG-CRYPTO-030", wantSeverity: "high"},
		{name: "RSA-2048", kind: model.CryptoAssetCertificate, algorithm: catalogue.RSA(2048), usage: model.CryptoUsageSignature, wantClass: model.CryptoClassClassicalPriority, wantRule: "RG-CRYPTO-020", wantSeverity: "medium"},
		{name: "RSA-3071", kind: model.CryptoAssetPrivateKey, algorithm: catalogue.RSA(3071), usage: model.CryptoUsageKeyExchange, wantClass: model.CryptoClassClassicalPriority, wantRule: "RG-CRYPTO-021", wantSeverity: "high"},
		{name: "DH-2047", kind: model.CryptoAssetParameters, algorithm: catalogue.DH(2047), usage: model.CryptoUsageUndetermined, wantClass: model.CryptoClassDeprecated, wantRule: "RG-CRYPTO-035", wantSeverity: "high"},
		{name: "DH-2048", kind: model.CryptoAssetParameters, algorithm: catalogue.DH(2048), usage: model.CryptoUsageUndetermined, wantClass: model.CryptoClassClassicalPriority, wantRule: "RG-CRYPTO-021", wantSeverity: "high"},
		{name: "DSA", kind: model.CryptoAssetPrivateKey, algorithm: catalogueAlgorithm(t, catalogue, "DSA"), usage: model.CryptoUsageSignature, wantClass: model.CryptoClassDeprecated, wantRule: "RG-CRYPTO-031", wantSeverity: "high"},
		{name: "unknown", kind: model.CryptoAssetPrivateKey, algorithm: model.AlgorithmDescriptor{}, usage: model.CryptoUsageUndetermined, wantClass: model.CryptoClassUnclassified, wantRule: "RG-CRYPTO-090", wantSeverity: "info"},
	}
	severities := config.DefaultConfig().CBOM.Severities
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := Classify(test.kind, test.algorithm, test.usage, "", false, catalogue, severities)
			if got.Class != test.wantClass {
				t.Errorf("Class = %q, want %q", got.Class, test.wantClass)
			}
			if got.Rule == nil || got.Rule.ID != test.wantRule {
				t.Errorf("Rule = %+v, want ID %q", got.Rule, test.wantRule)
			}
			if got.Severity != test.wantSeverity {
				t.Errorf("Severity = %q, want %q", got.Severity, test.wantSeverity)
			}
		})
	}
}

func TestClassify_RSA2048_UsageDecidesRuleAndSeverity(t *testing.T) {
	catalogue := loadCatalogueForTest(t)
	algorithm := catalogue.RSA(2048)
	severities := config.DefaultConfig().CBOM.Severities
	tests := []struct {
		name         string
		usage        model.CryptoUsage
		wantRule     string
		wantSeverity string
	}{
		{"signature", model.CryptoUsageSignature, "RG-CRYPTO-020", "medium"},
		{"key-exchange", model.CryptoUsageKeyExchange, "RG-CRYPTO-021", "high"},
		{"undetermined", model.CryptoUsageUndetermined, "RG-CRYPTO-020", "medium"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := Classify(model.CryptoAssetPrivateKey, algorithm, test.usage, "", false, catalogue, severities)
			if got.Rule == nil || got.Rule.ID != test.wantRule {
				t.Errorf("Rule = %+v, want ID %q", got.Rule, test.wantRule)
			}
			if got.Severity != test.wantSeverity {
				t.Errorf("Severity = %q, want %q", got.Severity, test.wantSeverity)
			}
		})
	}
	got := Classify(model.CryptoAssetPrivateKey, algorithm, model.CryptoUsageUndetermined, "", false, catalogue, severities)
	if len(got.Notes) != 1 || got.Notes[0] != model.CryptoNoteUsageUndetermined {
		t.Errorf("undetermined usage Notes = %v, want usage-undetermined", got.Notes)
	}
	keyUsage := x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment
	if got := UsageFromCertificate(keyUsage, algorithm.Family); got != model.CryptoUsageKeyExchange {
		t.Errorf("UsageFromCertificate() = %q, want %q", got, model.CryptoUsageKeyExchange)
	}
}

func TestClassify_P256_KeyAgreementOnlyCertificate_Rule021(t *testing.T) {
	catalogue := loadCatalogueForTest(t)
	algorithm := catalogueAlgorithm(t, catalogue, "P-256")
	usage := UsageFromCertificate(x509.KeyUsageKeyAgreement, algorithm.Family)
	if usage != model.CryptoUsageKeyExchange {
		t.Fatalf("UsageFromCertificate() = %q, want %q", usage, model.CryptoUsageKeyExchange)
	}
	got := Classify(model.CryptoAssetCertificate, algorithm, usage, "", false, catalogue, config.DefaultConfig().CBOM.Severities)
	if got.Rule == nil || got.Rule.ID != "RG-CRYPTO-021" || got.Severity != "high" {
		t.Errorf("Classify() = %+v, want key-exchange rule at high severity", got)
	}
}

func TestClassify_PostQuantumCatalogueDescriptorHasParameterSetAndLevel(t *testing.T) {
	catalogue := loadCatalogueForTest(t)
	algorithm := catalogueAlgorithm(t, catalogue, "ML-KEM-768")
	if algorithm.ParameterSet == "" || algorithm.NISTQuantumLevel == 0 {
		t.Fatalf("catalogue algorithm descriptor = %+v, want parameter set and level", algorithm)
	}
	got := Classify(model.CryptoAssetPrivateKey, algorithm, model.CryptoUsageUndetermined, "", false, catalogue, config.DefaultConfig().CBOM.Severities)
	if got.Class != model.CryptoClassPostQuantum || got.Rule == nil || got.Rule.ID != "RG-CRYPTO-001" {
		t.Errorf("Classify() = %+v, want post-quantum rule", got)
	}
}

func TestClassify_TransitionDatesFromCatalogue(t *testing.T) {
	catalogue := loadCatalogueForTest(t)
	algorithm := catalogueAlgorithm(t, catalogue, "P-256")
	usage := model.CryptoUsageSignature
	want := catalogue.Transition(algorithm.ClassicalSecurityBits, usage, algorithm.Class)
	if want == nil {
		t.Fatal("catalogue transition lookup returned nil")
	}
	got := Classify(model.CryptoAssetPrivateKey, algorithm, usage, "", false, catalogue, config.DefaultConfig().CBOM.Severities)
	if got.Transition == nil || *got.Transition != *want {
		t.Errorf("Transition = %+v, want catalogue value %+v", got.Transition, want)
	}
}

func TestClassify_TransitionDatesByUsageAndDescriptorClass(t *testing.T) {
	catalogue := loadCatalogueForTest(t)
	algorithm := catalogue.RSA(2048)
	severities := config.DefaultConfig().CBOM.Severities
	keyExchangeDates := catalogue.Transition(algorithm.ClassicalSecurityBits, model.CryptoUsageKeyExchange, algorithm.Class)
	signatureDates := catalogue.Transition(algorithm.ClassicalSecurityBits, model.CryptoUsageSignature, algorithm.Class)
	undeterminedDates := catalogue.Transition(algorithm.ClassicalSecurityBits, model.CryptoUsageUndetermined, algorithm.Class)
	if keyExchangeDates == nil || signatureDates == nil || undeterminedDates == nil {
		t.Fatal("catalogue transition lookup returned nil")
	}
	earliestDisallowed := keyExchangeDates.DisallowedAfter
	if signatureDates.DisallowedAfter != 0 && (earliestDisallowed == 0 || signatureDates.DisallowedAfter < earliestDisallowed) {
		earliestDisallowed = signatureDates.DisallowedAfter
	}
	if undeterminedDates.DisallowedAfter != earliestDisallowed {
		t.Errorf("undetermined transition disallowed after = %d, want earliest catalogue date %d", undeterminedDates.DisallowedAfter, earliestDisallowed)
	}
	for _, test := range []struct {
		usage model.CryptoUsage
		want  *model.TransitionDates
	}{
		{model.CryptoUsageKeyExchange, keyExchangeDates},
		{model.CryptoUsageUndetermined, undeterminedDates},
	} {
		got := Classify(model.CryptoAssetPrivateKey, algorithm, test.usage, "", false, catalogue, severities)
		if got.Transition == nil || *got.Transition != *test.want {
			t.Errorf("Transition for usage %q = %+v, want catalogue band %+v", test.usage, got.Transition, test.want)
		}
	}
	deprecatedSignature := Classify(model.CryptoAssetCertificate, algorithm, model.CryptoUsageSignature, "SHA-1", false, catalogue, severities)
	if deprecatedSignature.Class != model.CryptoClassDeprecated || deprecatedSignature.Transition == nil || *deprecatedSignature.Transition != *signatureDates {
		t.Errorf("SHA-1 classification = %+v, want deprecated rule with descriptor-class transition %+v", deprecatedSignature, signatureDates)
	}
	postQuantum := catalogueAlgorithm(t, catalogue, "ML-KEM-768")
	if got := Classify(model.CryptoAssetPrivateKey, postQuantum, model.CryptoUsageSignature, "", false, catalogue, severities); got.Transition != nil {
		t.Errorf("post-quantum transition = %+v, want nil", got.Transition)
	}
}

func TestClassify_UnclassifiedSignatureFailsClosed(t *testing.T) {
	catalogue := loadCatalogueForTest(t)
	severities := config.DefaultConfig().CBOM.Severities
	tests := []struct {
		name      string
		algorithm model.AlgorithmDescriptor
	}{
		{"unknown descriptor", model.AlgorithmDescriptor{}},
		{"zero-size RSA", catalogue.RSA(0)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := Classify(model.CryptoAssetPrivateKey, test.algorithm, model.CryptoUsageSignature, "", false, catalogue, severities)
			if got.Class != model.CryptoClassUnclassified || got.Usage != model.CryptoUsageUndetermined || got.Rule == nil || got.Rule.ID != "RG-CRYPTO-090" || got.Severity != "info" {
				t.Errorf("Classify() = %+v, want unclassified rule at info severity and undetermined usage", got)
			}
		})
	}
}

func TestClassify_KeyAgreementPrimitiveControlsUsage(t *testing.T) {
	catalogue := loadCatalogueForTest(t)
	severities := config.DefaultConfig().CBOM.Severities
	tests := []struct {
		name      string
		kind      model.CryptoAssetKind
		algorithm model.AlgorithmDescriptor
		wantRule  string
	}{
		{"X25519", model.CryptoAssetPublicKey, catalogueAlgorithm(t, catalogue, "X25519"), "RG-CRYPTO-021"},
		{"DH-2048", model.CryptoAssetParameters, catalogue.DH(2048), "RG-CRYPTO-021"},
		{"DH-2047", model.CryptoAssetParameters, catalogue.DH(2047), "RG-CRYPTO-035"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := Classify(test.kind, test.algorithm, model.CryptoUsageUndetermined, "", false, catalogue, severities)
			if got.Usage != model.CryptoUsageKeyExchange || got.Rule == nil || got.Rule.ID != test.wantRule {
				t.Errorf("Classify() = %+v, want key-exchange rule %q", got, test.wantRule)
			}
			if got.Severity != "high" {
				t.Errorf("Severity = %q, want high", got.Severity)
			}
		})
	}
}

func TestClassify_UnknownSHA1SignatureAlsoMatchesUnclassified(t *testing.T) {
	catalogue := loadCatalogueForTest(t)
	got := Classify(model.CryptoAssetCertificate, model.AlgorithmDescriptor{}, model.CryptoUsageSignature, "SHA-1", false, catalogue, config.DefaultConfig().CBOM.Severities)
	if got.Rule == nil || got.Rule.ID != "RG-CRYPTO-032" || len(got.AlsoMatched) != 1 || got.AlsoMatched[0].ID != "RG-CRYPTO-090" {
		t.Errorf("Classify() = %+v, want signature rule with unclassified rule also matched", got)
	}
}

func TestClassify_RuleSelectionUsesAssetKind(t *testing.T) {
	catalogue := loadCatalogueForTest(t)
	algorithm := catalogueAlgorithm(t, catalogue, "P-256")
	severities := config.DefaultConfig().CBOM.Severities
	key := Classify(model.CryptoAssetPrivateKey, algorithm, model.CryptoUsageSignature, "", false, catalogue, severities)
	if key.Rule == nil || key.Rule.ID != "RG-CRYPTO-020" {
		t.Errorf("private-key classification = %+v, want RG-CRYPTO-020", key)
	}
	component := Classify(model.CryptoAssetLibrary, algorithm, model.CryptoUsageSignature, "", false, catalogue, severities)
	if component.Rule != nil {
		t.Errorf("library classification = %+v, want no algorithm rule", component)
	}
}

func TestClassify_KeyShapedAssetsUseUnclassifiedFallback(t *testing.T) {
	catalogue := loadCatalogueForTest(t)
	severities := config.DefaultConfig().CBOM.Severities
	tests := []struct {
		kind      model.CryptoAssetKind
		algorithm model.AlgorithmDescriptor
		usage     model.CryptoUsage
	}{
		{model.CryptoAssetCertificate, model.AlgorithmDescriptor{}, model.CryptoUsageSignature},
		{model.CryptoAssetPrivateKey, model.AlgorithmDescriptor{}, model.CryptoUsageKeyExchange},
		{model.CryptoAssetPublicKey, model.AlgorithmDescriptor{}, model.CryptoUsageSignature},
		{model.CryptoAssetParameters, catalogueAlgorithm(t, catalogue, "P-256"), model.CryptoUsageSignature},
	}
	for _, test := range tests {
		got := Classify(test.kind, test.algorithm, test.usage, "", false, catalogue, severities)
		if got.Class != model.CryptoClassUnclassified || got.Usage != model.CryptoUsageUndetermined || got.Rule == nil || got.Rule.ID != "RG-CRYPTO-090" || got.Severity != "info" {
			t.Errorf("Classify(%q) = %+v, want unclassified fallback at info severity", test.kind, got)
		}
	}
}

func TestCatalogueRulesReachClassAndSeverityMappings(t *testing.T) {
	catalogue := loadCatalogueForTest(t)
	severities := config.DefaultConfig().CBOM.Severities
	for _, rule := range catalogue.Rules() {
		t.Run(rule.ID, func(t *testing.T) {
			found := false
			for _, candidate := range catalogue.RulesForClass(rule.Class) {
				if candidate.ID == rule.ID {
					found = true
					break
				}
			}
			if !found {
				t.Errorf("rule %q is not returned for class %q", rule.ID, rule.Class)
			}
			severity, ok := ruleSeverity(rule, severities)
			if !ok {
				t.Errorf("severity key %q for rule %q is not mapped", rule.SeverityKey, rule.ID)
			}
			if rule.SeverityKey != "none" && severity == "" {
				t.Errorf("severity key %q for rule %q mapped to an empty severity", rule.SeverityKey, rule.ID)
			}

			kind := rule.AppliesTo[0]
			usage := rule.Usage[0]
			if usage == usageAny {
				usage = model.CryptoUsageUndetermined
			}
			if !ruleApplies(rule, rule.AppliesTo[0], usage) {
				t.Errorf("rule %q does not apply to its first declared kind and usage", rule.ID)
			}
			algorithm := model.AlgorithmDescriptor{Class: rule.Class}
			sigHash := ""
			switch rule.ID {
			case ruleIDDeprecatedRSA:
				algorithm.Family = AlgorithmFamilyRSA
			case ruleIDDeprecatedDSA:
				algorithm.Family = AlgorithmFamilyDSA
			case ruleIDDeprecatedSignature:
				kind = model.CryptoAssetCertificate
				sigHash = "SHA-1"
			}
			got := Classify(kind, algorithm, usage, sigHash, false, catalogue, severities)
			matched := got.Rule != nil && got.Rule.ID == rule.ID
			for _, also := range got.AlsoMatched {
				matched = matched || also.ID == rule.ID
			}
			if !matched {
				t.Errorf("rule %q was not reachable from class %q, kind %q, and usage %q: %+v", rule.ID, rule.Class, kind, usage, got)
			}
		})
	}
	if _, ok := ruleSeverity(Rule{SeverityKey: "unknown"}, severities); ok {
		t.Error("unknown severity key was reported as mapped")
	}
}

func TestUsageFromCertificate(t *testing.T) {
	catalogue := loadCatalogueForTest(t)
	rsaFamily := catalogue.RSA(2048).Family
	ecFamily := catalogueAlgorithm(t, catalogue, "P-256").Family
	edFamily := catalogueAlgorithm(t, catalogue, "Ed25519").Family
	keyUsage := x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment
	tests := []struct {
		name   string
		ku     x509.KeyUsage
		family string
		want   model.CryptoUsage
	}{
		{"RSA signing bits", x509.KeyUsageDigitalSignature, rsaFamily, model.CryptoUsageSignature},
		{"EC key agreement with signing", x509.KeyUsageKeyAgreement | x509.KeyUsageDigitalSignature, ecFamily, model.CryptoUsageSignature},
		{"EC without key usage", 0, ecFamily, model.CryptoUsageSignature},
		{"EdDSA without key usage", 0, edFamily, model.CryptoUsageSignature},
		{"RSA without key usage", 0, rsaFamily, model.CryptoUsageUndetermined},
		{"RSA key encipherment", keyUsage, rsaFamily, model.CryptoUsageKeyExchange},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := UsageFromCertificate(test.ku, test.family); got != test.want {
				t.Errorf("UsageFromCertificate(family %q) = %q, want %q", test.family, got, test.want)
			}
		})
	}
}

func TestClassify_SHA1Signature_Rule032(t *testing.T) {
	catalogue := loadCatalogueForTest(t)
	for _, sigHash := range []string{"SHA-1", "SHA1-RSA"} {
		t.Run(sigHash, func(t *testing.T) {
			got := Classify(model.CryptoAssetCertificate, catalogue.RSA(2048), model.CryptoUsageSignature, sigHash, false, catalogue, config.DefaultConfig().CBOM.Severities)
			if got.Rule == nil || got.Rule.ID != "RG-CRYPTO-032" || got.Severity != "high" {
				t.Errorf("Classify() = %+v, want SHA-1 signature rule at high severity", got)
			}
			if len(got.AlsoMatched) != 1 || got.AlsoMatched[0].ID != "RG-CRYPTO-020" {
				t.Errorf("AlsoMatched = %+v, want RG-CRYPTO-020", got.AlsoMatched)
			}
		})
	}
}

func TestClassify_UnknownSeverityKeyPanics(t *testing.T) {
	catalogue := loadCatalogueForTest(t)
	rule, ok := catalogue.Rule("RG-CRYPTO-020")
	if !ok {
		t.Fatal("catalogue rule is missing")
	}
	rule.SeverityKey = "unknown"
	catalogue.rules[rule.ID] = rule
	defer func() {
		if recover() == nil {
			t.Error("Classify() did not reject an unknown severity key")
		}
	}()
	Classify(model.CryptoAssetPrivateKey, catalogue.RSA(2048), model.CryptoUsageSignature, "", false, catalogue, config.DefaultConfig().CBOM.Severities)
}

func TestClassify_SHA1Signature_SelfSigned_NotRated(t *testing.T) {
	catalogue := loadCatalogueForTest(t)
	got := Classify(model.CryptoAssetCertificate, catalogue.RSA(2048), model.CryptoUsageSignature, "SHA-1", true, catalogue, config.DefaultConfig().CBOM.Severities)
	if got.Rule == nil || got.Rule.ID != "RG-CRYPTO-020" {
		t.Errorf("Rule = %+v, want RG-CRYPTO-020", got.Rule)
	}
	if len(got.Notes) != 1 || got.Notes[0] != model.CryptoNoteSelfSignedSignatureNotRated {
		t.Errorf("Notes = %v, want self-signed signature note", got.Notes)
	}
	for _, rule := range got.AlsoMatched {
		if rule.ID == "RG-CRYPTO-032" {
			t.Error("self-signed SHA-1 signature matched RG-CRYPTO-032")
		}
	}
}

func TestClassify_TwoRulesMatch_HighestSeverityThenLowestID(t *testing.T) {
	catalogue := loadCatalogueForTest(t)
	severities := config.DefaultConfig().CBOM.Severities
	tests := []struct {
		name     string
		bits     int
		wantRule string
		wantAlso string
	}{
		{"higher severity wins", 2048, "RG-CRYPTO-032", "RG-CRYPTO-020"},
		{"lower ID wins a tie", 1024, "RG-CRYPTO-030", "RG-CRYPTO-032"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := Classify(model.CryptoAssetCertificate, catalogue.RSA(test.bits), model.CryptoUsageSignature, "SHA-1", false, catalogue, severities)
			if got.Rule == nil || got.Rule.ID != test.wantRule {
				t.Errorf("Rule = %+v, want ID %q", got.Rule, test.wantRule)
			}
			if len(got.AlsoMatched) != 1 || got.AlsoMatched[0].ID != test.wantAlso {
				t.Errorf("AlsoMatched = %+v, want %q", got.AlsoMatched, test.wantAlso)
			}
		})
	}
}

func TestClassify_UnknownAlgorithmIsUnclassified(t *testing.T) {
	got := Classify(model.CryptoAssetPrivateKey, model.AlgorithmDescriptor{}, model.CryptoUsageUndetermined, "", false, loadCatalogueForTest(t), config.DefaultConfig().CBOM.Severities)
	if got.Class != model.CryptoClassUnclassified || got.Rule == nil || got.Rule.ID != "RG-CRYPTO-090" || got.Severity != "info" {
		t.Errorf("Classify() = %+v, want unclassified rule at info severity", got)
	}
}

func TestClassify_SeverityOverride(t *testing.T) {
	catalogue := loadCatalogueForTest(t)
	severities := config.DefaultConfig().CBOM.Severities
	severities.ClassicalPrioritySignature = "critical"
	got := Classify(model.CryptoAssetPrivateKey, catalogue.RSA(2048), model.CryptoUsageSignature, "", false, catalogue, severities)
	if got.Rule == nil || got.Rule.ID != "RG-CRYPTO-020" || got.Severity != "critical" {
		t.Errorf("Classify() = %+v, want configured critical severity", got)
	}
}

func catalogueAlgorithm(t *testing.T, catalogue *Catalogue, name string) model.AlgorithmDescriptor {
	t.Helper()
	algorithm, ok := catalogue.AlgorithmByName(name)
	if !ok {
		t.Fatalf("AlgorithmByName(%q) returned no descriptor", name)
	}
	return algorithm
}
