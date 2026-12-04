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
		algorithm    model.AlgorithmDescriptor
		usage        model.CryptoUsage
		wantClass    model.CryptoClass
		wantRule     string
		wantSeverity string
	}{
		{"post-quantum", catalogueAlgorithm(t, catalogue, "ML-KEM-768"), model.CryptoUsageUndetermined, model.CryptoClassPostQuantum, "RG-CRYPTO-001", "pass"},
		{"hybrid", catalogueAlgorithm(t, catalogue, "X25519MLKEM768"), model.CryptoUsageKeyExchange, model.CryptoClassHybrid, "RG-CRYPTO-002", "pass"},
		{"P-384", catalogueAlgorithm(t, catalogue, "P-384"), model.CryptoUsageSignature, model.CryptoClassClassicalInterim, "RG-CRYPTO-010", "low"},
		{"RSA-3072", catalogue.RSA(3072), model.CryptoUsageSignature, model.CryptoClassClassicalInterim, "RG-CRYPTO-010", "low"},
		{"P-256", catalogueAlgorithm(t, catalogue, "P-256"), model.CryptoUsageSignature, model.CryptoClassClassicalPriority, "RG-CRYPTO-020", "medium"},
		{"Ed25519", catalogueAlgorithm(t, catalogue, "Ed25519"), model.CryptoUsageSignature, model.CryptoClassClassicalPriority, "RG-CRYPTO-020", "medium"},
		{"X25519", catalogueAlgorithm(t, catalogue, "X25519"), model.CryptoUsageKeyExchange, model.CryptoClassClassicalPriority, "RG-CRYPTO-021", "high"},
		{"RSA-2047", catalogue.RSA(2047), model.CryptoUsageSignature, model.CryptoClassDeprecated, "RG-CRYPTO-030", "high"},
		{"RSA-2048", catalogue.RSA(2048), model.CryptoUsageSignature, model.CryptoClassClassicalPriority, "RG-CRYPTO-020", "medium"},
		{"RSA-3071", catalogue.RSA(3071), model.CryptoUsageKeyExchange, model.CryptoClassClassicalPriority, "RG-CRYPTO-021", "high"},
		{"DH-2047", catalogue.DH(2047), model.CryptoUsageKeyExchange, model.CryptoClassDeprecated, "RG-CRYPTO-035", "high"},
		{"DH-2048", catalogue.DH(2048), model.CryptoUsageKeyExchange, model.CryptoClassClassicalPriority, "RG-CRYPTO-021", "high"},
		{"DSA", catalogueAlgorithm(t, catalogue, "DSA"), model.CryptoUsageSignature, model.CryptoClassDeprecated, "RG-CRYPTO-031", "high"},
		{"unknown", model.AlgorithmDescriptor{}, model.CryptoUsageUndetermined, model.CryptoClassUnclassified, "RG-CRYPTO-090", "info"},
	}
	severities := config.DefaultConfig().CBOM.Severities
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := Classify(test.algorithm, test.usage, "", false, catalogue, severities)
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
			got := Classify(algorithm, test.usage, "", false, catalogue, severities)
			if got.Rule == nil || got.Rule.ID != test.wantRule {
				t.Errorf("Rule = %+v, want ID %q", got.Rule, test.wantRule)
			}
			if got.Severity != test.wantSeverity {
				t.Errorf("Severity = %q, want %q", got.Severity, test.wantSeverity)
			}
		})
	}
	got := Classify(algorithm, model.CryptoUsageUndetermined, "", false, catalogue, severities)
	if len(got.Notes) != 1 || got.Notes[0] != model.CryptoNoteUsageUndetermined {
		t.Errorf("undetermined usage Notes = %v, want usage-undetermined", got.Notes)
	}
	if got := UsageFromCertificate(x509.KeyUsageDigitalSignature|x509.KeyUsageKeyEncipherment, algorithm.Family); got != model.CryptoUsageKeyExchange {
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
	got := Classify(algorithm, usage, "", false, catalogue, config.DefaultConfig().CBOM.Severities)
	if got.Rule == nil || got.Rule.ID != "RG-CRYPTO-021" || got.Severity != "high" {
		t.Errorf("Classify() = %+v, want key-exchange rule at high severity", got)
	}
}

func TestClassify_PostQuantumCarriesParameterSetAndLevel(t *testing.T) {
	catalogue := loadCatalogueForTest(t)
	algorithm := catalogueAlgorithm(t, catalogue, "ML-KEM-768")
	if algorithm.ParameterSet == "" || algorithm.NISTQuantumLevel == 0 {
		t.Fatalf("catalogue algorithm descriptor = %+v, want parameter set and level", algorithm)
	}
	got := Classify(algorithm, model.CryptoUsageUndetermined, "", false, catalogue, config.DefaultConfig().CBOM.Severities)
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
	got := Classify(algorithm, usage, "", false, catalogue, config.DefaultConfig().CBOM.Severities)
	if got.Transition == nil || *got.Transition != *want {
		t.Errorf("Transition = %+v, want catalogue value %+v", got.Transition, want)
	}
}

func TestClassify_SHA1Signature_Rule032(t *testing.T) {
	catalogue := loadCatalogueForTest(t)
	got := Classify(catalogue.RSA(2048), model.CryptoUsageSignature, "SHA-1", false, catalogue, config.DefaultConfig().CBOM.Severities)
	if got.Rule == nil || got.Rule.ID != "RG-CRYPTO-032" || got.Severity != "high" {
		t.Errorf("Classify() = %+v, want SHA-1 signature rule at high severity", got)
	}
	if len(got.AlsoMatched) != 1 || got.AlsoMatched[0].ID != "RG-CRYPTO-020" {
		t.Errorf("AlsoMatched = %+v, want RG-CRYPTO-020", got.AlsoMatched)
	}
}

func TestClassify_SHA1Signature_SelfSigned_NotRated(t *testing.T) {
	catalogue := loadCatalogueForTest(t)
	got := Classify(catalogue.RSA(2048), model.CryptoUsageSignature, "SHA-1", true, catalogue, config.DefaultConfig().CBOM.Severities)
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
			got := Classify(catalogue.RSA(test.bits), model.CryptoUsageSignature, "SHA-1", false, catalogue, severities)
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
	got := Classify(model.AlgorithmDescriptor{}, model.CryptoUsageUndetermined, "", false, loadCatalogueForTest(t), config.DefaultConfig().CBOM.Severities)
	if got.Class != model.CryptoClassUnclassified || got.Rule == nil || got.Rule.ID != "RG-CRYPTO-090" || got.Severity != "info" {
		t.Errorf("Classify() = %+v, want unclassified rule at info severity", got)
	}
}

func TestClassify_SeverityOverride(t *testing.T) {
	catalogue := loadCatalogueForTest(t)
	severities := config.DefaultConfig().CBOM.Severities
	severities.ClassicalPrioritySignature = "critical"
	got := Classify(catalogue.RSA(2048), model.CryptoUsageSignature, "", false, catalogue, severities)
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
