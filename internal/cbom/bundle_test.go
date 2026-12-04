package cbom

import (
	"encoding/hex"
	"testing"
	"time"

	"github.com/Helixar-AI/ReleaseGuard/internal/config"
	"github.com/Helixar-AI/ReleaseGuard/internal/model"
)

func TestEvaluateBundle_BelowMinimum(t *testing.T) {
	cat := loadCatalogueForTest(t)
	info, _, accepted := evaluateBundle(makeBundleMembers(4, cat), false, BundleSettings{MinCertificates: 5, MinCAFraction: 0.8}, cat, config.DefaultConfig().CBOM.Severities)
	if accepted || info.Count != 4 {
		t.Fatal("bundle below the minimum certificate count was accepted")
	}
}

func TestEvaluateBundle_BelowCAFraction(t *testing.T) {
	cat := loadCatalogueForTest(t)
	members := makeBundleMembers(5, cat)
	members[3].Parsed = false
	members[3].IsCA = false
	members[4].Parsed = false
	members[4].IsCA = false
	info, _, accepted := evaluateBundle(members, false, BundleSettings{MinCertificates: 5, MinCAFraction: 0.8}, cat, config.DefaultConfig().CBOM.Severities)
	if accepted || info.Count != 5 || info.Unparsed != 2 {
		t.Fatal("bundle below the CA fraction was accepted or miscounted")
	}
}

func TestEvaluateBundle_LeafDisqualifies(t *testing.T) {
	cat := loadCatalogueForTest(t)
	members := makeBundleMembers(5, cat)
	members[4].IsCA = false
	_, _, accepted := evaluateBundle(members, false, BundleSettings{MinCertificates: 5, MinCAFraction: 0.8}, cat, config.DefaultConfig().CBOM.Severities)
	if accepted {
		t.Fatal("bundle with a parsed leaf certificate was accepted")
	}
}

func TestEvaluateBundle_PrivateKeyDisqualifies(t *testing.T) {
	cat := loadCatalogueForTest(t)
	_, _, accepted := evaluateBundle(makeBundleMembers(5, cat), true, BundleSettings{MinCertificates: 5, MinCAFraction: 0.8}, cat, config.DefaultConfig().CBOM.Severities)
	if accepted {
		t.Fatal("bundle with a private key was accepted")
	}
}

func TestEvaluateBundle_DeprecatedMemberRaisesSeverity(t *testing.T) {
	cat := loadCatalogueForTest(t)
	members := makeBundleMembers(5, cat)
	members[0].Algorithm = cat.RSA(1024)
	info, severity, accepted := evaluateBundle(members, false, BundleSettings{MinCertificates: 5, MinCAFraction: 0.8}, cat, config.DefaultConfig().CBOM.Severities)
	if !accepted || severity != model.SeverityHigh || info.DeprecatedMembers != 1 {
		t.Fatalf("bundle summary = %+v, severity = %q, accepted = %t, want one deprecated member and high severity", info, severity, accepted)
	}
}

func TestEvaluateBundle_SelfSignedSHA1RootDoesNotRaise(t *testing.T) {
	cat := loadCatalogueForTest(t)
	members := makeBundleMembers(5, cat)
	members[0].SigHash = "SHA-1"
	members[0].SelfSigned = true
	_, severity, accepted := evaluateBundle(members, false, BundleSettings{MinCertificates: 5, MinCAFraction: 0.8}, cat, config.DefaultConfig().CBOM.Severities)
	if !accepted || severity != config.DefaultConfig().CBOM.Severities.CABundle {
		t.Fatalf("self-signed SHA-1 member severity = %q, want bundle severity %q", severity, config.DefaultConfig().CBOM.Severities.CABundle)
	}
}

func TestEvaluateBundle_FingerprintIndependentOfOrder(t *testing.T) {
	cat := loadCatalogueForTest(t)
	first := makeBundleMembers(5, cat)
	second := []bundleMember{first[4], first[3], first[2], first[1], first[0]}
	_, _, firstAccepted := evaluateBundle(first, false, BundleSettings{MinCertificates: 5, MinCAFraction: 0.8}, cat, config.DefaultConfig().CBOM.Severities)
	_, _, secondAccepted := evaluateBundle(second, false, BundleSettings{MinCertificates: 5, MinCAFraction: 0.8}, cat, config.DefaultConfig().CBOM.Severities)
	if !firstAccepted || !secondAccepted {
		t.Fatal("valid member sets were not accepted")
	}
	if bundleFingerprint(first) != bundleFingerprint(second) {
		t.Fatal("bundle fingerprint changed when member order changed")
	}
}

func TestEvaluateBundle_UnparseableMemberChangesIdentity(t *testing.T) {
	cat := loadCatalogueForTest(t)
	first := makeBundleMembers(5, cat)
	first = append(first, bundleMember{Digest: "ff"})
	second := append([]bundleMember(nil), first...)
	second[len(second)-1].Digest = "fe"
	_, _, firstAccepted := evaluateBundle(first, false, BundleSettings{MinCertificates: 5, MinCAFraction: 0.8}, cat, config.DefaultConfig().CBOM.Severities)
	_, _, secondAccepted := evaluateBundle(second, false, BundleSettings{MinCertificates: 5, MinCAFraction: 0.8}, cat, config.DefaultConfig().CBOM.Severities)
	if !firstAccepted || !secondAccepted {
		t.Fatal("member sets with an unparsed member were not accepted")
	}
	if bundleFingerprint(first) == bundleFingerprint(second) {
		t.Fatal("different unparseable members have the same bundle identity")
	}
}

func makeBundleMembers(count int, catalogue *Catalogue) []bundleMember {
	members := make([]bundleMember, count)
	for index := range members {
		members[index] = bundleMember{
			Parsed: true, IsCA: true, SelfSigned: true,
			Algorithm: catalogue.RSA(2048), Digest: hex.EncodeToString([]byte{byte(index + 1)}),
			NotAfter: time.Date(2040, 1, 1, 0, 0, 0, 0, time.UTC),
		}
	}
	return members
}
