package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Helixar-AI/ReleaseGuard/internal/model"
)

func TestSARIF_CryptoFindingHasRuleVersionAndFingerprint(t *testing.T) {
	result := cryptoReportResult()
	result.Findings = []model.Finding{{
		ID:          "RG-CRYPTO-001",
		Category:    model.CategoryCrypto,
		Severity:    model.SeverityMedium,
		Path:        "cert.pem",
		Message:     "classical algorithm found",
		Evidence:    "fingerprint-value",
		RuleVersion: 3,
	}}
	var output bytes.Buffer
	if err := writeSARIF(&output, result); err != nil {
		t.Fatalf("write SARIF: %v", err)
	}

	var document struct {
		Runs []struct {
			Results []struct {
				Properties          map[string]interface{} `json:"properties"`
				PartialFingerprints map[string]string      `json:"partialFingerprints"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(output.Bytes(), &document); err != nil {
		t.Fatalf("decode SARIF: %v", err)
	}
	if len(document.Runs) != 1 || len(document.Runs[0].Results) != 1 {
		t.Fatalf("SARIF results = %#v, want one result", document.Runs)
	}
	finding := document.Runs[0].Results[0]
	if got := finding.Properties["ruleVersion"]; got != float64(3) {
		t.Errorf("ruleVersion = %#v, want 3", got)
	}
	if got := finding.Properties["category"]; got != model.CategoryCrypto {
		t.Errorf("category = %#v, want %q", got, model.CategoryCrypto)
	}
	if got := finding.PartialFingerprints["releaseguardCryptoFingerprint/v1"]; got != "fingerprint-value" {
		t.Errorf("crypto fingerprint = %q, want %q", got, "fingerprint-value")
	}
}

func TestSARIF_ScopeInRunProperties(t *testing.T) {
	result := cryptoReportResult()
	var output bytes.Buffer
	if err := writeSARIF(&output, result); err != nil {
		t.Fatalf("write SARIF: %v", err)
	}

	var document struct {
		Runs []struct {
			Properties map[string]string `json:"properties"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(output.Bytes(), &document); err != nil {
		t.Fatalf("decode SARIF: %v", err)
	}
	if len(document.Runs) != 1 {
		t.Fatalf("SARIF runs = %d, want 1", len(document.Runs))
	}
	properties := document.Runs[0].Properties
	if got, want := properties["releaseguardCryptoScope"], result.Crypto.Scope.Text(); got != want {
		t.Errorf("crypto scope = %q, want %q", got, want)
	}
	if got, want := properties["releaseguardCatalogueVersion"], result.Crypto.CatalogueVersion; got != want {
		t.Errorf("catalogue version = %q, want %q", got, want)
	}
}

func TestCLI_CryptoSectionLayout(t *testing.T) {
	result := cryptoReportResult()
	var output bytes.Buffer
	if err := writeCLI(&output, result); err != nil {
		t.Fatalf("write CLI: %v", err)
	}

	const want = "\nCryptographic inventory (rule catalogue 1.2.3):\n" +
		"  classical-interim     1\n" +
		"  classical-priority    1\n" +
		"  deprecated            1\n" +
		"  hybrid                2\n" +
		"  post-quantum          1\n" +
		"  Libraries: 2\n" +
		"  Signing mode: local (configured: true, performed: false)\n" +
		"\nScope:\n" +
		"  Checked: certificates.\n" +
		"  Recorded, not parsed: encrypted keys. These are listed with the algorithm not determined.\n" +
		"  Not checked: archives.\n" +
		"  Limited to supported formats.\n" +
		"  Does not prove key usability.\n" +
		"  Published guidance sets transition dates: published guidance.\n" +
		"  Rule catalogue 1.2.3. Parsing backend: Go standard library go1.27.4.\n"
	if got := output.String(); !strings.Contains(got, want) {
		t.Fatalf("CLI output does not contain the inventory section:\n got: %q\nwant section: %q", got, want)
	}
}

func TestMarkdown_CryptoSectionLayout(t *testing.T) {
	result := cryptoReportResult()
	var output bytes.Buffer
	if err := writeMarkdown(&output, result); err != nil {
		t.Fatalf("write Markdown: %v", err)
	}

	const want = "## Cryptographic inventory\n\n" +
		"Rule catalogue `1.2.3`. Libraries: 2. Signing mode: `local` (configured: true, performed: false).\n\n" +
		"| Class | Count |\n" +
		"|-------|-------|\n" +
		"| classical-interim | 1 |\n" +
		"| classical-priority | 1 |\n" +
		"| deprecated | 1 |\n" +
		"| hybrid | 2 |\n" +
		"| post-quantum | 1 |\n\n" +
		"### Scope\n\n" +
		"Checked: certificates.\n\n" +
		"Recorded, not parsed: encrypted keys. These are listed with the algorithm not determined.\n\n" +
		"Not checked: archives.\n\n" +
		"Limited to supported formats.\n\n" +
		"Does not prove key usability.\n\n" +
		"Published guidance sets transition dates: published guidance.\n\n" +
		"Rule catalogue 1.2.3. Parsing backend: Go standard library go1.27.4.\n\n"
	if got := output.String(); !strings.Contains(got, want) {
		t.Fatalf("Markdown output does not contain the inventory section:\n got: %q\nwant section: %q", got, want)
	}
}

func TestMarkdown_CryptoSectionPresentWithNoFindings(t *testing.T) {
	result := cryptoReportResult()
	var output bytes.Buffer
	if err := writeMarkdown(&output, result); err != nil {
		t.Fatalf("write Markdown: %v", err)
	}

	got := output.String()
	section := strings.Index(got, "## Cryptographic inventory")
	noFindings := strings.Index(got, "_No findings._")
	if section < 0 || noFindings < 0 || section >= noFindings {
		t.Fatalf("Markdown inventory section must precede the no-findings message, got: %q", got)
	}
}

func TestHTML_CryptoSectionLayout_Escaped(t *testing.T) {
	inventory := cryptoReportInventory()
	inventory.CatalogueVersion = "1.2.3<&"
	inventory.Scope = model.ScopeStatement{
		Checked:            []string{"certificates<&"},
		RecordedNotParsed:  []string{"encrypted keys"},
		NotChecked:         []string{"archives"},
		Limits:             []string{"Limit<&."},
		DoesNotProve:       []string{"Does not prove<&."},
		TransitionSentence: "Transition: {transition_source}.",
		TransitionSource:   "published<&",
		CatalogueVersion:   inventory.CatalogueVersion,
		Backend:            model.BackendInfo{Name: "go-stdlib", Version: "go1.27.4"},
	}
	inventory.Assets = []model.CryptoAsset{
		{
			Kind:           model.CryptoAssetCertificate,
			Classification: model.Classification{Class: model.CryptoClass("hybrid<&")},
		},
		{
			Kind: model.CryptoAssetSigningScheme,
			Signing: &model.SigningInfo{
				Mode:       "local<&",
				Configured: true,
				Performed:  false,
			},
		},
	}
	result := &model.ScanResult{Crypto: inventory}
	var output bytes.Buffer
	if err := writeHTML(&output, result); err != nil {
		t.Fatalf("write HTML: %v", err)
	}

	const want = `<h2>Cryptographic inventory</h2>
<p>Rule catalogue <code>1.2.3&lt;&amp;</code>. Libraries: 0. Signing mode: <code>local&lt;&amp;</code> (configured: true, performed: false).</p>
<table>
<tr><th>Class</th><th>Count</th></tr>
<tr><td>hybrid&lt;&amp;</td><td>1</td></tr>
</table>
<h3>Scope</h3>
<p>Checked: certificates&lt;&amp;.</p>
<p>Recorded, not parsed: encrypted keys. These are listed with the algorithm not determined.</p>
<p>Not checked: archives.</p>
<p>Limit&lt;&amp;.</p>
<p>Does not prove&lt;&amp;.</p>
<p>Transition: published&lt;&amp;.</p>
<p>Rule catalogue 1.2.3&lt;&amp;. Parsing backend: Go standard library go1.27.4.</p>
`
	if got := output.String(); !strings.Contains(got, want) {
		t.Fatalf("HTML output does not contain the escaped inventory section:\n got: %q\nwant section: %q", got, want)
	}
}

func TestJSON_CryptoObjectPresent(t *testing.T) {
	var output bytes.Buffer
	if err := writeJSON(&output, cryptoReportResult()); err != nil {
		t.Fatalf("write JSON: %v", err)
	}

	var document map[string]json.RawMessage
	if err := json.Unmarshal(output.Bytes(), &document); err != nil {
		t.Fatalf("decode JSON: %v", err)
	}
	var crypto map[string]json.RawMessage
	if err := json.Unmarshal(document["crypto"], &crypto); err != nil {
		t.Fatalf("decode crypto object: %v", err)
	}
	var scope map[string]json.RawMessage
	if err := json.Unmarshal(crypto["scope"], &scope); err != nil {
		t.Fatalf("decode crypto scope: %v", err)
	}
	wantKeys := []string{
		"checked", "recorded_not_parsed", "not_checked", "limits", "does_not_prove",
		"transition_sentence", "transition_source", "catalogue_version", "backend",
	}
	if len(scope) != len(wantKeys) {
		t.Fatalf("crypto scope has %d keys, want %d: %#v", len(scope), len(wantKeys), scope)
	}
	for _, key := range wantKeys {
		if _, ok := scope[key]; !ok {
			t.Errorf("crypto scope is missing key %q", key)
		}
	}
}

func cryptoReportResult() *model.ScanResult {
	return &model.ScanResult{Crypto: cryptoReportInventory()}
}

func cryptoReportInventory() *model.CryptoInventory {
	return &model.CryptoInventory{
		CatalogueVersion: "1.2.3",
		Scope: model.ScopeStatement{
			Checked:            []string{"certificates"},
			RecordedNotParsed:  []string{"encrypted keys"},
			NotChecked:         []string{"archives"},
			Limits:             []string{"Limited to supported formats."},
			DoesNotProve:       []string{"Does not prove key usability."},
			TransitionSentence: "Published guidance sets transition dates: {transition_source}.",
			TransitionSource:   "published guidance",
			CatalogueVersion:   "1.2.3",
			Backend:            model.BackendInfo{Name: "go-stdlib", Version: "go1.27.4"},
		},
		Assets: []model.CryptoAsset{
			{Kind: model.CryptoAssetCertificate, Classification: model.Classification{Class: model.CryptoClassHybrid}},
			{Kind: model.CryptoAssetPrivateKey, Classification: model.Classification{Class: model.CryptoClassDeprecated}},
			{Kind: model.CryptoAssetPublicKey, Classification: model.Classification{Class: model.CryptoClassPostQuantum}},
			{Kind: model.CryptoAssetParameters, Classification: model.Classification{Class: model.CryptoClassClassicalInterim}},
			{Kind: model.CryptoAssetCertificateBundle, Classification: model.Classification{Class: model.CryptoClassClassicalPriority}},
			{Kind: model.CryptoAssetPrivateKey, Classification: model.Classification{Class: model.CryptoClassHybrid}},
			{Kind: model.CryptoAssetLibrary},
			{Kind: model.CryptoAssetLibrary},
			{Kind: model.CryptoAssetSigningScheme, Signing: &model.SigningInfo{Mode: "local", Configured: true}},
			{Kind: model.CryptoAssetProtocol, Classification: model.Classification{Class: model.CryptoClassNone}},
		},
	}
}
