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

func TestSARIF_RuleVersionWithoutInventory(t *testing.T) {
	result := &model.ScanResult{Findings: []model.Finding{{
		ID:          "finding-1",
		Category:    model.CategoryMetadata,
		Severity:    model.SeverityLow,
		Path:        "manifest.json",
		Message:     "metadata recorded",
		Evidence:    "evidence-value",
		RuleVersion: 5,
	}}}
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
			Properties map[string]string `json:"properties"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(output.Bytes(), &document); err != nil {
		t.Fatalf("decode SARIF: %v", err)
	}
	if len(document.Runs) != 1 || len(document.Runs[0].Results) != 1 {
		t.Fatalf("SARIF results = %#v, want one result", document.Runs)
	}
	finding := document.Runs[0].Results[0]
	if got := finding.Properties["ruleVersion"]; got != float64(5) {
		t.Errorf("ruleVersion = %#v, want 5", got)
	}
	if got := finding.Properties["category"]; got != model.CategoryMetadata {
		t.Errorf("category = %#v, want %q", got, model.CategoryMetadata)
	}
	if got := finding.PartialFingerprints["releaseguardCryptoFingerprint/v1"]; got != "evidence-value" {
		t.Errorf("fingerprint = %q, want %q", got, "evidence-value")
	}
	if len(document.Runs[0].Properties) != 0 {
		t.Errorf("run properties = %#v, want none without inventory", document.Runs[0].Properties)
	}
}

func TestCLI_CryptoSectionLayout(t *testing.T) {
	result := cryptoReportLayoutResult()
	var output bytes.Buffer
	if err := writeCLI(&output, result); err != nil {
		t.Fatalf("write CLI: %v", err)
	}

	const want = `Findings (1):
  SEVERITY   CATEGORY     PATH                           MESSAGE
  --------------------------------------------------------------------------------
  LOW        metadata     manifest.json                  metadata recorded

Cryptographic inventory (rule catalogue 1.2.3):
  classical-interim     1
  classical-priority    1
  deprecated            1
  hybrid                2
  post-quantum          1
  Libraries: 2
  Signing mode: local (configured: true, performed: false)

Scope:
  Checked: certificates.
  Recorded, not parsed: encrypted keys. These are listed with the algorithm not determined.
  Not checked: archives.
  Limited to supported formats.
  Does not prove key usability.
  Published guidance sets transition dates: published guidance.
  Rule catalogue 1.2.3. Parsing backend: Go standard library go1.27.4.

Policy result: PASS
`
	if got := output.String(); got != want {
		t.Fatalf("CLI output changed:\n got: %q\nwant: %q", got, want)
	}
}

func TestMarkdown_CryptoSectionLayout(t *testing.T) {
	result := cryptoReportLayoutResult()
	var output bytes.Buffer
	if err := writeMarkdown(&output, result); err != nil {
		t.Fatalf("write Markdown: %v", err)
	}

	const want = "# ReleaseGuard Scan Report\n\n" +
		"**Path:** `artifact.zip`\n\n" +
		"**Policy result:** `PASS`\n\n" +
		"## Cryptographic inventory\n\n" +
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
		"Rule catalogue 1.2.3. Parsing backend: Go standard library go1.27.4.\n\n" +
		"## Findings (1)\n\n" +
		"| Severity | Category | Path | Message |\n" +
		"|----------|----------|------|---------|\n" +
		"| low | metadata | `manifest.json` | metadata recorded |\n"
	if got := output.String(); got != want {
		t.Fatalf("Markdown output changed:\n got: %q\nwant: %q", got, want)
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
	result := cryptoReportLayoutResult()
	result.Crypto = inventory
	var output bytes.Buffer
	if err := writeHTML(&output, result); err != nil {
		t.Fatalf("write HTML: %v", err)
	}

	const want = `<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"><title>ReleaseGuard Report</title>
<style>body{font-family:sans-serif;max-width:900px;margin:2rem auto}
table{border-collapse:collapse;width:100%}th,td{border:1px solid #ddd;padding:8px;text-align:left}
th{background:#f4f4f4}.critical{color:#c00}.high{color:#e65c00}.medium{color:#997a00}.low{color:#555}
</style></head><body>
<h1>ReleaseGuard Scan Report</h1>
<p><strong>Path:</strong> <code>artifact.zip</code></p>
<p><strong>Policy:</strong> PASS</p>
<h2>Cryptographic inventory</h2>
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
<h2>Findings (1)</h2>
<table>
<tr><th>Severity</th><th>Category</th><th>Path</th><th>Message</th></tr>
<tr><td class="low">LOW</td><td>metadata</td><td><code>manifest.json</code></td><td>metadata recorded</td></tr>
</table>
</body></html>
`
	if got := output.String(); got != want {
		t.Fatalf("HTML output changed:\n got: %q\nwant: %q", got, want)
	}
}

func TestCLI_CryptoSectionSigningFallback(t *testing.T) {
	result := cryptoReportResult()
	assets := make([]model.CryptoAsset, 0, len(result.Crypto.Assets))
	for _, asset := range result.Crypto.Assets {
		if asset.Kind != model.CryptoAssetSigningScheme {
			assets = append(assets, asset)
		}
	}
	result.Crypto.Assets = assets

	var output bytes.Buffer
	if err := writeCLI(&output, result); err != nil {
		t.Fatalf("write CLI: %v", err)
	}
	const want = "  Signing mode: not reported (configured: false, performed: false)\n"
	if got := output.String(); !strings.Contains(got, want) {
		t.Fatalf("CLI output does not contain signing fallback %q: %q", want, got)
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

func cryptoReportLayoutResult() *model.ScanResult {
	result := cryptoReportResult()
	result.InputPath = "artifact.zip"
	result.PolicyResult = &model.PolicyResult{Result: model.OutcomePass}
	result.Findings = []model.Finding{{
		ID:       "finding-1",
		Category: model.CategoryMetadata,
		Severity: model.SeverityLow,
		Path:     "manifest.json",
		Message:  "metadata recorded",
	}}
	return result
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
