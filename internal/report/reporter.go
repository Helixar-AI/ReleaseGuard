package report

import (
	"encoding/json"
	"fmt"
	"html"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/Helixar-AI/ReleaseGuard/internal/model"
)

// Reporter writes scan results in the specified format.
type Reporter struct {
	format string
	out    string // "" means stdout
}

// NewReporter returns a Reporter for the given format and output path.
func NewReporter(format, out string) *Reporter {
	return &Reporter{format: format, out: out}
}

// Write serialises result to the configured output.
func (r *Reporter) Write(result *model.ScanResult) error {
	var w io.Writer = os.Stdout
	if r.out != "" {
		f, err := os.Create(r.out)
		if err != nil {
			return fmt.Errorf("opening output file: %w", err)
		}
		defer f.Close()
		w = f
	}

	switch strings.ToLower(r.format) {
	case "json":
		return writeJSON(w, result)
	case "sarif":
		return writeSARIF(w, result)
	case "markdown", "md":
		return writeMarkdown(w, result)
	case "html":
		return writeHTML(w, result)
	default:
		return writeCLI(w, result)
	}
}

func writeJSON(w io.Writer, result *model.ScanResult) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(result)
}

func writeCLI(w io.Writer, result *model.ScanResult) error {
	if result.Manifest != nil {
		fmt.Fprintf(w, "Files scanned: %d  (%s)\n\n", result.Manifest.TotalFiles, result.InputPath)
	}

	if len(result.Findings) == 0 {
		fmt.Fprintln(w, "No findings.")
	} else {
		fmt.Fprintf(w, "Findings (%d):\n", len(result.Findings))
		fmt.Fprintf(w, "  %-10s %-12s %-30s %s\n", "SEVERITY", "CATEGORY", "PATH", "MESSAGE")
		fmt.Fprintln(w, "  "+strings.Repeat("-", 80))
		for _, f := range result.Findings {
			path := f.Path
			if len(path) > 30 {
				path = "..." + path[len(path)-27:]
			}
			fmt.Fprintf(w, "  %-10s %-12s %-30s %s\n",
				strings.ToUpper(f.Severity),
				f.Category,
				path,
				f.Message,
			)
		}
	}

	if result.Crypto != nil {
		summary := cryptoSummary(result.Crypto)
		mode, configured, performed := cryptoSigningDetails(summary.signingAsset)
		fmt.Fprintf(w, "\nCryptographic inventory (rule catalogue %s):\n", result.Crypto.CatalogueVersion)
		for _, class := range summary.classCounts {
			fmt.Fprintf(w, "  %-20s  %d\n", class.class, class.count)
		}
		fmt.Fprintf(w, "  Libraries: %d\n", summary.libraryCount)
		fmt.Fprintf(w, "  Signing mode: %s (configured: %t, performed: %t)\n", mode, configured, performed)
		fmt.Fprintln(w, "\nScope:")
		for _, line := range strings.Split(result.Crypto.Scope.Text(), "\n") {
			fmt.Fprintf(w, "  %s\n", line)
		}
	}

	if result.PolicyResult != nil {
		fmt.Fprintf(w, "\nPolicy result: %s\n", strings.ToUpper(string(result.PolicyResult.Result)))
	}
	return nil
}

func writeSARIF(w io.Writer, result *model.ScanResult) error {
	type sarifResult struct {
		RuleID  string `json:"ruleId"`
		Message struct {
			Text string `json:"text"`
		} `json:"message"`
		Locations           []map[string]interface{} `json:"locations"`
		Properties          map[string]interface{}   `json:"properties,omitempty"`
		PartialFingerprints map[string]string        `json:"partialFingerprints,omitempty"`
	}
	type sarifRun struct {
		Tool       map[string]interface{} `json:"tool"`
		Results    []sarifResult          `json:"results"`
		Properties map[string]string      `json:"properties,omitempty"`
	}
	type sarifDoc struct {
		Version string     `json:"version"`
		Schema  string     `json:"$schema"`
		Runs    []sarifRun `json:"runs"`
	}

	results := make([]sarifResult, 0)
	for _, f := range result.Findings {
		sr := sarifResult{RuleID: f.ID}
		sr.Message.Text = f.Message
		sr.Locations = []map[string]interface{}{
			{"physicalLocation": map[string]interface{}{
				"artifactLocation": map[string]interface{}{"uri": f.Path},
			}},
		}
		if result.Crypto != nil && f.RuleVersion > 0 {
			sr.Properties = map[string]interface{}{
				"ruleVersion": f.RuleVersion,
				"category":    model.CategoryCrypto,
			}
			if f.Evidence != "" {
				sr.PartialFingerprints = map[string]string{
					"releaseguardCryptoFingerprint/v1": f.Evidence,
				}
			}
		}
		results = append(results, sr)
	}

	run := sarifRun{
		Tool: map[string]interface{}{
			"driver": map[string]interface{}{
				"name":           "releaseguard",
				"informationUri": "https://github.com/Helixar-AI/ReleaseGuard",
				"version":        "dev",
			},
		},
		Results: results,
	}
	if result.Crypto != nil {
		run.Properties = map[string]string{
			"releaseguardCryptoScope":      result.Crypto.Scope.Text(),
			"releaseguardCatalogueVersion": result.Crypto.CatalogueVersion,
		}
	}
	doc := sarifDoc{
		Version: "2.1.0",
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Runs:    []sarifRun{run},
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

func writeMarkdown(w io.Writer, result *model.ScanResult) error {
	fmt.Fprintln(w, "# ReleaseGuard Scan Report")
	fmt.Fprintf(w, "\n**Path:** `%s`\n\n", result.InputPath)
	if result.PolicyResult != nil {
		fmt.Fprintf(w, "**Policy result:** `%s`\n\n", strings.ToUpper(string(result.PolicyResult.Result)))
	}
	if result.Crypto != nil {
		summary := cryptoSummary(result.Crypto)
		mode, configured, performed := cryptoSigningDetails(summary.signingAsset)
		fmt.Fprintln(w, "## Cryptographic inventory")
		fmt.Fprintln(w)
		fmt.Fprintf(w, "Rule catalogue `%s`. Libraries: %d. Signing mode: `%s` (configured: %t, performed: %t).\n\n",
			result.Crypto.CatalogueVersion, summary.libraryCount, mode, configured, performed)
		fmt.Fprintln(w, "| Class | Count |")
		fmt.Fprintln(w, "|-------|-------|")
		for _, class := range summary.classCounts {
			fmt.Fprintf(w, "| %s | %d |\n", class.class, class.count)
		}
		fmt.Fprintln(w)
		fmt.Fprintln(w, "### Scope")
		fmt.Fprintln(w)
		for _, line := range strings.Split(result.Crypto.Scope.Text(), "\n") {
			fmt.Fprintf(w, "%s\n\n", line)
		}
	}
	if len(result.Findings) == 0 {
		fmt.Fprintln(w, "_No findings._")
		return nil
	}
	fmt.Fprintf(w, "## Findings (%d)\n\n", len(result.Findings))
	fmt.Fprintln(w, "| Severity | Category | Path | Message |")
	fmt.Fprintln(w, "|----------|----------|------|---------|")
	for _, f := range result.Findings {
		fmt.Fprintf(w, "| %s | %s | `%s` | %s |\n", f.Severity, f.Category, f.Path, f.Message)
	}
	return nil
}

func writeHTML(w io.Writer, result *model.ScanResult) error {
	fmt.Fprintln(w, `<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"><title>ReleaseGuard Report</title>
<style>body{font-family:sans-serif;max-width:900px;margin:2rem auto}
table{border-collapse:collapse;width:100%}th,td{border:1px solid #ddd;padding:8px;text-align:left}
th{background:#f4f4f4}.critical{color:#c00}.high{color:#e65c00}.medium{color:#997a00}.low{color:#555}
</style></head><body>
<h1>ReleaseGuard Scan Report</h1>`)
	fmt.Fprintf(w, "<p><strong>Path:</strong> <code>%s</code></p>\n", result.InputPath)
	if result.PolicyResult != nil {
		fmt.Fprintf(w, "<p><strong>Policy:</strong> %s</p>\n", strings.ToUpper(string(result.PolicyResult.Result)))
	}
	if result.Crypto != nil {
		summary := cryptoSummary(result.Crypto)
		mode, configured, performed := cryptoSigningDetails(summary.signingAsset)
		fmt.Fprintln(w, "<h2>Cryptographic inventory</h2>")
		fmt.Fprintf(w, "<p>Rule catalogue <code>%s</code>. Libraries: %s. Signing mode: <code>%s</code> (configured: %s, performed: %s).</p>\n",
			html.EscapeString(result.Crypto.CatalogueVersion),
			html.EscapeString(strconv.Itoa(summary.libraryCount)),
			html.EscapeString(mode),
			html.EscapeString(strconv.FormatBool(configured)),
			html.EscapeString(strconv.FormatBool(performed)),
		)
		fmt.Fprintln(w, "<table>")
		fmt.Fprintln(w, "<tr><th>Class</th><th>Count</th></tr>")
		for _, class := range summary.classCounts {
			fmt.Fprintf(w, "<tr><td>%s</td><td>%s</td></tr>\n",
				html.EscapeString(string(class.class)), html.EscapeString(strconv.Itoa(class.count)))
		}
		fmt.Fprintln(w, "</table>")
		fmt.Fprintln(w, "<h3>Scope</h3>")
		for _, line := range strings.Split(result.Crypto.Scope.Text(), "\n") {
			fmt.Fprintf(w, "<p>%s</p>\n", html.EscapeString(line))
		}
	}
	if len(result.Findings) == 0 {
		fmt.Fprintln(w, "<p>No findings.</p>")
	} else {
		fmt.Fprintf(w, "<h2>Findings (%d)</h2>\n<table>\n<tr><th>Severity</th><th>Category</th><th>Path</th><th>Message</th></tr>\n", len(result.Findings))
		for _, f := range result.Findings {
			fmt.Fprintf(w, "<tr><td class=%q>%s</td><td>%s</td><td><code>%s</code></td><td>%s</td></tr>\n",
				f.Severity, strings.ToUpper(f.Severity), f.Category, f.Path, f.Message)
		}
		fmt.Fprintln(w, "</table>")
	}
	fmt.Fprintln(w, "</body></html>")
	return nil
}

type cryptoClassCount struct {
	class model.CryptoClass
	count int
}

type cryptoReportSummary struct {
	classCounts  []cryptoClassCount
	libraryCount int
	signingAsset *model.CryptoAsset
}

func cryptoSummary(inv *model.CryptoInventory) cryptoReportSummary {
	counts := make(map[model.CryptoClass]int)
	var summary cryptoReportSummary
	for i := range inv.Assets {
		asset := &inv.Assets[i]
		switch asset.Kind {
		case model.CryptoAssetCertificate,
			model.CryptoAssetPrivateKey,
			model.CryptoAssetPublicKey,
			model.CryptoAssetParameters,
			model.CryptoAssetCertificateBundle:
			counts[asset.Classification.Class]++
		case model.CryptoAssetLibrary:
			summary.libraryCount++
		case model.CryptoAssetSigningScheme:
			if summary.signingAsset == nil && asset.Signing != nil {
				summary.signingAsset = asset
			}
		}
	}
	for class, count := range counts {
		summary.classCounts = append(summary.classCounts, cryptoClassCount{class: class, count: count})
	}
	sort.Slice(summary.classCounts, func(i, j int) bool {
		return summary.classCounts[i].class < summary.classCounts[j].class
	})
	return summary
}

func cryptoSigningDetails(asset *model.CryptoAsset) (string, bool, bool) {
	if asset == nil || asset.Signing == nil {
		return "not reported", false, false
	}
	return asset.Signing.Mode, asset.Signing.Configured, asset.Signing.Performed
}
