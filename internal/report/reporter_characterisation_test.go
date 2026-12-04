package report

import (
	"bytes"
	"testing"

	"github.com/Helixar-AI/ReleaseGuard/internal/model"
)

func TestSARIF_ResultWithoutCryptoBytesUnchanged(t *testing.T) {
	var output bytes.Buffer
	if err := writeSARIF(&output, characterisationResult(true)); err != nil {
		t.Fatalf("write SARIF: %v", err)
	}

	const want = `{
  "version": "2.1.0",
  "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
  "runs": [
    {
      "tool": {
        "driver": {
          "informationUri": "https://github.com/Helixar-AI/ReleaseGuard",
          "name": "releaseguard",
          "version": "dev"
        }
      },
      "results": [
        {
          "ruleId": "RG-SEC-001",
          "message": {
            "text": "credential detected"
          },
          "locations": [
            {
              "physicalLocation": {
                "artifactLocation": {
                  "uri": "config.yml"
                }
              }
            }
          ]
        }
      ]
    }
  ]
}
`
	if got := output.String(); got != want {
		t.Fatalf("SARIF output changed:\n got: %q\nwant: %q", got, want)
	}
}

func TestCLI_ResultWithoutCryptoBytesUnchanged(t *testing.T) {
	var output bytes.Buffer
	if err := writeCLI(&output, characterisationResult(true)); err != nil {
		t.Fatalf("write CLI: %v", err)
	}

	const want = "Files scanned: 3  (artifact.zip)\n\n" +
		"Findings (1):\n" +
		"  SEVERITY   CATEGORY     PATH                           MESSAGE\n" +
		"  --------------------------------------------------------------------------------\n" +
		"  HIGH       secret       config.yml                     credential detected\n" +
		"\nPolicy result: FAIL\n"
	if got := output.String(); got != want {
		t.Fatalf("CLI output changed:\n got: %q\nwant: %q", got, want)
	}
}

func TestCLI_NoFindingsBytesUnchanged(t *testing.T) {
	var output bytes.Buffer
	if err := writeCLI(&output, characterisationResult(false)); err != nil {
		t.Fatalf("write CLI: %v", err)
	}

	const want = "Files scanned: 3  (artifact.zip)\n\nNo findings.\n" +
		"\nPolicy result: FAIL\n"
	if got := output.String(); got != want {
		t.Fatalf("CLI output changed:\n got: %q\nwant: %q", got, want)
	}
}

func TestMarkdown_ResultWithoutCryptoBytesUnchanged(t *testing.T) {
	var output bytes.Buffer
	if err := writeMarkdown(&output, characterisationResult(true)); err != nil {
		t.Fatalf("write Markdown: %v", err)
	}

	const want = "# ReleaseGuard Scan Report\n\n" +
		"**Path:** `artifact.zip`\n\n" +
		"**Policy result:** `FAIL`\n\n" +
		"## Findings (1)\n\n" +
		"| Severity | Category | Path | Message |\n" +
		"|----------|----------|------|---------|\n" +
		"| high | secret | `config.yml` | credential detected |\n"
	if got := output.String(); got != want {
		t.Fatalf("Markdown output changed:\n got: %q\nwant: %q", got, want)
	}
}

func TestMarkdown_NoFindingsBytesUnchanged(t *testing.T) {
	var output bytes.Buffer
	if err := writeMarkdown(&output, characterisationResult(false)); err != nil {
		t.Fatalf("write Markdown: %v", err)
	}

	const want = "# ReleaseGuard Scan Report\n\n" +
		"**Path:** `artifact.zip`\n\n" +
		"**Policy result:** `FAIL`\n\n" +
		"_No findings._\n"
	if got := output.String(); got != want {
		t.Fatalf("Markdown output changed:\n got: %q\nwant: %q", got, want)
	}
}

func TestHTML_ResultWithoutCryptoBytesUnchanged(t *testing.T) {
	var output bytes.Buffer
	if err := writeHTML(&output, characterisationResult(true)); err != nil {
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
<p><strong>Policy:</strong> FAIL</p>
<h2>Findings (1)</h2>
<table>
<tr><th>Severity</th><th>Category</th><th>Path</th><th>Message</th></tr>
<tr><td class="high">HIGH</td><td>secret</td><td><code>config.yml</code></td><td>credential detected</td></tr>
</table>
</body></html>
`
	if got := output.String(); got != want {
		t.Fatalf("HTML output changed:\n got: %q\nwant: %q", got, want)
	}
}

func TestHTML_NoFindingsBytesUnchanged(t *testing.T) {
	var output bytes.Buffer
	if err := writeHTML(&output, characterisationResult(false)); err != nil {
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
<p><strong>Policy:</strong> FAIL</p>
<p>No findings.</p>
</body></html>
`
	if got := output.String(); got != want {
		t.Fatalf("HTML output changed:\n got: %q\nwant: %q", got, want)
	}
}

func characterisationResult(withFindings bool) *model.ScanResult {
	result := &model.ScanResult{
		InputPath: "artifact.zip",
		Manifest: &model.Manifest{
			TotalFiles: 3,
		},
		PolicyResult: &model.PolicyResult{
			Result: model.OutcomeFail,
		},
	}
	if withFindings {
		result.Findings = []model.Finding{{
			ID:       "RG-SEC-001",
			Category: model.CategorySecret,
			Severity: model.SeverityHigh,
			Path:     "config.yml",
			Message:  "credential detected",
		}}
	}
	return result
}
