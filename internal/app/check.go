package app

import (
	"fmt"
	"os"
	"time"

	"github.com/Helixar-AI/ReleaseGuard/internal/cbom"
	"github.com/Helixar-AI/ReleaseGuard/internal/collect"
	"github.com/Helixar-AI/ReleaseGuard/internal/config"
	"github.com/Helixar-AI/ReleaseGuard/internal/issue"
	"github.com/Helixar-AI/ReleaseGuard/internal/model"
	"github.com/Helixar-AI/ReleaseGuard/internal/policy"
	"github.com/Helixar-AI/ReleaseGuard/internal/report"
	"github.com/Helixar-AI/ReleaseGuard/internal/sbom"
	"github.com/Helixar-AI/ReleaseGuard/internal/scan"
)

// CheckOptions configures a check run.
type CheckOptions struct {
	Path, Format, Out, ConfigPath string
	CBOM                          *bool
	CBOMOut                       string
}

// CheckOutcome contains the policy decision from a check run.
type CheckOutcome struct {
	Policy model.PolicyOutcome
}

// Check runs the full scanner pipeline and policy evaluation against opts.Path.
func Check(opts CheckOptions) (CheckOutcome, error) {
	now, err := runTime()
	if err != nil {
		return CheckOutcome{}, fmt.Errorf("reading source date epoch: %w", err)
	}

	path, format, out, configPath := opts.Path, opts.Format, opts.Out, opts.ConfigPath
	cfg, err := config.Load(configPath)
	if err != nil {
		return CheckOutcome{}, fmt.Errorf("loading config: %w", err)
	}

	if err := config.EnsureEvidenceDir(cfg.Output.Directory); err != nil {
		return CheckOutcome{}, err
	}

	fmt.Printf("releaseguard check %s\n\n", path)

	// Collect
	fmt.Println("  Collecting artifacts...")
	walker := collect.NewWalker()
	walker.ExcludeGlobs = cfg.Scanning.ExcludePaths
	artifacts, err := walker.Walk(path)
	if err != nil {
		return CheckOutcome{}, fmt.Errorf("collecting artifacts: %w", err)
	}
	fmt.Printf("  Found %d files\n", len(artifacts))

	manifest := &model.Manifest{
		Version:     "1",
		GeneratedAt: now,
		InputPath:   path,
		TotalFiles:  len(artifacts),
		Artifacts:   artifacts,
	}
	for _, a := range artifacts {
		manifest.TotalBytes += a.Size
	}

	// Scan
	fmt.Println("  Running scanners...")
	pipeline := scan.NewPipeline(cfg)
	findings, err := pipeline.Run(path, artifacts, cfg)
	if err != nil {
		return CheckOutcome{}, fmt.Errorf("scanning: %w", err)
	}
	var cryptoInventory *model.CryptoInventory
	if cbomEnabled(opts.CBOM, cfg) {
		bill, err := sbom.NewEngine(cfg).Generate(path)
		if err != nil {
			return CheckOutcome{}, fmt.Errorf("generating SBOM for CBOM: %w", err)
		}
		inventory, data, err := buildCBOM(path, artifacts, bill.Components, cfg)
		if err != nil {
			return CheckOutcome{}, err
		}
		cryptoInventory = inventory
		if err := writeCBOM(cbomPath(opts.CBOMOut, cfg), data); err != nil {
			return CheckOutcome{}, err
		}
		findings = append(findings, cbom.Findings(cryptoInventory)...)
	}
	fmt.Printf("  Found %d findings\n", len(findings))

	// Policy
	fmt.Println("  Evaluating policy...")
	evaluator := policy.NewEvaluator(cfg)
	evaluator.Now = func() time.Time { return now }
	result := evaluator.Evaluate(findings)

	scanResult := &model.ScanResult{
		Version:      "1",
		InputPath:    path,
		Manifest:     manifest,
		Findings:     findings,
		PolicyResult: result,
		EvidenceDir:  cfg.Output.Directory,
		Timestamp:    now.Format(time.RFC3339),
		Crypto:       cryptoInventory,
	}

	// Report
	reporter := report.NewReporter(format, out)
	if err := reporter.Write(scanResult); err != nil {
		return CheckOutcome{}, fmt.Errorf("writing report: %w", err)
	}

	// Create GitHub issue for critical findings if enabled
	if result.Result == model.OutcomeFail && cfg.Integrations.GitHubIssues.Enabled {
		createGitHubIssue(cfg, findings, scanResult)
	}

	if result.Result == model.OutcomeFail {
		fmt.Fprintln(os.Stderr, "\nPolicy FAILED. Fix findings or update policy before releasing.")
	} else if result.Result == model.OutcomeWarn {
		fmt.Println("\nPolicy PASSED with warnings.")
	} else {
		fmt.Println("\nPolicy PASSED.")
	}

	return CheckOutcome{Policy: result.Result}, nil
}

// createGitHubIssue attempts to create a GitHub issue for critical findings.
// It reads GITHUB_TOKEN and GITHUB_REPOSITORY from the environment (standard
// in GitHub Actions). Errors are logged but do not fail the build — the policy
// failure exit code is the primary signal.
func createGitHubIssue(cfg *config.Config, findings []model.Finding, scanResult *model.ScanResult) {
	token := os.Getenv("GITHUB_TOKEN")
	if token == "" {
		fmt.Fprintln(os.Stderr, "  [issue] GITHUB_TOKEN not set, skipping issue creation")
		return
	}
	repo := os.Getenv("GITHUB_REPOSITORY")
	if repo == "" {
		fmt.Fprintln(os.Stderr, "  [issue] GITHUB_REPOSITORY not set, skipping issue creation")
		return
	}

	creator, err := issue.NewGitHubCreator(token, repo, cfg.Integrations.GitHubIssues)
	if err != nil {
		fmt.Fprintf(os.Stderr, "  [issue] failed to initialise issue creator: %v\n", err)
		return
	}

	url, err := creator.CreateForFindings(findings, scanResult)
	if err != nil {
		fmt.Fprintf(os.Stderr, "  [issue] failed to create GitHub issue: %v\n", err)
		return
	}
	if url != "" {
		fmt.Printf("  Created GitHub issue: %s\n", url)
	}
}
