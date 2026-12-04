package app

import (
	"fmt"
	"path/filepath"

	"github.com/Helixar-AI/ReleaseGuard/internal/cdx"
	"github.com/Helixar-AI/ReleaseGuard/internal/collect"
	"github.com/Helixar-AI/ReleaseGuard/internal/config"
	"github.com/Helixar-AI/ReleaseGuard/internal/sbom"
)

// SBOMOptions configures an SBOM generation run.
type SBOMOptions struct {
	Path, Format, Out, ConfigPath string
	EnrichCVE                     bool
	CBOM                          *bool
	CBOMOut                       string
}

// SBOM generates a Software Bill of Materials for path.
func SBOM(opts SBOMOptions) error {
	cfg, err := config.Load(opts.ConfigPath)
	if err != nil {
		return fmt.Errorf("loading config: %w", err)
	}
	var sourceDateEpoch *int64
	if opts.Format != "spdx" && opts.Format != "releaseguard-json" {
		sourceDateEpoch, err = cdx.SourceDateEpochFromEnv()
		if err != nil {
			return fmt.Errorf("reading source date epoch: %w", err)
		}
	}

	if opts.Out == "" {
		opts.Out = defaultSBOMOut(opts.Format, cfg.Output.Directory)
	}

	if err := config.EnsureEvidenceDir(cfg.Output.Directory); err != nil {
		return err
	}

	fmt.Printf("releaseguard sbom %s [format=%s]\n\n", opts.Path, opts.Format)

	engine := sbom.NewEngine(cfg)
	bill, err := engine.Generate(opts.Path)
	if err != nil {
		return fmt.Errorf("generating SBOM: %w", err)
	}

	if opts.EnrichCVE {
		fmt.Println("  Enriching with VEX data from OSV.dev...")
		if err := engine.EnrichCVE(bill); err != nil {
			fmt.Printf("  Warning: CVE enrichment failed: %v\n", err)
		}
	}
	if cbomEnabled(opts.CBOM, cfg) {
		walker := collect.NewWalker()
		walker.ExcludeGlobs = cfg.Scanning.ExcludePaths
		artifacts, err := walker.Walk(opts.Path)
		if err != nil {
			return fmt.Errorf("collecting artifacts for CBOM: %w", err)
		}
		_, data, err := buildCBOM(opts.Path, artifacts, bill.Components, cfg)
		if err != nil {
			return err
		}
		cbomOut := cbomPath(opts.CBOMOut, cfg)
		if err := writeCBOM(cbomOut, data); err != nil {
			return err
		}
		fmt.Printf("  CBOM written to %s\n", cbomOut)
	}

	meta := cdx.Meta{
		ToolVersion:     Version,
		ProjectName:     cfg.Project.Name,
		SourceDateEpoch: sourceDateEpoch,
	}
	if err := engine.Write(bill, opts.Format, opts.Out, meta); err != nil {
		return fmt.Errorf("writing SBOM: %w", err)
	}

	componentCount := bill.Total
	if opts.Format != "spdx" && opts.Format != "releaseguard-json" {
		componentCount = len(sbom.Normalise(bill.Components))
	}
	fmt.Printf("  %d components found\n", componentCount)
	fmt.Printf("  SBOM written to %s\n", opts.Out)
	return nil
}

func defaultSBOMOut(format, dir string) string {
	name := "sbom.cdx.json"
	switch format {
	case "spdx":
		name = "sbom.spdx.json"
	case "releaseguard-json":
		name = "sbom.releaseguard.json"
	}
	return filepath.Join(dir, name)
}
