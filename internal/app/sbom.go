package app

import (
	"fmt"
	"path/filepath"

	"github.com/Helixar-AI/ReleaseGuard/internal/cdx"
	"github.com/Helixar-AI/ReleaseGuard/internal/config"
	"github.com/Helixar-AI/ReleaseGuard/internal/sbom"
)

// SBOM generates a Software Bill of Materials for path.
func SBOM(path, format, out, configPath string, enrichCVE bool) error {
	cfg, err := config.Load(configPath)
	if err != nil {
		return fmt.Errorf("loading config: %w", err)
	}
	var sourceDateEpoch *int64
	if format != "spdx" && format != "releaseguard-json" {
		sourceDateEpoch, err = cdx.SourceDateEpochFromEnv()
		if err != nil {
			return fmt.Errorf("reading source date epoch: %w", err)
		}
	}

	if out == "" {
		out = defaultSBOMOut(format, cfg.Output.Directory)
	}

	if err := config.EnsureEvidenceDir(cfg.Output.Directory); err != nil {
		return err
	}

	fmt.Printf("releaseguard sbom %s [format=%s]\n\n", path, format)

	engine := sbom.NewEngine(cfg)
	bill, err := engine.Generate(path)
	if err != nil {
		return fmt.Errorf("generating SBOM: %w", err)
	}

	if enrichCVE {
		fmt.Println("  Enriching with VEX data from OSV.dev...")
		if err := engine.EnrichCVE(bill); err != nil {
			fmt.Printf("  Warning: CVE enrichment failed: %v\n", err)
		}
	}

	meta := cdx.Meta{
		ToolVersion:     Version,
		ProjectName:     cfg.Project.Name,
		SourceDateEpoch: sourceDateEpoch,
	}
	if err := engine.Write(bill, format, out, meta); err != nil {
		return fmt.Errorf("writing SBOM: %w", err)
	}

	componentCount := bill.Total
	if format != "spdx" && format != "releaseguard-json" {
		componentCount = len(sbom.Normalise(bill.Components))
	}
	fmt.Printf("  %d components found\n", componentCount)
	fmt.Printf("  SBOM written to %s\n", out)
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
