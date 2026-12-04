package sbom

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/Helixar-AI/ReleaseGuard/internal/cdx"
	"github.com/Helixar-AI/ReleaseGuard/internal/config"
	"github.com/Helixar-AI/ReleaseGuard/internal/model"
)

// Engine drives SBOM generation across multiple ecosystems.
type Engine struct {
	cfg *config.Config
	// Warn receives warnings; nil uses os.Stderr.
	Warn io.Writer
}

// NewEngine returns an Engine configured from cfg.
func NewEngine(cfg *config.Config) *Engine {
	return &Engine{cfg: cfg}
}

// Generate produces a combined SBOM for all detected ecosystems under root.
func (e *Engine) Generate(root string) (*model.SBOM, error) {
	bill := &model.SBOM{
		Format:      model.SBOMFormatCycloneDX,
		Version:     "1",
		GeneratedAt: time.Now().UTC(),
		InputPath:   root,
	}

	ecosystems := e.cfg.SBOM.Ecosystems
	if len(ecosystems) == 0 {
		ecosystems = []string{"node", "python", "go", "rust", "java", "dotnet", "ruby", "php"}
	}

	for _, eco := range ecosystems {
		components, err := detectEcosystem(root, eco)
		if err != nil {
			fmt.Fprintf(os.Stderr, "  warning: %s ecosystem detection: %v\n", eco, err)
			continue
		}
		bill.Components = append(bill.Components, components...)
	}

	bill.Total = len(bill.Components)
	return bill, nil
}

// EnrichCVE annotates SBOM components with CVE data from OSV.dev.
func (e *Engine) EnrichCVE(bill *model.SBOM) error {
	// TODO: Phase 5 — call OSV.dev batch query API
	// https://osv.dev/docs/
	fmt.Println("  CVE enrichment via OSV.dev: planned for Phase 5")
	return nil
}

// Write serialises bill to the target format and path.
func (e *Engine) Write(bill *model.SBOM, format, out string, meta cdx.Meta) error {
	if err := os.MkdirAll(filepath.Dir(out), 0755); err != nil {
		return err
	}

	switch format {
	case "spdx":
		bill.Format = model.SBOMFormatSPDX
		return e.writeSPDX(bill, out)
	case "releaseguard-json":
		return writeLegacyJSON(bill, out)
	default:
		return e.writeCycloneDX(bill, out, meta)
	}
}

func (e *Engine) writeSPDX(bill *model.SBOM, out string) error {
	if _, err := fmt.Fprintln(e.warningWriter(), "warning: SPDX output is the tool's internal JSON, not a conformant SPDX document"); err != nil {
		return err
	}
	return writeLegacyJSON(bill, out)
}

func (e *Engine) warningWriter() io.Writer {
	if e.Warn == nil {
		return os.Stderr
	}
	return e.Warn
}

func writeLegacyJSON(bill *model.SBOM, out string) error {
	data, err := json.MarshalIndent(bill, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(out, data, 0644)
}

// detectEcosystem scans root for ecosystem-specific manifest files.
func detectEcosystem(root, eco string) ([]model.SBOMComponent, error) {
	switch eco {
	case "node":
		return detectNode(root)
	case "python":
		return detectPython(root)
	case "go":
		return detectGo(root)
	case "rust":
		return detectRust(root)
	default:
		// Other ecosystems: planned for Phase 5
		return nil, nil
	}
}

func detectNode(root string) ([]model.SBOMComponent, error) {
	for _, candidate := range []string{"package-lock.json", "yarn.lock", "pnpm-lock.yaml"} {
		if _, err := os.Stat(filepath.Join(root, candidate)); err == nil {
			return parseNodeLockfile(root)
		}
	}
	return nil, nil
}

func detectPython(root string) ([]model.SBOMComponent, error) {
	for _, candidate := range []string{"Pipfile.lock", "poetry.lock", "requirements.txt"} {
		if _, err := os.Stat(filepath.Join(root, candidate)); err == nil {
			return parsePythonLockfile(root)
		}
	}
	return nil, nil
}

func detectGo(root string) ([]model.SBOMComponent, error) {
	if _, err := os.Stat(filepath.Join(root, "go.sum")); os.IsNotExist(err) {
		return nil, nil
	}
	return parseGoMod(root)
}

func detectRust(root string) ([]model.SBOMComponent, error) {
	if _, err := os.Stat(filepath.Join(root, "Cargo.lock")); os.IsNotExist(err) {
		return nil, nil
	}
	return parseCargoLock(root)
}
