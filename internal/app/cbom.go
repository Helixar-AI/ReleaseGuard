package app

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"github.com/Helixar-AI/ReleaseGuard/internal/cbom"
	"github.com/Helixar-AI/ReleaseGuard/internal/cdx"
	"github.com/Helixar-AI/ReleaseGuard/internal/config"
	"github.com/Helixar-AI/ReleaseGuard/internal/model"
	"github.com/Helixar-AI/ReleaseGuard/internal/sbom"
)

func cbomEnabled(flag *bool, cfg *config.Config) bool {
	if flag != nil {
		return *flag
	}
	return cfg.CBOM.Enabled
}

func cbomPath(flagOut string, cfg *config.Config) string {
	if flagOut != "" {
		return flagOut
	}
	if cfg.CBOM.Output != "" {
		return cfg.CBOM.Output
	}
	return filepath.Join(cfg.Output.Directory, "cbom.cdx.json")
}

func buildCBOM(root string, artifacts []model.Artifact, components []model.SBOMComponent, cfg *config.Config) (*model.CryptoInventory, []byte, error) {
	cat, err := cbom.LoadCatalogue()
	if err != nil {
		return nil, nil, fmt.Errorf("loading CBOM catalogue: %w", err)
	}

	inventory, err := cbom.Inventory(root, artifacts, cfg, cat)
	if err != nil {
		return nil, nil, fmt.Errorf("building cryptographic inventory: %w", err)
	}

	libraryAssets := cbom.LibraryAssets(sbom.Normalise(components), cat)
	buildAssets := cbom.GoBinaryAssets(root, artifacts, cat)
	inventory.Assets = append(inventory.Assets, cbom.MergeLibraries(libraryAssets, buildAssets)...)
	inventory.Assets = append(inventory.Assets, cbom.SigningAsset(cfg.Signing, cat))
	sort.Slice(inventory.Assets, func(i, j int) bool {
		if inventory.Assets[i].Kind != inventory.Assets[j].Kind {
			return inventory.Assets[i].Kind < inventory.Assets[j].Kind
		}
		return inventory.Assets[i].Ref < inventory.Assets[j].Ref
	})

	epoch, err := cdx.SourceDateEpochFromEnv()
	if err != nil {
		return nil, nil, fmt.Errorf("reading source date epoch: %w", err)
	}
	meta := cdx.Meta{
		ToolVersion:     Version,
		ProjectName:     cfg.Project.Name,
		SourceDateEpoch: epoch,
	}
	var output bytes.Buffer
	if err := cdx.Encode(&output, cbom.BuildBOM(inventory, cat, meta), meta); err != nil {
		return nil, nil, fmt.Errorf("encoding CBOM: %w", err)
	}
	return inventory, output.Bytes(), nil
}

func writeCBOM(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return fmt.Errorf("creating CBOM directory %q: %w", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, data, 0644); err != nil {
		return fmt.Errorf("writing CBOM %q: %w", path, err)
	}
	return nil
}
