package cbom

import (
	"debug/buildinfo"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Helixar-AI/ReleaseGuard/internal/config"
	"github.com/Helixar-AI/ReleaseGuard/internal/model"
)

// GoBinaryAssets reads Go build information from binary artifacts and returns matching library assets.
func GoBinaryAssets(root string, artifacts []model.Artifact, cat *Catalogue) []model.CryptoAsset {
	if cat == nil {
		return nil
	}
	stdlib, ok := standardLibraryRow(cat)
	if !ok {
		return nil
	}
	classification := Classify(
		model.CryptoAssetLibrary,
		model.AlgorithmDescriptor{Class: model.CryptoClassNone},
		model.CryptoUsageNotApplicable,
		"",
		false,
		cat,
		config.DefaultConfig().CBOM.Severities,
	)

	var assets []model.CryptoAsset
	for _, artifact := range artifacts {
		if artifact.Kind != "" && artifact.Kind != "file" {
			continue
		}
		if !artifact.Executable && !hasArtifactTag(artifact, "binary") {
			continue
		}
		assets = append(assets, safeGoBinaryAssets(root, artifact, cat, stdlib, classification)...)
	}
	return assets
}

func safeGoBinaryAssets(root string, artifact model.Artifact, cat *Catalogue, stdlib LibraryRow, classification model.Classification) (assets []model.CryptoAsset) {
	defer func() {
		if recover() != nil {
			assets = nil
		}
	}()
	path, ok := resolveGoBinaryPath(root, artifact.Path)
	if !ok {
		return nil
	}
	info, err := buildinfo.ReadFile(path)
	if err != nil || info == nil || info.GoVersion == "" {
		return nil
	}

	toolchainVersion := strings.TrimPrefix(info.GoVersion, "go")
	assets = appendLibraryAsset(assets, stdlib, toolchainVersion, "go-build-info", model.CryptoDetectionBuildInfo, classification)
	for _, dependency := range info.Deps {
		module := dependency
		if dependency.Replace != nil {
			module = dependency.Replace
		}
		row, exists := cat.Library(stdlib.PURLType, module.Path)
		if !exists {
			continue
		}
		assets = appendLibraryAsset(assets, row, module.Version, "go-build-info", model.CryptoDetectionBuildInfo, classification)
	}
	return assets
}

func appendLibraryAsset(assets []model.CryptoAsset, row LibraryRow, version, evidence string, detection model.CryptoDetection, classification model.Classification) []model.CryptoAsset {
	purl := libraryPURL(row, version)
	pqCapable, provides := libraryCapabilityStatus(row, version)
	asset := makeLibraryAsset(row, purl, version, pqCapable, provides, evidence, detection, classification)
	return append(assets, asset)
}

func standardLibraryRow(cat *Catalogue) (LibraryRow, bool) {
	keys := make([]string, 0, len(cat.libraries))
	for key := range cat.libraries {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		row := cat.libraries[key]
		if normalize(row.Name) == "stdlib" {
			return row, true
		}
	}
	return LibraryRow{}, false
}

func resolveGoBinaryPath(root, artifactPath string) (string, bool) {
	path, err := inventoryPath(root, artifactPath)
	if err != nil {
		return "", false
	}
	rootPath, err := filepath.Abs(root)
	if err != nil {
		return "", false
	}
	resolvedRoot, err := filepath.EvalSymlinks(rootPath)
	if err != nil {
		return "", false
	}
	resolvedPath, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", false
	}
	relative, err := filepath.Rel(resolvedRoot, resolvedPath)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return "", false
	}
	info, err := os.Stat(resolvedPath)
	if err != nil || !info.Mode().IsRegular() {
		return "", false
	}
	return resolvedPath, true
}

func hasArtifactTag(artifact model.Artifact, tag string) bool {
	for _, value := range artifact.Tags {
		if value == tag {
			return true
		}
	}
	return false
}
