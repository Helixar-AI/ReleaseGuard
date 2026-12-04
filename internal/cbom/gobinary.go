package cbom

import (
	"debug/buildinfo"
	"os"
	"path/filepath"
	"strings"

	"github.com/Helixar-AI/ReleaseGuard/internal/model"
)

const (
	goPURLType            = "golang"
	goStandardLibraryName = "stdlib"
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
	patterns := compileLibraryVersionPatterns(cat)
	classification := libraryClassification(cat)

	var assets []model.CryptoAsset
	for _, artifact := range artifacts {
		if artifact.Kind != "" && artifact.Kind != "file" {
			continue
		}
		if !artifact.Executable && !hasArtifactTag(artifact, "binary") {
			continue
		}
		assets = append(assets, safeGoBinaryAssets(root, artifact, cat, stdlib, patterns, classification)...)
	}
	return assets
}

func safeGoBinaryAssets(root string, artifact model.Artifact, cat *Catalogue, stdlib LibraryRow, patterns libraryVersionPatterns, classification model.Classification) (assets []model.CryptoAsset) {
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
	if err != nil {
		return nil
	}
	return goBinaryAssetsFromBuildInfo(info, cat, stdlib, patterns, classification)
}

func goBinaryAssetsFromInfo(info *buildinfo.BuildInfo, cat *Catalogue) []model.CryptoAsset {
	if cat == nil || info == nil {
		return nil
	}
	stdlib, ok := standardLibraryRow(cat)
	if !ok {
		return nil
	}
	return goBinaryAssetsFromBuildInfo(info, cat, stdlib, compileLibraryVersionPatterns(cat), libraryClassification(cat))
}

func goBinaryAssetsFromBuildInfo(info *buildinfo.BuildInfo, cat *Catalogue, stdlib LibraryRow, patterns libraryVersionPatterns, classification model.Classification) []model.CryptoAsset {
	if info == nil || info.GoVersion == "" {
		return nil
	}
	toolchainVersion := normalizeGoToolchainVersion(info.GoVersion)
	assets := appendLibraryAsset(nil, stdlib, toolchainVersion, "go-build-info", model.CryptoDetectionBuildInfo, patterns, classification)
	for _, dependency := range info.Deps {
		if dependency == nil {
			continue
		}
		row, exists := cat.Library(stdlib.PURLType, dependency.Path)
		if !exists {
			continue
		}
		if dependency.Replace != nil {
			assets = appendLibraryAssetWithCapability(assets, row, dependency.Version, "unknown", nil, "go-build-info", model.CryptoDetectionBuildInfo, classification)
			continue
		}
		assets = appendLibraryAsset(assets, row, dependency.Version, "go-build-info", model.CryptoDetectionBuildInfo, patterns, classification)
	}
	return assets
}

func normalizeGoToolchainVersion(version string) string {
	end := len(version)
	for _, delimiter := range []string{" ", "-X:"} {
		if index := strings.Index(version, delimiter); index >= 0 && index < end {
			end = index
		}
	}
	return strings.TrimPrefix(version[:end], "go")
}

func appendLibraryAsset(assets []model.CryptoAsset, row LibraryRow, version, evidence string, detection model.CryptoDetection, patterns libraryVersionPatterns, classification model.Classification) []model.CryptoAsset {
	pqCapable, provides := libraryCapabilityStatus(row, version, patterns)
	return appendLibraryAssetWithCapability(assets, row, version, pqCapable, provides, evidence, detection, classification)
}

func appendLibraryAssetWithCapability(assets []model.CryptoAsset, row LibraryRow, version, pqCapable string, provides []string, evidence string, detection model.CryptoDetection, classification model.Classification) []model.CryptoAsset {
	purl := libraryPURL(row, version)
	asset := makeLibraryAsset(row, purl, version, pqCapable, provides, evidence, detection, classification)
	return append(assets, asset)
}

func standardLibraryRow(cat *Catalogue) (LibraryRow, bool) {
	return cat.Library(goPURLType, goStandardLibraryName)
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
