package cbom

import (
	"encoding/json"
	"errors"
	"math/big"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/Helixar-AI/ReleaseGuard/internal/config"
	"github.com/Helixar-AI/ReleaseGuard/internal/model"
)

type parsedLibraryPURL struct {
	purlType string
	name     string
	version  string
}

type libraryVersionPatterns map[string]*regexp.Regexp

var errInvalidDottedVersion = errors.New("version is not dotted numeric")

// LibraryAssets creates capability assets for SBOM components named in the catalogue.
func LibraryAssets(components []model.SBOMComponent, cat *Catalogue) []model.CryptoAsset {
	if cat == nil {
		return nil
	}

	classification := libraryClassification(cat)
	patterns := compileLibraryVersionPatterns(cat)
	assets := make([]model.CryptoAsset, 0, len(components))
	for _, component := range components {
		purl, ok := parseLibraryPURL(component.PackageURL)
		if !ok {
			continue
		}
		row, ok := cat.Library(purl.purlType, purl.name)
		if !ok {
			continue
		}
		version := component.Version
		if version == "" {
			version = purl.version
		}
		pqCapable, provides := libraryCapabilityStatus(row, version, patterns)

		evidence := "lockfile"
		if strings.EqualFold(strings.TrimSpace(component.Ecosystem), "go") {
			evidence = "go.sum"
		}
		assets = append(assets, makeLibraryAsset(row, component.PackageURL, version, pqCapable, provides, evidence, model.CryptoDetectionLibraryCapability, classification))
	}
	return assets
}

func libraryClassification(cat *Catalogue) model.Classification {
	return Classify(
		model.CryptoAssetLibrary,
		model.AlgorithmDescriptor{Class: model.CryptoClassNone},
		model.CryptoUsageNotApplicable,
		"",
		false,
		cat,
		config.DefaultConfig().CBOM.Severities,
	)
}

func compileLibraryVersionPatterns(cat *Catalogue) libraryVersionPatterns {
	patterns := make(libraryVersionPatterns, len(cat.libraries))
	for key, row := range cat.libraries {
		if row.VersionExtract == "" {
			continue
		}
		pattern, err := regexp.Compile(row.VersionExtract)
		if err == nil {
			patterns[key] = pattern
		}
	}
	return patterns
}

func libraryCapabilityStatus(row LibraryRow, version string, patterns libraryVersionPatterns) (string, []string) {
	capabilityVersion, extracted := extractLibraryVersion(row, version, patterns)
	if !extracted {
		return "no", nil
	}
	if _, err := parseDottedVersion(capabilityVersion); err != nil {
		return "no", nil
	}
	lookupRow := row
	lookupRow.VersionExtract = ""
	capability, found := lookupRow.CapabilityForVersion(capabilityVersion)
	if !found {
		return "unknown", nil
	}
	return capability.PQCapable, append([]string(nil), capability.Provides...)
}

func extractLibraryVersion(row LibraryRow, version string, patterns libraryVersionPatterns) (string, bool) {
	if row.VersionExtract == "" {
		return version, version != ""
	}
	pattern := patterns[libraryKey(row.PURLType, row.Name)]
	if pattern == nil {
		return "", false
	}
	match := pattern.FindStringSubmatch(version)
	if len(match) != 2 || match[1] == "" {
		return "", false
	}
	return match[1], true
}

// MergeLibraries gives build information precedence over lockfile versions of the same module.
func MergeLibraries(fromLockfiles, fromBuildInfo []model.CryptoAsset) []model.CryptoAsset {
	buildKeys := make(map[string]struct{}, len(fromBuildInfo))
	for _, asset := range fromBuildInfo {
		if key, ok := libraryAssetKey(asset); ok {
			buildKeys[key] = struct{}{}
		}
	}

	merged := make([]model.CryptoAsset, 0, len(fromLockfiles)+len(fromBuildInfo))
	for _, asset := range fromLockfiles {
		key, ok := libraryAssetKey(asset)
		if ok {
			if _, replaced := buildKeys[key]; replaced {
				continue
			}
		}
		merged = append(merged, asset)
	}
	merged = append(merged, fromBuildInfo...)
	merged = collapseLibrariesByPURL(merged)

	type sortableAsset struct {
		asset model.CryptoAsset
		purl  string
		tie   string
	}
	ordered := make([]sortableAsset, len(merged))
	for i, asset := range merged {
		ordered[i] = sortableAsset{asset: asset, purl: libraryAssetPURL(asset), tie: libraryAssetTieKey(asset)}
	}
	sort.Slice(ordered, func(i, j int) bool {
		if ordered[i].purl != ordered[j].purl {
			return ordered[i].purl < ordered[j].purl
		}
		return ordered[i].tie < ordered[j].tie
	})
	for i := range ordered {
		merged[i] = ordered[i].asset
	}
	return merged
}

func collapseLibrariesByPURL(assets []model.CryptoAsset) []model.CryptoAsset {
	byPURL := make(map[string]model.CryptoAsset, len(assets))
	var withoutPURL []model.CryptoAsset
	for _, asset := range assets {
		purl := libraryAssetPURL(asset)
		if purl == "" {
			withoutPURL = append(withoutPURL, asset)
			continue
		}
		current, exists := byPURL[purl]
		if !exists || preferLibraryAsset(asset, current) {
			byPURL[purl] = asset
		}
	}
	result := make([]model.CryptoAsset, 0, len(byPURL)+len(withoutPURL))
	for _, asset := range byPURL {
		result = append(result, asset)
	}
	return append(result, withoutPURL...)
}

func preferLibraryAsset(candidate, current model.CryptoAsset) bool {
	candidatePriority := libraryEvidencePriority(candidate)
	currentPriority := libraryEvidencePriority(current)
	if candidatePriority != currentPriority {
		return candidatePriority > currentPriority
	}
	return libraryAssetTieKey(candidate) < libraryAssetTieKey(current)
}

func libraryEvidencePriority(asset model.CryptoAsset) int {
	if asset.Library == nil {
		return 0
	}
	switch asset.Library.Evidence {
	case "go-build-info":
		return 3
	case "go.sum":
		return 2
	case "lockfile":
		return 1
	default:
		return 0
	}
}

func libraryAssetTieKey(asset model.CryptoAsset) string {
	encoded, _ := json.Marshal(asset)
	return string(encoded)
}

func makeLibraryAsset(row LibraryRow, purl, version, pqCapable string, provides []string, evidence string, detection model.CryptoDetection, classification model.Classification) model.CryptoAsset {
	return model.CryptoAsset{
		Ref:            purl,
		Kind:           model.CryptoAssetLibrary,
		Name:           row.Name,
		Library:        &model.LibraryInfo{PURL: purl, Version: version, PQCapable: pqCapable, Provides: provides, Evidence: evidence},
		Classification: classification,
		Detection:      detection,
	}
}

func libraryPURL(row LibraryRow, version string) string {
	return "pkg:" + row.PURLType + "/" + row.Name + "@" + url.PathEscape(version)
}

func parseLibraryPURL(value string) (parsedLibraryPURL, bool) {
	if !strings.HasPrefix(value, "pkg:") {
		return parsedLibraryPURL{}, false
	}
	rest := strings.TrimPrefix(value, "pkg:")
	slash := strings.IndexByte(rest, '/')
	if slash <= 0 || slash == len(rest)-1 {
		return parsedLibraryPURL{}, false
	}
	purlType := rest[:slash]
	path := rest[slash+1:]
	if suffix := strings.IndexAny(path, "?#"); suffix >= 0 {
		path = path[:suffix]
	}
	if path == "" {
		return parsedLibraryPURL{}, false
	}
	version := ""
	versionSeparator := strings.LastIndexByte(path, '@')
	if versionSeparator > strings.LastIndexByte(path, '/') {
		decodedVersion, err := url.PathUnescape(path[versionSeparator+1:])
		if err != nil {
			return parsedLibraryPURL{}, false
		}
		version = decodedVersion
		path = path[:versionSeparator]
	}
	name, err := url.PathUnescape(path)
	if err != nil || strings.TrimSpace(name) == "" {
		return parsedLibraryPURL{}, false
	}
	return parsedLibraryPURL{purlType: purlType, name: name, version: version}, true
}

func compareDottedVersions(left, right string) (int, error) {
	leftParts, err := parseDottedVersion(left)
	if err != nil {
		return 0, err
	}
	rightParts, err := parseDottedVersion(right)
	if err != nil {
		return 0, err
	}
	for i := 0; i < len(leftParts) || i < len(rightParts); i++ {
		leftPart, rightPart := new(big.Int), new(big.Int)
		if i < len(leftParts) {
			leftPart = leftParts[i]
		}
		if i < len(rightParts) {
			rightPart = rightParts[i]
		}
		if comparison := leftPart.Cmp(rightPart); comparison != 0 {
			return comparison, nil
		}
	}
	return 0, nil
}

func parseDottedVersion(version string) ([]*big.Int, error) {
	version = strings.TrimSpace(version)
	if len(version) > 1 && (version[0] == 'v' || version[0] == 'V') {
		version = version[1:]
	}
	if version == "" {
		return nil, errInvalidDottedVersion
	}
	parts := strings.Split(version, ".")
	parsed := make([]*big.Int, len(parts))
	for i, part := range parts {
		if part == "" {
			return nil, errInvalidDottedVersion
		}
		for _, digit := range part {
			if digit < '0' || digit > '9' {
				return nil, errInvalidDottedVersion
			}
		}
		value, ok := new(big.Int).SetString(part, 10)
		if !ok {
			return nil, errInvalidDottedVersion
		}
		parsed[i] = value
	}
	return parsed, nil
}

func libraryAssetKey(asset model.CryptoAsset) (string, bool) {
	if asset.Library == nil {
		return "", false
	}
	purl, ok := parseLibraryPURL(asset.Library.PURL)
	if !ok {
		return "", false
	}
	return libraryKey(purl.purlType, purl.name), true
}

func libraryAssetPURL(asset model.CryptoAsset) string {
	if asset.Library != nil && asset.Library.PURL != "" {
		return asset.Library.PURL
	}
	return asset.Ref
}
