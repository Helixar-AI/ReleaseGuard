package sbom

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/CycloneDX/cyclonedx-go"
	"github.com/Helixar-AI/ReleaseGuard/internal/cdx"
	"github.com/Helixar-AI/ReleaseGuard/internal/model"
)

// Normalise canonicalizes npm package URLs, merges duplicate components, and
// returns components in package URL order.
func Normalise(components []model.SBOMComponent) []model.SBOMComponent {
	normalised := make([]model.SBOMComponent, 0, len(components))
	for _, component := range components {
		component.Licenses = append([]string(nil), component.Licenses...)
		component.Hashes = append([]model.Hash(nil), component.Hashes...)
		component = normaliseNPMComponent(component)
		component.Licenses = uniqueSortedStrings(component.Licenses)
		component.Hashes = uniqueSortedHashes(component.Hashes)
		normalised = append(normalised, component)
	}

	sort.Slice(normalised, func(i, j int) bool {
		left, right := normalised[i], normalised[j]
		if left.PackageURL != right.PackageURL {
			return left.PackageURL < right.PackageURL
		}
		if left.Name != right.Name {
			return left.Name < right.Name
		}
		if left.Version != right.Version {
			return left.Version < right.Version
		}
		if left.Ecosystem != right.Ecosystem {
			return left.Ecosystem < right.Ecosystem
		}
		return left.Description < right.Description
	})

	merged := make([]model.SBOMComponent, 0, len(normalised))
	for _, component := range normalised {
		if len(merged) == 0 || merged[len(merged)-1].PackageURL != component.PackageURL {
			merged = append(merged, component)
			continue
		}

		kept := &merged[len(merged)-1]
		kept.Licenses = uniqueSortedStrings(append(kept.Licenses, component.Licenses...))
		kept.Hashes = uniqueSortedHashes(append(kept.Hashes, component.Hashes...))
	}
	return merged
}

func normaliseNPMComponent(component model.SBOMComponent) model.SBOMComponent {
	const prefix = "pkg:npm/"
	if !strings.HasPrefix(component.PackageURL, prefix) {
		return component
	}

	rest := strings.TrimPrefix(component.PackageURL, prefix)
	packageName := rest
	version := ""
	versionAt := strings.LastIndex(rest, "@")
	lastSlash := strings.LastIndex(rest, "/")
	if versionAt > lastSlash {
		packageName = rest[:versionAt]
		version = rest[versionAt:]
	}

	nested := false
	if index := strings.LastIndex(packageName, "/node_modules/"); index >= 0 {
		packageName = packageName[index+len("/node_modules/"):]
		nested = true
	} else if strings.HasPrefix(packageName, "node_modules/") {
		packageName = strings.TrimPrefix(packageName, "node_modules/")
		nested = true
	}
	if packageName == "" {
		return component
	}

	displayName := packageName
	if strings.HasPrefix(strings.ToUpper(displayName), "%40") {
		displayName = "@" + displayName[3:]
	}
	if nested || component.Name == "" {
		component.Name = displayName
	} else if index := strings.LastIndex(component.Name, "/node_modules/"); index >= 0 {
		component.Name = component.Name[index+len("/node_modules/"):]
	} else if strings.HasPrefix(component.Name, "node_modules/") {
		component.Name = strings.TrimPrefix(component.Name, "node_modules/")
	}

	if strings.HasPrefix(packageName, "@") {
		packageName = "%40" + packageName[1:]
	}
	component.PackageURL = prefix + packageName + version
	return component
}

func uniqueSortedStrings(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	sort.Strings(values)
	result := values[:1]
	for _, value := range values[1:] {
		if value != result[len(result)-1] {
			result = append(result, value)
		}
	}
	return result
}

func uniqueSortedHashes(values []model.Hash) []model.Hash {
	if len(values) == 0 {
		return nil
	}
	sort.Slice(values, func(i, j int) bool {
		if values[i].Algorithm != values[j].Algorithm {
			return values[i].Algorithm < values[j].Algorithm
		}
		return values[i].Value < values[j].Value
	})
	result := values[:1]
	for _, value := range values[1:] {
		if value != result[len(result)-1] {
			result = append(result, value)
		}
	}
	return result
}

func (e *Engine) writeCycloneDX(bill *model.SBOM, out string, meta cdx.Meta) error {
	components := make([]cyclonedx.Component, 0, len(bill.Components))
	warning := e.warningWriter()
	for _, component := range Normalise(bill.Components) {
		converted, dropped := toCycloneDXComponent(component)
		for _, hash := range dropped {
			if _, err := fmt.Fprintf(warning, "warning: omitted hash for component %q (algorithm %q)\n", component.Name, hash.Algorithm); err != nil {
				return err
			}
		}
		components = append(components, converted)
	}
	assemblies := []cyclonedx.BOMReference{"release"}
	compositions := []cyclonedx.Composition{{
		Aggregate:  cyclonedx.CompositionAggregateIncomplete,
		Assemblies: &assemblies,
	}}
	bom := cyclonedx.NewBOM()
	bom.Metadata = cdx.BaseMetadata(meta)
	bom.Components = &components
	bom.Compositions = &compositions

	var data bytes.Buffer
	if err := cdx.Encode(&data, bom, meta); err != nil {
		return err
	}
	return os.WriteFile(out, data.Bytes(), 0644)
}

func toCycloneDXComponent(component model.SBOMComponent) (cyclonedx.Component, []model.Hash) {
	converted := cyclonedx.Component{
		BOMRef:     component.PackageURL,
		Type:       cyclonedx.ComponentTypeLibrary,
		Name:       component.Name,
		Version:    component.Version,
		PackageURL: component.PackageURL,
	}
	var dropped []model.Hash
	if len(component.Licenses) > 0 {
		licenses := make(cyclonedx.Licenses, 0, len(component.Licenses))
		for _, license := range component.Licenses {
			if license == "" {
				continue
			}
			licenses = append(licenses, cyclonedx.LicenseChoice{
				License: &cyclonedx.License{Name: license},
			})
		}
		if len(licenses) > 0 {
			converted.Licenses = &licenses
		}
	}

	var hashes []cyclonedx.Hash
	var properties []cyclonedx.Property
	if component.Ecosystem != "" {
		properties = append(properties, cyclonedx.Property{Name: "releaseguard:ecosystem", Value: component.Ecosystem})
	}
	for _, hash := range component.Hashes {
		if component.Ecosystem == "go" && hash.Algorithm == "sha256-dirhash" {
			properties = append(properties, cyclonedx.Property{Name: "releaseguard:go:h1", Value: "h1:" + hash.Value})
			continue
		}
		values := []string{hash.Value}
		if strings.EqualFold(component.Ecosystem, "node") {
			values = strings.Fields(hash.Value)
		}
		if len(values) == 0 {
			dropped = append(dropped, hash)
		}
		for index, value := range values {
			algorithmName := hash.Algorithm
			contentValue := value
			if index > 0 {
				var ok bool
				algorithmName, contentValue, ok = integrityHashValue(value)
				if !ok {
					algorithmName = hash.Algorithm
					dropped = append(dropped, model.Hash{Algorithm: algorithmName, Value: contentValue})
					continue
				}
			}
			algorithm, ok := cyclonedxHashAlgorithm(algorithmName)
			if !ok {
				dropped = append(dropped, model.Hash{Algorithm: algorithmName, Value: contentValue})
				continue
			}
			content, ok := hashContent(component.Ecosystem, algorithm, contentValue)
			if !ok {
				dropped = append(dropped, model.Hash{Algorithm: algorithmName, Value: contentValue})
				continue
			}
			hashes = append(hashes, cyclonedx.Hash{Algorithm: algorithm, Value: content})
		}
	}
	if len(hashes) > 0 {
		converted.Hashes = &hashes
	}
	if len(properties) > 0 {
		converted.Properties = &properties
	}
	return converted, dropped
}

func integrityHashValue(value string) (string, string, bool) {
	firstSeparator := -1
	for index, character := range value {
		if character != '-' {
			continue
		}
		if firstSeparator == -1 {
			firstSeparator = index
		}
		algorithm := value[:index]
		if _, ok := cyclonedxHashAlgorithm(algorithm); ok {
			return algorithm, value[index+1:], true
		}
	}
	if firstSeparator > 0 {
		return value[:firstSeparator], value[firstSeparator+1:], true
	}
	return "", value, false
}

func cyclonedxHashAlgorithm(value string) (cyclonedx.HashAlgorithm, bool) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "md5":
		return cyclonedx.HashAlgoMD5, true
	case "sha1", "sha-1":
		return cyclonedx.HashAlgoSHA1, true
	case "sha256", "sha-256":
		return cyclonedx.HashAlgoSHA256, true
	case "sha384", "sha-384":
		return cyclonedx.HashAlgoSHA384, true
	case "sha512", "sha-512":
		return cyclonedx.HashAlgoSHA512, true
	case "sha3-256":
		return cyclonedx.HashAlgoSHA3_256, true
	case "sha3-384":
		return cyclonedx.HashAlgoSHA3_384, true
	case "sha3-512":
		return cyclonedx.HashAlgoSHA3_512, true
	case "blake2b-256":
		return cyclonedx.HashAlgoBlake2b_256, true
	case "blake2b-384":
		return cyclonedx.HashAlgoBlake2b_384, true
	case "blake2b-512":
		return cyclonedx.HashAlgoBlake2b_512, true
	case "blake3":
		return cyclonedx.HashAlgoBlake3, true
	default:
		return "", false
	}
}

func hashContent(ecosystem string, algorithm cyclonedx.HashAlgorithm, value string) (string, bool) {
	var decoded []byte
	var err error
	if strings.EqualFold(ecosystem, "node") {
		decoded, err = base64.StdEncoding.DecodeString(value)
		if err != nil {
			decoded, err = base64.RawStdEncoding.DecodeString(value)
		}
	} else {
		decoded, err = hex.DecodeString(value)
	}
	if err != nil || len(decoded) == 0 {
		return "", false
	}
	wantLength, ok := hashByteLength(algorithm)
	if !ok || len(decoded) != wantLength {
		return "", false
	}
	return hex.EncodeToString(decoded), true
}

func hashByteLength(algorithm cyclonedx.HashAlgorithm) (int, bool) {
	switch algorithm {
	case cyclonedx.HashAlgoMD5:
		return 16, true
	case cyclonedx.HashAlgoSHA1:
		return 20, true
	case cyclonedx.HashAlgoSHA256, cyclonedx.HashAlgoSHA3_256, cyclonedx.HashAlgoBlake2b_256, cyclonedx.HashAlgoBlake3:
		return 32, true
	case cyclonedx.HashAlgoSHA384, cyclonedx.HashAlgoSHA3_384, cyclonedx.HashAlgoBlake2b_384:
		return 48, true
	case cyclonedx.HashAlgoSHA512, cyclonedx.HashAlgoSHA3_512, cyclonedx.HashAlgoBlake2b_512:
		return 64, true
	default:
		return 0, false
	}
}
