package cdx

import (
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"time"

	cyclonedx "github.com/CycloneDX/cyclonedx-go"
)

const schemaURL = "http://cyclonedx.org/schema/bom-1.6.schema.json"

// Meta contains the build metadata written to a CycloneDX document.
type Meta struct {
	ToolVersion     string
	ProjectName     string
	SourceDateEpoch *int64
}

// Encode normalizes bom in place and writes the final CycloneDX document order
// to w. It sorts lists, clears the serial number and an unset timestamp, and
// sets version 1, spec version 1.6, and the 1.6 schema URL.
func Encode(w io.Writer, bom *cyclonedx.BOM, meta Meta) error {
	if bom == nil {
		return fmt.Errorf("cannot encode a nil BOM")
	}

	bom.BOMFormat = cyclonedx.BOMFormat
	bom.SpecVersion = cyclonedx.SpecVersion1_6
	bom.JSONSchema = schemaURL
	bom.Version = 1
	bom.SerialNumber = ""

	if meta.SourceDateEpoch != nil {
		if *meta.SourceDateEpoch < 0 {
			return fmt.Errorf("SOURCE_DATE_EPOCH must be a non-negative integer")
		}
		timestamp := time.Unix(*meta.SourceDateEpoch, 0).UTC()
		if timestamp.Year() > 9999 {
			return fmt.Errorf("SOURCE_DATE_EPOCH is outside the RFC 3339 supported range")
		}
		if bom.Metadata == nil {
			bom.Metadata = &cyclonedx.Metadata{}
		}
		bom.Metadata.Timestamp = timestamp.Format(time.RFC3339)
	} else if bom.Metadata != nil {
		bom.Metadata.Timestamp = ""
	}

	sortProperties(bom.Properties)
	sortComponents(bom.Components)
	sortDependencies(bom.Dependencies)
	sortCompositions(bom.Compositions)
	if bom.Metadata != nil {
		sortProperties(bom.Metadata.Properties)
		if bom.Metadata.Component != nil {
			sortComponent(bom.Metadata.Component)
		}
		if bom.Metadata.Tools != nil {
			sortComponents(bom.Metadata.Tools.Components)
		}
	}

	encoder := cyclonedx.NewBOMEncoder(w, cyclonedx.BOMFileFormatJSON).SetPretty(true)
	return encoder.Encode(bom)
}

// BaseMetadata creates the tool and release metadata shared by BOM documents.
func BaseMetadata(meta Meta) *cyclonedx.Metadata {
	lifecycles := []cyclonedx.Lifecycle{{Phase: cyclonedx.LifecyclePhasePostBuild}}
	tools := []cyclonedx.Component{{
		BOMRef:  "tool/releaseguard",
		Type:    cyclonedx.ComponentTypeApplication,
		Name:    "releaseguard",
		Version: meta.ToolVersion,
	}}
	return &cyclonedx.Metadata{
		Lifecycles: &lifecycles,
		Tools:      &cyclonedx.ToolsChoice{Components: &tools},
		Component: &cyclonedx.Component{
			BOMRef: "release",
			Type:   cyclonedx.ComponentTypeApplication,
			Name:   meta.ProjectName,
		},
	}
}

// SourceDateEpochFromEnv reads SOURCE_DATE_EPOCH when it is set.
func SourceDateEpochFromEnv() (*int64, error) {
	value, exists := os.LookupEnv("SOURCE_DATE_EPOCH")
	if !exists {
		return nil, nil
	}

	epoch, err := strconv.ParseInt(value, 10, 64)
	if err != nil || epoch < 0 {
		return nil, fmt.Errorf("SOURCE_DATE_EPOCH must be a non-negative integer")
	}
	return &epoch, nil
}

func sortProperties(properties *[]cyclonedx.Property) {
	if properties == nil {
		return
	}
	sort.SliceStable(*properties, func(i, j int) bool {
		if (*properties)[i].Name != (*properties)[j].Name {
			return (*properties)[i].Name < (*properties)[j].Name
		}
		return (*properties)[i].Value < (*properties)[j].Value
	})
}

func sortComponents(components *[]cyclonedx.Component) {
	if components == nil {
		return
	}
	for i := range *components {
		sortComponent(&(*components)[i])
	}
	sort.SliceStable(*components, func(i, j int) bool {
		return componentLess((*components)[i], (*components)[j])
	})
}

func sortComponent(component *cyclonedx.Component) {
	sortProperties(component.Properties)
	sortComponents(component.Components)
}

func componentLess(left, right cyclonedx.Component) bool {
	leftFields := [...]string{left.BOMRef, string(left.Type), left.Group, left.Name, left.Version, left.PackageURL}
	rightFields := [...]string{right.BOMRef, string(right.Type), right.Group, right.Name, right.Version, right.PackageURL}
	for i := range leftFields {
		if leftFields[i] != rightFields[i] {
			return leftFields[i] < rightFields[i]
		}
	}
	return false
}

func sortDependencies(dependencies *[]cyclonedx.Dependency) {
	if dependencies == nil {
		return
	}
	for i := range *dependencies {
		if (*dependencies)[i].Dependencies != nil {
			sort.Strings(*(*dependencies)[i].Dependencies)
		}
		if (*dependencies)[i].Provides != nil {
			sort.Strings(*(*dependencies)[i].Provides)
		}
	}
	sort.SliceStable(*dependencies, func(i, j int) bool {
		return (*dependencies)[i].Ref < (*dependencies)[j].Ref
	})
}

func sortCompositions(compositions *[]cyclonedx.Composition) {
	if compositions == nil {
		return
	}
	for i := range *compositions {
		sortBOMRefs((*compositions)[i].Assemblies)
		sortBOMRefs((*compositions)[i].Dependencies)
		sortBOMRefs((*compositions)[i].Vulnerabilities)
	}
	sort.SliceStable(*compositions, func(i, j int) bool {
		if (*compositions)[i].BOMRef != (*compositions)[j].BOMRef {
			return (*compositions)[i].BOMRef < (*compositions)[j].BOMRef
		}
		return (*compositions)[i].Aggregate < (*compositions)[j].Aggregate
	})
}

func sortBOMRefs(references *[]cyclonedx.BOMReference) {
	if references == nil {
		return
	}
	sort.Slice(*references, func(i, j int) bool {
		return (*references)[i] < (*references)[j]
	})
}
