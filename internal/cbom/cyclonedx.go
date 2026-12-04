package cbom

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	cyclonedx "github.com/CycloneDX/cyclonedx-go"
	"github.com/Helixar-AI/ReleaseGuard/internal/cdx"
	"github.com/Helixar-AI/ReleaseGuard/internal/model"
)

const (
	propertyClass                     = "releaseguard:cbom:class"
	propertyUsage                     = "releaseguard:cbom:usage"
	propertyRule                      = "releaseguard:cbom:rule"
	propertyRelatedRule               = "releaseguard:cbom:relatedRule"
	propertyAlsoMatched               = "releaseguard:cbom:alsoMatched"
	propertyDetection                 = "releaseguard:cbom:detection"
	propertyNote                      = "releaseguard:cbom:note"
	propertyTransitionDeprecatedAfter = "releaseguard:cbom:transition:deprecatedAfter"
	propertyTransitionDisallowedAfter = "releaseguard:cbom:transition:disallowedAfter"
	propertyBundleCount               = "releaseguard:cbom:bundle:count"
	propertyBundleUnparsed            = "releaseguard:cbom:bundle:unparsed"
	propertyBundleDeprecatedMembers   = "releaseguard:cbom:bundle:deprecatedMembers"
	propertyBundleAlgorithm           = "releaseguard:cbom:bundle:algorithm"
	propertyBundleClass               = "releaseguard:cbom:bundle:class"
	propertyLibraryPQCapable          = "releaseguard:cbom:pqCapable"
	propertyLibraryEvidence           = "releaseguard:cbom:evidence"
	propertyScope                     = "releaseguard:cbom:scope"
	propertyCatalogueVersion          = "releaseguard:cbom:catalogueVersion"
	propertyBackend                   = "releaseguard:cbom:backend"
	propertyTransitionSource          = "releaseguard:cbom:transitionSource"
	propertySkipped                   = "releaseguard:cbom:skipped"
	propertySigningMode               = "releaseguard:signing:mode"
	propertySigningConfigured         = "releaseguard:signing:configured"
	propertySigningPerformed          = "releaseguard:signing:performed"
	propertySigningHash               = "releaseguard:signing:hash"
	propertySigningNote               = "releaseguard:signing:note"
)

type algorithmSummary struct {
	name                 string
	descriptor           model.AlgorithmDescriptor
	known                bool
	signatureUsage       bool
	keyExchangeUsage     bool
	certificateSignature bool
	unknownSignerKey     bool
}

type dependencySets struct {
	dependencies map[string]struct{}
	provides     map[string]struct{}
}

// BuildBOM maps a crypto inventory to a CycloneDX 1.6 BOM.
func BuildBOM(inv *model.CryptoInventory, cat *Catalogue, meta cdx.Meta) *cyclonedx.BOM {
	bom := cyclonedx.NewBOM()
	bom.Metadata = cdx.BaseMetadata(meta)

	algorithmComponents := algorithmComponents(inv, cat)
	components := make([]cyclonedx.Component, 0, len(algorithmComponents)+assetCount(inv))
	componentIndexes := make(map[string]int, len(algorithmComponents)+assetCount(inv))
	for _, component := range algorithmComponents {
		components = appendUniqueComponent(components, componentIndexes, component)
	}

	dependencies := make(map[string]*dependencySets)
	var releaseDependencies []string
	if inv != nil {
		for _, asset := range inv.Assets {
			component, ok := assetComponent(asset, cat)
			if !ok {
				continue
			}
			components = appendUniqueComponent(components, componentIndexes, component)
			if topLevelAsset(asset) {
				releaseDependencies = append(releaseDependencies, component.BOMRef)
			}
		}
		components = addCertificatePublicKeys(components, componentIndexes, inv.Assets, cat, dependencies)
	}
	bom.Components = &components

	addDependency(dependencies, "release", releaseDependencies, nil)
	if inv != nil {
		for _, asset := range inv.Assets {
			addAssetDependencies(dependencies, asset, cat)
		}
		addCompositeDependencies(dependencies, algorithmComponents, cat)
		addSigningProperties(bom.Metadata, inv.Assets, cat, dependencies)
	}
	bom.Dependencies = dependencyComponents(dependencies)

	composition := []cyclonedx.Composition{{
		Aggregate:  cyclonedx.CompositionAggregateIncomplete,
		Assemblies: bomReferenceSlice("release"),
	}}
	bom.Compositions = &composition
	if inv != nil {
		bom.Metadata.Properties = inventoryProperties(inv)
	}
	return bom
}

func algorithmComponents(inv *model.CryptoInventory, cat *Catalogue) []cyclonedx.Component {
	algorithms := collectAlgorithms(inv, cat)
	names := make([]string, 0, len(algorithms))
	for key := range algorithms {
		names = append(names, key)
	}
	sort.Strings(names)

	components := make([]cyclonedx.Component, 0, len(names))
	for _, key := range names {
		algorithm := algorithms[key]
		primitive := algorithmPrimitive(algorithm)
		algorithmProperties := &cyclonedx.CryptoAlgorithmProperties{
			Primitive: cyclonedx.CryptoPrimitive(primitive),
		}
		cryptoProperties := &cyclonedx.CryptoProperties{
			AssetType:           cyclonedx.CryptoAssetTypeAlgorithm,
			AlgorithmProperties: algorithmProperties,
		}
		properties := []cyclonedx.Property{{Name: propertyClass, Value: string(algorithm.descriptor.Class)}}
		if algorithm.known {
			descriptor := algorithm.descriptor
			algorithmProperties.ParameterSetIdentifier = descriptor.ParameterSet
			algorithmProperties.Curve = descriptor.Curve
			if descriptor.ClassicalSecurityBits > 0 {
				level := descriptor.ClassicalSecurityBits
				algorithmProperties.ClassicalSecurityLevel = &level
			}
			quantumLevel := descriptor.NISTQuantumLevel
			algorithmProperties.NistQuantumSecurityLevel = &quantumLevel
			cryptoProperties.OID = descriptor.OID
		}
		if algorithm.unknownSignerKey {
			properties = append(properties, cyclonedx.Property{Name: propertyNote, Value: string(model.CryptoNoteSignerKeySizeUnknown)})
		}
		components = append(components, cyclonedx.Component{
			BOMRef:           "crypto/algorithm/" + strings.ToLower(algorithm.name),
			Type:             cyclonedx.ComponentTypeCryptographicAsset,
			Name:             algorithm.name,
			CryptoProperties: cryptoProperties,
			Properties:       &properties,
		})
	}
	return components
}

func collectAlgorithms(inv *model.CryptoInventory, cat *Catalogue) map[string]algorithmSummary {
	algorithms := make(map[string]algorithmSummary)
	if inv == nil {
		return algorithms
	}
	add := func(name string, hint *model.AlgorithmDescriptor, usage model.CryptoUsage, signatureAlgorithm bool) {
		name = strings.TrimSpace(name)
		if name == "" {
			return
		}
		descriptor, known, signerKeyUnknown := resolveAlgorithm(name, hint, cat, signatureAlgorithm)
		canonical := name
		if known && descriptor.Name != "" {
			canonical = descriptor.Name
		}
		key := strings.ToLower(canonical)
		entry, exists := algorithms[key]
		if !exists {
			entry = algorithmSummary{
				name: canonical,
				descriptor: model.AlgorithmDescriptor{
					Name:      canonical,
					Class:     model.CryptoClassUnclassified,
					Primitive: "unknown",
				},
			}
		}
		if known && (!entry.known || entry.descriptor.Name == "") {
			entry.name = canonical
			entry.descriptor = descriptor
			entry.known = true
		} else if !known && !entry.known && canonical < entry.name {
			entry.name = canonical
			entry.descriptor.Name = canonical
		}
		if usage == model.CryptoUsageSignature {
			entry.signatureUsage = true
		}
		if usage == model.CryptoUsageKeyExchange {
			entry.keyExchangeUsage = true
		}
		if signatureAlgorithm {
			entry.certificateSignature = true
		}
		if signerKeyUnknown {
			entry.unknownSignerKey = true
		}
		algorithms[key] = entry
	}

	for _, asset := range inv.Assets {
		if asset.Algorithm != nil {
			add(asset.Algorithm.Name, asset.Algorithm, asset.Classification.Usage, false)
		}
		if asset.Kind == model.CryptoAssetCertificate && asset.SignatureAlgorithm != "" {
			add(asset.SignatureAlgorithm, nil, model.CryptoUsageUndetermined, true)
		}
		if asset.Bundle != nil {
			for _, item := range asset.Bundle.ByAlgorithm {
				add(item.Name, nil, model.CryptoUsageUndetermined, false)
			}
		}
		if asset.Library != nil {
			for _, name := range asset.Library.Provides {
				add(name, nil, model.CryptoUsageUndetermined, false)
			}
		}
		if asset.Signing != nil {
			for _, scheme := range asset.Signing.Schemes {
				add(scheme.Algorithm, nil, model.CryptoUsageSignature, false)
			}
		}
	}

	var compositeNames []string
	for _, entry := range algorithms {
		if entry.known && entry.descriptor.Primitive == "combiner" && entry.descriptor.OID != "" {
			compositeNames = append(compositeNames, entry.name)
		}
	}
	sort.Strings(compositeNames)
	for _, name := range compositeNames {
		for _, constituent := range compositeConstituents(name, cat) {
			add(constituent, nil, model.CryptoUsageSignature, false)
		}
	}
	return algorithms
}

func resolveAlgorithm(name string, hint *model.AlgorithmDescriptor, cat *Catalogue, signatureAlgorithm bool) (model.AlgorithmDescriptor, bool, bool) {
	if cat != nil {
		if descriptor, ok := cat.AlgorithmByName(name); ok {
			return descriptor, true, false
		}
	}
	if signatureAlgorithm && cat != nil {
		descriptor := cat.SignatureAlgorithm(name)
		knownHash := descriptor.ClassicalSecurityBits > 0 || descriptor.Class == model.CryptoClassDeprecated
		if knownHash {
			deprecated := descriptor.Class == model.CryptoClassDeprecated || cat.SignatureHashDeprecated(name)
			descriptor.Name = name
			descriptor.Primitive = "signature"
			if deprecated {
				descriptor.Class = model.CryptoClassDeprecated
				return descriptor, true, false
			}
			descriptor.Class = model.CryptoClassUnclassified
			return descriptor, true, true
		}
	}
	if hint != nil && hint.Name != "" {
		return *hint, true, false
	}
	return model.AlgorithmDescriptor{
		Name:      name,
		Primitive: "unknown",
		Class:     model.CryptoClassUnclassified,
	}, false, signatureAlgorithm
}

func algorithmPrimitive(algorithm algorithmSummary) string {
	if algorithm.certificateSignature && algorithm.descriptor.Primitive != "combiner" {
		return string(cyclonedx.CryptoPrimitiveSignature)
	}
	primitive := algorithm.descriptor.Primitive
	if algorithm.signatureUsage && !algorithm.keyExchangeUsage && (primitive == "" || primitive == "other" || primitive == "pke" || primitive == "unknown") {
		return string(cyclonedx.CryptoPrimitiveSignature)
	}
	if algorithm.keyExchangeUsage && !algorithm.signatureUsage && (primitive == "" || primitive == "other" || primitive == "unknown") {
		return string(cyclonedx.CryptoPrimitiveKeyAgree)
	}
	if primitive == "" {
		return string(cyclonedx.CryptoPrimitiveUnknown)
	}
	return primitive
}

func compositeConstituents(name string, cat *Catalogue) []string {
	if cat == nil {
		return nil
	}
	left, right, found := strings.Cut(name, "+")
	if !found {
		return nil
	}
	leftDescriptor, leftOK := cat.AlgorithmByName(left)
	rightName := compositeRightConstituent(right, cat)
	if !leftOK || rightName == "" {
		return nil
	}
	return []string{leftDescriptor.Name, rightName}
}

func compositeRightConstituent(name string, cat *Catalogue) string {
	if strings.HasPrefix(name, "RSA-") {
		parts := strings.Split(name, "-")
		if len(parts) >= 2 {
			if descriptor, ok := cat.AlgorithmByName(strings.Join(parts[:2], "-")); ok {
				return descriptor.Name
			}
		}
	}
	for _, prefix := range []string{"Ed25519-", "Ed448-"} {
		if strings.HasPrefix(name, prefix) {
			candidate := strings.TrimSuffix(prefix, "-")
			if descriptor, ok := cat.AlgorithmByName(candidate); ok {
				return descriptor.Name
			}
		}
	}
	if strings.HasPrefix(name, "ECDSA-") {
		curve := strings.TrimPrefix(name, "ECDSA-")
		if index := strings.Index(curve, "-SHA"); index >= 0 {
			curve = curve[:index]
		}
		if len(curve) > 1 && curve[0] == 'P' && curve[1] >= '0' && curve[1] <= '9' {
			curve = "P-" + curve[1:]
		}
		if descriptor, ok := cat.AlgorithmByName(curve); ok {
			return descriptor.Name
		}
	}
	return ""
}

func assetComponent(asset model.CryptoAsset, cat *Catalogue) (cyclonedx.Component, bool) {
	switch asset.Kind {
	case model.CryptoAssetCertificate:
		return certificateComponent(asset, cat), true
	case model.CryptoAssetPrivateKey, model.CryptoAssetPublicKey:
		return keyComponent(asset, cat), true
	case model.CryptoAssetParameters:
		return parametersComponent(asset, cat), true
	case model.CryptoAssetCertificateBundle:
		return bundleComponent(asset), true
	case model.CryptoAssetLibrary:
		return libraryComponent(asset), true
	default:
		return cyclonedx.Component{}, false
	}
}

func certificateComponent(asset model.CryptoAsset, cat *Catalogue) cyclonedx.Component {
	ref := assetBOMRef(asset)
	certificate := asset.Certificate
	properties := &cyclonedx.CertificateProperties{CertificateFormat: "X.509"}
	if certificate != nil {
		properties.SubjectName = certificate.Subject
		properties.IssuerName = certificate.Issuer
		properties.NotValidBefore = certificate.NotBefore
		properties.NotValidAfter = certificate.NotAfter
		properties.CertificateExtension = certificateExtension(certificate.Format)
		if asset.SignatureAlgorithm != "" {
			properties.SignatureAlgorithmRef = cyclonedx.BOMReference(algorithmRef(asset.SignatureAlgorithm, cat))
		}
		if certificate.SPKIFingerprint != "" {
			properties.SubjectPublicKeyRef = cyclonedx.BOMReference(publicKeyRef(certificate.SPKIFingerprint))
		}
	}
	cryptoProperties := &cyclonedx.CryptoProperties{
		AssetType:             cyclonedx.CryptoAssetTypeCertificate,
		CertificateProperties: properties,
	}
	component := cyclonedx.Component{
		BOMRef:           ref,
		Type:             cyclonedx.ComponentTypeCryptographicAsset,
		Name:             asset.Name,
		CryptoProperties: cryptoProperties,
		Properties:       assetProperties(asset, false),
		Evidence:         assetEvidence(asset.Occurrences),
	}
	if asset.Fingerprint.Scheme == model.FingerprintSchemeSHA256Cert && asset.Fingerprint.Value != "" {
		hashes := []cyclonedx.Hash{{Algorithm: cyclonedx.HashAlgoSHA256, Value: asset.Fingerprint.Value}}
		component.Hashes = &hashes
	}
	return component
}

func keyComponent(asset model.CryptoAsset, cat *Catalogue) cyclonedx.Component {
	keyType := cyclonedx.RelatedCryptoMaterialTypePrivateKey
	if asset.Kind == model.CryptoAssetPublicKey {
		keyType = cyclonedx.RelatedCryptoMaterialTypePublicKey
	}
	material := &cyclonedx.RelatedCryptoMaterialProperties{
		Type:   keyType,
		Format: keyFormat(asset),
	}
	if asset.Fingerprint.Value != "" && asset.Fingerprint.Scheme != model.FingerprintSchemeNone {
		material.ID = "sha256:" + asset.Fingerprint.Value
	}
	if asset.Algorithm != nil && asset.Algorithm.Name != "" {
		material.AlgorithmRef = cyclonedx.BOMReference(algorithmRef(asset.Algorithm.Name, cat))
	}
	if asset.Key != nil && asset.Key.SizeBits > 0 {
		size := asset.Key.SizeBits
		material.Size = &size
	}
	if asset.Kind == model.CryptoAssetPrivateKey && asset.Detection == model.CryptoDetectionParsed && asset.Key != nil && !asset.Key.Encrypted {
		material.SecuredBy = &cyclonedx.SecuredBy{Mechanism: "Software"}
	}
	propertiesAsset := asset
	if propertiesAsset.Kind == model.CryptoAssetPublicKey && len(propertiesAsset.Occurrences) == 0 {
		propertiesAsset.Classification.Rule = nil
		propertiesAsset.Classification.Transition = nil
	}
	properties := assetProperties(propertiesAsset, asset.Kind == model.CryptoAssetPrivateKey)
	component := cyclonedx.Component{
		BOMRef: assetBOMRef(asset),
		Type:   cyclonedx.ComponentTypeCryptographicAsset,
		Name:   asset.Name,
		CryptoProperties: &cyclonedx.CryptoProperties{
			AssetType:                       cyclonedx.CryptoAssetTypeRelatedCryptoMaterial,
			RelatedCryptoMaterialProperties: material,
		},
		Properties: properties,
		Evidence:   assetEvidence(asset.Occurrences),
	}
	return component
}

func keyFormat(asset model.CryptoAsset) string {
	if asset.Key == nil {
		return ""
	}
	return asset.Key.Format
}

func parametersComponent(asset model.CryptoAsset, cat *Catalogue) cyclonedx.Component {
	material := &cyclonedx.RelatedCryptoMaterialProperties{
		Type:   cyclonedx.RelatedCryptoMaterialTypeOther,
		Format: "PEM (DH parameters)",
	}
	if asset.Algorithm != nil {
		if asset.Algorithm.KeyBits > 0 {
			size := asset.Algorithm.KeyBits
			material.Size = &size
		}
		if asset.Algorithm.Name != "" {
			material.AlgorithmRef = cyclonedx.BOMReference(algorithmRef(asset.Algorithm.Name, cat))
		}
	}
	return cyclonedx.Component{
		BOMRef: assetBOMRef(asset),
		Type:   cyclonedx.ComponentTypeCryptographicAsset,
		Name:   asset.Name,
		CryptoProperties: &cyclonedx.CryptoProperties{
			AssetType:                       cyclonedx.CryptoAssetTypeRelatedCryptoMaterial,
			RelatedCryptoMaterialProperties: material,
		},
		Properties: assetProperties(asset, false),
		Evidence:   assetEvidence(asset.Occurrences),
	}
}

func bundleComponent(asset model.CryptoAsset) cyclonedx.Component {
	material := &cyclonedx.RelatedCryptoMaterialProperties{
		Type:   cyclonedx.RelatedCryptoMaterialTypeOther,
		Format: "PEM certificate bundle",
	}
	if asset.Fingerprint.Value != "" {
		material.ID = "sha256:" + asset.Fingerprint.Value
	}
	properties := *assetProperties(asset, false)
	if asset.Bundle != nil {
		properties = append(properties,
			cyclonedx.Property{Name: propertyBundleCount, Value: strconv.Itoa(asset.Bundle.Count)},
			cyclonedx.Property{Name: propertyBundleUnparsed, Value: strconv.Itoa(asset.Bundle.Unparsed)},
			cyclonedx.Property{Name: propertyBundleDeprecatedMembers, Value: strconv.Itoa(asset.Bundle.DeprecatedMembers)},
		)
		for _, item := range asset.Bundle.ByAlgorithm {
			properties = append(properties, cyclonedx.Property{
				Name:  propertyBundleAlgorithm,
				Value: fmt.Sprintf("%s:%d", item.Name, item.Count),
			})
		}
		for _, item := range asset.Bundle.ByClass {
			properties = append(properties, cyclonedx.Property{
				Name:  propertyBundleClass,
				Value: fmt.Sprintf("%s:%d", item.Name, item.Count),
			})
		}
	}
	return cyclonedx.Component{
		BOMRef: assetBOMRef(asset),
		Type:   cyclonedx.ComponentTypeCryptographicAsset,
		Name:   asset.Name,
		CryptoProperties: &cyclonedx.CryptoProperties{
			AssetType:                       cyclonedx.CryptoAssetTypeRelatedCryptoMaterial,
			RelatedCryptoMaterialProperties: material,
		},
		Properties: &properties,
		Evidence:   assetEvidence(asset.Occurrences),
	}
}

func libraryComponent(asset model.CryptoAsset) cyclonedx.Component {
	purl := asset.Ref
	name := asset.Name
	version := ""
	properties := []cyclonedx.Property{}
	if asset.Library != nil {
		if asset.Library.PURL != "" {
			purl = asset.Library.PURL
		}
		if asset.Library.Version != "" {
			version = asset.Library.Version
		}
		properties = append(properties,
			cyclonedx.Property{Name: propertyLibraryPQCapable, Value: asset.Library.PQCapable},
			cyclonedx.Property{Name: propertyLibraryEvidence, Value: asset.Library.Evidence},
		)
	}
	return cyclonedx.Component{
		BOMRef:     purl,
		Type:       cyclonedx.ComponentTypeLibrary,
		Name:       name,
		Version:    version,
		PackageURL: purl,
		Properties: &properties,
	}
}

func addCertificatePublicKeys(components []cyclonedx.Component, componentIndexes map[string]int, assets []model.CryptoAsset, cat *Catalogue, dependencies map[string]*dependencySets) []cyclonedx.Component {
	for _, asset := range assets {
		if asset.Kind != model.CryptoAssetCertificate || asset.Certificate == nil || asset.Certificate.SPKIFingerprint == "" {
			continue
		}
		ref := publicKeyRef(asset.Certificate.SPKIFingerprint)
		if _, exists := componentIndex(componentIndexes, ref); exists {
			continue
		}
		name := "public key"
		if asset.Algorithm != nil && asset.Algorithm.Name != "" {
			name = asset.Algorithm.Name
		}
		class := model.CryptoClassUnclassified
		if asset.Algorithm != nil && asset.Algorithm.Class != "" {
			class = asset.Algorithm.Class
		}
		derived := model.CryptoAsset{
			Ref:            ref,
			Kind:           model.CryptoAssetPublicKey,
			Name:           name,
			Algorithm:      asset.Algorithm,
			Fingerprint:    model.Fingerprint{Scheme: model.FingerprintSchemeSHA256SPKI, Value: asset.Certificate.SPKIFingerprint},
			Key:            &model.KeyInfo{Type: "public key", Format: "PKIX", SizeBits: algorithmKeyBits(asset.Algorithm)},
			Classification: model.Classification{Class: class, Usage: model.CryptoUsageUndetermined},
			Detection:      asset.Detection,
		}
		component := keyComponent(derived, cat)
		components = appendUniqueComponent(components, componentIndexes, component)
		if derived.Algorithm != nil && derived.Algorithm.Name != "" {
			addDependency(dependencies, ref, []string{algorithmRef(derived.Algorithm.Name, cat)}, nil)
		}
	}
	return components
}

func assetProperties(asset model.CryptoAsset, privateKey bool) *[]cyclonedx.Property {
	classification := asset.Classification
	class := classification.Class
	if class == "" {
		class = model.CryptoClassUnclassified
	}
	usage := classification.Usage
	if usage == "" {
		usage = model.CryptoUsageUndetermined
	}
	properties := []cyclonedx.Property{
		{Name: propertyClass, Value: string(class)},
		{Name: propertyUsage, Value: string(usage)},
	}
	if classification.Rule != nil {
		properties = append(properties, cyclonedx.Property{
			Name:  propertyRule,
			Value: fmt.Sprintf("%s@%d", classification.Rule.ID, classification.Rule.Version),
		})
	}
	if privateKey {
		properties = append(properties, cyclonedx.Property{Name: propertyRelatedRule, Value: "RG-SEC-010"})
	}
	for _, rule := range classification.AlsoMatched {
		properties = append(properties, cyclonedx.Property{
			Name:  propertyAlsoMatched,
			Value: fmt.Sprintf("%s@%d", rule.ID, rule.Version),
		})
	}
	if asset.Detection != "" {
		properties = append(properties, cyclonedx.Property{Name: propertyDetection, Value: string(asset.Detection)})
	}
	for _, note := range classification.Notes {
		properties = append(properties, cyclonedx.Property{Name: propertyNote, Value: string(note)})
	}
	if class != model.CryptoClassUnclassified && classification.Transition != nil {
		if classification.Transition.DeprecatedAfter > 0 {
			properties = append(properties, cyclonedx.Property{
				Name:  propertyTransitionDeprecatedAfter,
				Value: strconv.Itoa(classification.Transition.DeprecatedAfter),
			})
		}
		if classification.Transition.DisallowedAfter > 0 {
			properties = append(properties, cyclonedx.Property{
				Name:  propertyTransitionDisallowedAfter,
				Value: strconv.Itoa(classification.Transition.DisallowedAfter),
			})
		}
	}
	return &properties
}

func assetEvidence(occurrences []model.Occurrence) *cyclonedx.Evidence {
	if len(occurrences) == 0 {
		return nil
	}
	evidence := make([]cyclonedx.EvidenceOccurrence, 0, len(occurrences))
	for _, occurrence := range occurrences {
		item := cyclonedx.EvidenceOccurrence{Location: occurrence.Path}
		if occurrence.Line > 0 {
			line := occurrence.Line
			item.Line = &line
		}
		evidence = append(evidence, item)
	}
	sort.Slice(evidence, func(i, j int) bool {
		return occurrenceLess(evidence[i], evidence[j])
	})
	return &cyclonedx.Evidence{Occurrences: &evidence}
}

func algorithmKeyBits(algorithm *model.AlgorithmDescriptor) int {
	if algorithm == nil {
		return 0
	}
	return algorithm.KeyBits
}

func assetBOMRef(asset model.CryptoAsset) string {
	if asset.Kind == model.CryptoAssetLibrary {
		if asset.Library != nil && asset.Library.PURL != "" {
			return asset.Library.PURL
		}
		return asset.Ref
	}
	if asset.Fingerprint.Scheme == model.FingerprintSchemeNone || asset.Fingerprint.Value == "" {
		return asset.Ref
	}
	switch asset.Kind {
	case model.CryptoAssetCertificate:
		if asset.Fingerprint.Scheme == model.FingerprintSchemeSHA256Cert {
			return "crypto/certificate/sha256:" + asset.Fingerprint.Value
		}
	case model.CryptoAssetPrivateKey:
		if asset.Fingerprint.Scheme == model.FingerprintSchemeSHA256SPKI {
			return "crypto/key/private/sha256:" + asset.Fingerprint.Value
		}
	case model.CryptoAssetPublicKey:
		if asset.Fingerprint.Scheme == model.FingerprintSchemeSHA256SPKI {
			return publicKeyRef(asset.Fingerprint.Value)
		}
	case model.CryptoAssetParameters:
		if asset.Fingerprint.Scheme == model.FingerprintSchemeSHA256Params {
			return "crypto/parameters/sha256:" + asset.Fingerprint.Value
		}
	case model.CryptoAssetCertificateBundle:
		if asset.Fingerprint.Scheme == model.FingerprintSchemeSHA256Bundle {
			return "crypto/bundle/sha256:" + asset.Fingerprint.Value
		}
	}
	return asset.Ref
}

func publicKeyRef(fingerprint string) string {
	return "crypto/key/public/sha256:" + fingerprint
}

func certificateExtension(format string) string {
	return strings.TrimPrefix(strings.ToLower(strings.TrimSpace(format)), ".")
}

func topLevelAsset(asset model.CryptoAsset) bool {
	switch asset.Kind {
	case model.CryptoAssetCertificate, model.CryptoAssetPrivateKey, model.CryptoAssetParameters,
		model.CryptoAssetCertificateBundle, model.CryptoAssetLibrary:
		return true
	case model.CryptoAssetPublicKey:
		return len(asset.Occurrences) > 0
	default:
		return false
	}
}

func assetCount(inv *model.CryptoInventory) int {
	if inv == nil {
		return 0
	}
	return len(inv.Assets)
}

func appendUniqueComponent(components []cyclonedx.Component, componentIndexes map[string]int, component cyclonedx.Component) []cyclonedx.Component {
	index, exists := componentIndex(componentIndexes, component.BOMRef)
	if !exists {
		componentIndexes[component.BOMRef] = len(components)
		return append(components, component)
	}
	components[index].Evidence = mergeEvidence(components[index].Evidence, component.Evidence)
	return components
}

func componentIndex(componentIndexes map[string]int, ref string) (int, bool) {
	index, exists := componentIndexes[ref]
	return index, exists
}

func mergeEvidence(left, right *cyclonedx.Evidence) *cyclonedx.Evidence {
	if left == nil {
		return right
	}
	if right == nil || right.Occurrences == nil {
		return left
	}
	occurrences := []cyclonedx.EvidenceOccurrence{}
	if left.Occurrences != nil {
		occurrences = append(occurrences, (*left.Occurrences)...)
	}
	occurrences = append(occurrences, (*right.Occurrences)...)
	sort.Slice(occurrences, func(i, j int) bool {
		return occurrenceLess(occurrences[i], occurrences[j])
	})
	unique := occurrences[:0]
	for _, occurrence := range occurrences {
		if len(unique) > 0 && sameOccurrence(unique[len(unique)-1], occurrence) {
			continue
		}
		unique = append(unique, occurrence)
	}
	return &cyclonedx.Evidence{Occurrences: &unique}
}

func sameOccurrence(left, right cyclonedx.EvidenceOccurrence) bool {
	return !occurrenceLess(left, right) && !occurrenceLess(right, left)
}

func occurrenceLess(left, right cyclonedx.EvidenceOccurrence) bool {
	if left.Location != right.Location {
		return left.Location < right.Location
	}
	return occurrenceLine(left) < occurrenceLine(right)
}

func occurrenceLine(occurrence cyclonedx.EvidenceOccurrence) int {
	if occurrence.Line == nil {
		return 0
	}
	return *occurrence.Line
}

func addAssetDependencies(dependencies map[string]*dependencySets, asset model.CryptoAsset, cat *Catalogue) {
	switch asset.Kind {
	case model.CryptoAssetCertificate:
		var refs []string
		if asset.SignatureAlgorithm != "" {
			refs = append(refs, algorithmRef(asset.SignatureAlgorithm, cat))
		}
		if asset.Certificate != nil && asset.Certificate.SPKIFingerprint != "" {
			refs = append(refs, publicKeyRef(asset.Certificate.SPKIFingerprint))
		}
		if len(refs) > 0 {
			addDependency(dependencies, assetBOMRef(asset), refs, nil)
		}
	case model.CryptoAssetPrivateKey, model.CryptoAssetPublicKey, model.CryptoAssetParameters:
		if asset.Algorithm != nil && asset.Algorithm.Name != "" {
			addDependency(dependencies, assetBOMRef(asset), []string{algorithmRef(asset.Algorithm.Name, cat)}, nil)
		}
	case model.CryptoAssetCertificateBundle:
		if asset.Bundle != nil {
			var refs []string
			for _, item := range asset.Bundle.ByAlgorithm {
				refs = append(refs, algorithmRef(item.Name, cat))
			}
			if len(refs) > 0 {
				addDependency(dependencies, assetBOMRef(asset), refs, nil)
			}
		}
	case model.CryptoAssetLibrary:
		if asset.Library != nil {
			var refs []string
			for _, name := range asset.Library.Provides {
				refs = append(refs, algorithmRef(name, cat))
			}
			if len(refs) > 0 {
				addDependency(dependencies, assetBOMRef(asset), nil, refs)
			}
		}
	}
}

func addCompositeDependencies(dependencies map[string]*dependencySets, components []cyclonedx.Component, cat *Catalogue) {
	for _, component := range components {
		if component.CryptoProperties == nil || component.CryptoProperties.AlgorithmProperties == nil || component.CryptoProperties.AlgorithmProperties.Primitive != cyclonedx.CryptoPrimitiveCombiner {
			continue
		}
		refs := compositeConstituents(component.Name, cat)
		if len(refs) == 2 {
			addDependency(dependencies, component.BOMRef, []string{
				algorithmRef(refs[0], cat),
				algorithmRef(refs[1], cat),
			}, nil)
		}
	}
}

func addSigningProperties(metadata *cyclonedx.Metadata, assets []model.CryptoAsset, cat *Catalogue, dependencies map[string]*dependencySets) {
	if metadata == nil || metadata.Tools == nil || metadata.Tools.Components == nil || len(*metadata.Tools.Components) == 0 {
		return
	}
	tool := (*metadata.Tools.Components)[0]
	properties := []cyclonedx.Property{}
	var algorithmRefs []string
	for _, asset := range assets {
		if asset.Kind != model.CryptoAssetSigningScheme || asset.Signing == nil {
			continue
		}
		signing := asset.Signing
		properties = append(properties,
			cyclonedx.Property{Name: propertySigningMode, Value: signing.Mode},
			cyclonedx.Property{Name: propertySigningConfigured, Value: strconv.FormatBool(signing.Configured)},
			cyclonedx.Property{Name: propertySigningPerformed, Value: strconv.FormatBool(signing.Performed)},
		)
		if signing.Note != "" {
			properties = append(properties, cyclonedx.Property{Name: propertySigningNote, Value: signing.Note})
		}
		if asset.Classification.Rule != nil {
			properties = append(properties, cyclonedx.Property{
				Name:  propertyRule,
				Value: fmt.Sprintf("%s@%d", asset.Classification.Rule.ID, asset.Classification.Rule.Version),
			})
		}
		for _, scheme := range signing.Schemes {
			if scheme.Hash != "" {
				properties = append(properties, cyclonedx.Property{Name: propertySigningHash, Value: scheme.Hash})
			}
			if scheme.Algorithm != "" {
				algorithmRefs = append(algorithmRefs, algorithmRef(scheme.Algorithm, cat))
			}
		}
	}
	if len(properties) == 0 {
		return
	}
	tool.Properties = &properties
	(*metadata.Tools.Components)[0] = tool
	if len(algorithmRefs) > 0 {
		addDependency(dependencies, tool.BOMRef, algorithmRefs, nil)
	}
}

func inventoryProperties(inv *model.CryptoInventory) *[]cyclonedx.Property {
	properties := []cyclonedx.Property{
		{Name: propertyScope, Value: inv.Scope.Text()},
		{Name: propertyCatalogueVersion, Value: inv.CatalogueVersion},
		{Name: propertyBackend, Value: strings.TrimSpace(inv.Backend.Name + " " + inv.Backend.Version)},
		{Name: propertyTransitionSource, Value: inv.Scope.TransitionSource},
	}
	for _, skipped := range inv.Skipped {
		properties = append(properties, cyclonedx.Property{
			Name:  propertySkipped,
			Value: string(skipped.Reason) + ":" + skipped.Path,
		})
	}
	return &properties
}

func algorithmRef(name string, cat *Catalogue) string {
	name = strings.TrimSpace(name)
	if cat != nil {
		if descriptor, ok := cat.AlgorithmByName(name); ok && descriptor.Name != "" {
			name = descriptor.Name
		}
	}
	return "crypto/algorithm/" + strings.ToLower(name)
}

func addDependency(dependencies map[string]*dependencySets, ref string, dependsOn, provides []string) {
	if ref == "" {
		return
	}
	sets := dependencies[ref]
	if sets == nil {
		sets = &dependencySets{dependencies: make(map[string]struct{}), provides: make(map[string]struct{})}
		dependencies[ref] = sets
	}
	for _, dependency := range dependsOn {
		if dependency != "" && dependency != ref {
			sets.dependencies[dependency] = struct{}{}
		}
	}
	for _, capability := range provides {
		if capability != "" && capability != ref {
			sets.provides[capability] = struct{}{}
		}
	}
}

func dependencyComponents(dependencies map[string]*dependencySets) *[]cyclonedx.Dependency {
	refs := make([]string, 0, len(dependencies))
	for ref := range dependencies {
		refs = append(refs, ref)
	}
	sort.Strings(refs)
	result := make([]cyclonedx.Dependency, 0, len(refs))
	for _, ref := range refs {
		sets := dependencies[ref]
		dependency := cyclonedx.Dependency{Ref: ref}
		if values := sortedKeys(sets.dependencies); len(values) > 0 {
			dependency.Dependencies = stringSlice(values)
		}
		if values := sortedKeys(sets.provides); len(values) > 0 {
			dependency.Provides = stringSlice(values)
		}
		result = append(result, dependency)
	}
	return &result
}

func sortedKeys(values map[string]struct{}) []string {
	keys := make([]string, 0, len(values))
	for value := range values {
		keys = append(keys, value)
	}
	sort.Strings(keys)
	return keys
}

func stringSlice(values []string) *[]string {
	copyOfValues := append([]string(nil), values...)
	return &copyOfValues
}

func bomReferenceSlice(values ...string) *[]cyclonedx.BOMReference {
	refs := make([]cyclonedx.BOMReference, len(values))
	for index, value := range values {
		refs[index] = cyclonedx.BOMReference(value)
	}
	return &refs
}
