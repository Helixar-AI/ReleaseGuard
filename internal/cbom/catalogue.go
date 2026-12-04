package cbom

import (
	"embed"
	"encoding/json"
	"fmt"
	"math/big"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Helixar-AI/ReleaseGuard/internal/model"
)

const (
	usageAny     model.CryptoUsage = "any"
	severityPass string            = "pass"
)

const (
	// AlgorithmFamilyRSA is the Catalogue family label for RSA descriptors.
	AlgorithmFamilyRSA = "rsa"
	// AlgorithmFamilyDSA is the Catalogue family label for DSA descriptors.
	AlgorithmFamilyDSA = "dsa"
	// AlgorithmFamilyDiffieHellman is the Catalogue family label for finite-field DH descriptors.
	AlgorithmFamilyDiffieHellman = "diffie-hellman"
	// AlgorithmFamilyECDSA is the Catalogue family label for elliptic-curve descriptors.
	AlgorithmFamilyECDSA = "elliptic-curve"
	// AlgorithmFamilyEd25519 is the Catalogue family label for Ed25519 descriptors.
	AlgorithmFamilyEd25519 = "ed25519"
	// AlgorithmFamilyEd448 is the Catalogue family label for Ed448 descriptors.
	AlgorithmFamilyEd448 = "ed448"
	// AlgorithmPrimitivePKE is the Catalogue primitive label for public-key encryption.
	AlgorithmPrimitivePKE = "pke"
	// AlgorithmPrimitiveKeyAgreement is the Catalogue primitive label for key-agreement algorithms.
	AlgorithmPrimitiveKeyAgreement = "key-agree"
)

//go:embed data/*.json
var catalogueData embed.FS

// Catalogue provides read-only lookups over the embedded crypto inventory data.
type Catalogue struct {
	version        string
	rules          map[string]Rule
	algorithmNames map[string]model.AlgorithmDescriptor
	algorithmOIDs  map[string]model.AlgorithmDescriptor
	rsaSizeBands   []sizeBand
	dhSizeBands    []sizeBand
	hashes         map[string]hashRow
	hashOrder      []hashRow
	transition     transitionDocument
	libraries      map[string]LibraryRow
	signing        map[string]SigningRow
	bundle         BundleSettings
	scope          ScopeLists
	notes          map[string]string
}

// Rule describes how a class of cryptographic assets is classified.
type Rule struct {
	ID              string                  `json:"id"`
	Version         int                     `json:"version"`
	Class           model.CryptoClass       `json:"class"`
	AppliesTo       []model.CryptoAssetKind `json:"applies_to"`
	Usage           []model.CryptoUsage     `json:"usage"`
	SeverityKey     string                  `json:"severity_key"`
	IntendedDefault string                  `json:"intended_default,omitempty"`
	Title           string                  `json:"title"`
}

// LibraryRow describes confirmed algorithm support for one package family.
type LibraryRow struct {
	PURLType       string              `json:"purl_type"`
	Name           string              `json:"name"`
	VersionExtract string              `json:"version_extract,omitempty"`
	Capabilities   []LibraryCapability `json:"capabilities"`
	Source         string              `json:"source"`
	ConfirmedOn    string              `json:"confirmed_on"`
}

// LibraryCapability describes an inclusive version range and its complete capability list.
// Version is the inclusive lower bound. VersionUpper is an optional inclusive upper bound.
// When lower-bound rows overlap, the row with the greatest lower bound applies.
type LibraryCapability struct {
	Version      string   `json:"version"`
	VersionUpper string   `json:"version_upper,omitempty"`
	PQCapable    string   `json:"pq_capable"`
	Provides     []string `json:"provides,omitempty"`
	Evidence     string   `json:"evidence"`
	Source       string   `json:"source"`
	ConfirmedOn  string   `json:"confirmed_on"`
}

// SigningScheme describes the algorithm, hash and role for a signing mode.
type SigningScheme struct {
	Algorithm   string `json:"algorithm"`
	Hash        string `json:"hash"`
	Role        string `json:"role"`
	Source      string `json:"source"`
	ConfirmedOn string `json:"confirmed_on"`
}

// SigningRow describes what a configured signing mode reports about signatures.
type SigningRow struct {
	ProducesSignature bool            `json:"produces_signature"`
	Schemes           []SigningScheme `json:"schemes"`
	NoteTemplate      string          `json:"note_template"`
}

// BundleSettings contains thresholds for grouping certificate bundles.
type BundleSettings struct {
	MinCertificates int     `json:"min_certificates"`
	MinCAFraction   float64 `json:"min_ca_fraction"`
}

// ScopeLists contains the public inventory scope statements.
type ScopeLists struct {
	Checked            []string `json:"checked"`
	RecordedNotParsed  []string `json:"recorded_not_parsed"`
	NotChecked         []string `json:"not_checked"`
	Limits             []string `json:"limits"`
	DoesNotProve       []string `json:"does_not_prove"`
	TransitionSentence string   `json:"transition_sentence"`
}

type catalogueDocument struct {
	CatalogueVersion string     `json:"catalogue_version"`
	Rules            []ruleData `json:"rules"`
	Notes            []noteData `json:"notes"`
	Bundle           bundleData `json:"bundle"`
	Scope            scopeData  `json:"scope"`
}

type ruleData struct {
	Rule
	Basis       string `json:"basis,omitempty"`
	Source      string `json:"source"`
	ConfirmedOn string `json:"confirmed_on"`
}

type noteData struct {
	Code        string `json:"code"`
	Text        string `json:"text"`
	Basis       string `json:"basis,omitempty"`
	Source      string `json:"source"`
	ConfirmedOn string `json:"confirmed_on"`
}

type bundleData struct {
	MinCertificates int     `json:"min_certificates"`
	MinCAFraction   float64 `json:"min_ca_fraction"`
	Basis           string  `json:"basis,omitempty"`
	Source          string  `json:"source"`
	ConfirmedOn     string  `json:"confirmed_on"`
}

type scopeData struct {
	ScopeLists
	Basis       string `json:"basis,omitempty"`
	Source      string `json:"source"`
	ConfirmedOn string `json:"confirmed_on"`
}

type algorithmDocument struct {
	Algorithms   []algorithmRow `json:"algorithms"`
	RSASizeBands []sizeBand     `json:"rsa_size_bands"`
	DHSizeBands  []sizeBand     `json:"dh_size_bands"`
	Hashes       []hashRow      `json:"hashes"`
}

type algorithmRow struct {
	model.AlgorithmDescriptor
	Aliases       []string `json:"aliases,omitempty"`
	Detection     string   `json:"detection"`
	DetectionNote string   `json:"detection_note,omitempty"`
	IANAGroup     int      `json:"iana_group,omitempty"`
	Source        string   `json:"source"`
	ConfirmedOn   string   `json:"confirmed_on"`
}

type sizeBand struct {
	MinKeyBits            int               `json:"min_key_bits"`
	MaxKeyBits            int               `json:"max_key_bits"`
	ClassicalSecurityBits int               `json:"classical_security_bits"`
	Class                 model.CryptoClass `json:"class"`
	Source                string            `json:"source"`
	ConfirmedOn           string            `json:"confirmed_on"`
}

type hashRow struct {
	Name                  string            `json:"name"`
	ClassicalSecurityBits int               `json:"classical_security_bits"`
	Class                 model.CryptoClass `json:"class"`
	Deprecated            bool              `json:"deprecated"`
	Source                string            `json:"source"`
	ConfirmedOn           string            `json:"confirmed_on"`
}

type transitionDocument struct {
	Source           string              `json:"source"`
	SourceStatus     string              `json:"source_status"`
	SourceDate       string              `json:"source_date"`
	SourceURL        string              `json:"source_url"`
	ConfirmedOn      string              `json:"confirmed_on"`
	AppliesToClasses []model.CryptoClass `json:"applies_to_classes"`
	Bands            []transitionBand    `json:"bands"`
}

type transitionBand struct {
	ID              string `json:"id"`
	MinBits         int    `json:"min_bits"`
	MaxBits         int    `json:"max_bits"`
	Usage           string `json:"usage"`
	DeprecatedAfter int    `json:"deprecated_after"`
	DisallowedAfter int    `json:"disallowed_after"`
	Source          string `json:"source"`
	ConfirmedOn     string `json:"confirmed_on"`
}

type libraryDocument struct {
	Libraries []LibraryRow `json:"libraries"`
}

type signingDocument struct {
	Signing []signingData `json:"signing"`
}

type signingData struct {
	Mode string `json:"mode"`
	SigningRow
	Basis       string `json:"basis,omitempty"`
	Source      string `json:"source"`
	ConfirmedOn string `json:"confirmed_on"`
}

// LoadCatalogue loads the versioned catalogue embedded in this package.
func LoadCatalogue() (*Catalogue, error) {
	var doc catalogueDocument
	if err := readCatalogueFile("data/rules.json", &doc); err != nil {
		return nil, err
	}
	var algorithms algorithmDocument
	if err := readCatalogueFile("data/algorithms.json", &algorithms); err != nil {
		return nil, err
	}
	var transition transitionDocument
	if err := readCatalogueFile("data/transition.json", &transition); err != nil {
		return nil, err
	}
	var libraries libraryDocument
	if err := readCatalogueFile("data/libraries.json", &libraries); err != nil {
		return nil, err
	}
	var signing signingDocument
	if err := readCatalogueFile("data/signing.json", &signing); err != nil {
		return nil, err
	}
	return newCatalogue(doc, algorithms, transition, libraries, signing)
}

func newCatalogue(doc catalogueDocument, algorithms algorithmDocument, transition transitionDocument, libraries libraryDocument, signing signingDocument) (*Catalogue, error) {
	if strings.TrimSpace(doc.CatalogueVersion) == "" {
		return nil, fmt.Errorf("catalogue version is required")
	}
	if len(doc.Scope.Checked) == 0 || len(doc.Scope.RecordedNotParsed) == 0 || len(doc.Scope.NotChecked) == 0 ||
		len(doc.Scope.Limits) == 0 || len(doc.Scope.DoesNotProve) == 0 || doc.Scope.TransitionSentence == "" {
		return nil, fmt.Errorf("catalogue scope lists are incomplete")
	}
	if err := validatePolicyMetadata("bundle settings", doc.Bundle.Basis, doc.Bundle.Source, doc.Bundle.ConfirmedOn); err != nil {
		return nil, err
	}
	if err := validatePolicyMetadata("scope lists", doc.Scope.Basis, doc.Scope.Source, doc.Scope.ConfirmedOn); err != nil {
		return nil, err
	}
	catalogue := &Catalogue{
		version:        doc.CatalogueVersion,
		rules:          make(map[string]Rule, len(doc.Rules)),
		algorithmNames: make(map[string]model.AlgorithmDescriptor, len(algorithms.Algorithms)),
		algorithmOIDs:  make(map[string]model.AlgorithmDescriptor),
		rsaSizeBands:   append([]sizeBand(nil), algorithms.RSASizeBands...),
		dhSizeBands:    append([]sizeBand(nil), algorithms.DHSizeBands...),
		hashes:         make(map[string]hashRow, len(algorithms.Hashes)),
		libraries:      make(map[string]LibraryRow),
		signing:        make(map[string]SigningRow),
		bundle:         BundleSettings{MinCertificates: doc.Bundle.MinCertificates, MinCAFraction: doc.Bundle.MinCAFraction},
		scope:          cloneScope(doc.Scope.ScopeLists),
		notes:          make(map[string]string, len(doc.Notes)),
	}
	for _, row := range doc.Rules {
		if err := validatePolicyMetadata("rule "+row.ID, row.Basis, row.Source, row.ConfirmedOn); err != nil {
			return nil, err
		}
		rule := row.Rule
		if rule.ID == "" || rule.Version < 1 || !validCryptoClass(rule.Class) || len(rule.AppliesTo) == 0 ||
			len(rule.Usage) == 0 || rule.SeverityKey == "" || rule.Title == "" {
			return nil, fmt.Errorf("rule has incomplete identity or classification")
		}
		if rule.IntendedDefault != "" && !validCatalogueSeverity(rule.IntendedDefault) {
			return nil, fmt.Errorf("rule %q has invalid intended severity %q", rule.ID, rule.IntendedDefault)
		}
		for _, kind := range rule.AppliesTo {
			if !validCryptoAssetKind(kind) {
				return nil, fmt.Errorf("rule %q has invalid asset kind %q", rule.ID, kind)
			}
		}
		for _, usage := range rule.Usage {
			if !validCryptoUsage(usage) {
				return nil, fmt.Errorf("rule %q has invalid usage %q", rule.ID, usage)
			}
		}
		if _, exists := catalogue.rules[rule.ID]; exists {
			return nil, fmt.Errorf("duplicate rule ID %q", rule.ID)
		}
		catalogue.rules[rule.ID] = cloneRule(rule)
	}
	if len(catalogue.rules) == 0 {
		return nil, fmt.Errorf("catalogue contains no rules")
	}
	canonicalAlgorithms := make(map[string]string, len(algorithms.Algorithms))
	for _, row := range algorithms.Algorithms {
		if err := validateMetadata("algorithm "+row.Name, row.Source, row.ConfirmedOn); err != nil {
			return nil, err
		}
		if row.Name == "" || !validPrimitive(row.Primitive) || !validCryptoClass(row.Class) {
			return nil, fmt.Errorf("algorithm has incomplete identity or classification")
		}
		if row.Detection != "implemented" && row.Detection != "not-implemented" {
			return nil, fmt.Errorf("algorithm %q has invalid detection status %q", row.Name, row.Detection)
		}
		if row.Detection == "not-implemented" && row.DetectionNote == "" {
			return nil, fmt.Errorf("algorithm %q has no detection note", row.Name)
		}
		key := normalize(row.Name)
		if _, exists := canonicalAlgorithms[key]; exists {
			return nil, fmt.Errorf("duplicate algorithm name %q", row.Name)
		}
		canonicalAlgorithms[key] = row.Name
		if err := catalogue.addAlgorithmName(row.Name, row.AlgorithmDescriptor); err != nil {
			return nil, err
		}
		for _, alias := range row.Aliases {
			if err := catalogue.addAlgorithmName(alias, row.AlgorithmDescriptor); err != nil {
				return nil, err
			}
		}
		if row.OID != "" {
			if _, exists := catalogue.algorithmOIDs[row.OID]; exists {
				return nil, fmt.Errorf("duplicate algorithm OID %q", row.OID)
			}
			catalogue.algorithmOIDs[row.OID] = row.AlgorithmDescriptor
		}
	}
	for _, band := range append(append([]sizeBand(nil), catalogue.rsaSizeBands...), catalogue.dhSizeBands...) {
		if err := validateMetadata("size band", band.Source, band.ConfirmedOn); err != nil {
			return nil, err
		}
		if band.MinKeyBits < 0 || (band.MaxKeyBits != 0 && band.MaxKeyBits < band.MinKeyBits) || band.ClassicalSecurityBits < 0 || !validCryptoClass(band.Class) {
			return nil, fmt.Errorf("size band has invalid bounds or classification")
		}
	}
	for _, row := range algorithms.Hashes {
		if err := validateMetadata("hash "+row.Name, row.Source, row.ConfirmedOn); err != nil {
			return nil, err
		}
		if row.Name == "" || !validCryptoClass(row.Class) {
			return nil, fmt.Errorf("hash has incomplete identity or classification")
		}
		key := normalizeHash(row.Name)
		if _, exists := catalogue.hashes[key]; exists {
			return nil, fmt.Errorf("duplicate hash name %q", row.Name)
		}
		catalogue.hashes[key] = row
		catalogue.hashOrder = append(catalogue.hashOrder, row)
	}
	catalogue.hashOrder = orderHashRows(catalogue.hashOrder)
	if err := validateTransition(transition); err != nil {
		return nil, err
	}
	catalogue.transition = transition
	for _, row := range libraries.Libraries {
		if err := validateMetadata("library "+row.Name, row.Source, row.ConfirmedOn); err != nil {
			return nil, err
		}
		if row.PURLType == "" || row.Name == "" || len(row.Capabilities) == 0 {
			return nil, fmt.Errorf("library row has incomplete identity or capability")
		}
		if row.VersionExtract != "" {
			pattern, err := regexp.Compile(row.VersionExtract)
			if err != nil || pattern.NumSubexp() != 1 {
				return nil, fmt.Errorf("library %q has invalid version_extract pattern", row.Name)
			}
		}
		for _, capability := range row.Capabilities {
			if err := validateMetadata("library capability "+row.Name, capability.Source, capability.ConfirmedOn); err != nil {
				return nil, err
			}
			if err := validateLibraryCapability(row.Name, capability, canonicalAlgorithms); err != nil {
				return nil, err
			}
		}
		key := libraryKey(row.PURLType, row.Name)
		if _, exists := catalogue.libraries[key]; exists {
			return nil, fmt.Errorf("duplicate library row %q", key)
		}
		catalogue.libraries[key] = cloneLibrary(row)
	}
	for _, row := range signing.Signing {
		if len(row.Schemes) > 0 && row.Basis == "policy" {
			return nil, fmt.Errorf("signing mode %q with schemes cannot use a policy basis", row.Mode)
		}
		if err := validatePolicyMetadata("signing mode "+row.Mode, row.Basis, row.Source, row.ConfirmedOn); err != nil {
			return nil, err
		}
		if row.Mode == "" || row.NoteTemplate == "" {
			return nil, fmt.Errorf("signing row has incomplete identity or note")
		}
		for _, scheme := range row.Schemes {
			if scheme.Algorithm == "" || scheme.Hash == "" || scheme.Role == "" {
				return nil, fmt.Errorf("signing mode %q has an incomplete scheme", row.Mode)
			}
			if _, ok := catalogue.AlgorithmByName(scheme.Algorithm); !ok {
				return nil, fmt.Errorf("signing mode %q scheme %q has no algorithm descriptor", row.Mode, scheme.Algorithm)
			}
			if err := validateMetadata("signing scheme "+scheme.Algorithm, scheme.Source, scheme.ConfirmedOn); err != nil {
				return nil, err
			}
		}
		key := normalize(row.Mode)
		if _, exists := catalogue.signing[key]; exists {
			return nil, fmt.Errorf("duplicate signing mode %q", row.Mode)
		}
		catalogue.signing[key] = cloneSigningRow(row.SigningRow)
	}
	for _, note := range doc.Notes {
		if err := validatePolicyMetadata("note "+note.Code, note.Basis, note.Source, note.ConfirmedOn); err != nil {
			return nil, err
		}
		if note.Code == "" || note.Text == "" {
			return nil, fmt.Errorf("catalogue note has incomplete identity or text")
		}
		if _, exists := catalogue.notes[note.Code]; exists {
			return nil, fmt.Errorf("duplicate catalogue note %q", note.Code)
		}
		catalogue.notes[note.Code] = note.Text
	}
	if catalogue.bundle.MinCertificates < 1 || catalogue.bundle.MinCAFraction <= 0 || catalogue.bundle.MinCAFraction > 1 {
		return nil, fmt.Errorf("bundle thresholds are invalid")
	}
	return catalogue, nil
}

func readCatalogueFile(name string, target any) error {
	contents, err := catalogueData.ReadFile(name)
	if err != nil {
		return fmt.Errorf("read embedded catalogue file %s: %w", name, err)
	}
	if err := json.Unmarshal(contents, target); err != nil {
		return fmt.Errorf("decode embedded catalogue file %s: %w", name, err)
	}
	return nil
}

func validateTransition(transition transitionDocument) error {
	if transition.Source == "" || transition.SourceStatus == "" || transition.SourceURL == "" {
		return fmt.Errorf("transition source metadata is incomplete")
	}
	if _, err := time.Parse("2006-01-02", transition.SourceDate); err != nil {
		return fmt.Errorf("transition source date is invalid: %w", err)
	}
	if err := validateMetadata("transition", transition.SourceURL, transition.ConfirmedOn); err != nil {
		return err
	}
	if len(transition.Bands) == 0 || len(transition.AppliesToClasses) == 0 {
		return fmt.Errorf("transition bands and classes are required")
	}
	for _, band := range transition.Bands {
		if band.ID == "" || band.Usage == "" || band.MinBits < 1 || (band.MaxBits != 0 && band.MaxBits < band.MinBits) {
			return fmt.Errorf("transition band has invalid bounds or identity")
		}
		if err := validateMetadata("transition band "+band.ID, band.Source, band.ConfirmedOn); err != nil {
			return err
		}
	}
	return nil
}

func validateMetadata(label, source, confirmedOn string) error {
	if strings.TrimSpace(source) == "" {
		return fmt.Errorf("%s has no source", label)
	}
	if _, err := time.Parse("2006-01-02", confirmedOn); err != nil {
		return fmt.Errorf("%s has invalid confirmation date %q", label, confirmedOn)
	}
	return nil
}

func validatePolicyMetadata(label, basis, source, confirmedOn string) error {
	if basis == "policy" {
		if source != "" || confirmedOn != "" {
			return fmt.Errorf("%s has both a policy basis and external metadata", label)
		}
		return nil
	}
	if basis != "" {
		return fmt.Errorf("%s has unsupported basis %q", label, basis)
	}
	return validateMetadata(label, source, confirmedOn)
}

func (c *Catalogue) addAlgorithmName(name string, descriptor model.AlgorithmDescriptor) error {
	key := normalize(name)
	if key == "" {
		return fmt.Errorf("algorithm alias is empty")
	}
	if _, exists := c.algorithmNames[key]; exists {
		return fmt.Errorf("duplicate algorithm name or alias %q", name)
	}
	c.algorithmNames[key] = descriptor
	return nil
}

func validCryptoClass(class model.CryptoClass) bool {
	switch class {
	case model.CryptoClassPostQuantum, model.CryptoClassHybrid, model.CryptoClassClassicalInterim,
		model.CryptoClassClassicalPriority, model.CryptoClassDeprecated, model.CryptoClassUnclassified,
		model.CryptoClassNone:
		return true
	default:
		return false
	}
}

func validCryptoAssetKind(kind model.CryptoAssetKind) bool {
	switch kind {
	case model.CryptoAssetCertificate, model.CryptoAssetPrivateKey, model.CryptoAssetPublicKey,
		model.CryptoAssetParameters, model.CryptoAssetCertificateBundle, model.CryptoAssetLibrary,
		model.CryptoAssetSigningScheme, model.CryptoAssetProtocol:
		return true
	default:
		return false
	}
}

func validCryptoUsage(usage model.CryptoUsage) bool {
	switch usage {
	case model.CryptoUsageSignature, model.CryptoUsageKeyExchange, model.CryptoUsageUndetermined,
		model.CryptoUsageNotApplicable, usageAny:
		return true
	default:
		return false
	}
}

func validCatalogueSeverity(severity string) bool {
	switch severity {
	case severityPass, model.SeverityCritical, model.SeverityHigh, model.SeverityMedium, model.SeverityLow, model.SeverityInfo:
		return true
	default:
		return false
	}
}

func validPrimitive(primitive string) bool {
	switch primitive {
	case "drbg", "mac", "block-cipher", "stream-cipher", "signature", "hash", AlgorithmPrimitivePKE, "xof",
		"kdf", AlgorithmPrimitiveKeyAgreement, "kem", "ae", "combiner", "other", "unknown":
		return true
	default:
		return false
	}
}

func validateLibraryCapability(name string, capability LibraryCapability, canonicalAlgorithms map[string]string) error {
	if capability.Version == "" || capability.Evidence == "" {
		return fmt.Errorf("library capability %q has incomplete version or evidence", name)
	}
	if capability.PQCapable != "yes" && capability.PQCapable != "no" && capability.PQCapable != "unknown" {
		return fmt.Errorf("library capability %q has invalid pq_capable %q", name, capability.PQCapable)
	}
	if capability.PQCapable == "yes" && len(capability.Provides) == 0 {
		return fmt.Errorf("positive library capability %q provides no algorithms", name)
	}
	if capability.PQCapable == "no" {
		if capability.VersionUpper == "" {
			return fmt.Errorf("negative library capability %q has no confirmed upper version", name)
		}
		if len(capability.Provides) > 0 {
			return fmt.Errorf("negative library capability %q lists provided algorithms", name)
		}
	}
	if _, err := compareVersions(capability.Version, capability.Version); err != nil {
		return fmt.Errorf("library capability %q has invalid lower version %q", name, capability.Version)
	}
	if capability.VersionUpper != "" {
		comparison, err := compareVersions(capability.Version, capability.VersionUpper)
		if err != nil || comparison > 0 {
			return fmt.Errorf("library capability %q has invalid version range %q..%q", name, capability.Version, capability.VersionUpper)
		}
	}
	seen := make(map[string]bool, len(capability.Provides))
	for _, provided := range capability.Provides {
		canonical, exists := canonicalAlgorithms[normalize(provided)]
		if !exists || canonical != provided {
			return fmt.Errorf("library capability %q provides non-catalogue algorithm %q", name, provided)
		}
		if seen[provided] {
			return fmt.Errorf("library capability %q repeats provided algorithm %q", name, provided)
		}
		seen[provided] = true
	}
	return nil
}

func orderHashRows(rows []hashRow) []hashRow {
	ordered := append([]hashRow(nil), rows...)
	sort.Slice(ordered, func(i, j int) bool {
		left := normalizeHash(ordered[i].Name)
		right := normalizeHash(ordered[j].Name)
		if len(left) != len(right) {
			return len(left) > len(right)
		}
		return left < right
	})
	return ordered
}

func compareVersions(left, right string) (int, error) {
	leftCore, leftPre, err := splitVersion(left)
	if err != nil {
		return 0, err
	}
	rightCore, rightPre, err := splitVersion(right)
	if err != nil {
		return 0, err
	}
	for i := 0; i < len(leftCore) || i < len(rightCore); i++ {
		leftPart, rightPart := "0", "0"
		if i < len(leftCore) {
			leftPart = leftCore[i]
		}
		if i < len(rightCore) {
			rightPart = rightCore[i]
		}
		leftNumber, _ := new(big.Int).SetString(leftPart, 10)
		rightNumber, _ := new(big.Int).SetString(rightPart, 10)
		if comparison := leftNumber.Cmp(rightNumber); comparison != 0 {
			return comparison, nil
		}
	}
	if leftPre == "" && rightPre != "" {
		return 1, nil
	}
	if leftPre != "" && rightPre == "" {
		return -1, nil
	}
	if leftPre == "" {
		return 0, nil
	}
	return comparePrerelease(leftPre, rightPre), nil
}

func splitVersion(version string) ([]string, string, error) {
	version = strings.TrimPrefix(strings.TrimSpace(version), "v")
	version = strings.TrimPrefix(version, "V")
	if version == "" {
		return nil, "", fmt.Errorf("version is empty")
	}
	if strings.Count(version, "+") > 1 {
		return nil, "", fmt.Errorf("version has multiple build separators")
	}
	version = strings.SplitN(version, "+", 2)[0]
	parts := strings.SplitN(version, "-", 2)
	core, prerelease := parts[0], ""
	if len(parts) == 2 {
		prerelease = parts[1]
		if prerelease == "" {
			return nil, "", fmt.Errorf("version has empty prerelease")
		}
	}
	coreParts := strings.Split(core, ".")
	for _, part := range coreParts {
		if part == "" {
			return nil, "", fmt.Errorf("version has empty numeric component")
		}
		if _, ok := new(big.Int).SetString(part, 10); !ok {
			return nil, "", fmt.Errorf("version has non-numeric component %q", part)
		}
	}
	return coreParts, prerelease, nil
}

func comparePrerelease(left, right string) int {
	leftParts, rightParts := strings.Split(left, "."), strings.Split(right, ".")
	for i := 0; i < len(leftParts) || i < len(rightParts); i++ {
		if i == len(leftParts) {
			return -1
		}
		if i == len(rightParts) {
			return 1
		}
		leftPart, rightPart := leftParts[i], rightParts[i]
		leftNumber, leftNumeric := new(big.Int).SetString(leftPart, 10)
		rightNumber, rightNumeric := new(big.Int).SetString(rightPart, 10)
		switch {
		case leftNumeric && rightNumeric:
			if comparison := leftNumber.Cmp(rightNumber); comparison != 0 {
				return comparison
			}
		case leftNumeric:
			return -1
		case rightNumeric:
			return 1
		case leftPart < rightPart:
			return -1
		case leftPart > rightPart:
			return 1
		}
	}
	return 0
}

func normalize(value string) string {
	return strings.ToLower(strings.TrimSpace(value))
}

func normalizeHash(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	return strings.NewReplacer("-", "", "_", "", " ", "").Replace(value)
}

func libraryKey(purlType, name string) string {
	return normalize(purlType) + ":" + normalize(name)
}

// Version returns the version of the embedded rule catalogue.
func (c *Catalogue) Version() string {
	return c.version
}

// Rule returns a copy of the catalogue rule identified by id.
func (c *Catalogue) Rule(id string) (Rule, bool) {
	rule, ok := c.rules[id]
	return cloneRule(rule), ok
}

// Rules returns independent copies of the catalogue rules in rule-ID order.
func (c *Catalogue) Rules() []Rule {
	if c == nil {
		return nil
	}
	rules := make([]Rule, 0, len(c.rules))
	for _, rule := range c.rules {
		rules = append(rules, cloneRule(rule))
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i].ID < rules[j].ID })
	return rules
}

// RulesForClass returns independent copies of rules with the requested class.
func (c *Catalogue) RulesForClass(class model.CryptoClass) []Rule {
	var rules []Rule
	for _, rule := range c.Rules() {
		if rule.Class == class {
			rules = append(rules, rule)
		}
	}
	return rules
}

// AlgorithmByOID returns the descriptor registered for a dotted object identifier.
func (c *Catalogue) AlgorithmByOID(oid string) (model.AlgorithmDescriptor, bool) {
	descriptor, ok := c.algorithmOIDs[strings.TrimSpace(oid)]
	return descriptor, ok
}

// AlgorithmByName returns the descriptor registered for a canonical name or alias.
func (c *Catalogue) AlgorithmByName(name string) (model.AlgorithmDescriptor, bool) {
	if descriptor, ok := c.algorithmNames[normalize(name)]; ok {
		return descriptor, true
	}
	prefix, value, found := strings.Cut(strings.ToUpper(strings.TrimSpace(name)), "-")
	if found && (prefix == "RSA" || prefix == "DH") {
		bits, err := strconv.Atoi(value)
		if err == nil && bits > 0 {
			if prefix == "RSA" {
				return c.RSA(bits), true
			}
			return c.DH(bits), true
		}
	}
	return model.AlgorithmDescriptor{}, false
}

// RSA returns an RSA descriptor classified by its key size band.
func (c *Catalogue) RSA(bits int) model.AlgorithmDescriptor {
	return c.sizedDescriptor("RSA", AlgorithmFamilyRSA, AlgorithmPrimitivePKE, "", bits, c.rsaSizeBands)
}

// DH returns a finite-field Diffie-Hellman descriptor classified by its key size band.
func (c *Catalogue) DH(bits int) model.AlgorithmDescriptor {
	return c.sizedDescriptor("DH", AlgorithmFamilyDiffieHellman, AlgorithmPrimitiveKeyAgreement, "", bits, c.dhSizeBands)
}

func (c *Catalogue) sizedDescriptor(name, family, primitive, oid string, bits int, bands []sizeBand) model.AlgorithmDescriptor {
	descriptor := model.AlgorithmDescriptor{
		Name: name + "-" + strconv.Itoa(bits), Family: family, KeyBits: bits,
		OID: oid, Primitive: primitive, Class: model.CryptoClassUnclassified,
	}
	if bits <= 0 {
		return descriptor
	}
	for _, band := range bands {
		if bits >= band.MinKeyBits && (band.MaxKeyBits == 0 || bits <= band.MaxKeyBits) {
			descriptor.Class = band.Class
			descriptor.ClassicalSecurityBits = band.ClassicalSecurityBits
			return descriptor
		}
	}
	return descriptor
}

// EC returns the descriptor for a named elliptic curve or its named-curve OID.
func (c *Catalogue) EC(curve string) (model.AlgorithmDescriptor, bool) {
	if descriptor, ok := c.AlgorithmByName(curve); ok && descriptor.Curve != "" {
		return descriptor, true
	}
	if descriptor, ok := c.AlgorithmByOID(curve); ok && descriptor.Curve != "" {
		return descriptor, true
	}
	return model.AlgorithmDescriptor{}, false
}

// SignatureAlgorithm returns a descriptor rated from the hash named by the signature algorithm.
func (c *Catalogue) SignatureAlgorithm(name string) model.AlgorithmDescriptor {
	descriptor := model.AlgorithmDescriptor{
		Name: name, Family: "signature", Primitive: "signature", Class: model.CryptoClassUnclassified,
	}
	normalizedName := normalizeHash(name)
	for _, hash := range c.hashOrder {
		if strings.Contains(normalizedName, normalizeHash(hash.Name)) {
			descriptor.ClassicalSecurityBits = hash.ClassicalSecurityBits
			descriptor.Class = hash.Class
			break
		}
	}
	return descriptor
}

// SignatureHashDeprecated reports whether a hash is marked deprecated in the catalogue.
func (c *Catalogue) SignatureHashDeprecated(hash string) bool {
	row, ok := c.hashes[normalizeHash(hash)]
	return ok && row.Deprecated
}

// Transition selects dates by classical security strength, usage and asset class.
func (c *Catalogue) Transition(classicalBits int, usage model.CryptoUsage, class model.CryptoClass) *model.TransitionDates {
	if classicalBits <= 0 || !containsClass(c.transition.AppliesToClasses, class) {
		return nil
	}
	var matching []transitionBand
	for _, band := range c.transition.Bands {
		if classicalBits >= band.MinBits && (band.MaxBits == 0 || classicalBits <= band.MaxBits) {
			matching = append(matching, band)
		}
	}
	if len(matching) == 0 {
		return nil
	}
	var selected *transitionBand
	if usage == model.CryptoUsageSignature || usage == model.CryptoUsageKeyExchange {
		for i := range matching {
			if matching[i].Usage == string(usage) {
				selected = &matching[i]
				break
			}
		}
	}
	if selected == nil {
		for i := range matching {
			if matching[i].Usage == string(usageAny) {
				selected = &matching[i]
				break
			}
		}
	}
	if selected == nil && usage == model.CryptoUsageUndetermined {
		for i := range matching {
			if selected == nil || earlierDisallowed(matching[i], *selected) {
				selected = &matching[i]
			}
		}
	}
	if selected == nil || (selected.DeprecatedAfter == 0 && selected.DisallowedAfter == 0) {
		return nil
	}
	return &model.TransitionDates{
		Source: c.transition.Source, SourceStatus: c.transition.SourceStatus,
		DeprecatedAfter: selected.DeprecatedAfter, DisallowedAfter: selected.DisallowedAfter,
	}
}

func earlierDisallowed(left, right transitionBand) bool {
	if left.DisallowedAfter == 0 {
		return false
	}
	return right.DisallowedAfter == 0 || left.DisallowedAfter < right.DisallowedAfter
}

func containsClass(classes []model.CryptoClass, target model.CryptoClass) bool {
	for _, class := range classes {
		if class == target {
			return true
		}
	}
	return false
}

// Library returns the catalogue row for a package type and name.
func (c *Catalogue) Library(purlType, name string) (LibraryRow, bool) {
	row, ok := c.libraries[libraryKey(purlType, name)]
	return cloneLibrary(row), ok
}

// CapabilityForVersion returns the most specific capability row that covers a version.
// The version lower bound and optional upper bound are both inclusive; each row's Provides
// slice is complete for the selected range.
func (row LibraryRow) CapabilityForVersion(version string) (LibraryCapability, bool) {
	if row.VersionExtract != "" {
		pattern, err := regexp.Compile(row.VersionExtract)
		if err != nil {
			return LibraryCapability{}, false
		}
		match := pattern.FindStringSubmatch(version)
		if len(match) != 2 {
			return LibraryCapability{}, false
		}
		version = match[1]
	}
	var selected *LibraryCapability
	for i := range row.Capabilities {
		capability := &row.Capabilities[i]
		lowerComparison, err := compareVersions(version, capability.Version)
		if err != nil || lowerComparison < 0 {
			continue
		}
		if capability.VersionUpper != "" {
			upperComparison, err := compareVersions(version, capability.VersionUpper)
			if err != nil || upperComparison > 0 {
				continue
			}
		}
		if selected == nil {
			selected = capability
			continue
		}
		if comparison, err := compareVersions(capability.Version, selected.Version); err == nil && comparison > 0 {
			selected = capability
		}
	}
	if selected == nil {
		return LibraryCapability{}, false
	}
	result := *selected
	result.Provides = append([]string(nil), selected.Provides...)
	return result, true
}

// Signing returns the catalogue row for a signing mode.
func (c *Catalogue) Signing(mode string) (SigningRow, bool) {
	row, ok := c.signing[normalize(mode)]
	return cloneSigningRow(row), ok
}

// Bundle returns the certificate bundle grouping thresholds.
func (c *Catalogue) Bundle() BundleSettings {
	return c.bundle
}

// ScopeLists returns copies of the public scope lists.
func (c *Catalogue) ScopeLists() ScopeLists {
	return cloneScope(c.scope)
}

// TransitionSource returns the transition source, status and publication date.
func (c *Catalogue) TransitionSource() string {
	return c.transition.Source + ", " + c.transition.SourceStatus + ", " + c.transition.SourceDate
}

// NoteText returns the public note text for a catalogue note code.
func (c *Catalogue) NoteText(code string) string {
	return c.notes[code]
}

func cloneRule(rule Rule) Rule {
	rule.AppliesTo = append([]model.CryptoAssetKind(nil), rule.AppliesTo...)
	rule.Usage = append([]model.CryptoUsage(nil), rule.Usage...)
	return rule
}

func cloneLibrary(row LibraryRow) LibraryRow {
	row.Capabilities = append([]LibraryCapability(nil), row.Capabilities...)
	for i := range row.Capabilities {
		row.Capabilities[i].Provides = append([]string(nil), row.Capabilities[i].Provides...)
	}
	return row
}

func cloneSigningRow(row SigningRow) SigningRow {
	row.Schemes = append([]SigningScheme(nil), row.Schemes...)
	return row
}

func cloneScope(scope ScopeLists) ScopeLists {
	scope.Checked = append([]string(nil), scope.Checked...)
	scope.RecordedNotParsed = append([]string(nil), scope.RecordedNotParsed...)
	scope.NotChecked = append([]string(nil), scope.NotChecked...)
	scope.Limits = append([]string(nil), scope.Limits...)
	scope.DoesNotProve = append([]string(nil), scope.DoesNotProve...)
	return scope
}
