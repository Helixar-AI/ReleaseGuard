package cbom

import (
	"embed"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/Helixar-AI/ReleaseGuard/internal/model"
)

//go:embed data/*.json
var catalogueData embed.FS

// Catalogue provides read-only lookups over the embedded crypto inventory data.
type Catalogue struct {
	version        string
	rules          map[string]Rule
	algorithms     map[string]algorithmRow
	algorithmNames map[string]model.AlgorithmDescriptor
	algorithmOIDs  map[string]model.AlgorithmDescriptor
	rsaSizeBands   []sizeBand
	dhSizeBands    []sizeBand
	hashes         map[string]hashRow
	transition     transitionDocument
	libraries      map[string]LibraryRow
	signing        map[string]SigningRow
	bundle         BundleSettings
	scope          ScopeLists
	notes          map[string]string
}

// Rule describes how a class of cryptographic assets is classified.
type Rule struct {
	ID          string                  `json:"id"`
	Version     int                     `json:"version"`
	Class       model.CryptoClass       `json:"class"`
	AppliesTo   []model.CryptoAssetKind `json:"applies_to"`
	Usage       model.CryptoUsage       `json:"usage"`
	SeverityKey string                  `json:"severity_key"`
	Title       string                  `json:"title"`
}

// LibraryRow describes confirmed algorithm support for one package family.
type LibraryRow struct {
	PURLType     string              `json:"purl_type"`
	Name         string              `json:"name"`
	Capabilities []LibraryCapability `json:"capabilities"`
	Source       string              `json:"source"`
	ConfirmedOn  string              `json:"confirmed_on"`
}

// LibraryCapability describes one version range and its known capabilities.
type LibraryCapability struct {
	Version      string   `json:"version"`
	VersionUpper string   `json:"version_upper,omitempty"`
	PQCapable    string   `json:"pq_capable"`
	Provides     []string `json:"provides,omitempty"`
	Evidence     string   `json:"evidence"`
	Source       string   `json:"source"`
	ConfirmedOn  string   `json:"confirmed_on"`
}

// SigningRow describes what a configured signing mode reports about signatures.
type SigningRow struct {
	ProducesSignature bool                  `json:"produces_signature"`
	Schemes           []model.AlgorithmHash `json:"schemes"`
	NoteTemplate      string                `json:"note_template"`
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
	Version string     `json:"version"`
	Rules   []ruleData `json:"rules"`
	Notes   []noteData `json:"notes"`
	Bundle  bundleData `json:"bundle"`
	Scope   scopeData  `json:"scope"`
}

type ruleData struct {
	Rule
	Source      string `json:"source"`
	ConfirmedOn string `json:"confirmed_on"`
}

type noteData struct {
	Code        string `json:"code"`
	Text        string `json:"text"`
	Source      string `json:"source"`
	ConfirmedOn string `json:"confirmed_on"`
}

type bundleData struct {
	MinCertificates int     `json:"min_certificates"`
	MinCAFraction   float64 `json:"min_ca_fraction"`
	Source          string  `json:"source"`
	ConfirmedOn     string  `json:"confirmed_on"`
}

type scopeData struct {
	ScopeLists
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
	return newCatalogue(doc, algorithms)
}

func newCatalogue(doc catalogueDocument, algorithms algorithmDocument) (*Catalogue, error) {
	if strings.TrimSpace(doc.Version) == "" {
		return nil, fmt.Errorf("catalogue version is required")
	}
	if err := validateMetadata("bundle settings", doc.Bundle.Source, doc.Bundle.ConfirmedOn); err != nil {
		return nil, err
	}
	if err := validateMetadata("scope lists", doc.Scope.Source, doc.Scope.ConfirmedOn); err != nil {
		return nil, err
	}
	if len(doc.Scope.Checked) == 0 || len(doc.Scope.RecordedNotParsed) == 0 || len(doc.Scope.NotChecked) == 0 ||
		len(doc.Scope.Limits) == 0 || len(doc.Scope.DoesNotProve) == 0 || doc.Scope.TransitionSentence == "" {
		return nil, fmt.Errorf("catalogue scope lists are incomplete")
	}
	catalogue := &Catalogue{
		version:        doc.Version,
		rules:          make(map[string]Rule, len(doc.Rules)),
		algorithms:     make(map[string]algorithmRow, len(algorithms.Algorithms)),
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
		if err := validateMetadata("rule "+row.ID, row.Source, row.ConfirmedOn); err != nil {
			return nil, err
		}
		rule := row.Rule
		if rule.ID == "" || rule.Version < 1 || !validCryptoClass(rule.Class) || len(rule.AppliesTo) == 0 ||
			rule.Usage == "" || rule.SeverityKey == "" || rule.Title == "" {
			return nil, fmt.Errorf("rule has incomplete identity or classification")
		}
		if _, exists := catalogue.rules[rule.ID]; exists {
			return nil, fmt.Errorf("duplicate rule ID %q", rule.ID)
		}
		catalogue.rules[rule.ID] = cloneRule(rule)
	}
	if len(catalogue.rules) == 0 {
		return nil, fmt.Errorf("catalogue contains no rules")
	}
	for _, row := range algorithms.Algorithms {
		if err := validateMetadata("algorithm "+row.Name, row.Source, row.ConfirmedOn); err != nil {
			return nil, err
		}
		if row.Name == "" || row.Primitive == "" || !validCryptoClass(row.Class) {
			return nil, fmt.Errorf("algorithm has incomplete identity or classification")
		}
		if row.Detection != "implemented" && row.Detection != "not-implemented" {
			return nil, fmt.Errorf("algorithm %q has invalid detection status %q", row.Name, row.Detection)
		}
		if row.Detection == "not-implemented" && row.DetectionNote == "" {
			return nil, fmt.Errorf("algorithm %q has no detection note", row.Name)
		}
		key := normalize(row.Name)
		if _, exists := catalogue.algorithms[key]; exists {
			return nil, fmt.Errorf("duplicate algorithm name %q", row.Name)
		}
		catalogue.algorithms[key] = row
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
		catalogue.hashes[normalizeHash(row.Name)] = row
	}
	var err error
	catalogue.transition, err = loadTransition()
	if err != nil {
		return nil, err
	}
	var libraries libraryDocument
	if err := readCatalogueFile("data/libraries.json", &libraries); err != nil {
		return nil, err
	}
	for _, row := range libraries.Libraries {
		if err := validateMetadata("library "+row.Name, row.Source, row.ConfirmedOn); err != nil {
			return nil, err
		}
		if row.PURLType == "" || row.Name == "" || len(row.Capabilities) == 0 {
			return nil, fmt.Errorf("library row has incomplete identity or capability")
		}
		for _, capability := range row.Capabilities {
			if err := validateMetadata("library capability "+row.Name, capability.Source, capability.ConfirmedOn); err != nil {
				return nil, err
			}
			if capability.Version == "" || capability.PQCapable == "" || capability.Evidence == "" {
				return nil, fmt.Errorf("library capability %q has incomplete version or evidence", row.Name)
			}
		}
		key := libraryKey(row.PURLType, row.Name)
		if _, exists := catalogue.libraries[key]; exists {
			return nil, fmt.Errorf("duplicate library row %q", key)
		}
		catalogue.libraries[key] = cloneLibrary(row)
	}
	var signing signingDocument
	if err := readCatalogueFile("data/signing.json", &signing); err != nil {
		return nil, err
	}
	for _, row := range signing.Signing {
		if err := validateMetadata("signing mode "+row.Mode, row.Source, row.ConfirmedOn); err != nil {
			return nil, err
		}
		if row.Mode == "" || row.NoteTemplate == "" {
			return nil, fmt.Errorf("signing row has incomplete identity or note")
		}
		key := normalize(row.Mode)
		if _, exists := catalogue.signing[key]; exists {
			return nil, fmt.Errorf("duplicate signing mode %q", row.Mode)
		}
		catalogue.signing[key] = cloneSigningRow(row.SigningRow)
	}
	for _, note := range doc.Notes {
		if err := validateMetadata("note "+note.Code, note.Source, note.ConfirmedOn); err != nil {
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

func loadTransition() (transitionDocument, error) {
	var transition transitionDocument
	if err := readCatalogueFile("data/transition.json", &transition); err != nil {
		return transitionDocument{}, err
	}
	if transition.Source == "" || transition.SourceStatus == "" || transition.SourceURL == "" {
		return transitionDocument{}, fmt.Errorf("transition source metadata is incomplete")
	}
	if _, err := time.Parse("2006-01-02", transition.SourceDate); err != nil {
		return transitionDocument{}, fmt.Errorf("transition source date is invalid: %w", err)
	}
	if err := validateMetadata("transition", transition.SourceURL, transition.ConfirmedOn); err != nil {
		return transitionDocument{}, err
	}
	if len(transition.Bands) == 0 || len(transition.AppliesToClasses) == 0 {
		return transitionDocument{}, fmt.Errorf("transition bands and classes are required")
	}
	for _, band := range transition.Bands {
		if band.ID == "" || band.Usage == "" || band.MinBits < 1 || (band.MaxBits != 0 && band.MaxBits < band.MinBits) {
			return transitionDocument{}, fmt.Errorf("transition band has invalid bounds or identity")
		}
		if err := validateMetadata("transition band "+band.ID, band.Source, band.ConfirmedOn); err != nil {
			return transitionDocument{}, err
		}
	}
	return transition, nil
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
	return c.sizedDescriptor("RSA", "rsa", "signature", "", bits, c.rsaSizeBands)
}

// DH returns a finite-field Diffie-Hellman descriptor classified by its key size band.
func (c *Catalogue) DH(bits int) model.AlgorithmDescriptor {
	return c.sizedDescriptor("DH", "diffie-hellman", "key-agreement", "", bits, c.dhSizeBands)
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
	for key, hash := range c.hashes {
		if strings.Contains(normalizedName, key) {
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
			if matching[i].Usage == "any" {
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
	return c.notes[string(code)]
}

func cloneRule(rule Rule) Rule {
	rule.AppliesTo = append([]model.CryptoAssetKind(nil), rule.AppliesTo...)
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
	row.Schemes = append([]model.AlgorithmHash(nil), row.Schemes...)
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
