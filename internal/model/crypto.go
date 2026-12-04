package model

import (
	"encoding/json"
	"strings"
)

// CryptoAssetKind identifies the kind of cryptographic asset in an inventory.
type CryptoAssetKind string

const (
	CryptoAssetCertificate       CryptoAssetKind = "certificate"
	CryptoAssetPrivateKey        CryptoAssetKind = "private-key"
	CryptoAssetPublicKey         CryptoAssetKind = "public-key"
	CryptoAssetParameters        CryptoAssetKind = "parameters"
	CryptoAssetCertificateBundle CryptoAssetKind = "certificate-bundle"
	CryptoAssetLibrary           CryptoAssetKind = "library"
	CryptoAssetSigningScheme     CryptoAssetKind = "signing-scheme"
	CryptoAssetProtocol          CryptoAssetKind = "protocol"
)

// CryptoClass is the catalogue classification assigned to a cryptographic asset.
type CryptoClass string

const (
	CryptoClassPostQuantum       CryptoClass = "post-quantum"
	CryptoClassHybrid            CryptoClass = "hybrid"
	CryptoClassClassicalInterim  CryptoClass = "classical-interim"
	CryptoClassClassicalPriority CryptoClass = "classical-priority"
	CryptoClassDeprecated        CryptoClass = "deprecated"
	CryptoClassUnclassified      CryptoClass = "unclassified"
	CryptoClassNone              CryptoClass = "none"
)

// CryptoUsage describes the purpose assigned to a cryptographic asset.
type CryptoUsage string

const (
	CryptoUsageSignature     CryptoUsage = "signature"
	CryptoUsageKeyExchange   CryptoUsage = "key-exchange"
	CryptoUsageUndetermined  CryptoUsage = "undetermined"
	CryptoUsageNotApplicable CryptoUsage = "not-applicable"
)

// CryptoDetection describes how an inventory entry was detected.
type CryptoDetection string

const (
	CryptoDetectionParsed            CryptoDetection = "parsed"
	CryptoDetectionLibraryCapability CryptoDetection = "library-capability"
	CryptoDetectionBuildInfo         CryptoDetection = "build-info"
	CryptoDetectionDeclared          CryptoDetection = "declared"
)

// CryptoNoteCode identifies a catalogue note attached to an inventory entry.
type CryptoNoteCode string

const (
	CryptoNoteUsageUndetermined           CryptoNoteCode = "usage-undetermined"
	CryptoNoteSizeUnknown                 CryptoNoteCode = "size-unknown"
	CryptoNoteSignerKeySizeUnknown        CryptoNoteCode = "signer-key-size-unknown"
	CryptoNoteEncrypted                   CryptoNoteCode = "encrypted"
	CryptoNoteNotParsed                   CryptoNoteCode = "not-parsed"
	CryptoNoteContainerNotRead            CryptoNoteCode = "container-not-read"
	CryptoNoteSelfSignedSignatureNotRated CryptoNoteCode = "self-signed-signature-not-rated"
	CryptoNoteDetectionNotImplemented     CryptoNoteCode = "detection-not-implemented"
)

// FingerprintScheme identifies how an asset fingerprint was computed.
type FingerprintScheme string

const (
	FingerprintSchemeSHA256Cert   FingerprintScheme = "sha256-cert"
	FingerprintSchemeSHA256SPKI   FingerprintScheme = "sha256-spki"
	FingerprintSchemeSHA256Params FingerprintScheme = "sha256-params"
	FingerprintSchemeSHA256Bundle FingerprintScheme = "sha256-bundle"
	FingerprintSchemeNone         FingerprintScheme = "none"
)

// SkippedFileReason describes why a file was not inspected.
type SkippedFileReason string

const (
	SkippedFileReasonOverSizeLimit SkippedFileReason = "over-size-limit"
	SkippedFileReasonParserPanic   SkippedFileReason = "parser-panic"
	SkippedFileReasonUnreadable    SkippedFileReason = "unreadable"
	SkippedFileReasonNotRecognised SkippedFileReason = "not-recognised"
	SkippedFileReasonBlockLimit    SkippedFileReason = "block-limit"
	SkippedFileReasonBlockTooLarge SkippedFileReason = "block-too-large"
)

// AlgorithmDescriptor describes an algorithm without assigning it a usage.
type AlgorithmDescriptor struct {
	Name                  string      `json:"name"`
	Family                string      `json:"family"`
	ParameterSet          string      `json:"parameter_set,omitempty"`
	Curve                 string      `json:"curve,omitempty"`
	KeyBits               int         `json:"key_bits,omitempty"`
	OID                   string      `json:"oid,omitempty"`
	Primitive             string      `json:"primitive"`
	ClassicalSecurityBits int         `json:"classical_security_bits,omitempty"`
	NISTQuantumLevel      int         `json:"nist_quantum_level"`
	Class                 CryptoClass `json:"class"`
}

// TransitionDates contains guidance dates for one asset.
type TransitionDates struct {
	Source          string `json:"source"`
	SourceStatus    string `json:"source_status"`
	DeprecatedAfter int    `json:"deprecated_after,omitempty"`
	DisallowedAfter int    `json:"disallowed_after,omitempty"`
}

// RuleRef identifies a version of a catalogue rule.
type RuleRef struct {
	ID      string `json:"id"`
	Version int    `json:"version"`
}

// Classification records the rating and matching rule for an asset.
type Classification struct {
	Class       CryptoClass      `json:"class"`
	Usage       CryptoUsage      `json:"usage"`
	Rule        *RuleRef         `json:"rule,omitempty"`
	Severity    string           `json:"severity,omitempty"`
	Transition  *TransitionDates `json:"transition,omitempty"`
	AlsoMatched []RuleRef        `json:"also_matched,omitempty"`
	Notes       []CryptoNoteCode `json:"notes,omitempty"`
}

// Fingerprint identifies an asset without retaining key bytes.
type Fingerprint struct {
	Scheme FingerprintScheme `json:"scheme"`
	Value  string            `json:"value,omitempty"`
	Reason CryptoNoteCode    `json:"reason,omitempty"`
}

// Occurrence identifies a location where an asset was found.
type Occurrence struct {
	Path string `json:"path"`
	Line int    `json:"line,omitempty"`
}

// CertificateInfo contains public certificate fields.
type CertificateInfo struct {
	Subject         string   `json:"subject"`
	Issuer          string   `json:"issuer"`
	NotBefore       string   `json:"not_before"`
	NotAfter        string   `json:"not_after"`
	IsCA            bool     `json:"is_ca"`
	SelfSigned      bool     `json:"self_signed"`
	KeyUsage        []string `json:"key_usage,omitempty"`
	Format          string   `json:"format"`
	SPKIFingerprint string   `json:"spki_fingerprint,omitempty"`
}

// KeyInfo describes a key's shape without retaining its value.
type KeyInfo struct {
	Type      string `json:"type"`
	Format    string `json:"format"`
	Encrypted bool   `json:"encrypted"`
	SizeBits  int    `json:"size_bits,omitempty"`
}

// NameCount records a named count in a bundle summary.
type NameCount struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// BundleInfo summarizes the certificates in a bundle.
type BundleInfo struct {
	Count             int         `json:"count"`
	Unparsed          int         `json:"unparsed"`
	ByAlgorithm       []NameCount `json:"by_algorithm"`
	ByClass           []NameCount `json:"by_class"`
	DeprecatedMembers int         `json:"deprecated_members"`
	EarliestNotAfter  string      `json:"earliest_not_after,omitempty"`
	FileSHA256        string      `json:"file_sha256"`
}

// MarshalJSON serializes nil bundle count lists as empty arrays.
func (b BundleInfo) MarshalJSON() ([]byte, error) {
	type bundle BundleInfo
	if b.ByAlgorithm == nil {
		b.ByAlgorithm = []NameCount{}
	}
	if b.ByClass == nil {
		b.ByClass = []NameCount{}
	}
	return json.Marshal(bundle(b))
}

// LibraryInfo records a crypto library and its capability.
type LibraryInfo struct {
	PURL      string   `json:"purl"`
	Version   string   `json:"version"`
	PQCapable string   `json:"pq_capable"`
	Provides  []string `json:"provides,omitempty"`
	Evidence  string   `json:"evidence"`
}

// AlgorithmHash records an algorithm and hash pair.
type AlgorithmHash struct {
	Algorithm string `json:"algorithm"`
	Hash      string `json:"hash"`
}

// SigningInfo describes the tool's signing mode.
type SigningInfo struct {
	Mode       string          `json:"mode"`
	Configured bool            `json:"configured"`
	Performed  bool            `json:"performed"`
	Schemes    []AlgorithmHash `json:"schemes,omitempty"`
	Note       string          `json:"note"`
}

// CryptoAsset is one entry in a cryptographic inventory.
type CryptoAsset struct {
	Ref                string               `json:"ref"`
	Kind               CryptoAssetKind      `json:"kind"`
	Name               string               `json:"name"`
	Algorithm          *AlgorithmDescriptor `json:"algorithm,omitempty"`
	SignatureAlgorithm string               `json:"signature_algorithm,omitempty"`
	Fingerprint        Fingerprint          `json:"fingerprint"`
	Certificate        *CertificateInfo     `json:"certificate,omitempty"`
	Key                *KeyInfo             `json:"key,omitempty"`
	Bundle             *BundleInfo          `json:"bundle,omitempty"`
	Library            *LibraryInfo         `json:"library,omitempty"`
	Signing            *SigningInfo         `json:"signing,omitempty"`
	Classification     Classification       `json:"classification"`
	Occurrences        []Occurrence         `json:"occurrences,omitempty"`
	Detection          CryptoDetection      `json:"detection"`
}

// SkippedFile records a file that was not inspected.
type SkippedFile struct {
	Path   string            `json:"path"`
	Reason SkippedFileReason `json:"reason"`
}

// BackendInfo identifies the parser backend.
type BackendInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// ScopeStatement describes what an inventory run covered.
type ScopeStatement struct {
	Checked            []string    `json:"checked"`
	RecordedNotParsed  []string    `json:"recorded_not_parsed"`
	NotChecked         []string    `json:"not_checked"`
	Limits             []string    `json:"limits"`
	DoesNotProve       []string    `json:"does_not_prove"`
	TransitionSentence string      `json:"transition_sentence"`
	TransitionSource   string      `json:"transition_source"`
	CatalogueVersion   string      `json:"catalogue_version"`
	Backend            BackendInfo `json:"backend"`
}

// MarshalJSON serializes nil scope lists as empty arrays.
func (s ScopeStatement) MarshalJSON() ([]byte, error) {
	type scope ScopeStatement
	if s.Checked == nil {
		s.Checked = []string{}
	}
	if s.RecordedNotParsed == nil {
		s.RecordedNotParsed = []string{}
	}
	if s.NotChecked == nil {
		s.NotChecked = []string{}
	}
	if s.Limits == nil {
		s.Limits = []string{}
	}
	if s.DoesNotProve == nil {
		s.DoesNotProve = []string{}
	}
	return json.Marshal(scope(s))
}

// Text renders the scope statement as seven public lines.
func (s ScopeStatement) Text() string {
	lines := []string{
		"Checked: " + strings.Join(s.Checked, "; ") + ".",
		"Recorded, not parsed: " + strings.Join(s.RecordedNotParsed, "; ") + ". These are listed with the algorithm not determined.",
		"Not checked: " + strings.Join(s.NotChecked, "; ") + ".",
		strings.Join(s.Limits, " "),
		strings.Join(s.DoesNotProve, " "),
		strings.ReplaceAll(s.TransitionSentence, "{transition_source}", s.TransitionSource),
		"Rule catalogue " + s.CatalogueVersion + ". Parsing backend: Go standard library " + s.Backend.Version + ".",
	}
	return strings.Join(lines, "\n")
}

// CryptoInventory contains the cryptographic assets found during a scan.
type CryptoInventory struct {
	CatalogueVersion string         `json:"catalogue_version"`
	Backend          BackendInfo    `json:"backend"`
	Scope            ScopeStatement `json:"scope"`
	Assets           []CryptoAsset  `json:"assets"`
	Skipped          []SkippedFile  `json:"skipped,omitempty"`
}

// MarshalJSON ensures an empty inventory uses an empty array for assets.
func (i CryptoInventory) MarshalJSON() ([]byte, error) {
	type inventory CryptoInventory
	if i.Assets == nil {
		i.Assets = []CryptoAsset{}
	}
	return json.Marshal(inventory(i))
}
