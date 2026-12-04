package cbom

import (
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/Helixar-AI/ReleaseGuard/internal/collect"
	"github.com/Helixar-AI/ReleaseGuard/internal/config"
	"github.com/Helixar-AI/ReleaseGuard/internal/model"
)

type parseResult struct {
	objects       []Parsed
	limit         string
	recognized    bool
	notRecognized bool
}

var parseFile = parseArtifactContents

type inventoryAsset struct {
	asset      model.CryptoAsset
	refPath    string
	blockIndex int
	refSuffix  string
}

type inventoryFileAsset struct {
	asset             model.CryptoAsset
	blockIndex        int
	referenceSuffix   string
	includeOccurrence bool
}

type inventoryFileResult struct {
	assets  []inventoryFileAsset
	skipped []model.SkippedFileReason
}

func Inventory(root string, artifacts []model.Artifact, cfg *config.Config, cat *Catalogue) (*model.CryptoInventory, error) {
	if cfg == nil {
		return nil, errors.New("CBOM configuration is required")
	}
	if cat == nil {
		return nil, errors.New("crypto catalogue is required")
	}
	if cfg.CBOM.MaxFileSizeMB <= 0 {
		return nil, errors.New("CBOM maximum file size must be greater than zero")
	}
	if int64(cfg.CBOM.MaxFileSizeMB) > (1<<63-1)/(1<<20)-1 {
		return nil, errors.New("CBOM maximum file size is too large")
	}
	rootInfo, err := os.Stat(root)
	if err != nil {
		return nil, fmt.Errorf("accessing inventory root: %w", err)
	}
	if !rootInfo.IsDir() {
		return nil, errors.New("inventory root must be a directory")
	}

	maxSize := int64(cfg.CBOM.MaxFileSizeMB) * (1 << 20)
	entries := make([]inventoryAsset, 0, len(artifacts))
	assetByFingerprint := make(map[string]int)
	var skipped []model.SkippedFile
	recordFileResult := func(path string, result inventoryFileResult) {
		for _, reason := range result.skipped {
			skipped = append(skipped, model.SkippedFile{Path: path, Reason: reason})
		}
		for _, item := range result.assets {
			addInventoryAsset(&entries, assetByFingerprint, item.asset, path, item.blockIndex, item.includeOccurrence, item.referenceSuffix)
		}
	}
	for _, artifact := range artifacts {
		if artifact.Kind != "" && artifact.Kind != "file" {
			continue
		}
		extension := strings.ToLower(filepath.Ext(artifact.Path))
		if isContainerExtension(extension) {
			fileResult, panicked := safelyInventoryFile(nil, false, extension, artifact.Path, artifact.SHA256, cat, cfg.CBOM.Severities)
			if panicked {
				skipped = append(skipped, model.SkippedFile{Path: artifact.Path, Reason: model.SkippedFileReasonParserPanic})
				continue
			}
			recordFileResult(artifact.Path, fileResult)
			continue
		}
		if artifact.Size > maxSize {
			skipped = append(skipped, model.SkippedFile{Path: artifact.Path, Reason: model.SkippedFileReasonOverSizeLimit})
			continue
		}
		absolute, err := inventoryPath(root, artifact.Path)
		if err != nil {
			skipped = append(skipped, model.SkippedFile{Path: artifact.Path, Reason: model.SkippedFileReasonUnreadable})
			continue
		}
		info, err := os.Stat(absolute)
		if err != nil || !info.Mode().IsRegular() {
			skipped = append(skipped, model.SkippedFile{Path: artifact.Path, Reason: model.SkippedFileReasonUnreadable})
			continue
		}
		if info.Size() > maxSize {
			skipped = append(skipped, model.SkippedFile{Path: artifact.Path, Reason: model.SkippedFileReasonOverSizeLimit})
			continue
		}
		data, oversized, err := readInventoryFile(absolute, maxSize)
		if err != nil {
			skipped = append(skipped, model.SkippedFile{Path: artifact.Path, Reason: model.SkippedFileReasonUnreadable})
			continue
		}
		if oversized {
			skipped = append(skipped, model.SkippedFile{Path: artifact.Path, Reason: model.SkippedFileReasonOverSizeLimit})
			continue
		}

		fileResult, panicked := safelyInventoryFile(data, collect.IsText(artifact.MIME), extension, artifact.Path, artifact.SHA256, cat, cfg.CBOM.Severities)
		if panicked {
			skipped = append(skipped, model.SkippedFile{Path: artifact.Path, Reason: model.SkippedFileReasonParserPanic})
			continue
		}
		recordFileResult(artifact.Path, fileResult)
	}

	for index := range entries {
		entries[index].asset.Ref = inventoryAssetReference(entries[index])
		sort.Slice(entries[index].asset.Occurrences, func(i, j int) bool {
			left, right := entries[index].asset.Occurrences[i], entries[index].asset.Occurrences[j]
			if left.Path != right.Path {
				return left.Path < right.Path
			}
			return left.Line < right.Line
		})
	}
	sort.Slice(entries, func(i, j int) bool { return assetLess(entries[i].asset, entries[j].asset) })
	sort.Slice(skipped, func(i, j int) bool {
		if skipped[i].Path != skipped[j].Path {
			return skipped[i].Path < skipped[j].Path
		}
		return skipped[i].Reason < skipped[j].Reason
	})

	assets := make([]model.CryptoAsset, len(entries))
	for index := range entries {
		assets[index] = entries[index].asset
	}
	return &model.CryptoInventory{
		CatalogueVersion: cat.Version(),
		Backend:          parserBackend(),
		Scope:            buildScope(cat),
		Assets:           assets,
		Skipped:          skipped,
	}, nil
}

func parseArtifactContents(data []byte, isText bool, extension string) parseResult {
	result := parseResult{}
	if isText {
		result.objects, result.limit = ParsePEM(data)
		result.recognized = len(result.objects) > 0
	}
	if isDERExtension(extension) && (!isText || len(result.objects) == 0) {
		if object, ok := ParseDER(data); ok {
			result.objects = append(result.objects, object)
			result.recognized = true
		}
	}
	result.notRecognized = isDERExtension(extension) && !result.recognized
	return result
}

func safelyInventoryFile(data []byte, isText bool, extension, path, fileSHA256 string, cat *Catalogue, severities config.CBOMSeverities) (result inventoryFileResult, panicked bool) {
	defer func() {
		if recover() != nil {
			result = inventoryFileResult{}
			panicked = true
		}
	}()
	if isContainerExtension(extension) {
		asset := containerAsset(extension, path, cat, severities)
		result.assets = append(result.assets, inventoryFileAsset{asset: asset, includeOccurrence: true})
		assignOccurrenceReferenceSuffixes(path, result.assets)
		return result, false
	}
	parsed := parseFile(data, isText, extension)
	if parsed.limit != "" {
		result.skipped = append(result.skipped, skippedReason(parsed.limit))
	}
	if bundle, ok := pemBundleAsset(data, parsed, fileSHA256, path, cat, severities); ok {
		result.assets = append(result.assets, inventoryFileAsset{asset: bundle, includeOccurrence: true})
		appendParsedInventoryAssets(&result, parsed.objects, path, true, cat, severities)
		assignOccurrenceReferenceSuffixes(path, result.assets)
		return result, false
	}
	if parsed.notRecognized {
		result.skipped = append(result.skipped, model.SkippedFileReasonNotRecognised)
	}
	appendParsedInventoryAssets(&result, parsed.objects, path, false, cat, severities)
	assignOccurrenceReferenceSuffixes(path, result.assets)
	return result, false
}

func appendParsedInventoryAssets(result *inventoryFileResult, objects []Parsed, path string, skipCertificates bool, cat *Catalogue, severities config.CBOMSeverities) {
	for _, object := range objects {
		if object.Kind == "" {
			continue
		}
		if skipCertificates && object.Kind == model.CryptoAssetCertificate {
			continue
		}
		blockIndex := object.Block
		asset, descriptor := assetFromParsed(object, cat, severities)
		asset.Occurrences = []model.Occurrence{{Path: path, Line: object.Line}}
		result.assets = append(result.assets, inventoryFileAsset{
			asset: asset, blockIndex: blockIndex, includeOccurrence: true,
		})
		if object.Kind == model.CryptoAssetCertificate && object.Certificate != nil && object.Certificate.SPKIFingerprint != "" {
			derived := derivedPublicKeyAsset(object, descriptor, cat, severities)
			result.assets = append(result.assets, inventoryFileAsset{
				asset: derived, blockIndex: blockIndex,
			})
		}
	}
}

func isDERExtension(extension string) bool {
	switch extension {
	case ".der", ".cer", ".crt", ".key", ".p8", ".pk8":
		return true
	default:
		return false
	}
}

func isContainerExtension(extension string) bool {
	switch extension {
	case ".p12", ".pfx", ".jks":
		return true
	default:
		return false
	}
}

func inventoryPath(root, relPath string) (string, error) {
	rootPath, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	path := filepath.Join(rootPath, filepath.FromSlash(relPath))
	rel, err := filepath.Rel(rootPath, path)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", errors.New("artifact path is outside the inventory root")
	}
	return path, nil
}

func readInventoryFile(path string, maxSize int64) ([]byte, bool, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, false, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxSize+1))
	if err != nil {
		return nil, false, err
	}
	return data, int64(len(data)) > maxSize, nil
}

func skippedReason(limit string) model.SkippedFileReason {
	switch limit {
	case "block-limit":
		return model.SkippedFileReasonBlockLimit
	case "block-too-large":
		return model.SkippedFileReasonBlockTooLarge
	default:
		return model.SkippedFileReasonNotRecognised
	}
}

func assetFromParsed(parsed Parsed, cat *Catalogue, severities config.CBOMSeverities) (model.CryptoAsset, *model.AlgorithmDescriptor) {
	descriptor, resolved := descriptorForParsed(parsed, cat)
	var algorithm *model.AlgorithmDescriptor
	if resolved {
		algorithm = &descriptor
	}
	usage := model.CryptoUsageUndetermined
	if parsed.Kind == model.CryptoAssetCertificate {
		family := ""
		if resolved {
			family = descriptor.Family
		}
		usage = UsageFromCertificate(parsed.KeyUsage, family)
	}
	classifyAlgorithm := model.AlgorithmDescriptor{}
	if resolved {
		classifyAlgorithm = descriptor
	}
	classification := Classify(parsed.Kind, classifyAlgorithm, usage, parsed.SigHash, parsed.Certificate != nil && parsed.Certificate.SelfSigned, cat, severities)
	if parsed.Note != "" {
		classification.Notes = appendUniqueNote(classification.Notes, parsed.Note)
	}
	name := "algorithm not determined"
	if resolved && descriptor.Name != "" {
		name = descriptor.Name
	}
	asset := model.CryptoAsset{
		Kind:               parsed.Kind,
		Name:               name,
		Algorithm:          algorithm,
		SignatureAlgorithm: parsed.SigAlgorithm,
		Fingerprint:        parsed.Fingerprint,
		Certificate:        parsed.Certificate,
		Classification:     classification,
		Detection:          model.CryptoDetectionParsed,
	}
	if parsed.Key != nil {
		key := *parsed.Key
		if parsed.Note == model.CryptoNoteNotParsed && parsed.Kind == model.CryptoAssetPrivateKey && strings.EqualFold(key.Type, "PRIVATE KEY") {
			key.Format = "PKCS#8"
		}
		if parsed.Note == model.CryptoNoteNotParsed && parsed.Kind == model.CryptoAssetPublicKey && strings.EqualFold(key.Type, "PUBLIC KEY") {
			key.Format = "PKIX"
		}
		asset.Key = &key
	}
	return asset, algorithm
}

func descriptorForParsed(parsed Parsed, cat *Catalogue) (model.AlgorithmDescriptor, bool) {
	if cat == nil || parsed.Note == model.CryptoNoteNotParsed || strings.TrimSpace(parsed.Family) == "" {
		return model.AlgorithmDescriptor{}, false
	}
	family := strings.ToLower(strings.TrimSpace(parsed.Family))
	switch family {
	case AlgorithmFamilyRSA:
		if parsed.Bits <= 0 {
			return model.AlgorithmDescriptor{}, false
		}
		descriptor := cat.RSA(parsed.Bits)
		return descriptor, descriptor.Family != ""
	case AlgorithmFamilyDiffieHellman:
		if parsed.Bits <= 0 {
			return model.AlgorithmDescriptor{}, false
		}
		descriptor := cat.DH(parsed.Bits)
		return descriptor, descriptor.Family != ""
	case AlgorithmFamilyECDSA:
		if parsed.Curve != "" {
			if descriptor, ok := cat.EC(parsed.Curve); ok && descriptor.Family != "" {
				return descriptor, true
			}
		}
		if parsed.OID != "" {
			descriptor, ok := cat.AlgorithmByOID(parsed.OID)
			return descriptor, ok && descriptor.Family != ""
		}
		return model.AlgorithmDescriptor{}, false
	}
	if parsed.OID != "" {
		if descriptor, ok := cat.AlgorithmByOID(parsed.OID); ok && descriptor.Family != "" {
			return descriptor, true
		}
	}
	if parsed.Key != nil && parsed.Key.Type != "" {
		if descriptor, ok := cat.AlgorithmByName(parsed.Key.Type); ok && descriptor.Family != "" {
			return descriptor, true
		}
	}
	if descriptor, ok := cat.AlgorithmByName(parsed.Family); ok && descriptor.Family != "" {
		return descriptor, true
	}
	return model.AlgorithmDescriptor{}, false
}

func derivedPublicKeyAsset(parsed Parsed, descriptor *model.AlgorithmDescriptor, cat *Catalogue, severities config.CBOMSeverities) model.CryptoAsset {
	algorithm := model.AlgorithmDescriptor{}
	var algorithmPointer *model.AlgorithmDescriptor
	if descriptor != nil {
		algorithm = *descriptor
		algorithmPointer = &algorithm
	}
	classification := Classify(model.CryptoAssetPublicKey, algorithm, model.CryptoUsageUndetermined, "", false, cat, severities)
	name := "algorithm not determined"
	keyType := "unknown"
	if descriptor != nil {
		if descriptor.Name != "" {
			name = descriptor.Name
		}
		switch descriptor.Family {
		case AlgorithmFamilyRSA:
			keyType = "RSA"
		case AlgorithmFamilyECDSA:
			keyType = "ECDSA"
		case AlgorithmFamilyEd25519:
			keyType = "Ed25519"
		default:
			if descriptor.Name != "" {
				keyType = descriptor.Name
			}
		}
	}
	return model.CryptoAsset{
		Kind:      model.CryptoAssetPublicKey,
		Name:      name,
		Algorithm: algorithmPointer,
		Fingerprint: model.Fingerprint{
			Scheme: model.FingerprintSchemeSHA256SPKI,
			Value:  parsed.Certificate.SPKIFingerprint,
		},
		Key:            &model.KeyInfo{Type: keyType, Format: "PKIX", SizeBits: algorithm.KeyBits},
		Classification: classification,
		Detection:      model.CryptoDetectionParsed,
	}
}

func containerAsset(extension, path string, cat *Catalogue, severities config.CBOMSeverities) model.CryptoAsset {
	name := "PKCS#12"
	if extension == ".jks" {
		name = "Java keystore"
	}
	note := model.CryptoNoteContainerNotRead
	classification := Classify(model.CryptoAssetPrivateKey, model.AlgorithmDescriptor{}, model.CryptoUsageUndetermined, "", false, cat, severities)
	classification.Notes = appendUniqueNote(classification.Notes, note)
	return model.CryptoAsset{
		Kind:           model.CryptoAssetPrivateKey,
		Name:           name,
		Fingerprint:    model.Fingerprint{Scheme: model.FingerprintSchemeNone, Reason: note},
		Key:            &model.KeyInfo{Type: name, Format: name},
		Classification: classification,
		Occurrences:    []model.Occurrence{{Path: path}},
		Detection:      model.CryptoDetectionDeclared,
	}
}

func assignOccurrenceReferenceSuffixes(path string, assets []inventoryFileAsset) {
	order := make([]int, len(assets))
	for index := range assets {
		order[index] = index
		assets[index].referenceSuffix = ""
	}
	sort.SliceStable(order, func(i, j int) bool {
		left, right := assets[order[i]].asset.Occurrences, assets[order[j]].asset.Occurrences
		leftLine, rightLine := 0, 0
		if len(left) > 0 {
			leftLine = left[0].Line
		}
		if len(right) > 0 {
			rightLine = right[0].Line
		}
		return leftLine < rightLine
	})
	counts := make(map[string]int, len(assets))
	for _, index := range order {
		item := &assets[index]
		if item.asset.Fingerprint.Value != "" {
			continue
		}
		base := occurrenceReference(item.asset.Kind, path, item.blockIndex)
		counts[base]++
		if counts[base] > 1 {
			item.referenceSuffix = "-" + fmt.Sprint(counts[base])
		}
	}
}

func addInventoryAsset(entries *[]inventoryAsset, indexed map[string]int, asset model.CryptoAsset, path string, blockIndex int, includeOccurrence bool, refSuffix string) {
	assetKey := ""
	if asset.Fingerprint.Value != "" {
		assetKey = string(asset.Kind) + "\x00" + string(asset.Fingerprint.Scheme) + "\x00" + asset.Fingerprint.Value
		if existing, ok := indexed[assetKey]; ok {
			entry := &(*entries)[existing]
			occurrences := entry.asset.Occurrences
			if includeOccurrence {
				occurrences = append(occurrences, asset.Occurrences...)
			}
			preferAsset := path < entry.refPath
			if path == entry.refPath && entry.asset.Bundle != nil && asset.Bundle != nil {
				preferAsset = asset.Bundle.FileSHA256 < entry.asset.Bundle.FileSHA256
			}
			if preferAsset {
				asset.Occurrences = occurrences
				entry.asset = asset
				entry.refPath = path
			} else {
				entry.asset.Occurrences = occurrences
			}
			return
		}
	}
	if !includeOccurrence {
		asset.Occurrences = nil
	}
	entry := inventoryAsset{asset: asset, refPath: path, blockIndex: blockIndex, refSuffix: refSuffix}
	*entries = append(*entries, entry)
	if assetKey != "" {
		indexed[assetKey] = len(*entries) - 1
	}
}

func fingerprintReference(kind model.CryptoAssetKind, fingerprint model.Fingerprint) string {
	return "crypto/" + string(kind) + "/" + string(fingerprint.Scheme) + ":" + fingerprint.Value
}

func occurrenceReference(kind model.CryptoAssetKind, path string, blockIndex int) string {
	return "crypto/" + string(kind) + "/none:" + url.PathEscape(filepath.ToSlash(path)) + "#" + fmt.Sprint(blockIndex)
}

func inventoryAssetReference(entry inventoryAsset) string {
	if entry.asset.Fingerprint.Value != "" {
		return fingerprintReference(entry.asset.Kind, entry.asset.Fingerprint)
	}
	return occurrenceReference(entry.asset.Kind, entry.refPath, entry.blockIndex) + entry.refSuffix
}

func assetLess(left, right model.CryptoAsset) bool {
	if left.Kind != right.Kind {
		return left.Kind < right.Kind
	}
	if left.Name != right.Name {
		return left.Name < right.Name
	}
	if left.Fingerprint.Scheme != right.Fingerprint.Scheme {
		return left.Fingerprint.Scheme < right.Fingerprint.Scheme
	}
	if left.Fingerprint.Value != right.Fingerprint.Value {
		return left.Fingerprint.Value < right.Fingerprint.Value
	}
	if left.Ref != right.Ref {
		return left.Ref < right.Ref
	}
	for index := 0; index < len(left.Occurrences) && index < len(right.Occurrences); index++ {
		leftOccurrence, rightOccurrence := left.Occurrences[index], right.Occurrences[index]
		if leftOccurrence.Path != rightOccurrence.Path {
			return leftOccurrence.Path < rightOccurrence.Path
		}
		if leftOccurrence.Line != rightOccurrence.Line {
			return leftOccurrence.Line < rightOccurrence.Line
		}
	}
	return len(left.Occurrences) < len(right.Occurrences)
}

func appendUniqueNote(notes []model.CryptoNoteCode, note model.CryptoNoteCode) []model.CryptoNoteCode {
	for _, existing := range notes {
		if existing == note {
			return notes
		}
	}
	return append(notes, note)
}

func parserBackend() model.BackendInfo {
	return model.BackendInfo{Name: "Go standard library", Version: runtime.Version()}
}

func buildScope(cat *Catalogue) model.ScopeStatement {
	lists := cat.ScopeLists()
	return model.ScopeStatement{
		Checked:            lists.Checked,
		RecordedNotParsed:  lists.RecordedNotParsed,
		NotChecked:         lists.NotChecked,
		Limits:             lists.Limits,
		DoesNotProve:       lists.DoesNotProve,
		TransitionSentence: lists.TransitionSentence,
		TransitionSource:   cat.TransitionSource(),
		CatalogueVersion:   cat.Version(),
		Backend:            parserBackend(),
	}
}
