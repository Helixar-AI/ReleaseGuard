package cbom

import (
	"strconv"
	"strings"

	"github.com/Helixar-AI/ReleaseGuard/internal/config"
	"github.com/Helixar-AI/ReleaseGuard/internal/model"
)

// SigningAsset records the configured signing mode without accessing its key file.
func SigningAsset(cfg config.SigningConfig, cat *Catalogue) model.CryptoAsset {
	row, ok := cat.Signing(cfg.Mode)
	if !ok {
		return model.CryptoAsset{}
	}

	schemes := make([]model.AlgorithmHash, len(row.Schemes))
	for index, scheme := range row.Schemes {
		schemes[index] = model.AlgorithmHash{Algorithm: scheme.Algorithm, Hash: scheme.Hash}
	}

	note := strings.ReplaceAll(row.NoteTemplate, "{configured}", strconv.FormatBool(cfg.Enabled))
	if len(row.Schemes) > 0 {
		note = strings.ReplaceAll(note, "{algorithm}", row.Schemes[0].Algorithm)
		note = strings.ReplaceAll(note, "{hash}", row.Schemes[0].Hash)
	}

	return model.CryptoAsset{
		Ref:         "releaseguard/signing",
		Kind:        model.CryptoAssetSigningScheme,
		Name:        "ReleaseGuard signing mode",
		Fingerprint: model.Fingerprint{Scheme: model.FingerprintSchemeNone},
		Signing: &model.SigningInfo{
			Mode:       cfg.Mode,
			Configured: cfg.Enabled,
			Performed:  row.ProducesSignature,
			Schemes:    schemes,
			Note:       note,
		},
		Classification: Classify(
			model.CryptoAssetSigningScheme,
			model.AlgorithmDescriptor{Class: model.CryptoClassNone},
			model.CryptoUsageNotApplicable,
			"",
			false,
			cat,
			config.DefaultConfig().CBOM.Severities,
		),
		Detection: model.CryptoDetectionDeclared,
	}
}
