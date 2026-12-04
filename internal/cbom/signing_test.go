package cbom

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Helixar-AI/ReleaseGuard/internal/config"
	"github.com/Helixar-AI/ReleaseGuard/internal/model"
	"github.com/Helixar-AI/ReleaseGuard/internal/signing"
)

func TestSigningAsset_AlwaysPresent_DefaultModeNotConfigured(t *testing.T) {
	cfg := config.DefaultConfig().Signing
	catalogue := loadCatalogueForTest(t)
	asset := SigningAsset(cfg, catalogue)

	if asset.Ref == "" || asset.Name == "" || asset.Kind != model.CryptoAssetSigningScheme {
		t.Fatalf("SigningAsset() identity = (%q, %q, %q), want a signing asset", asset.Ref, asset.Name, asset.Kind)
	}
	if asset.Signing == nil {
		t.Fatal("SigningAsset().Signing is nil")
	}
	row, ok := catalogue.Signing(cfg.Mode)
	if !ok {
		t.Fatalf("catalogue has no signing row for mode %q", cfg.Mode)
	}
	if asset.Signing.Mode != cfg.Mode || asset.Signing.Configured || asset.Signing.Performed != row.ProducesSignature {
		t.Errorf("Signing = %+v, want mode %q, configured false, performed %v", asset.Signing, cfg.Mode, row.ProducesSignature)
	}
	if got, want := asset.Signing.Note, expectedSigningNote(row, cfg.Enabled); got != want {
		t.Errorf("Signing.Note = %q, want catalogue note %q", got, want)
	}
}

func TestSigningAsset_Keyless_Configured_PerformedFalse_NoteFromData(t *testing.T) {
	cfg := config.SigningConfig{Enabled: true, Mode: "keyless"}
	catalogue := loadCatalogueForTest(t)
	row, ok := catalogue.Signing(cfg.Mode)
	if !ok {
		t.Fatalf("catalogue has no signing row for mode %q", cfg.Mode)
	}

	asset := SigningAsset(cfg, catalogue)
	if asset.Signing == nil {
		t.Fatal("SigningAsset().Signing is nil")
	}
	if !asset.Signing.Configured || asset.Signing.Performed != row.ProducesSignature {
		t.Errorf("Signing = %+v, want configured true and performed %v", asset.Signing, row.ProducesSignature)
	}
	if got, want := asset.Signing.Note, expectedSigningNote(row, cfg.Enabled); got != want {
		t.Errorf("Signing.Note = %q, want catalogue note %q", got, want)
	}
	if len(asset.Signing.Schemes) != len(row.Schemes) {
		t.Fatalf("Signing.Schemes = %d, want %d", len(asset.Signing.Schemes), len(row.Schemes))
	}
	for index, scheme := range row.Schemes {
		got := asset.Signing.Schemes[index]
		if got.Algorithm != scheme.Algorithm || got.Hash != scheme.Hash {
			t.Errorf("Signing.Schemes[%d] = %+v, want catalogue algorithm and hash", index, got)
		}
	}
}

func TestSigningAsset_Local_AlgorithmNotDetermined(t *testing.T) {
	cfg := config.SigningConfig{Enabled: true, Mode: "local"}
	catalogue := loadCatalogueForTest(t)
	row, ok := catalogue.Signing(cfg.Mode)
	if !ok {
		t.Fatalf("catalogue has no signing row for mode %q", cfg.Mode)
	}

	asset := SigningAsset(cfg, catalogue)
	if asset.Signing == nil {
		t.Fatal("SigningAsset().Signing is nil")
	}
	if asset.Signing.Performed != row.ProducesSignature {
		t.Errorf("Signing.Performed = %v, want catalogue value %v", asset.Signing.Performed, row.ProducesSignature)
	}
	if len(asset.Signing.Schemes) != len(row.Schemes) {
		t.Errorf("Signing.Schemes = %v, want %d catalogue schemes", asset.Signing.Schemes, len(row.Schemes))
	}
	if got, want := asset.Signing.Note, expectedSigningNote(row, cfg.Enabled); got != want {
		t.Errorf("Signing.Note = %q, want catalogue note %q", got, want)
	}
}

func TestSigningAsset_KeyFileNeverRead(t *testing.T) {
	cfg := config.SigningConfig{
		Mode:    "local",
		KeyFile: filepath.Join(t.TempDir(), "missing-key"),
	}
	asset := SigningAsset(cfg, loadCatalogueForTest(t))
	if asset.Signing == nil {
		t.Fatal("SigningAsset().Signing is nil")
	}
	assetJSON, err := json.Marshal(asset)
	if err != nil {
		t.Fatalf("marshal signing asset: %v", err)
	}
	if strings.Contains(string(assetJSON), cfg.KeyFile) {
		t.Fatal("SigningAsset() exposed the configured key path")
	}
}

func TestSigningData_MatchesSignerBehaviour(t *testing.T) {
	catalogue := loadCatalogueForTest(t)
	for _, mode := range []string{"keyless", "local"} {
		t.Run(mode, func(t *testing.T) {
			row, ok := catalogue.Signing(mode)
			if !ok {
				t.Fatalf("catalogue has no signing row for mode %q", mode)
			}

			dir := t.TempDir()
			artifactPath := filepath.Join(dir, "artifact")
			if err := os.WriteFile(artifactPath, []byte("release artifact"), 0o600); err != nil {
				t.Fatalf("write artifact: %v", err)
			}

			keyFile := ""
			if mode == "local" {
				keyFile = filepath.Join(dir, "arbitrary-key-data")
				if err := os.WriteFile(keyFile, []byte("arbitrary test data"), 0o600); err != nil {
					t.Fatalf("write local key placeholder: %v", err)
				}
			}

			signer, err := signing.NewSigner(mode, keyFile)
			if err != nil {
				t.Fatalf("NewSigner(%q): %v", mode, err)
			}
			signature, err := signer.SignFile(artifactPath)
			if err != nil {
				t.Fatalf("SignFile(): %v", err)
			}
			if signature == nil {
				t.Fatal("SignFile() returned a nil signature")
			}

			_, statErr := os.Stat(signature.Path)
			signatureExists := statErr == nil
			if statErr != nil && !os.IsNotExist(statErr) {
				t.Fatalf("stat signature path: %v", statErr)
			}
			if signatureExists != row.ProducesSignature {
				t.Errorf("signature file exists = %v, catalogue produces_signature = %v", signatureExists, row.ProducesSignature)
			}
		})
	}
}

func expectedSigningNote(row SigningRow, configured bool) string {
	note := strings.ReplaceAll(row.NoteTemplate, "{configured}", strconv.FormatBool(configured))
	if len(row.Schemes) > 0 {
		note = strings.ReplaceAll(note, "{algorithm}", row.Schemes[0].Algorithm)
		note = strings.ReplaceAll(note, "{hash}", row.Schemes[0].Hash)
	}
	return note
}
