package cbom

import (
	"debug/buildinfo"
	"net/url"
	"reflect"
	"runtime/debug"
	"sort"
	"strings"
	"testing"

	"github.com/Helixar-AI/ReleaseGuard/internal/model"
)

func TestMergeLibraries_SamePurlKeepsHighestPriorityEvidence(t *testing.T) {
	catalogue := loadCatalogueForTest(t)
	row, capability := testLibraryCapability(t, catalogue, func(LibraryRow, LibraryCapability) bool { return true })
	base := testLibraryAsset(row, capability.Version)
	withEvidenceAndCapability := func(evidence, pqCapable string) model.CryptoAsset {
		asset := base
		library := *base.Library
		library.Evidence = evidence
		library.PQCapable = pqCapable
		asset.Library = &library
		return asset
	}
	tests := []struct {
		name          string
		fromLockfiles []model.CryptoAsset
		fromBuildInfo []model.CryptoAsset
		wantEvidence  string
		wantPQCapable string
	}{
		{
			name:          "build info over go sum in the same source list",
			fromBuildInfo: []model.CryptoAsset{withEvidenceAndCapability("go.sum", "no"), withEvidenceAndCapability("go-build-info", "yes")},
			wantEvidence:  "go-build-info",
			wantPQCapable: "yes",
		},
		{
			name:          "go sum over lockfile",
			fromLockfiles: []model.CryptoAsset{withEvidenceAndCapability("lockfile", "no"), withEvidenceAndCapability("go.sum", "yes")},
			wantEvidence:  "go.sum",
			wantPQCapable: "yes",
		},
		{
			name:          "single lockfile source",
			fromLockfiles: []model.CryptoAsset{withEvidenceAndCapability("lockfile", "no"), withEvidenceAndCapability("lockfile", "no")},
			wantEvidence:  "lockfile",
			wantPQCapable: "no",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			merged := MergeLibraries(test.fromLockfiles, test.fromBuildInfo)
			if len(merged) != 1 {
				t.Fatalf("MergeLibraries() returned %d entries for one purl, want 1", len(merged))
			}
			if merged[0].Library == nil || merged[0].Library.Evidence != test.wantEvidence {
				t.Errorf("kept Evidence = %+v, want %q", merged[0].Library, test.wantEvidence)
			}
			if merged[0].Library == nil || merged[0].Library.PQCapable != test.wantPQCapable {
				t.Errorf("kept PQCapable = %+v, want %q", merged[0].Library, test.wantPQCapable)
			}
		})
	}
}

func TestMergeLibraries_EqualPriorityPrefersUnknownCapability(t *testing.T) {
	catalogue := loadCatalogueForTest(t)
	row, capability := testLibraryCapability(t, catalogue, func(LibraryRow, LibraryCapability) bool { return true })
	base := testLibraryAsset(row, capability.Version)
	withCapability := func(pqCapable string) model.CryptoAsset {
		asset := base
		library := *base.Library
		library.Evidence = "go.sum"
		library.PQCapable = pqCapable
		asset.Library = &library
		return asset
	}

	merged := MergeLibraries([]model.CryptoAsset{withCapability("unknown"), withCapability("no")}, nil)
	if len(merged) != 1 {
		t.Fatalf("MergeLibraries() returned %d entries for one purl, want 1", len(merged))
	}
	if merged[0].Library == nil || merged[0].Library.PQCapable != "unknown" {
		t.Errorf("kept library = %+v, want unknown capability", merged[0].Library)
	}
}

func TestNormalizeGoToolchainVersion(t *testing.T) {
	for _, test := range []struct {
		input string
		want  string
	}{
		{input: "go1.27.0", want: "1.27.0"},
		{input: "go1.27.0-X:boringcrypto", want: "1.27.0"},
		{input: "go1.26.0 X:boringcrypto", want: "1.26.0"},
		{input: "devel go1.27.0-X:boringcrypto", want: "devel"},
	} {
		if got := normalizeGoToolchainVersion(test.input); got != test.want {
			t.Errorf("normalizeGoToolchainVersion(%q) = %q, want %q", test.input, got, test.want)
		}
	}
}

func TestGoBinaryAssets_DevelToolchainRemainsListedNotCapable(t *testing.T) {
	catalogue := loadCatalogueForTest(t)
	stdlib, ok := testStandardLibraryRow(catalogue)
	if !ok {
		t.Fatal("catalogue has no standard library row")
	}
	info := &buildinfo.BuildInfo{GoVersion: "devel go1.27.0-X:boringcrypto"}

	assets := goBinaryAssetsFromInfo(info, catalogue)
	wantPURL := "pkg:" + stdlib.PURLType + "/" + stdlib.Name + "@devel"
	for _, asset := range assets {
		if asset.Library != nil && asset.Library.PURL == wantPURL {
			if asset.Library.PQCapable != "no" || len(asset.Library.Provides) != 0 {
				t.Errorf("devel standard library capability = %q %v, want no algorithms", asset.Library.PQCapable, asset.Library.Provides)
			}
			return
		}
	}
	t.Errorf("goBinaryAssetsFromInfo() did not retain devel standard library purl %q; got %v", wantPURL, libraryPURLs(assets))
}

func TestLibraryPURL_EscapesVersionAndRoundTrips(t *testing.T) {
	catalogue := loadCatalogueForTest(t)
	row, _ := testLibraryCapability(t, catalogue, func(LibraryRow, LibraryCapability) bool { return true })
	version := row.Capabilities[0].Version + "#fragment?query@tag"
	purl := libraryPURL(row, version)
	wantPURL := "pkg:" + row.PURLType + "/" + row.Name + "@" + strings.ReplaceAll(url.PathEscape(version), "@", "%40")
	if purl != wantPURL {
		t.Fatalf("libraryPURL() = %q, want %q", purl, wantPURL)
	}
	parsed, ok := parseLibraryPURL(purl)
	if !ok || parsed.version != version {
		t.Errorf("parseLibraryPURL(%q) version = %q, %v; want %q", purl, parsed.version, ok, version)
	}
	asset := makeLibraryAsset(row, purl, version, "no", nil, "go-build-info", model.CryptoDetectionBuildInfo, model.Classification{})
	if asset.Ref != wantPURL || asset.Library == nil || asset.Library.PURL != wantPURL {
		t.Errorf("asset ref and purl = %q and %+v, want %q", asset.Ref, asset.Library, wantPURL)
	}
}

func TestGoBinaryAssets_IncludesCatalogueModule(t *testing.T) {
	catalogue := loadCatalogueForTest(t)
	row := testGoModuleRow(t, catalogue)
	version := row.Capabilities[0].Version
	info := &buildinfo.BuildInfo{
		GoVersion: "go1.27.4",
		Deps:      []*debug.Module{{Path: row.Name, Version: version}},
	}

	assets := goBinaryAssetsFromInfo(info, catalogue)
	wantPURL := "pkg:" + row.PURLType + "/" + row.Name + "@" + url.PathEscape(version)
	wantCapability, ok := row.CapabilityForVersion(version)
	if !ok {
		t.Fatalf("catalogue has no capability for module version %q", version)
	}
	for _, asset := range assets {
		if asset.Library != nil && asset.Library.PURL == wantPURL {
			if asset.Library.PQCapable != wantCapability.PQCapable || !reflect.DeepEqual(asset.Library.Provides, wantCapability.Provides) {
				t.Errorf("module capability = %q %v, want %q %v", asset.Library.PQCapable, asset.Library.Provides, wantCapability.PQCapable, wantCapability.Provides)
			}
			return
		}
	}
	t.Errorf("goBinaryAssetsFromInfo() did not return catalogue module purl %q; got %v", wantPURL, libraryPURLs(assets))
}

func TestGoBinaryAssets_ReplacedModuleUsesOriginalIdentityAsUnknown(t *testing.T) {
	catalogue := loadCatalogueForTest(t)
	row := testGoModuleRow(t, catalogue)
	requiredVersion := row.Capabilities[0].Version
	info := &buildinfo.BuildInfo{
		GoVersion: "go1.27.4",
		Deps: []*debug.Module{{
			Path:    row.Name,
			Version: requiredVersion,
			Replace: &debug.Module{Path: "example.invalid/replacement", Version: requiredVersion + "-replacement"},
		}},
	}

	assets := goBinaryAssetsFromInfo(info, catalogue)
	wantPURL := "pkg:" + row.PURLType + "/" + row.Name + "@" + url.PathEscape(requiredVersion)
	for _, asset := range assets {
		if asset.Library != nil && asset.Library.PURL == wantPURL {
			if asset.Library.PQCapable != "unknown" {
				t.Errorf("replaced module PQCapable = %q, want unknown", asset.Library.PQCapable)
			}
			if len(asset.Library.Provides) != 0 {
				t.Errorf("replaced module Provides = %v, want no algorithms", asset.Library.Provides)
			}
			return
		}
	}
	t.Errorf("goBinaryAssetsFromInfo() did not return original module purl %q; got %v", wantPURL, libraryPURLs(assets))
}

func TestGoBinaryAssets_EscapesModuleVersionInPURL(t *testing.T) {
	catalogue := loadCatalogueForTest(t)
	row := testGoModuleRow(t, catalogue)
	version := row.Capabilities[0].Version + "#fragment?query"
	info := &buildinfo.BuildInfo{
		GoVersion: "go1.27.4",
		Deps:      []*debug.Module{{Path: row.Name, Version: version}},
	}

	assets := goBinaryAssetsFromInfo(info, catalogue)
	wantPURL := "pkg:" + row.PURLType + "/" + row.Name + "@" + url.PathEscape(version)
	for _, asset := range assets {
		if asset.Library != nil && asset.Library.PURL == wantPURL {
			if asset.Ref != wantPURL {
				t.Errorf("module ref = %q, want %q", asset.Ref, wantPURL)
			}
			if asset.Library.PQCapable != "no" {
				t.Errorf("unparseable module version PQCapable = %q, want no", asset.Library.PQCapable)
			}
			return
		}
	}
	t.Errorf("goBinaryAssetsFromInfo() did not return escaped module purl %q; got %v", wantPURL, libraryPURLs(assets))
}

func testGoModuleRow(t *testing.T, catalogue *Catalogue) LibraryRow {
	t.Helper()
	stdlib, ok := testStandardLibraryRow(catalogue)
	if !ok {
		t.Fatal("catalogue has no standard library row")
	}
	keys := make([]string, 0, len(catalogue.libraries))
	for key := range catalogue.libraries {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		row := catalogue.libraries[key]
		if row.PURLType == stdlib.PURLType && row.Name != stdlib.Name && row.VersionExtract == "" {
			return row
		}
	}
	t.Fatal("catalogue has no Go module library row")
	return LibraryRow{}
}
