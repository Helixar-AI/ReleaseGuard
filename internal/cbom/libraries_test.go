package cbom

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"testing"

	"github.com/Helixar-AI/ReleaseGuard/internal/model"
)

func TestLibraries_AtOrAbovePQRelease_Capable(t *testing.T) {
	catalogue := loadCatalogueForTest(t)
	row, capability := testLibraryCapability(t, catalogue, func(row LibraryRow, capability LibraryCapability) bool {
		return row.VersionExtract == "" && capability.PQCapable == "yes"
	})
	component := testLibraryComponent(row, capability.Version, "go")

	assets := LibraryAssets([]model.SBOMComponent{component}, catalogue)
	if len(assets) != 1 {
		t.Fatalf("LibraryAssets() returned %d assets, want 1", len(assets))
	}
	asset := assets[0]
	if asset.Library == nil {
		t.Fatal("LibraryAssets() returned an asset without library details")
	}
	if asset.Library.PQCapable != capability.PQCapable {
		t.Errorf("PQCapable = %q, want %q", asset.Library.PQCapable, capability.PQCapable)
	}
	if !reflect.DeepEqual(asset.Library.Provides, capability.Provides) {
		t.Errorf("Provides = %v, want %v", asset.Library.Provides, capability.Provides)
	}
	if asset.Library.Evidence != "go.sum" {
		t.Errorf("Evidence = %q, want go.sum", asset.Library.Evidence)
	}
	if asset.Ref != component.PackageURL || asset.Library.PURL != component.PackageURL {
		t.Errorf("asset purl and ref = %q and %q, want %q", asset.Library.PURL, asset.Ref, component.PackageURL)
	}
}

func TestLibraries_UsesCatalogueVersionExtractPattern(t *testing.T) {
	catalogue := loadCatalogueForTest(t)
	row, capability := testLibraryCapability(t, catalogue, func(row LibraryRow, capability LibraryCapability) bool {
		return row.VersionExtract != "" && capability.PQCapable == "yes"
	})
	version := "1.0.0+" + capability.Version
	component := testLibraryComponent(row, version, "rust")

	assets := LibraryAssets([]model.SBOMComponent{component}, catalogue)
	if len(assets) != 1 || assets[0].Library == nil {
		t.Fatalf("LibraryAssets() returned %v, want one extracted-version asset", libraryPURLs(assets))
	}
	if assets[0].Library.PQCapable != capability.PQCapable {
		t.Errorf("PQCapable = %q, want %q", assets[0].Library.PQCapable, capability.PQCapable)
	}
	if assets[0].Library.Version != version {
		t.Errorf("reported package version = %q, want original version %q", assets[0].Library.Version, version)
	}
}

func TestLibraries_BelowPQRelease_NotCapable(t *testing.T) {
	catalogue := loadCatalogueForTest(t)
	row, capability := testLibraryCapability(t, catalogue, func(row LibraryRow, capability LibraryCapability) bool {
		if row.VersionExtract != "" || capability.PQCapable != "no" || capability.VersionUpper == "" {
			return false
		}
		for _, later := range row.Capabilities {
			comparison, err := compareDottedVersions(later.Version, capability.VersionUpper)
			if err == nil && later.PQCapable == "yes" && comparison > 0 {
				return true
			}
		}
		return false
	})
	component := testLibraryComponent(row, capability.VersionUpper, "node")

	assets := LibraryAssets([]model.SBOMComponent{component}, catalogue)
	if len(assets) != 1 {
		t.Fatalf("LibraryAssets() returned %d assets, want 1", len(assets))
	}
	asset := assets[0]
	if asset.Library == nil || asset.Library.PQCapable != "no" {
		t.Errorf("LibraryAssets() library = %+v, want a not-capable library", asset.Library)
	}
	if asset.Library != nil && len(asset.Library.Provides) != 0 {
		t.Errorf("Provides = %v, want no algorithms", asset.Library.Provides)
	}
	if asset.Library != nil && asset.Library.Evidence != "lockfile" {
		t.Errorf("Evidence = %q, want lockfile", asset.Library.Evidence)
	}
}

func TestLibraries_NoMatchingRow_NoAsset(t *testing.T) {
	catalogue := loadCatalogueForTest(t)
	row, _ := testLibraryCapability(t, catalogue, func(LibraryRow, LibraryCapability) bool { return true })
	component := testLibraryComponent(row, "1", "go")
	component.Name += "-unlisted"
	component.PackageURL = "pkg:" + row.PURLType + "/" + row.Name + "-unlisted@" + component.Version

	if assets := LibraryAssets([]model.SBOMComponent{component}, catalogue); len(assets) != 0 {
		t.Errorf("LibraryAssets() returned %d assets for an unlisted package, want none", len(assets))
	}
}

func TestLibraries_DottedVersionCompare(t *testing.T) {
	for _, test := range []struct {
		left, right string
		want        int
	}{
		{left: "1.10.0", right: "1.9.0", want: 1},
		{left: "2.4", right: "2.4.0", want: 0},
		{left: "v0.38.0", right: "v0.39.0", want: -1},
	} {
		got, err := compareDottedVersions(test.left, test.right)
		if err != nil || got != test.want {
			t.Errorf("compareDottedVersions(%q, %q) = %d, %v; want %d", test.left, test.right, got, err, test.want)
		}
	}
}

func TestLibraries_UnparseableVersion_NotCapableAndListed(t *testing.T) {
	catalogue := loadCatalogueForTest(t)
	row, _ := testLibraryCapability(t, catalogue, func(row LibraryRow, capability LibraryCapability) bool {
		return row.VersionExtract == "" && capability.PQCapable == "yes"
	})
	component := testLibraryComponent(row, "devel", "go")

	assets := LibraryAssets([]model.SBOMComponent{component}, catalogue)
	if len(assets) != 1 {
		t.Fatalf("LibraryAssets() returned %d assets, want the unparseable version to remain listed", len(assets))
	}
	asset := assets[0]
	if asset.Library == nil || asset.Library.PQCapable != "no" {
		t.Errorf("LibraryAssets() library = %+v, want a listed library that is not PQ-capable", asset.Library)
	}
	if asset.Library != nil && len(asset.Library.Provides) != 0 {
		t.Errorf("Provides = %v, want no algorithms", asset.Library.Provides)
	}
}

func TestGoBinary_ReadsBuildInfoOfTestBinary(t *testing.T) {
	catalogue := loadCatalogueForTest(t)
	stdlib, ok := testStandardLibraryRow(catalogue)
	if !ok {
		t.Fatal("catalogue has no Go standard library row")
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable(): %v", err)
	}
	root := filepath.Dir(executable)
	artifact := model.Artifact{Path: filepath.Base(executable), Kind: "file", Tags: []string{"binary"}}

	assets := GoBinaryAssets(root, []model.Artifact{artifact}, catalogue)
	version := strings.TrimPrefix(runtime.Version(), "go")
	stdlibCapability, ok := stdlib.CapabilityForVersion(version)
	if !ok {
		t.Fatalf("catalogue has no standard library capability for runtime version %q", version)
	}
	wantPURL := "pkg:" + stdlib.PURLType + "/" + stdlib.Name + "@" + version
	for _, asset := range assets {
		if asset.Library != nil && asset.Library.PURL == wantPURL {
			if asset.Ref != wantPURL {
				t.Errorf("standard library ref = %q, want %q", asset.Ref, wantPURL)
			}
			if asset.Library.Evidence != "go-build-info" {
				t.Errorf("standard library Evidence = %q, want go-build-info", asset.Library.Evidence)
			}
			if asset.Library.PQCapable != stdlibCapability.PQCapable {
				t.Errorf("standard library PQCapable = %q, want %q", asset.Library.PQCapable, stdlibCapability.PQCapable)
			}
			if !reflect.DeepEqual(asset.Library.Provides, stdlibCapability.Provides) {
				t.Errorf("standard library Provides = %v, want %v", asset.Library.Provides, stdlibCapability.Provides)
			}
			return
		}
	}
	t.Errorf("GoBinaryAssets() did not return standard library purl %q; got %v", wantPURL, libraryPURLs(assets))
}

func TestGoBinary_NonGoFileIgnored(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "not-binary"), []byte{0x7f, 'E', 'L', 'F'}, 0o600); err != nil {
		t.Fatalf("write input file: %v", err)
	}
	artifact := model.Artifact{Path: "not-binary", Kind: "file", Tags: []string{"binary"}}

	if assets := GoBinaryAssets(root, []model.Artifact{artifact}, loadCatalogueForTest(t)); len(assets) != 0 {
		t.Errorf("GoBinaryAssets() returned %d assets for a non-Go file, want none", len(assets))
	}
}

func TestGoBinary_DoesNotFollowArtifactOutsideRoot(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable(): %v", err)
	}
	root := t.TempDir()
	if err := os.Symlink(executable, filepath.Join(root, "outside-binary")); err != nil {
		t.Skipf("symlinks are unavailable: %v", err)
	}
	artifact := model.Artifact{Path: "outside-binary", Kind: "file", Tags: []string{"binary"}}

	if assets := GoBinaryAssets(root, []model.Artifact{artifact}, loadCatalogueForTest(t)); len(assets) != 0 {
		t.Errorf("GoBinaryAssets() followed an artifact outside the root and returned %d assets", len(assets))
	}
}

func TestMergeLibraries_BuildInfoReplacesAllLockfileVersionsOfSameModule(t *testing.T) {
	catalogue := loadCatalogueForTest(t)
	row, capability := testLibraryCapability(t, catalogue, func(_ LibraryRow, capability LibraryCapability) bool {
		return capability.PQCapable == "yes"
	})
	buildVersion := capability.Version
	fromLockfiles := []model.CryptoAsset{
		testLibraryAsset(row, buildVersion+".1"),
		testLibraryAsset(row, buildVersion+".2"),
	}
	fromBuildInfo := []model.CryptoAsset{testLibraryAsset(row, buildVersion)}

	merged := MergeLibraries(fromLockfiles, fromBuildInfo)
	if len(merged) != 1 || merged[0].Library == nil || merged[0].Library.PURL != fromBuildInfo[0].Library.PURL {
		t.Errorf("MergeLibraries() = %v, want only build-info purl %q", libraryPURLs(merged), fromBuildInfo[0].Library.PURL)
	}
}

func TestMergeLibraries_KeysInOneListKept(t *testing.T) {
	catalogue := loadCatalogueForTest(t)
	rows := testDistinctLibraryRows(t, catalogue, 2)
	fromLockfiles := []model.CryptoAsset{testLibraryAsset(rows[0], rows[0].Capabilities[0].Version)}
	fromBuildInfo := []model.CryptoAsset{testLibraryAsset(rows[1], rows[1].Capabilities[0].Version)}

	merged := MergeLibraries(fromLockfiles, fromBuildInfo)
	if len(merged) != 2 {
		t.Fatalf("MergeLibraries() returned %d assets, want both entries", len(merged))
	}
	want := []string{fromLockfiles[0].Library.PURL, fromBuildInfo[0].Library.PURL}
	sort.Strings(want)
	if got := libraryPURLs(merged); !reflect.DeepEqual(got, want) {
		t.Errorf("MergeLibraries() purls = %v, want %v", got, want)
	}
}

func TestMergeLibraries_SortedByPurl(t *testing.T) {
	catalogue := loadCatalogueForTest(t)
	rows := testDistinctLibraryRows(t, catalogue, 3)
	assets := []model.CryptoAsset{
		testLibraryAsset(rows[2], rows[2].Capabilities[0].Version),
		testLibraryAsset(rows[0], rows[0].Capabilities[0].Version),
		testLibraryAsset(rows[1], rows[1].Capabilities[0].Version),
	}
	want := libraryPURLs(assets)
	sort.Strings(want)

	merged := MergeLibraries(assets, nil)
	if got := libraryPURLs(merged); !reflect.DeepEqual(got, want) {
		t.Errorf("MergeLibraries() purls = %v, want sorted %v", got, want)
	}
}

func TestMergeLibraries_SamePurlTieOrderIsDeterministic(t *testing.T) {
	catalogue := loadCatalogueForTest(t)
	row, capability := testLibraryCapability(t, catalogue, func(LibraryRow, LibraryCapability) bool { return true })
	first := testLibraryAsset(row, capability.Version)
	second := first
	second.Library = &model.LibraryInfo{
		PURL:      first.Library.PURL,
		Version:   first.Library.Version,
		PQCapable: first.Library.PQCapable,
		Evidence:  "lockfile",
	}

	forward := MergeLibraries([]model.CryptoAsset{first, second}, nil)
	reversed := MergeLibraries([]model.CryptoAsset{second, first}, nil)
	if !reflect.DeepEqual(forward, reversed) {
		t.Errorf("MergeLibraries() ordering for equal purls depends on input order")
	}
}

func testLibraryCapability(t *testing.T, catalogue *Catalogue, match func(LibraryRow, LibraryCapability) bool) (LibraryRow, LibraryCapability) {
	t.Helper()
	keys := make([]string, 0, len(catalogue.libraries))
	for key := range catalogue.libraries {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		row := catalogue.libraries[key]
		for _, capability := range row.Capabilities {
			if match(row, capability) {
				return row, capability
			}
		}
	}
	t.Fatal("catalogue has no matching library capability")
	return LibraryRow{}, LibraryCapability{}
}

func testStandardLibraryRow(catalogue *Catalogue) (LibraryRow, bool) {
	for _, row := range catalogue.libraries {
		if normalize(row.Name) == "stdlib" {
			return row, true
		}
	}
	return LibraryRow{}, false
}

func testDistinctLibraryRows(t *testing.T, catalogue *Catalogue, count int) []LibraryRow {
	t.Helper()
	keys := make([]string, 0, len(catalogue.libraries))
	for key := range catalogue.libraries {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	rows := make([]LibraryRow, 0, count)
	for _, key := range keys {
		rows = append(rows, catalogue.libraries[key])
		if len(rows) == count {
			return rows
		}
	}
	t.Fatalf("catalogue has %d distinct library rows, want %d", len(rows), count)
	return nil
}

func testLibraryComponent(row LibraryRow, version, ecosystem string) model.SBOMComponent {
	purl := "pkg:" + row.PURLType + "/" + row.Name + "@" + version
	return model.SBOMComponent{Name: row.Name, Version: version, PackageURL: purl, Ecosystem: ecosystem}
}

func testLibraryAsset(row LibraryRow, version string) model.CryptoAsset {
	component := testLibraryComponent(row, version, "go")
	return model.CryptoAsset{
		Ref:  component.PackageURL,
		Kind: model.CryptoAssetLibrary,
		Name: row.Name,
		Library: &model.LibraryInfo{
			PURL:      component.PackageURL,
			Version:   version,
			PQCapable: "no",
			Evidence:  "go-build-info",
		},
	}
}

func libraryPURLs(assets []model.CryptoAsset) []string {
	purls := make([]string, 0, len(assets))
	for _, asset := range assets {
		if asset.Library != nil {
			purls = append(purls, asset.Library.PURL)
		}
	}
	return purls
}
