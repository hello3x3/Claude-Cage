package catalog

import (
	"net/url"
	"strings"
	"testing"
)

func windowsInstaller(version, suffix string) Asset {
	name := "Cage-" + version + "-windows-amd64-setup" + suffix + ".exe"
	return Asset{
		Name: name, URL: "https://github.com/" + Repository + "/releases/download/v" + version + "/" + name,
		State: "uploaded", Size: 1024, Digest: "sha256:" + strings.Repeat("a", 64),
	}
}

func TestWindowsForkReleaseSelection(t *testing.T) {
	older := Release{Tag: "v0.2.2", Assets: []Asset{windowsInstaller("0.2.2", "")}}
	unsigned := windowsInstaller("0.2.3", "-unsigned")
	standard := windowsInstaller("0.2.3", "")
	variant := windowsInstaller("0.2.3", "-custom.7")
	localized := windowsInstaller("0.2.3", " (自用版 #1, 100%)")
	localized.URL = strings.TrimSuffix(localized.URL, localized.Name) + url.PathEscape(localized.Name)
	wrongRepo := standard
	wrongRepo.URL = strings.Replace(wrongRepo.URL, Repository, "other/repo", 1)
	withoutDigest := standard
	withoutDigest.Digest = ""
	checksums := Asset{Name: "SHA256SUMS", URL: strings.TrimSuffix(standard.URL, standard.Name) + "SHA256SUMS", State: "uploaded", Size: 200}
	for _, test := range []struct {
		name   string
		assets []Asset
		want   Asset
		manual bool
	}{
		{"unsigned release", []Asset{unsigned}, unsigned, true},
		{"other setup variant", []Asset{variant}, variant, true},
		{"escaped filename", []Asset{localized}, localized, true},
		{"variants sorted", []Asset{variant, unsigned}, variant, true},
		{"variants reversed", []Asset{unsigned, variant}, variant, true},
		{"standard first", []Asset{standard, unsigned}, standard, false},
		{"standard last", []Asset{unsigned, standard}, standard, false},
		{"invalid standard URL", []Asset{wrongRepo, unsigned}, unsigned, true},
		{"standard without verification", []Asset{withoutDigest, unsigned}, unsigned, true},
		{"standard with checksums", []Asset{withoutDigest, unsigned, checksums}, withoutDigest, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			newer := Release{Tag: "v0.2.3", Assets: test.assets}
			for _, releases := range [][]Release{{older, newer}, {newer, older}} {
				got, err := Select(releases, "0.2.1", "windows", "amd64")
				if err != nil || got == nil || got.Version != "0.2.3" || got.Archive != test.want || got.ManualOnly != test.manual {
					t.Fatalf("Select() = %+v, %v", got, err)
				}
			}
		})
	}
}

func TestWindowsSetupVariantRejectsUnsafeNames(t *testing.T) {
	for _, suffix := range []string{"/file", `\file`, "?download", "#fragment", "%2f..", ":stream", "\n", "\u202e"} {
		asset := windowsInstaller("0.2.3", suffix)
		got, err := Select([]Release{{Tag: "v0.2.3", Assets: []Asset{asset}}}, "0.2.2", "windows", "amd64")
		if err != nil || got != nil {
			t.Fatalf("unsafe suffix %q selected: %+v, %v", suffix, got, err)
		}
	}
}

func TestWindowsManualUpdateRequiresMatchingAsset(t *testing.T) {
	valid := windowsInstaller("0.2.3", "-unsigned")
	for _, mutate := range []func(*Asset){
		func(a *Asset) { a.Name = strings.ToUpper(a.Name) },
		func(a *Asset) { a.URL = strings.Replace(a.URL, Repository, "other/repo", 1) },
		func(a *Asset) { a.URL = strings.Replace(a.URL, "/v0.2.3/", "/v0.2.2/", 1) },
		func(a *Asset) { a.State = "new" },
		func(a *Asset) { a.Size = MaxArchive + 1 },
		func(a *Asset) { a.Digest = "" },
	} {
		asset := valid
		mutate(&asset)
		got, err := Select([]Release{{Tag: "v0.2.3", Assets: []Asset{asset}}}, "0.2.2", "windows", "amd64")
		if err != nil || got != nil {
			t.Fatalf("accepted %+v: %+v, %v", asset, got, err)
		}
	}
	releases := []Release{{Tag: "v0.2.3", Assets: []Asset{valid}}}
	for _, test := range []struct{ os, arch, current string }{
		{"windows", "amd64", "0.2.3"},
		{"linux", "amd64", "0.2.2"},
		{"darwin", "amd64", "0.2.2"},
		{"android", "arm64", "0.2.2"},
	} {
		if got, err := Select(releases, test.current, test.os, test.arch); err != nil || got != nil {
			t.Fatalf("offered manual update on %+v: %+v, %v", test, got, err)
		}
	}
}
