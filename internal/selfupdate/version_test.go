package selfupdate_test

import (
	"testing"

	"github.com/rafaelh/nyx/internal/selfupdate"
)

// Only a version that is exactly vMAJOR.MINOR.PATCH is strict: not a development build, a
// pseudo-version, a modified build or a prerelease.
func TestStrict(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		v    string
		want bool
	}{
		{"v1.0.0", true},
		{"v12.34.567", true},
		{"devel", false},
		{"(devel)", false},
		{"", false},
		{"v1.0.1-0.20261201000000-abcdef123456", false},
		{"v1.0.0+dirty", false},
		{"v1.1.0-rc.1", false},
		{"1.0.0", false},
		{"v1.0", false},
	} {
		if got := selfupdate.Strict(tc.v); got != tc.want {
			t.Errorf("Strict(%q) = %v, want %v", tc.v, got, tc.want)
		}
	}
}

// Newer compares each part as a number, across majors, and is false unless both are strict.
func TestNewer(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{"v2.0.0", "v1.9.9", true},
		{"v1.9.9", "v2.0.0", false},
		{"v1.10.0", "v1.9.0", true},
		{"v1.9.0", "v1.10.0", false},
		{"v1.0.10", "v1.0.9", true},
		{"v1.1.0", "v1.0.0", true},
		{"v1.0.0", "v1.0.0", false},
		{"v1.2.0-rc1", "v1.0.0", false},
		{"v1.1.0", "devel", false},
		{"v1.1.0", "v1.0.1-0.20261201000000-abcdef123456", false},
		{"v1.1.0", "v1.0.0+dirty", false},
	} {
		if got := selfupdate.Newer(tc.a, tc.b); got != tc.want {
			t.Errorf("Newer(%q, %q) = %v, want %v", tc.a, tc.b, got, tc.want)
		}
	}
}

// The release page is built from the tag.
func TestReleaseURL(t *testing.T) {
	t.Parallel()
	const want = "https://github.com/rafaelh/nyx/releases/tag/v1.1.0"
	if got := selfupdate.ReleaseURL("v1.1.0"); got != want {
		t.Errorf("ReleaseURL(v1.1.0) = %q, want %q", got, want)
	}
}

// The screens' line names the version; a failure gives its reason and the release page, and
// nothing to show is "".
func TestResultMessage(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		res  selfupdate.Result
		want string
	}{
		{selfupdate.Result{Outcome: selfupdate.Installed, Version: "v1.1.0"},
			"nyx v1.1.0 is installed: restart nyx to use it"},
		{selfupdate.Result{Outcome: selfupdate.Failed, Version: "v1.1.0", Reason: "no build for linux/amd64"},
			"nyx v1.1.0 can't be installed (no build for linux/amd64): https://github.com/rafaelh/nyx/releases/tag/v1.1.0"},
		{selfupdate.Result{Outcome: selfupdate.Failed, Version: "v2.0.0", Reason: "its checksum doesn't match SHA256SUMS"},
			"nyx v2.0.0 can't be installed (its checksum doesn't match SHA256SUMS): https://github.com/rafaelh/nyx/releases/tag/v2.0.0"},
		{selfupdate.Result{}, ""},
	} {
		if got := tc.res.Message(); got != tc.want {
			t.Errorf("%+v.Message() = %q, want %q", tc.res, got, tc.want)
		}
	}
}
