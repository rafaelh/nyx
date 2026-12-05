package cli

import "testing"

// The pre-scan reads shared flags as the parser will: in clusters up to the first command-specific
// shorthand, and never in a flag's value.
func TestScanShared_FollowsTheParser(t *testing.T) {
	t.Parallel()
	cmds := descendants(newRoot(newInvocation(withDefaults(Deps{}), nil)))
	for _, tc := range []struct {
		args []string
		want shared
	}{
		{[]string{"recon", "-Je", "acme"}, shared{json: true}},
		{[]string{"recon", "-qJx", "a.example"}, shared{json: true, quiet: true}},
		{[]string{"recon", "-eJ", "x.example"}, shared{}},             // -e takes "J"
		{[]string{"recon", "-x", "--json", "x.example"}, shared{}},    // --json is -x's value
		{[]string{"recon", "--exclude", "-q", "x.example"}, shared{}}, // -q is --exclude's value
		{[]string{"recon", "--exclude=a", "--json"}, shared{json: true}},
		{[]string{"recon", "-J=false", "x.example"}, shared{}},
		{[]string{"recon", "-J", "--json=false", "--debug"}, shared{debug: true}},
		{[]string{"recon", "--", "--json"}, shared{}},
	} {
		if got := scanShared(tc.args, cmds); got != tc.want {
			t.Errorf("scanShared(%q) = %+v, want %+v", tc.args, got, tc.want)
		}
	}
}
