package ports

import (
	"context"
	"iter"
	"maps"
	"slices"

	"github.com/rafaelh/nyx/internal/digest"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/knowledge/dnsname"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/run"
	"github.com/rafaelh/nyx/internal/scope"
)

// BannerNames takes the hostnames below an input root that the banners kept by ports spell. It
// reads the stored open_port records and sends nothing, so a root added after a port was opened
// gets the names in its banner without connecting to the port again.
type BannerNames struct{}

// NewBannerNames returns the banner-names procedure.
func NewBannerNames() *BannerNames { return &BannerNames{} }

func (*BannerNames) Name() string         { return "banner-names" }
func (*BannerNames) Contact() run.Contact { return run.None }
func (*BannerNames) Sources() []string    { return nil }

func (*BannerNames) Describe() run.Description {
	return run.Description{Does: "Reads the hostnames below each root in the banners ports kept"}
}

func (*BannerNames) Configured(run.Env) (bool, string) { return true, "" }

// RetiresUnlistedJobs: a job's names stop being current once its port is no longer open, its
// banner changed (a --redo ports), or its root is no longer an input.
func (*BannerNames) RetiresUnlistedJobs() {}

// Jobs yields one job for each current open port and root its banner names a host below, keyed
// by the port, the root and a digest of the banner. A new root therefore adds jobs for it alone,
// and a changed banner replaces its port's jobs. Reading is done here, where the scope is: Run
// only records what a job carries.
func (*BannerNames) Jobs(ctx context.Context, v run.View) iter.Seq2[run.Job, error] {
	return func(yield func(run.Job, error) bool) {
		sc := v.Scope()
		for _, rec := range v.Records(kinds.OpenPort) {
			if ctx.Err() != nil {
				return
			}
			banner := kinds.OpenPort.Attrs(rec).Banner
			if banner == "" {
				continue
			}
			byRoot := bannerNames([]byte(kinds.DecodeBanner(banner)), sc)
			sum := digest.Short([]byte(banner), 4)
			for _, root := range slices.Sorted(maps.Keys(byRoot)) {
				if !yield(run.Job{Key: rec.Key + "|" + root + "|" + sum, Input: byRoot[root]}, nil) {
					return
				}
			}
		}
	}
}

// Run records the names its job read as hostnames.
func (*BannerNames) Run(_ context.Context, c run.Job, _ egress.Clients) ([]run.Observation, error) {
	names := c.Input.([]string)
	out := make([]run.Observation, len(names))
	for i, n := range names {
		out[i] = kinds.Hostname.Obs(n, kinds.HostnameAttrs{})
	}
	return out, nil
}

// bannerNames groups the names strictly below an input root that a banner spells by their most
// specific root, whichever names its address serves (a banner has no host of its own). A banner
// that filled egress.MaxBanner may have been cut, so a name running into its end is left out.
// There is no cap: a banner is at most egress.MaxBanner bytes, and the shortest name below a root
// takes about seven with its separator, so one cannot hold the 1,000 names a web service may give.
func bannerNames(banner []byte, sc *scope.Scope) map[string][]string {
	out := map[string][]string{}
	seen := map[string]bool{}
	for n := range dnsname.HostnamesIn(banner, dnsname.Raw, len(banner) == egress.MaxBanner) {
		if r := sc.RootOf(n); r != "" && r != n && !seen[n] {
			seen[n] = true
			out[r] = append(out[r], n)
		}
	}
	return out
}
