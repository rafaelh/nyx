package cli

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/rafaelh/nyx/internal/clierr"
	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/console"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/lookup/iplookup"
	"github.com/rafaelh/nyx/internal/threatdata"
)

// ipOptions preserves flag text so validation can report problems together and retry hints can
// reproduce the original values.
type ipOptions struct {
	active                      bool
	fields, timeout, configPath string
}

// ipStdin supplies IP-specific stdin/error wording.
var ipStdin = stdinWords{none: "no inputs given: pass one or more addresses, hostnames or CIDRs", key: "input",
	plural: "inputs", perLine: "one address, hostname or CIDR per line", asArgs: "inputs"}

// Paces and timeouts of the sources nyx ip asks, applied where the base options leave them unset.
const (
	ipDNSTimeout     = 2 * time.Second
	ipCymruTimeout   = 5 * time.Second // asn.cymru.com is often slow to answer a cold resolver
	ipConnectTimeout = 3 * time.Second
	ipBannerWait     = 2 * time.Second
	ipHTTPTimeout    = 10 * time.Second
	ipRatePerHost    = 10
)

// ipConfigFlagUsage is the help text of --config on ip, which reads the config file only for the
// relay, the dns settings and the sources settings.
const ipConfigFlagUsage = "Config file to read the SOCKS5 relay, the dns settings and the sources settings from, and nothing else " + configDefaultText

// ipFieldLines lists --fields choices and marks active-only keys.
func ipFieldLines() string {
	return "Fields accepted by --fields: " + strings.Join(iplookup.ChoosableFieldNames(false), ", ") + ", " +
		strings.Join(iplookup.ActiveFieldNames(), ", ") +
		" (these four only with --active), all"
}

// newIPCommand builds the address, hostname and CIDR lookup command.
func newIPCommand(inv *invocation) *cobra.Command {
	o := &ipOptions{}
	fieldsLines := ipFieldLines()
	cmd := &cobra.Command{
		Use:   "ip <input>... [flags]",
		Short: "Look up IP addresses, hostnames and CIDRs",
		Long: "ip returns one record for each address: who runs it, where it is, what it is called and what is known\n" +
			"to be exposed on it. Inputs are IPv4 and IPv6 addresses, hostnames and CIDRs, at most 256 distinct\n" +
			"addresses in all; a lone - reads them from stdin, one per line. It needs no engagement and no key,\n" +
			"writes no files and by default sends nothing to the address: only third parties and DNS resolvers\n" +
			"are contacted. --active also connects to each address that is not shared infrastructure,\n" +
			"non-public ones included.",
		Example: "  nyx ip 1.1.1.1 --json\n" +
			"  nyx ip 203.0.113.0/28 198.51.100.7 example.com\n" +
			"  nyx ip - --json < addresses.txt\n" +
			"  nyx ip 192.0.2.10 --fields asn,as_name,rdap_org,ptr --json\n" +
			"  nyx ip 192.0.2.10 --active",
		Args: cobra.ArbitraryArgs,
		Annotations: map[string]string{
			annotationValues: fieldsLines,
			annotationFooter: fieldsLines,
		},
		RunE: func(c *cobra.Command, args []string) error {
			return inv.start(c, runIP(c.Context(), inv, c, args, o))
		},
	}
	f := cmd.Flags()
	f.SortFlags = false
	f.BoolVar(&o.active, "active", false, "Also connect to each address that is not shared infrastructure, non-public ones included; passing it is the confirmation")
	f.StringVar(&o.fields, "fields", "", "Return only these fields, separated by commas, plus the address, hostnames, kind and failures; "+
		"all returns every field the mode allows")
	f.Var(timeoutFlag(&o.timeout), "timeout", "Deadline for the whole call, e.g. 30s or 2m (default grows with the number of addresses)")
	f.StringVar(&o.configPath, "config", "", ipConfigFlagUsage)
	socks5Flag(f)
	f.BoolP("help", "h", false, "Help for ip")
	return cmd
}

// runIP validates inputs before network requests, then resolves names, looks up addresses and
// writes results unless interrupted. The timeout starts at invocation: it scales from one input
// while reading stdin, to the input count during resolution, then the distinct address count.
// An explicit --timeout overrides all three.
func runIP(ctx context.Context, inv *invocation, cmd *cobra.Command, args []string, o *ipOptions) error {
	started := time.Now() // the deadline counts from here; not d.Clock, which tests fix
	d := inv.d
	probs := inv.problems()
	fs := cmd.Flags()

	fields, unknown, activeOnly := iplookup.Select(o.fields, o.active)
	if !fs.Changed("fields") {
		fields = iplookup.AllFields(o.active)
	}
	for _, n := range unknown {
		probs.Add("fields", n, fmt.Sprintf("unknown field %q for --fields", n), iplookup.ValidFields(o.active))
	}
	for _, n := range activeOnly {
		probs.Add("fields", n, fmt.Sprintf("field %q is only available with --active", n),
			iplookup.ValidFields(false)+"; with --active also "+strings.Join(iplookup.ActiveFieldNames(), ", "))
	}
	timeout := optionalTimeout(probs, cmd, o.timeout, "--timeout 30s")
	// deadlineFor is the deadline of the call for n addresses. An invalid --timeout has already
	// returned by the time it is called.
	deadlineFor := func(n int) time.Time {
		if timeout > 0 {
			return started.Add(timeout)
		}
		return started.Add(iplookup.Deadline(o.active, n))
	}
	phase := func(n int) (context.Context, context.CancelFunc) { return context.WithDeadline(ctx, deadlineFor(n)) }
	network, red := inv.lookupNetworkConfig(fs, o.configPath, probs) // before the inputs, which a relay changes

	stdin := lookupArgs(probs, args, ipStdin)
	inputs := args
	if slices.Contains(args, "-") {
		inputs = nil // read from stdin, or a problem already
	}
	if stdin {
		if err := probs.Err(); err != nil {
			return err
		}
		sctx, cancel := phase(1)
		lines, err := readLines(sctx, d.Stdin, ipStdin)
		cancel()
		if err != nil {
			return err
		}
		inputs = lines
	}
	noLocal := noLocalHint(network)
	plan := iplookup.ParseInputs(inputs, o.active, noLocal, network.DNS.LocalName())
	n := plan.LiteralCount()
	// A call that exits 2 lists every invalid input with its other problems.
	if len(*probs) > 0 || plan.AllInvalid() || n > iplookup.MaxAddresses {
		*probs = append(*probs, plan.Problems()...)
	}
	if n > iplookup.MaxAddresses {
		*probs = append(*probs, iplookup.CapProblem(n, false))
	}
	if err := probs.Err(); err != nil {
		return err
	}

	em, warnings := newEmitter(inv, red)
	rl := inv.startLookupRelay(network.Relay, em)
	defer rl.Close()
	threat := inv.loadThreat(em, warnings, func(source string) bool { return ipReadsThreatSource(fields, source) })
	cfg, eg := ipConfig(d.Egress, fields, red, em, threat, rl, network, noLocal)
	defer eg.Close()
	if inv.sh.debug {
		cfg.Debug = console.Say(em, "debug")
	}

	rctx, cancel := phase(plan.ProvisionalCount())
	resolved, err := iplookup.Resolve(rctx, cfg, plan)
	cancel()
	if ctx.Err() != nil {
		return context.Cause(ctx) // a signal: nothing is written
	}
	if err != nil {
		return err // a cap error: a deadline is each hostname's own failure
	}
	lctx, cancel := phase(len(resolved.Addresses))
	results := iplookup.Lookup(lctx, cfg, resolved)
	cancel()
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}

	retry := retryCommand("ip", inv.sh.json, fs, "active", "fields", "timeout", "socks5", "config")
	records, metaErrs, outErr := iplookup.Outcome(resolved.Inputs, results, retry)
	return endLookup(outErr, func() error { return writeIP(inv, records, metaErrs, fields, warnings, red) })
}

// ipReadsThreatSource maps selected fields to their threat-data source: abusive_ uses ipapi.is
// and drop_ uses Spamhaus. Unused sources produce no stale-data notice.
func ipReadsThreatSource(fields iplookup.Fields, source string) bool {
	prefix := "drop_"
	if source == threatdata.Ipapi {
		prefix = "abusive_"
	}
	return slices.ContainsFunc(fields.Names(), func(n string) bool { return strings.HasPrefix(n, prefix) })
}

// ipConfig builds DNS and third-party egress from base, preserving test routing and explicit
// timeout/rate settings. It uses no target scope policy, which could incorrectly reject source
// hosts beneath an input hostname. It returns the Egress too, for the caller to close.
//
// rl, when not nil, carries every connection. network's dns settings send the lookups to the
// configured resolvers, and its sources settings send source requests to their brokers. noLocal
// is noLocalHint's answer: when it is set the config has no local resolver.
func ipConfig(base egress.Options, fields iplookup.Fields, red *config.Redactor, em console.Emitter, threat threatdata.Set, rl *egress.Relay, network config.Network, noLocal string) (iplookup.Config, *egress.Egress) {
	o := ipEgressOptions(base, red).WithDNS(network.DNS).WithSources(network.Sources)
	o.Relay = rl
	e := egress.New(o)
	clients := e.Clients(false, iplookup.SourceHosts())
	cfg := iplookup.Config{Fields: fields, ThirdParty: clients.ThirdParty, DNS: clients.DNS,
		Cymru:        e.DNSWithTimeout(cmp.Or(base.DNSTimeout, ipCymruTimeout)),
		ProbeOptions: o, Abusive: threat.Abusive, Drop: &threat.Drop,
		ConfiguredResolvers: o.ConfiguredResolvers, LocalName: o.LocalResolverName,
		NoActiveRetry: noLocal != ""}
	if noLocal == "" {
		cfg.Local = e.Local()
	}
	cfg.Warn = console.Say(em, "warning")
	return cfg, e
}

// noLocalHint is the hint of a single-label name when n leaves nyx ip without a local resolver,
// or "" when it has one. Under a relay this machine's resolver is not used, and under dns.tcp_only
// without dns.local_resolver it is not asked, as it may use UDP.
func noLocalHint(n config.Network) string {
	switch {
	case n.Relay.Set():
		return iplookup.RelayNoLocal
	case n.DNS.TCPOnly && !n.DNS.Local.IsValid():
		return iplookup.TCPOnlyNoLocal
	}
	return ""
}

// ipEgressOptions fills unset timeouts/rates from IP defaults and removes keys because these
// sources are unkeyed.
func ipEgressOptions(base egress.Options, red *config.Redactor) egress.Options {
	o := base
	o.Keys, o.Redactor = nil, red
	o.DNSTimeout = cmp.Or(o.DNSTimeout, ipDNSTimeout)
	o.ConnectTimeout = cmp.Or(o.ConnectTimeout, ipConnectTimeout)
	o.BannerWait = cmp.Or(o.BannerWait, ipBannerWait)
	o.HTTPTimeout = cmp.Or(o.HTTPTimeout, ipHTTPTimeout)
	if o.RatePerHost <= 0 {
		o.RatePerHost = ipRatePerHost
	}
	rates := maps.Clone(o.SourceRates)
	if rates == nil {
		rates = map[string]float64{}
	}
	for host, r := range iplookup.SourceRates() {
		if _, ok := rates[host]; !ok {
			rates[host] = r
		}
	}
	o.SourceRates = rates
	return o
}

// writeIP applies field selection and writes an envelope or human records. Empty human results
// write nothing.
func writeIP(inv *invocation, records []iplookup.Record, metaErrs []*clierr.Error, fields iplookup.Fields, warnings *console.Warnings, red *config.Redactor) error {
	d := inv.d
	projected := make([]iplookup.Projected, len(records))
	for i, r := range records {
		projected[i] = fields.Project(r)
	}
	if !inv.sh.json {
		return iplookup.Render(d.Stdout, projected, inv.st.out)
	}
	return writeEnvelope(inv, projected, metaErrs, warnings, "", red)
}
