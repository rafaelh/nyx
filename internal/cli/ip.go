package cli

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/spf13/cobra"

	"github.com/rafaelh/nyx/internal/clierr"
	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/console"
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/ipsource"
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
// relay, the dns settings, the sources settings and keys.abusech.
const ipConfigFlagUsage = "Config file to read the SOCKS5 relay, the dns settings, the sources settings and keys.abusech from, and nothing else " + configDefaultText

// ipFieldLines lists --fields choices, marks the ones that need keys.abusech and marks active-only
// keys. Help is built before the config file is read, so it lists the keyed fields whether or not
// there is a key.
func ipFieldLines() string {
	names, keyed := iplookup.ChoosableFieldNames(false), iplookup.KeyedFieldNames()
	for i, n := range names {
		if slices.Contains(keyed, n) {
			names[i] = n + " (with keys." + iplookup.KeyName + ")"
		}
	}
	return "Fields accepted by --fields: " + strings.Join(names, ", ") + ", " +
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
			"addresses in all; a lone - reads them from stdin, one per line. It needs no engagement, writes no\n" +
			"files and by default sends nothing to the address: only third parties and DNS resolvers are\n" +
			"contacted. An abuse.ch key (keys.abusech) is optional: with one, each record also lists the\n" +
			"ThreatFox IOCs for the address and for each input hostname that gave it, though hostnames\n" +
			"under 6 characters aren't checked. --active also connects to each address that is not shared\n" +
			"infrastructure, non-public ones included.",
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
// while reading stdin, to the input count during resolution, then the distinct address count plus
// the hostname searches ThreatFox gets. An explicit --timeout overrides all three.
func runIP(ctx context.Context, inv *invocation, cmd *cobra.Command, args []string, o *ipOptions) error {
	started := time.Now() // the deadline counts from here; not d.Clock, which tests fix
	d := inv.d
	probs := inv.problems()
	fs := cmd.Flags()

	// The config is read first: it says whether there is an abuse.ch key, which decides the fields.
	// Its problems come after the flags', as they did when it was read later.
	var cfgProbs clierr.Problems
	network, key, red := inv.lookupKeyedNetworkConfig(fs, o.configPath, iplookup.KeyName, &cfgProbs) // before the inputs, which a relay changes
	keyed := !key.Blank()
	fields, unknown, activeOnly, keyedOnly := iplookup.SelectKeyed(o.fields, o.active, keyed)
	if !fs.Changed("fields") {
		fields = iplookup.AllFieldsKeyed(o.active, keyed)
	}
	for _, n := range unknown {
		probs.Add("fields", n, fmt.Sprintf("unknown field %q for --fields", n), iplookup.ValidFieldsKeyed(o.active, keyed))
	}
	for _, n := range activeOnly {
		probs.Add("fields", n, fmt.Sprintf("field %q is only available with --active", n),
			iplookup.ValidFieldsKeyed(false, keyed)+"; with --active also "+strings.Join(iplookup.ActiveFieldNames(), ", "))
	}
	for _, n := range keyedOnly {
		probs.Add("fields", n, fmt.Sprintf("field %q needs keys.%s in the config file", n, iplookup.KeyName),
			"add the key with nyx setup, or leave the field out")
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
	*probs = append(*probs, cfgProbs...)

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
	ns := inv.openLookupNetwork(ipEgressOptions(d.Egress, red, key), network, em)
	defer ns.Close()
	threat := inv.loadThreat(em, warnings, func(source string) bool { return ipReadsThreatSource(fields, source) })
	cfg := ipConfig(ns, cmp.Or(d.Egress.DNSTimeout, ipCymruTimeout), fields, em, threat, noLocal)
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
	lctx, cancel := phase(len(resolved.Addresses) + threatFoxHostnameSearches(fields, resolved.Addresses))
	results := iplookup.Lookup(lctx, cfg, resolved)
	cancel()
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}

	retry := retryCommand("ip", inv.sh.json, fs, "active", "fields", "timeout", "socks5", "config")
	records, metaErrs, outErr := iplookup.Outcome(resolved.Inputs, results, retry)
	metaErrs = redactErrorInputs(metaErrs, red)
	return endLookup(outErr, func() error { return writeIP(inv, records, metaErrs, fields, warnings, red) })
}

// threatFoxHostnameSearches is at most how many hostname searches ThreatFox gets besides the one
// for each address: one for each distinct input hostname long enough to search for. By default
// ThreatFox is paced at one request a second, so without these in the deadline a call of many
// hostnames would run out of time with ThreatFox's searches still queued.
func threatFoxHostnameSearches(fields iplookup.Fields, addrs []iplookup.Address) int {
	if !fields.Needs(iplookup.SourceThreatFox) {
		return 0
	}
	terms := map[string]bool{}
	for _, a := range addrs {
		for _, h := range a.Hostnames {
			if t := ipsource.ThreatFoxHostTerm(h); utf8.RuneCountInString(t) >= ipsource.ThreatFoxMinTerm {
				terms[t] = true
			}
		}
	}
	return len(terms)
}

// redactErrorInputs masks the key and the relay's password in the inputs the meta.errors entries
// name, which the error writer does not reach: it masks the inputs of the shapes it can walk, and
// an entry's input is a struct. A user can give a key back as an input.
func redactErrorInputs(errs []*clierr.Error, red *config.Redactor) []*clierr.Error {
	out := make([]*clierr.Error, len(errs))
	for i, e := range errs {
		out[i] = e
		if in, ok := e.Input.(iplookup.ErrorInput); ok {
			c := *e
			in.Input = red.Any(in.Input).([]string)
			in.Address = red.Redact(in.Address)
			c.Input = in
			out[i] = &c
		}
	}
	return out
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

// ipConfig builds DNS and third-party clients from the session ns, whose options keep test
// routing and explicit timeout/rate settings, and whose relay, when it has one, carries every
// connection. They use no target scope policy, which could incorrectly reject source hosts
// beneath an input hostname. cymru is the timeout of the Team Cymru lookups. noLocal is
// noLocalHint's answer: when it is set the config has no local resolver.
func ipConfig(ns *netSession, cymru time.Duration, fields iplookup.Fields, em console.Emitter, threat threatdata.Set, noLocal string) iplookup.Config {
	o, e := ns.Options(), ns.Egress()
	clients := e.Clients(false, iplookup.SourceHosts())
	cfg := iplookup.Config{Fields: fields, ThirdParty: clients.ThirdParty, DNS: clients.DNS,
		Cymru:        e.DNSWithTimeout(cymru),
		ProbeOptions: o, Abusive: threat.Abusive, Drop: &threat.Drop,
		ConfiguredResolvers: o.ConfiguredResolvers, LocalName: o.LocalResolverName,
		NoActiveRetry: noLocal != ""}
	if noLocal == "" {
		cfg.Local = e.Local()
	}
	cfg.Warn = console.Say(em, "warning")
	return cfg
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

// ipEgressOptions fills unset timeouts/rates from IP defaults and keeps no key but the abuse.ch
// key, which only ThreatFox takes: every other source nyx ip asks is unkeyed.
func ipEgressOptions(base egress.Options, red *config.Redactor, key config.Secret) egress.Options {
	o := base
	o.Keys, o.Redactor = nil, red
	if !key.Blank() {
		o.Keys = map[string]config.Secret{iplookup.KeyName: key}
	}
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
