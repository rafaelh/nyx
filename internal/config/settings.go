package config

import (
	"bytes"
	"errors"
	"fmt"
	"iter"
	"maps"
	"math"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/pflag"
	"github.com/spf13/viper"

	"github.com/rafaelh/nyx/internal/clierr"
	"github.com/rafaelh/nyx/internal/input"
)

// spec is one row of the settings table: a setting's config key, the flag that overrides it, the
// flag's help, and its kind, which holds the default and the field of Settings it fills.
type spec struct {
	key, flag, usage string
	kind             kind
}

// table lists every setting a run reads, in the order its flag appears in nyx recon --help. A
// new setting needs a field in Settings and a row here: the row registers the flag, sets the
// default, reads and checks the value from the file or the flag, and formats it for setup. The
// keys, the relay (egress) and the dns section are read on their own (see check).
var table = []spec{
	{"ports", "ports", "TCP ports to check, separated by commas (e.g.: 37,53,79-81,443)",
		// The long default port list is kept out of the concise flag help.
		portsKind{def: DefaultPorts, hideDefault: true, field: func(s *Settings) *[]int { return &s.Ports }}},
	{"risky_ports", "risky-ports", "Ports whose being open is reported as a risk",
		portsKind{def: func() []int { return slices.Clone(defaultRisky) }, field: func(s *Settings) *[]int { return &s.RiskyPorts }}},
	{"sensitive_paths", "sensitive-paths", "YAML file of sensitive paths to request (default: " + BuiltinSensitivePathsLabel() + ")",
		pathKind{builtin: BuiltinSensitivePathsLabel(), field: func(s *Settings) *string { return &s.SensitivePaths }, load: loadSensitivePaths}},
	{"wordlist", "wordlist", "Subdomain wordlist file (default: " + BuiltinWordlistLabel() + ")",
		pathKind{builtin: BuiltinWordlistLabel(), field: func(s *Settings) *string { return &s.Wordlist }, load: loadWordlist}},
	{"concurrency", "concurrency", "Workers per procedure (ports: --port-concurrency)",
		intKind{def: 10, min: 1, field: func(s *Settings) *int { return &s.Concurrency }}},
	{"port_concurrency", "port-concurrency", "Workers for the port sweep, higher than --concurrency to prevent stalling on silent ports waiting for timeout",
		intKind{def: 100, min: 1, field: func(s *Settings) *int { return &s.PortConcurrency }}},
	{"rate.per_host", "rate-per-host", "Requests per second per dialled target IP (HTTP requests and TCP connects)",
		floatKind{def: 5, field: func(s *Settings) *float64 { return &s.Rate.PerHost }}},
	{"rate.per_source", "rate-per-source", "Requests per second per third-party source",
		floatKind{def: 1, field: func(s *Settings) *float64 { return &s.Rate.PerSource }}},
	{"rate.dns", "rate-dns", "DNS queries per second in total across the configured resolvers (the public ones by default)",
		floatKind{def: 50, field: func(s *Settings) *float64 { return &s.Rate.DNS }}},
	{"http.user_agent", "user-agent", "User-Agent of every HTTP request, in place of nyx/<version>",
		textKind{max: maxUserAgent, label: "nyx/<version>", check: userAgentProblem, field: func(s *Settings) *string { return &s.HTTP.UserAgent }}},
	{"http.user_agent_suffix", "user-agent-suffix", "Text added to the User-Agent of every HTTP request, such as a run ID or contact for the target's WAF allowlist",
		textKind{max: maxUserAgentSuffix, label: "none", field: func(s *Settings) *string { return &s.HTTP.UserAgentSuffix }}},
	{"http.request_id_header", "request-id-header", "Header sent on every HTTP request to the target with an ID of its own, so its logs can be matched to the export's references (default: none)",
		textKind{max: maxRequestIDHeader, label: "none", check: requestIDHeaderProblem, field: func(s *Settings) *string { return &s.HTTP.RequestIDHeader }}},
	{"crawl.max_depth", "crawl-depth", "Maximum crawl depth",
		intKind{def: 2, min: 0, field: func(s *Settings) *int { return &s.Crawl.MaxDepth }}},
	{"crawl.max_pages", "crawl-pages", "Maximum pages crawled per web service (0 disables the crawl)",
		intKind{def: 100, min: 0, field: func(s *Settings) *int { return &s.Crawl.MaxPages }}},
	{"archive.max_urls", "archive-max-urls", "Maximum archived URLs recorded per root from Wayback and Common Crawl",
		intKind{def: 20000, min: 1, field: func(s *Settings) *int { return &s.Archive.MaxURLs }}},
	{"storage.max_names", "storage-max-names", "Cloud-storage bucket names guessed per root and per organisation (checked on AWS, Azure and GCP)",
		intKind{def: 50, min: 1, field: func(s *Settings) *int { return &s.Storage.MaxNames }}},
	{"cert_expiry_days", "cert-expiry-days", "Report certificates that expire within this many days",
		intKind{def: 30, min: 0, field: func(s *Settings) *int { return &s.CertExpiryDays }}},
	{"output_dir", "output-dir", "Directory in which engagement directories are created",
		pathKind{def: ".", required: true, field: func(s *Settings) *string { return &s.OutputDir }}},
	{"permutations.enabled", "no-permutations", "Do not resolve permutations of discovered subdomain labels, nor learned names (default: on, including with --passive)",
		toggleKind{def: true, field: func(s *Settings) *bool { return &s.Permutations.Enabled }}},
	{"permutations.max_per_seed", "permutations-max", "Maximum permutations generated per discovered subdomain label",
		intKind{def: 200, min: 1, field: func(s *Settings) *int { return &s.Permutations.MaxPerSeed }}},
	{"netblock_limit", "netblock-limit", "IPv4 address count above which the run stops unless --allow-large-netblocks is given",
		intKind{def: 4096, min: 1, field: func(s *Settings) *int { return &s.NetblockLimit }}},
	{"skip", "skip", "Procedure to turn off for this run (repeatable; replaces the skip setting, and none clears it; see nyx help procedures)",
		procedureListKind{field: func(s *Settings) *[]string { return &s.Skip }}},
	{"no_refresh", "no-refresh", "Procedure whose earlier results a plain re-run keeps, doing only its new work (repeatable; replaces the no_refresh setting, and none clears it; --redo still redoes it; see nyx help procedures)",
		procedureListKind{def: DefaultNoRefresh, field: func(s *Settings) *[]string { return &s.NoRefresh }}},
	{"certspotter.max_pages", "certspotter-max-pages", "Result pages followed per root from Cert Spotter",
		intKind{def: 10, min: 1, field: func(s *Settings) *int { return &s.Certspotter.MaxPages }}},
	{"shodan_dns.max_pages", "shodan-dns-max-pages", "Result pages followed per root from Shodan's DNS data (one query credit each)",
		intKind{def: 10, min: 1, field: func(s *Settings) *int { return &s.ShodanDNS.MaxPages }}},
	{"censys.max_pages", "censys-max-pages", "Result pages followed per root from Censys",
		intKind{def: 10, min: 1, field: func(s *Settings) *int { return &s.Censys.MaxPages }}},
	{"chaos.max_pages", "chaos-max-pages", "Result pages followed per root from Chaos (it answers in one page, so this is not reached)",
		intKind{def: 10, min: 1, field: func(s *Settings) *int { return &s.Chaos.MaxPages }}},
	{"permutations.max_names", "permutations-max-names", "Maximum permutation names generated per run; the rest are deferred to later runs",
		intKind{def: 200000, min: 1, field: func(s *Settings) *int { return &s.Permutations.MaxNames }}},
	{"learned_names.max_names", "learned-names-max-names", "Maximum learned names tried per run; the rest are deferred to later runs",
		intKind{def: 50000, min: 1, field: func(s *Settings) *int { return &s.LearnedNames.MaxNames }}},
	{"sensitive_path_max_requests", "sensitive-path-max-requests", "Maximum sensitive-path requests sent per run; the rest are deferred to later runs",
		intKind{def: 50000, min: 1, field: func(s *Settings) *int { return &s.SensitivePathMaxRequests }}},
	{"shodan.max_hosts", "shodan-max-hosts", "Maximum addresses looked up on Shodan per run; the rest are deferred to later runs",
		intKind{def: 500, min: 1, field: func(s *Settings) *int { return &s.Shodan.MaxHosts }}},
	{"reverseip.max_domains", "reverseip-max-domains", "Registrable domains one address may return from reverse lookups before it is treated as shared hosting and nothing is recorded",
		intKind{def: 100, min: 1, field: func(s *Settings) *int { return &s.ReverseIP.MaxDomains }}},
	{"jsparse.max_scripts", "jsparse-max-scripts", "Maximum script files read per origin for the URLs and hostnames they name",
		intKind{def: 50, min: 1, field: func(s *Settings) *int { return &s.JSParse.MaxScripts }}},
	{"archived_pages.max_per_origin", "archived-pages-max-per-origin", "Maximum pages listed by web archives requested per origin, each once without its query",
		intKind{def: 100, min: 1, field: func(s *Settings) *int { return &s.ArchivedPages.MaxPerOrigin }}},
	{"identifier_pivot.max_queries", "identifier-pivot-max-queries", "Maximum Shodan searches per run for web identifiers (tracking IDs and favicon hashes); the rest are deferred to later runs",
		intKind{def: 50, min: 1, field: func(s *Settings) *int { return &s.IdentifierPivot.MaxQueries }}},
	{"github.max_results", "github-max-results", "Maximum GitHub code search results read per root (at most 1000); changing it searches again",
		intKind{def: 500, min: 1, max: maxGitHubResults, field: func(s *Settings) *int { return &s.GitHub.MaxResults }}},
	{"dnshistory.max_hosts", "dnshistory-max-hosts", "Maximum hostnames behind a CDN or WAF whose historical addresses are fetched from SecurityTrails per run; the rest are deferred to later runs",
		intKind{def: 200, min: 1, field: func(s *Settings) *int { return &s.DNSHistory.MaxHosts }}},
	{"origincheck.max_candidates", "origincheck-max-candidates", "Maximum origin candidates kept, and checked, for each hostname behind a CDN or WAF",
		intKind{def: 5, min: 1, field: func(s *Settings) *int { return &s.OriginCheck.MaxCandidates }}},
	{"eol_warn_days", "eol-warn-days", "Report software whose security support ends within this many days (0 turns the warning off)",
		intKind{def: 90, min: 0, field: func(s *Settings) *int { return &s.EOLWarnDays }}},
	{"nsreverse.max_domains", "nsreverse-max-domains", "Domains one self-hosted name server or mail host may host before it is treated as shared hosting and nothing is recorded",
		intKind{def: 1000, min: 1, field: func(s *Settings) *int { return &s.NSReverse.MaxDomains }}},
	{"in_netblock.enabled", "no-in-netblock", "Do not look up candidate names, nor bring into scope those served from an in-scope netblock (default: on)",
		toggleKind{def: true, field: func(s *Settings) *bool { return &s.InNetblock.Enabled }}},
	{"in_netblock.max_lookups", "in-netblock-max-lookups", "Maximum candidate names looked up per run; the rest are deferred to later runs",
		intKind{def: 1000, min: 1, field: func(s *Settings) *int { return &s.InNetblock.MaxLookups }}},
	{"in_netblock.max_names_per_address", "in-netblock-max-names-per-address", "Names one in-scope address may serve before it is treated as shared hosting and none of them enters scope",
		intKind{def: 100, min: 1, field: func(s *Settings) *int { return &s.InNetblock.MaxNamesPerAddress }}},
}

// lookup finds the table row for a config key.
func lookup(key string) (spec, bool) {
	i := slices.IndexFunc(table, func(sp spec) bool { return sp.key == key })
	if i < 0 {
		return spec{}, false
	}
	return table[i], true
}

// A kind is how one setting is held in Settings: it puts the default there, registers the flag,
// says what shape of value the file may hold, reads the value from the file or the flag into
// Settings, and formats it as the config file stores it.
type kind interface {
	setDefault(s *Settings)
	register(fs *pflag.FlagSet, name, usage string)
	shape() shape
	parse(c settingChecker, sp spec, s *Settings)
	text(s Settings) string
}

// intKind is a whole number of at least min and, when max is not 0, at most max.
type intKind struct {
	def, min, max int
	field         func(*Settings) *int
}

func (k intKind) setDefault(s *Settings) { *k.field(s) = k.def }
func (k intKind) register(fs *pflag.FlagSet, name, usage string) {
	fs.Var(&numberFlag{raw: strconv.Itoa(k.def), kind: "integer"}, name, usage)
}
func (intKind) shape() shape             { return shapeValue }
func (k intKind) text(s Settings) string { return strconv.Itoa(*k.field(&s)) }
func (k intKind) parse(c settingChecker, sp spec, s *Settings) {
	raw, ok := c.value(sp.key)
	if !ok {
		return
	}
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	switch {
	case errors.Is(err, strconv.ErrRange):
		c.bad(sp.key, raw, "out of range")
	case err != nil:
		c.bad(sp.key, raw, "not an integer")
	case n < k.min:
		c.bad(sp.key, raw, fmt.Sprintf("must be at least %d", k.min))
	case k.max != 0 && n > k.max:
		c.bad(sp.key, raw, fmt.Sprintf("must be at most %d", k.max))
	default:
		*k.field(s) = n
	}
}

// floatKind is a finite number greater than 0.
type floatKind struct {
	def   float64
	field func(*Settings) *float64
}

func (k floatKind) setDefault(s *Settings) { *k.field(s) = k.def }
func (k floatKind) register(fs *pflag.FlagSet, name, usage string) {
	fs.Var(&numberFlag{raw: formatFloat(k.def), kind: "float"}, name, usage)
}
func (floatKind) shape() shape             { return shapeValue }
func (k floatKind) text(s Settings) string { return formatFloat(*k.field(&s)) }
func (k floatKind) parse(c settingChecker, sp spec, s *Settings) {
	raw, ok := c.value(sp.key)
	if !ok {
		return
	}
	f, err := strconv.ParseFloat(strings.TrimSpace(raw), 64)
	switch {
	// NaN and infinity would reach rate.NewLimiter, which cannot pace requests with them.
	case err != nil || math.IsNaN(f) || math.IsInf(f, 0):
		c.bad(sp.key, raw, "not a number")
	case f <= 0:
		c.bad(sp.key, raw, "must be greater than 0")
	default:
		*k.field(s) = f
	}
}

func formatFloat(f float64) string { return strconv.FormatFloat(f, 'f', -1, 64) }

// numberFlag preserves numeric text for combined validation in Load. Its Type avoids
// int/float64 because Viper would silently convert invalid text such as "abc" to zero.
type numberFlag struct {
	raw  string
	kind string // "integer" or "float", shown in help
}

func (n *numberFlag) String() string     { return n.raw }
func (n *numberFlag) Set(s string) error { n.raw = s; return nil }
func (n *numberFlag) Type() string       { return n.kind }

// portsKind is a list of ports and port ranges.
type portsKind struct {
	def         func() []int
	hideDefault bool
	field       func(*Settings) *[]int
}

func (k portsKind) setDefault(s *Settings) { *k.field(s) = k.def() }
func (k portsKind) register(fs *pflag.FlagSet, name, usage string) {
	raw, touched := FormatPorts(k.def()), false
	fs.Var(portsFlag{&raw, &touched}, name, usage)
	if k.hideDefault {
		fs.Lookup(name).DefValue = ""
	}
}
func (portsKind) shape() shape             { return shapeList }
func (k portsKind) text(s Settings) string { return FormatPorts(*k.field(&s)) }
func (k portsKind) parse(c settingChecker, sp spec, s *Settings) {
	items, ok := c.list(sp.key)
	if !ok {
		return
	}
	ps, err := parsePortItems(items)
	if err != nil {
		c.bad(sp.key, strings.Join(items, ","), err.Error())
		return
	}
	*k.field(s) = ps
}

// pathKind is a file or directory path, with a leading ~ expanded. A required path must not be
// empty; otherwise an empty path is the built-in list that builtin names, and load reads the
// file a path names into Settings (or the built-in list for an empty one).
type pathKind struct {
	def      string
	builtin  string
	required bool
	field    func(*Settings) *string
	load     func(c settingChecker, key string, s *Settings)
}

func (k pathKind) setDefault(s *Settings) { *k.field(s) = k.def }
func (k pathKind) register(fs *pflag.FlagSet, name, usage string) {
	fs.String(name, k.def, usage)
}
func (pathKind) shape() shape             { return shapeValue }
func (k pathKind) text(s Settings) string { return *k.field(&s) }
func (k pathKind) parse(c settingChecker, sp spec, s *Settings) {
	if raw, ok := c.value(sp.key); ok {
		*k.field(s) = raw
	}
	p := expandHome(*k.field(s), c.home)
	*k.field(s) = p
	if k.required && p == "" {
		c.bad(sp.key, "", "must not be empty")
	}
	if k.load != nil {
		k.load(c, sp.key, s)
	}
}

// loadWordlist reads the wordlist file. With none set it leaves the built-in list for Words to
// parse when a command needs it.
func loadWordlist(c settingChecker, key string, s *Settings) {
	if s.Wordlist == "" {
		s.WordlistWords = nil
	} else if b, err := os.ReadFile(s.Wordlist); err != nil {
		c.bad(key, s.Wordlist, "cannot read file: "+ErrorText(err))
	} else if s.WordlistWords, err = input.ParseList(bytes.NewReader(b)); err != nil {
		c.bad(key, s.Wordlist, "cannot read file: "+ErrorText(err))
	}
}

// loadSensitivePaths reads the sensitive-paths file. With none set it leaves the built-in list
// for SensitivePathList to parse when a command needs it.
func loadSensitivePaths(c settingChecker, key string, s *Settings) {
	if s.SensitivePaths == "" {
		s.SensitivePathEntries = nil
	} else if b, err := os.ReadFile(s.SensitivePaths); err != nil {
		c.bad(key, s.SensitivePaths, "cannot read file: "+ErrorText(err))
	} else if s.SensitivePathEntries, err = parseSensitivePaths(b); err != nil {
		c.bad(key, s.SensitivePaths, err.Error())
	}
}

// maxUserAgent, maxUserAgentSuffix and maxRequestIDHeader bound http.user_agent,
// http.user_agent_suffix and http.request_id_header, well inside what servers accept in a header.
const (
	maxUserAgent       = 512
	maxUserAgentSuffix = 200
	maxRequestIDHeader = 100
)

// textKind is a single line of printable ASCII, at most max characters after surrounding spaces
// are trimmed, so that it can go into an HTTP header as given. Its default is empty; label, when
// set, is how setup shows that default, such as what nyx sends in its place. check, when set,
// says why text that passes those rules is still not valid, or returns "".
type textKind struct {
	max   int
	label string
	check func(string) string
	field func(*Settings) *string
}

func (textKind) setDefault(*Settings) {}
func (textKind) register(fs *pflag.FlagSet, name, usage string) {
	fs.String(name, "", usage)
}
func (textKind) shape() shape             { return shapeValue }
func (k textKind) text(s Settings) string { return *k.field(&s) }
func (k textKind) parse(c settingChecker, sp spec, s *Settings) {
	raw, ok := c.value(sp.key)
	if !ok {
		return
	}
	t := strings.TrimSpace(raw)
	var msg string
	switch {
	case strings.ContainsFunc(t, func(r rune) bool { return r < ' ' || r > '~' }):
		msg = "must be printable ASCII on one line"
	case len(t) > k.max:
		msg = fmt.Sprintf("must be at most %d characters", k.max)
	case t != "" && k.check != nil:
		msg = k.check(t)
	}
	if msg != "" {
		c.bad(sp.key, raw, msg)
		return
	}
	*k.field(s) = t
}

// toggleKind is on or off. Its flag is --no-<name>, which viper does not read: given as true, it
// turns the setting off whatever the file says.
type toggleKind struct {
	def   bool
	field func(*Settings) *bool
}

func (k toggleKind) setDefault(s *Settings) { *k.field(s) = k.def }
func (toggleKind) register(fs *pflag.FlagSet, name, usage string) {
	fs.Bool(name, false, usage)
}
func (toggleKind) shape() shape             { return shapeValue }
func (k toggleKind) text(s Settings) string { return strconv.FormatBool(*k.field(&s)) }
func (k toggleKind) parse(c settingChecker, sp spec, s *Settings) {
	if raw, ok := c.value(sp.key); ok {
		if on, err := strconv.ParseBool(strings.TrimSpace(raw)); err != nil {
			c.bad(sp.key, raw, "not true or false")
		} else {
			*k.field(s) = on
		}
	}
	if c.fs != nil {
		if f := c.fs.Lookup(sp.flag); f != nil && f.Changed && f.Value.String() == "true" {
			*k.field(s) = false
		}
	}
}

// procedureListKind is a list of procedure names, such as the procedures turned off (see
// parseSkip). The caller checks that each names a procedure. The default is def; an empty list
// is written "none", as the file would hold it to clear a default.
type procedureListKind struct {
	def   []string
	field func(*Settings) *[]string
}

func (k procedureListKind) setDefault(s *Settings) { *k.field(s) = slices.Clone(k.def) }
func (procedureListKind) register(fs *pflag.FlagSet, name, usage string) {
	fs.StringArray(name, nil, usage)
}
func (procedureListKind) shape() shape { return shapeList }
func (k procedureListKind) text(s Settings) string {
	if names := *k.field(&s); len(names) > 0 {
		return strings.Join(names, ",")
	}
	if len(k.def) > 0 {
		return skipNone
	}
	return ""
}
func (k procedureListKind) parse(c settingChecker, sp spec, s *Settings) {
	items, ok := c.list(sp.key)
	if !ok {
		return
	}
	if names, err := parseSkip(items); err != nil {
		c.bad(sp.key, strings.Join(items, ","), err.Error())
	} else {
		*k.field(s) = names
	}
}

// RegisterFlags exposes settings through flags while leaving credentials file-only.
func RegisterFlags(fs *pflag.FlagSet) {
	for _, sp := range table {
		sp.kind.register(fs, sp.flag, sp.usage)
	}
}

// bindFlags applies only explicitly set flags over file settings; nil skips binding. A toggle's
// --no-<name> flag is not bound, as it says the opposite of the setting (see toggleKind).
func bindFlags(v *viper.Viper, fs *pflag.FlagSet, probs *clierr.Problems) {
	if fs == nil {
		return
	}
	for _, sp := range table {
		if _, inverse := sp.kind.(toggleKind); inverse {
			continue
		}
		if f := fs.Lookup(sp.flag); f != nil {
			if err := v.BindPFlag(sp.key, f); err != nil {
				probs.Add(sp.flag, "", err.Error(), "")
			}
		}
	}
}

// settingChecker reads each setting from viper (the file, then the explicitly set flags over it)
// and collects the problems by key.
type settingChecker struct {
	probs *clierr.Problems
	v     *viper.Viper
	fs    *pflag.FlagSet // nil without flags
	home  string
	// shapeBad holds the keys checkFile reported, so that a value it found unreadable is not
	// reported twice.
	shapeBad map[string]bool
}

func (c settingChecker) bad(key, val, why string) {
	c.probs.Add(key, val, fmt.Sprintf("%s: invalid value %q: %s", key, val, why), "")
}

// value reads a setting as text, converting a number or a boolean as YAML gave it. ok is false
// when neither the file nor a flag sets it, or its value is not a single value.
func (c settingChecker) value(key string) (string, bool) {
	var s string
	return s, c.decode(key, &s)
}

// list reads a setting as a list of text values: a single value is a list of one, and a value
// with commas is split at them.
func (c settingChecker) list(key string) ([]string, bool) {
	var items []string
	return items, c.decode(key, &items)
}

func (c settingChecker) decode(key string, dst any) bool {
	if !c.v.IsSet(key) {
		return false
	}
	if err := c.v.UnmarshalKey(key, dst); err != nil {
		if !c.shapeBad[key] {
			c.probs.Add(key, "", fmt.Sprintf("%s: cannot be read: %v", key, err), "")
		}
		return false
	}
	return true
}

// shape is what the config file may hold for a key.
type shape int

const (
	shapeValue shape = iota // a single value
	shapeList               // a single value or a list of them
	shapeKeys               // a section of single values, one per source
	shapeAny                // anything; read and checked elsewhere
)

// problem is why val does not fit the shape, or "".
func (sh shape) problem(val any) string {
	switch sh {
	case shapeValue:
		if !single(val) {
			return "must be a single value, not a list or section"
		}
	case shapeList:
		l, isList := val.([]any)
		if !single(val) && (!isList || !allSingle(slices.Values(l))) {
			return "must be a value or a list of values"
		}
	case shapeKeys:
		m, isSection := val.(map[string]any)
		if val != nil && (!isSection || !allSingle(maps.Values(m))) {
			return "must be a section holding one key, a single value, for each source"
		}
	case shapeAny:
	}
	return ""
}

// allSingle reports whether every value is a single value.
func allSingle(vals iter.Seq[any]) bool {
	for v := range vals {
		if !single(v) {
			return false
		}
	}
	return true
}

// single reports whether a value from the YAML file is a single value rather than a list or a
// section.
func single(val any) bool {
	switch val.(type) {
	case []any, map[string]any:
		return false
	}
	return true
}

// fileKey is a key the config file may hold, and the shape of its value.
type fileKey struct {
	key   string
	shape shape
}

// fileKeys are the keys the config file may hold, in help order: the table's settings, the keys,
// the relay's settings, the dns and key_tests sections, which are checked elsewhere, and
// the self-update settings.
func fileKeys() []fileKey {
	out := make([]fileKey, 0, len(table)+9)
	for _, sp := range table {
		out = append(out, fileKey{sp.key, sp.kind.shape()})
	}
	return append(out, fileKey{"keys", shapeKeys}, fileKey{relayAddrKey, shapeValue},
		fileKey{relayUserKey, shapeValue}, fileKey{relayPassKey, shapeValue},
		fileKey{dnsKey, shapeAny}, fileKey{sourcesKey, shapeAny}, fileKey{"key_tests", shapeAny},
		fileKey{selfUpdateKey, shapeValue}, fileKey{selfUpdateRepoKey, shapeValue})
}

// checkFile reports, as problems with the whole file, each entry of the config file that is not
// a setting and each setting whose value has the wrong shape. Those problems stop setup editing
// the file. It returns the keys it reported, and every key under a section it reported.
func checkFile(file map[string]any, path string, probs *clierr.Problems) map[string]bool {
	known, reported := fileKeys(), map[string]bool{}
	var walk func(prefix string, m map[string]any)
	walk = func(prefix string, m map[string]any) {
		for _, name := range slices.Sorted(maps.Keys(m)) {
			key, val := prefix+name, m[name]
			if i := slices.IndexFunc(known, func(k fileKey) bool { return k.key == key }); i >= 0 {
				if why := known[i].shape.problem(val); why != "" {
					probs.Add("config", path, key+": "+why, "")
					reported[key] = true
				}
				continue
			}
			var under []string
			for _, k := range known {
				if child, ok := strings.CutPrefix(k.key, key+"."); ok {
					under = append(under, child)
				}
			}
			section, isSection := val.(map[string]any)
			switch {
			case len(under) == 0:
				probs.Add("config", path, key+": unknown setting", "")
			case val == nil:
			case !isSection:
				probs.Add("config", path, fmt.Sprintf("%s: must be a section holding %s", key, strings.Join(under, ", ")), "")
				for _, child := range under {
					reported[key+"."+child] = true
				}
			default:
				walk(key+".", section)
			}
		}
	}
	walk("", file)
	return reported
}
