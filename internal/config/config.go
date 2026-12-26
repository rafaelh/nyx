// Package config loads settings from YAML and explicit flags, with flags taking precedence.
// Settings and API keys are never read from environment variables.
package config

import (
	"bytes"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/spf13/pflag"
	"github.com/spf13/viper"

	"github.com/rafaelh/nyx/internal/clierr"
	"github.com/rafaelh/nyx/internal/digest"
	"github.com/rafaelh/nyx/internal/input"
)

//go:embed builtin/wordlist.txt builtin/sensitive_paths.yaml
var builtin embed.FS

// Rate holds the request-rate limits.
type Rate struct {
	PerHost   float64 // per dialled target IP
	PerSource float64 // per third-party source
	DNS       float64 // queries/s across the public resolvers
}

// Crawl holds the crawl limits.
type Crawl struct{ MaxDepth, MaxPages int }

// HTTP holds how nyx identifies its HTTP requests.
type HTTP struct {
	// UserAgent replaces nyx/<version> as the User-Agent of every HTTP request. Empty keeps it.
	UserAgent string
	// UserAgentSuffix is appended, after a space, to the User-Agent of every HTTP request (UserAgent
	// or nyx/<version>), so a target's WAF can allowlist the run or its logs can tie the requests to
	// it. Empty adds nothing.
	UserAgentSuffix string
	// RequestIDHeader names a header that every target HTTP request of a recon run carries with a
	// value no other request shares. Empty sends no extra header.
	RequestIDHeader string
}

// JSParse holds the settings of the jsparse procedure.
type JSParse struct {
	// MaxScripts caps fetched scripts per origin without changing job keys. Fetched
	// scripts retain their slots when new URLs appear. Raising the cap admits pending
	// scripts; lowering it retires excess scripts in URL order.
	MaxScripts int
}

// Archive limits public-archive URL selection.
type Archive struct{ MaxURLs int }

// ArchivedPages holds the settings of the archived-pages procedure.
type ArchivedPages struct {
	// MaxPerOrigin caps the archived pages requested per origin without changing job keys, as
	// JSParse.MaxScripts does.
	MaxPerOrigin int
}

// Permutations holds the subdomain-permutation settings.
type Permutations struct {
	Enabled    bool
	MaxPerSeed int
	MaxNames   int
}

// LearnedNames holds the settings of the learned-names procedure.
type LearnedNames struct {
	// MaxNames bounds the learned names tried per run, separately from Permutations.MaxNames.
	MaxNames int
}

// Storage holds the cloud-storage settings.
type Storage struct {
	// MaxNames bounds storage guesses per root or organisation.
	MaxNames int
}

// Shodan holds the settings of the shodan-host procedure.
type Shodan struct {
	// MaxHosts budgets address lookups, deferring excess work.
	MaxHosts int
}

// IdentifierPivot holds the settings of the identifier-pivot procedure.
type IdentifierPivot struct {
	// MaxQueries budgets identifier searches across runs.
	MaxQueries int
}

// NSReverse holds the settings of the nsreverse procedure.
type NSReverse struct {
	// MaxDomains limits domains returned for one name server or mail host. Larger results
	// are treated as shared hosting and discarded. The limit is part of the job key, so
	// changing it reruns lookups.
	MaxDomains int
}

// ReverseIP holds the settings of the reverseip procedure.
type ReverseIP struct {
	// MaxDomains limits distinct registrable domains returned for one address. Larger
	// results are treated as shared hosting and discarded. Changing the limit creates new
	// jobs.
	MaxDomains int
}

// InNetblock holds the settings of the in-netblock procedure, which looks up candidate names
// and brings into scope those served from an in-scope netblock.
type InNetblock struct {
	Enabled bool
	// MaxLookups budgets candidate lookups per run.
	MaxLookups int
	// MaxNamesPerAddress is the shared-hosting guard: an in-scope address more looked-up names
	// point at than this brings none of them into scope.
	MaxNamesPerAddress int
}

// DNSHistory holds the settings of the dnshistory procedure.
type DNSHistory struct {
	// MaxHosts budgets historical hostname lookups across runs.
	MaxHosts int
}

// OriginCheck caps origin candidates per CDN/WAF hostname. The procedure and findings share this
// setting so checked and reported candidates agree.
type OriginCheck struct {
	MaxCandidates int
}

// GitHub holds the settings of the github procedure.
type GitHub struct {
	// MaxResults versions each root's GitHub search cap, up to the service's 1,000-result
	// ceiling. Changing it reruns searches.
	MaxResults int
}

// maxGitHubResults reflects GitHub's search-result ceiling.
const maxGitHubResults = 1000

// PagedSource configures capped source pagination.
type PagedSource struct {
	// MaxPages versions jobs so increasing the cap repeats affected root queries.
	MaxPages int
}

// skipNone, alone, is an empty procedure list: in --skip it clears the configured skipped
// procedures for one invocation, and in no_refresh it refreshes every procedure.
const skipNone = "none"

// DefaultNoRefresh is the procedures a plain re-run keeps the earlier results of while the
// no_refresh setting is unset: archived-pages requests every page the web archives list, which
// takes long and seldom finds anything new.
var DefaultNoRefresh = []string{"archived-pages"}

// Settings are the validated settings for a run.
type Settings struct {
	Keys map[string]Secret
	// KeysFromGH names the key sources whose key in Keys is the gh sign-in's token, which a
	// recon run puts there when the config file has none. The file never sets it.
	KeysFromGH     []string
	Ports          []int
	RiskyPorts     []int
	SensitivePaths string // file path; empty means the built-in list
	// SensitivePathEntries holds the sensitive_paths file's entries. With no file it is nil, and
	// SensitivePathList gives the built-in list, which is parsed only once a command needs it.
	SensitivePathEntries []SensitivePath
	Wordlist             string // file path; empty means the built-in list
	// WordlistWords holds the wordlist file's names. With no file it is nil, and Words gives the
	// built-in list, which is parsed only once a command needs it.
	WordlistWords []string
	Permutations  Permutations
	LearnedNames  LearnedNames
	Concurrency   int
	// PortConcurrency gives slow port jobs a separate worker pool because silent ports
	// consume the full connect timeout.
	PortConcurrency int
	Rate            Rate
	HTTP            HTTP
	DNS             DNS
	Crawl           Crawl
	Archive         Archive
	Storage         Storage
	// CertExpiryDays sets the certificate-expiry warning horizon.
	CertExpiryDays int
	OutputDir      string
	NetblockLimit  int // IPv4 addresses
	Certspotter    PagedSource
	// Skip holds normalised procedure names after resolving "none". The caller validates procedure
	// existence.
	Skip []string
	// NoRefresh holds normalised procedure names whose completed jobs a plain re-run keeps, as
	// --resume does for every procedure. The caller validates procedure existence.
	NoRefresh []string
	ShodanDNS PagedSource
	Censys    PagedSource
	Chaos     PagedSource
	// SensitivePathMaxRequests budgets path jobs per run.
	SensitivePathMaxRequests int
	Shodan                   Shodan
	ReverseIP                ReverseIP
	JSParse                  JSParse
	ArchivedPages            ArchivedPages
	IdentifierPivot          IdentifierPivot
	GitHub                   GitHub
	DNSHistory               DNSHistory
	OriginCheck              OriginCheck
	// EOLWarnDays sets the approaching-support-end window. Zero disables approaching
	// findings.
	EOLWarnDays int
	NSReverse   NSReverse
	InNetblock  InNetblock
	// Relay is egress.socks5 with its credentials; the zero value means no relay.
	Relay Relay
	// Sources is the sources section: brokers for source hosts and extra CAs to trust.
	Sources Sources
	// SelfUpdate is self_update and self_update_repo: whether nyx setup and nyx view update nyx
	// to the latest release, and whose releases they install.
	SelfUpdate SelfUpdate
}

// Key returns the configured API key for a source, matched case-insensitively. ok is false when
// the key is absent or blank (see Secret.Blank); the value is returned either way.
func (s Settings) Key(source string) (k Secret, ok bool) {
	k = s.Keys[strings.ToLower(source)]
	return k, !k.Blank()
}

// KeyFromGH reports whether the key for a source is the gh sign-in's token rather than one from
// the config file.
func (s Settings) KeyFromGH(source string) bool {
	return slices.Contains(s.KeysFromGH, strings.ToLower(source))
}

// Defaults provides starting limits and rates. These values do not encode source fair-use terms
// or engagement-specific limits.
func Defaults() Settings {
	s := Settings{Keys: map[string]Secret{}, SelfUpdate: defaultSelfUpdate()}
	for _, sp := range table {
		sp.kind.setDefault(&s)
	}
	return s
}

// KeyValues supplies original and trimmed key variants for redaction, covering callers that
// trim before sending, and the relay's password. The relay's username is not one: it is written
// only to the relay's socket, and masking a short common name would mask ordinary words.
func (s Settings) KeyValues() []string {
	var out []string
	for _, n := range slices.Sorted(maps.Keys(s.Keys)) {
		v := s.Keys[n].Reveal()
		out = append(out, v)
		if t := strings.TrimSpace(v); t != v {
			out = append(out, t)
		}
	}
	if p := s.Relay.Password.Reveal(); p != "" {
		out = append(out, p)
	}
	return out
}

// Parse each embedded list once, on first use, and share it.
var (
	builtinWordlist = sync.OnceValue(func() []string {
		b, _ := builtin.ReadFile("builtin/wordlist.txt")
		list, _ := input.ParseList(bytes.NewReader(b))
		return list
	})
	builtinSensitivePaths = sync.OnceValue(func() []SensitivePath {
		b, _ := builtin.ReadFile("builtin/sensitive_paths.yaml")
		list, err := parseSensitivePaths(b)
		if err != nil {
			panic("config: built-in sensitive_paths.yaml: " + err.Error())
		}
		return list
	})
)

// Words is the wordlist: the file's names, or the built-in list's when no file is set and no
// names were given. The built-in list is shared, so treat the result as read-only.
func (s Settings) Words() []string {
	if s.Wordlist == "" && s.WordlistWords == nil {
		return builtinWordlist()
	}
	return s.WordlistWords
}

// SensitivePathList is the sensitive-path entries: the file's, or the built-in list's when no
// file is set and no entries were given. The built-in list is shared, so treat the result as
// read-only.
func (s Settings) SensitivePathList() []SensitivePath {
	if s.SensitivePaths == "" && s.SensitivePathEntries == nil {
		return builtinSensitivePaths()
	}
	return s.SensitivePathEntries
}

// The built-in lists' entry counts, for the help and setup labels. They are constants so that
// building the command tree (every invocation, each Tab completion) doesn't parse the 1.2 MB
// wordlist; lists_test.go checks them against the parsed lists, so update them with the lists.
const (
	builtinWordlistEntries       = 103151
	builtinSensitivePathsEntries = 329
)

func builtinLabel(n int) string { return fmt.Sprintf("built-in (%d entries)", n) }

// BuiltinWordlistLabel is "built-in (N entries)".
func BuiltinWordlistLabel() string { return builtinLabel(builtinWordlistEntries) }

// BuiltinSensitivePathsLabel is "built-in (N entries)".
func BuiltinSensitivePathsLabel() string { return builtinLabel(builtinSensitivePathsEntries) }

// dkimSelectors are the DKIM selectors looked up for every root.
var dkimSelectors = []string{"google", "selector1", "selector2", "k1", "k2", "k3", "default", "dkim", "mail", "s1", "s2", "smtp", "mandrill", "mxvault", "everlytickey1", "everlytickey2", "zendesk1", "zendesk2", "cm", "sig1", "scph1", "mte1"}

// DKIMSelectors are the selectors the email procedure looks up.
func DKIMSelectors() []string { return slices.Clone(dkimSelectors) }

// ListHash versions jobs when list contents change.
func ListHash(list []string) string {
	return digest.Short([]byte(strings.Join(list, "\n")), 6)
}

// DKIMSelectorHash versions email jobs. Its older format is preserved because existing
// engagement keys contain it.
func DKIMSelectorHash() string {
	return digest.Short([]byte(strings.Join(dkimSelectors, ",")), 4)
}

// Env supplies process-style NAME=value entries. Only HOME and XDG_CONFIG_HOME are used, for
// config paths and tilde expansion. Passing values explicitly lets callers control the
// environment.
type Env []string

// Get reads the first matching environment entry, returning "" when absent.
func (e Env) Get(name string) string {
	for _, kv := range e {
		if k, v, ok := strings.Cut(kv, "="); ok && k == name {
			return v
		}
	}
	return ""
}

// home reads HOME from the supplied environment, returning "" when unknown.
func (e Env) home() string { return e.Get("HOME") }

// DefaultConfigPath uses $XDG_CONFIG_HOME/nyx/config.yaml or ~/.config/nyx/config.yaml. It
// returns "" without either base directory, avoiding a working-directory fallback. A relative
// XDG_CONFIG_HOME is ignored, as the XDG specification says. It bypasses os.UserConfigDir to
// keep the same location on macOS.
func DefaultConfigPath(env Env) string {
	base := env.Get("XDG_CONFIG_HOME")
	if !filepath.IsAbs(base) {
		base = ""
	}
	if base == "" {
		home := env.home()
		if home == "" {
			return ""
		}
		base = filepath.Join(home, ".config")
	}
	return filepath.Join(base, "nyx", "config.yaml")
}

// Load merges defaults, YAML and explicitly set flags in that order. The default config path is
// optional; explicit paths must exist. All problems are collected by setting key, including
// unreadable files and unknown keys. Returned settings retain valid values for error redaction,
// but cannot be used to run after an error.
func Load(fs *pflag.FlagSet, configPath string, env Env) (Settings, error) {
	var probs clierr.Problems
	path, data, haveFile := readConfigFile(configPath, env, &probs)
	return check(data, haveFile, path, fs, env, probs)
}

// Check validates file bytes using the same rules as Load without flags. It collects all
// problems by setting key, using "config" and path for whole-file errors. It returns valid
// settings even on error; empty data represents an empty file.
func Check(data []byte, path string, env Env) (Settings, error) {
	return check(data, true, path, nil, env, nil)
}

// check shares Load/Check validation, adding to existing file problems. haveFile identifies
// actual file data; nil fs means no flags.
func check(data []byte, haveFile bool, path string, fs *pflag.FlagSet, env Env, probs clierr.Problems) (Settings, error) {
	v := viper.New()
	if haveFile {
		v.SetConfigType("yaml")
		if err := v.ReadConfig(bytes.NewReader(data)); err != nil {
			probs.Add("config", path, FileReadMessage(path, err), "")
		}
	}
	shapeBad := checkFile(v.AllSettings(), path, &probs)
	bindFlags(v, fs, &probs)

	s := Defaults()
	var keys map[string]string
	if !shapeBad["keys"] && v.IsSet("keys") && v.UnmarshalKey("keys", &keys) == nil {
		for name, val := range keys {
			s.Keys[strings.ToLower(name)] = Secret(val)
		}
	}
	c := settingChecker{probs: &probs, v: v, fs: fs, home: env.home(), shapeBad: shapeBad}
	for _, sp := range table {
		sp.kind.parse(c, sp, &s)
	}
	s.Relay = readRelaySettings(v).check(&probs)
	s.DNS = checkDNS(v, &probs)
	s.Sources = checkSources(data, env.home(), &probs)
	s.SelfUpdate = checkSelfUpdate(v, &probs)
	return s, probs.Err()
}

// readConfigFile resolves the default or explicit path and reads its bytes. A missing default
// is allowed; an explicit file is required. Read errors add a "config" problem and clear
// haveFile.
func readConfigFile(configPath string, env Env, probs *clierr.Problems) (path string, data []byte, haveFile bool) {
	path = configPath
	if configPath == "" {
		path = DefaultConfigPath(env)
	}
	data, haveFile = readConfigAt(path, configPath != "", probs)
	return path, data, haveFile
}

// readConfigAt reads the file at path. A file that is missing is not read unless explicit says
// the user named it; a read error, or a default file that cannot be checked for (such as one in
// an unreadable directory), adds a "config" problem rather than running without the settings.
func readConfigAt(path string, explicit bool, probs *clierr.Problems) (data []byte, haveFile bool) {
	if !explicit {
		if path == "" {
			return nil, false
		}
		if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
			return nil, false
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		probs.Add("config", path, FileReadMessage(path, err), "")
		return nil, false
	}
	return data, true
}

// FileReadMessage shares config read/parse error wording between Load and Check.
func FileReadMessage(path string, err error) string {
	return fmt.Sprintf("config file %s: %v", path, ErrorText(err))
}

// parseSkip trims, lowercases and deduplicates the procedure names of skip or no_refresh. A lone
// "none" clears the list;
// combining it with procedure names is invalid.
func parseSkip(items []string) ([]string, error) {
	out, none := SkipNames(items)
	if none && len(out) > 0 {
		return nil, fmt.Errorf("%q cannot be combined with procedure names", skipNone)
	}
	return out, nil
}

// SkipNames returns trimmed, lowercase, unique procedure names without blanks or "none". Its second
// result reports whether "none" occurred.
func SkipNames(items []string) (names []string, none bool) {
	for _, it := range items {
		it = strings.ToLower(strings.TrimSpace(it))
		switch {
		case it == "":
		case it == skipNone:
			none = true
		case !slices.Contains(names, it):
			names = append(names, it)
		}
	}
	return names, none
}

// expandHome expands only leading "~" and "~/". Config paths are not shell-expanded, so this
// avoids creating a literal "~" directory. Unknown homes and "~user" paths remain unchanged.
func expandHome(p, home string) string {
	if home == "" || (p != "~" && !strings.HasPrefix(p, "~/")) {
		return p
	}
	return filepath.Join(home, p[1:])
}

// ExpandHome applies config path expansion using env's home directory. It leaves "~user" and
// paths without a known home unchanged.
func ExpandHome(p string, env Env) string { return expandHome(p, env.home()) }

// DefaultText formats a setting's default as YAML would store it, using the built-in label for a
// list file or the label of a text setting, and "" for an unknown key. A dns setting's default is
// as SettingText formats it, or "this machine's resolver" for dns.local_resolver.
func DefaultText(key string) string {
	if text, ok := dnsDefaultText(key); ok {
		return text
	}
	if text, ok := selfUpdateText(defaultSelfUpdate(), key); ok {
		return text
	}
	sp, ok := lookup(key)
	switch k := sp.kind.(type) {
	case pathKind:
		if k.builtin != "" {
			return k.builtin
		}
	case textKind:
		if k.label != "" {
			return k.label
		}
	}
	if !ok {
		return ""
	}
	return sp.kind.text(Defaults())
}

// SettingText formats a setting as the config file stores it: paths unchanged, numbers in their
// shortest form and ports as FormatPorts writes them. dns.resolvers is its addresses as
// ResolverText writes them, separated by ", " (none while it is not set), dns.local_resolver its
// address, dns.tcp_only and self_update true or false, and self_update_repo OWNER/NAME. An unknown key returns "".
func SettingText(s Settings, key string) string {
	if text, ok := dnsSettingText(s.DNS, key); ok {
		return text
	}
	if text, ok := selfUpdateText(s.SelfUpdate, key); ok {
		return text
	}
	if sp, ok := lookup(key); ok {
		return sp.kind.text(s)
	}
	return ""
}

// SetSettingText reads text, as SettingText writes it, into the setting key of s, checking it as
// the config file's value is checked. A key outside the settings table, such as a dns setting,
// or an invalid value returns an error and leaves s unchanged.
func SetSettingText(s *Settings, key, text string) error {
	sp, ok := lookup(key)
	if !ok {
		return fmt.Errorf("unknown setting %q", key)
	}
	v := viper.New()
	v.Set(key, text)
	var probs clierr.Problems
	sp.kind.parse(settingChecker{probs: &probs, v: v}, sp, s)
	return probs.Err()
}

// ErrorText removes operation/path prefixes so save errors do not expose temporary filenames.
func ErrorText(err error) string {
	if pe, ok := errors.AsType[*os.PathError](err); ok {
		return pe.Err.Error()
	}
	if le, ok := errors.AsType[*os.LinkError](err); ok {
		return le.Err.Error()
	}
	return err.Error()
}
