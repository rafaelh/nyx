package cli

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/spf13/pflag"

	"github.com/rafaelh/nyx/internal/clierr"
	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/console"
	"github.com/rafaelh/nyx/internal/egress"
)

// The relay, dns and sources settings of the commands that read the config file only for them
// (nyx ip and the threat-data update), and what every lookup command says about the relay it used.

// lookupNetworkConfig reads the network settings of a command that reads nothing else from the
// config file: the file's relay, replaced by --socks5 when fs (nil for a command without the
// flag) has it set, and its dns and sources settings, checking the sources settings against every
// source nyx declares. A file that is missing (when named), unreadable or unparseable, or whose
// relay, dns or sources settings are invalid, is a problem in probs. It returns the redactor of
// the command too, which masks the file's password whichever relay the run ends up using, and
// registers it for the command's errors.
func (inv *invocation) lookupNetworkConfig(fs *pflag.FlagSet, configPath string, probs *clierr.Problems) (config.Network, *config.Redactor) {
	network, _, red := inv.lookupKeyedNetworkConfig(fs, configPath, "", probs)
	return network, red
}

// lookupKeyedNetworkConfig is lookupNetworkConfig for a command that also reads one API key, the
// file's keys.<keyName>, and nothing else of the keys section: no other source's key, and no
// environment variable. A blank keyName reads no key. The key comes back (blank when there is none)
// and the redactor masks it beside the relay's password, and is registered for the command's
// errors, so a key given back as an input or a field name is masked too. A problem with the file
// that the network settings already report is not reported a second time.
func (inv *invocation) lookupKeyedNetworkConfig(fs *pflag.FlagSet, configPath, keyName string, probs *clierr.Problems) (config.Network, config.Secret, *config.Redactor) {
	file, err := config.LoadNetwork(configPath, configPath != "", inv.d.Env)
	probs.Merge(err)
	var key config.Secret
	if keyName != "" {
		var keyErr error
		key, keyErr = config.LoadKey(configPath, configPath != "", inv.d.Env, keyName)
		var reported, keyProbs clierr.Problems
		reported.Merge(err)
		keyProbs.Merge(keyErr)
		for _, p := range keyProbs {
			if !slices.Contains(reported, p) { // a missing or unparseable file, already reported
				*probs = append(*probs, p)
			}
		}
	}
	red := keyRedactor(config.Settings{Relay: file.Relay, Keys: map[string]config.Secret{keyName: key}}.KeyValues())
	inv.fw.setRedactor(red)
	if fs != nil {
		file.Relay = effectiveRelay(fs, file.Relay, probs)
	}
	sourceProblems(file.Sources, declaredSources(inv.d.Procedures), file.Relay.Set(), probs)
	return file, key, red
}

// openLookupNetwork opens a lookup command's network session on base with n, warning on em when
// the relay proves unusable, and registers its relay for the note and meta.relay the command
// writes. Closing the session is the caller's.
func (inv *invocation) openLookupNetwork(base egress.Options, n config.Network, em console.Emitter) *netSession {
	s := openNetwork(base, n, func(err error) { console.Say(em, "warning")(err.Error()) })
	inv.lookupRelay = s.Relay()
	return s
}

// relayNote is the line a lookup command writes beside its hints when it sent through a relay,
// or "" when it did not use one. A relay that proved unusable carried nothing, so there is no note.
func (inv *invocation) relayNote() string {
	if inv.lookupRelay == nil || inv.lookupRelay.Down() != nil {
		return ""
	}
	return "note: sent through the SOCKS5 relay " + inv.lookupRelay.String() + "\n"
}

// relayProblem is the reason a relay that is saved in the config file can't be used: "the relay
// setting in <path> is invalid: <why>". err is what config.LoadRelay returned.
func relayProblem(path string, err error) string {
	return fmt.Sprintf("the relay setting in %s is invalid: %s", path, err)
}

// networkProblem is the reason the network settings saved in the config file can't be used. err
// is what config.LoadNetwork returned. When every problem is in the dns section it is "the DNS
// setting in <path> is invalid: <why>"; when the dns section and the relay both have problems it
// is "the network settings in <path> are invalid: <why>"; when the file itself can't be read or
// parsed it is that problem alone, which names the file; otherwise it is relayProblem's wording.
// When the sources section has problems it is "the sources setting in <path> is invalid: <why>",
// or, with others, "the sources and DNS settings in <path> are invalid: <why>", naming each.
func networkProblem(path string, err error) string {
	probs, ok := errors.AsType[clierr.Problems](err)
	if !ok {
		return relayProblem(path, err)
	}
	if !slices.ContainsFunc(probs, func(p clierr.Problem) bool { return p.Name != "config" }) {
		return err.Error() // the file, not a setting in it: "config file <path>: <why>"
	}
	in := func(section string) func(clierr.Problem) bool {
		return func(p clierr.Problem) bool { return p.Name == section || strings.HasPrefix(p.Name, section+".") }
	}
	isDNS, isSources := in("dns"), in("sources")
	someDNS := slices.ContainsFunc(probs, isDNS)
	someOther := slices.ContainsFunc(probs, func(p clierr.Problem) bool { return !isDNS(p) && !isSources(p) })
	if slices.ContainsFunc(probs, isSources) {
		names := []string{"sources"}
		if someOther {
			names = append(names, "relay")
		}
		if someDNS {
			names = append(names, "DNS")
		}
		if len(names) == 1 {
			return fmt.Sprintf("the sources setting in %s is invalid: %s", path, err)
		}
		list := strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
		return fmt.Sprintf("the %s settings in %s are invalid: %s", list, path, err)
	}
	switch {
	case someDNS && someOther:
		return fmt.Sprintf("the network settings in %s are invalid: %s", path, err)
	case someDNS:
		return fmt.Sprintf("the DNS setting in %s is invalid: %s", path, err)
	}
	return relayProblem(path, err)
}
