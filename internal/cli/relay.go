package cli

import (
	"fmt"
	"strings"

	"github.com/spf13/pflag"

	"github.com/rafaelh/nyx/internal/clierr"
	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/egress"
)

// socks5FlagUsage is the help text of --socks5 on recon, ip and cve.
const socks5FlagUsage = "Send all traffic through the SOCKS5 relay at `host:port` for this run (overrides egress.socks5)"

// socks5Flag declares --socks5 on fs. effectiveRelay reads it back from the flag set.
func socks5Flag(fs *pflag.FlagSet) {
	fs.String("socks5", "", socks5FlagUsage)
}

// effectiveRelay is the relay a run uses: the --socks5 address when the flag was given, and
// otherwise the config file's relay. Credentials go with it only when its address is the file's
// (both normalised, so localhost and 127.0.0.1 match). An invalid flag value is a problem named
// socks5.
func effectiveRelay(fs *pflag.FlagSet, file config.Relay, probs *clierr.Problems) config.Relay {
	f := fs.Lookup("socks5")
	if !f.Changed {
		return file
	}
	raw := f.Value.String()
	addr, why, hint := config.ParseRelay(raw)
	if why != "" {
		if strings.Contains(raw, "@") { // it may hold credentials, so none of it is quoted
			probs.Add("socks5", "", "--socks5: invalid value: "+why, hint)
		} else {
			probs.Add("socks5", raw, fmt.Sprintf("--socks5: invalid value %q: %s", raw, why), hint)
		}
		return config.Relay{}
	}
	if file.Set() && addr == file.Addr {
		return file
	}
	return config.Relay{Addr: addr}
}

// newRelay starts the run's session with r, or returns nil when no relay is set. onDown is called
// once when the relay proves unusable.
func newRelay(r config.Relay, onDown func(error)) *egress.Relay {
	if !r.Set() {
		return nil
	}
	return egress.NewRelay(r, onDown)
}

// relayRedactor masks the password of r, which is all of a relay that is a secret.
func relayRedactor(r config.Relay) *config.Redactor {
	return keyRedactor(config.Settings{Relay: r}.KeyValues())
}

// textOrNil is a relay's display text as meta.relay shows it: nil when it is empty, for no relay.
func textOrNil(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
