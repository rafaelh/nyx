package config

import (
	"bytes"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"github.com/spf13/viper"

	"github.com/rafaelh/nyx/internal/clierr"
)

// The relay's three settings, as keys under the egress section of the config file.
const (
	relayAddrKey = "egress.socks5"
	relayUserKey = "egress.socks5_username"
	relayPassKey = "egress.socks5_password"

	// maxRelayCredential is the longest username or password the SOCKS5 username/password
	// exchange can carry: each is sent behind a one-byte length.
	maxRelayCredential = 255
)

// Relay is a configured SOCKS5 relay: egress.socks5 and its optional credentials. The zero
// value means no relay.
type Relay struct {
	// Addr is the relay's address, unmapped; "localhost" is 127.0.0.1.
	Addr     netip.AddrPort
	Username string
	Password Secret
}

// Set reports whether a relay is configured.
func (r Relay) Set() bool { return r.Addr.IsValid() }

// String is the relay's normalised address ("127.0.0.1:1080", "[::1]:1080"), or "" when none
// is set. It never includes the credentials.
func (r Relay) String() string {
	if !r.Set() {
		return ""
	}
	return r.Addr.String()
}

// ParseRelay parses a relay address: IP:port, [IPv6]:port or localhost:port. why explains a
// rejected value and hint suggests a correction ("" when there is none). The address is
// unmapped, and localhost is 127.0.0.1 with no name lookup. why never quotes the value.
func ParseRelay(s string) (addr netip.AddrPort, why, hint string) {
	switch {
	case s == "":
		return netip.AddrPort{}, "it is empty", "give the relay as host:port, for example 127.0.0.1:1080"
	case strings.HasPrefix(s, "socks5://"):
		return netip.AddrPort{}, "it has a scheme prefix", "drop the socks5:// prefix"
	case strings.Contains(s, "://"):
		return netip.AddrPort{}, "it has a scheme prefix",
			"nyx supports only a SOCKS5 relay, given as host:port, for example 127.0.0.1:1080"
	case strings.ContainsAny(s, "@/ \t"):
		return netip.AddrPort{}, "it is not host:port", "give the relay as host:port, for example 127.0.0.1:1080"
	}
	host, portText, bracketed, ok := splitRelay(s)
	if !ok {
		if strings.Count(s, ":") > 1 {
			return netip.AddrPort{}, "it is not host:port", "put an IPv6 address in brackets, for example [::1]:1080"
		}
		return netip.AddrPort{}, "it is not host:port", "give the relay as host:port, for example 127.0.0.1:1080"
	}
	port, ok := parsePort(portText)
	if !ok {
		return netip.AddrPort{}, badPort, ""
	}
	var ip netip.Addr
	switch {
	case !bracketed && strings.EqualFold(host, "localhost"):
		ip = localhostAddr
	default:
		var err error
		ip, err = netip.ParseAddr(host)
		switch {
		case err != nil:
			return netip.AddrPort{}, "the host must be an IP address or localhost",
				"nyx does no name lookup for the relay; give its IP address"
		case ip.Zone() != "":
			return netip.AddrPort{}, "an address with a zone is not supported", ""
		case bracketed != ip.Is6():
			return netip.AddrPort{}, "it is not host:port", "put an IPv6 address in brackets, for example [::1]:1080"
		}
		ip = ip.Unmap()
	}
	return netip.AddrPortFrom(ip, port), "", ""
}

// localhostAddr is the address localhost stands for in a relay or resolver address, which nyx
// takes without a name lookup.
var localhostAddr = netip.AddrFrom4([4]byte{127, 0, 0, 1})

// badPort is why a relay or resolver address with an invalid port is rejected.
const badPort = "the port must be a number from 1 to 65535"

// parsePort parses the port of a relay or resolver address: digits only, from 1 to 65535.
func parsePort(text string) (uint16, bool) {
	port, err := strconv.ParseUint(text, 10, 16)
	if text == "" || strings.Trim(text, "0123456789") != "" || err != nil || port == 0 {
		return 0, false
	}
	return uint16(port), true
}

// splitRelay splits host:port and [host]:port. It fails when there is no port, when text
// follows the bracket other than the port, or when an unbracketed host holds a colon.
func splitRelay(s string) (host, port string, bracketed, ok bool) {
	if strings.HasPrefix(s, "[") {
		end := strings.Index(s, "]")
		if end < 0 || !strings.HasPrefix(s[end+1:], ":") {
			return "", "", false, false
		}
		return s[1:end], s[end+2:], true, true
	}
	host, port, found := strings.Cut(s, ":")
	if !found || host == "" || strings.Contains(port, ":") {
		return "", "", false, false
	}
	return host, port, false, true
}

// relaySettings are the raw values of the relay's three settings and which of them the file
// holds. A credential that is present but empty is told from an absent one by its flag.
type relaySettings struct {
	addr, user, pass             string
	haveAddr, haveUser, havePass bool
}

// readRelaySettings reads the three settings from v.
func readRelaySettings(v *viper.Viper) relaySettings {
	return relaySettings{
		addr: v.GetString(relayAddrKey), haveAddr: v.IsSet(relayAddrKey),
		user: v.GetString(relayUserKey), haveUser: v.IsSet(relayUserKey),
		pass: v.GetString(relayPassKey), havePass: v.IsSet(relayPassKey),
	}
}

// check validates the settings, adding a problem for each fault, and returns the relay they name.
// An empty egress.socks5 is no relay, and credentials without an address are checked but
// otherwise ignored, so the relay is then the zero value. No problem quotes a credential.
func (r relaySettings) check(probs *clierr.Problems) Relay {
	var relay Relay
	if r.haveAddr && r.addr != "" {
		addr, why, hint := ParseRelay(r.addr)
		if why != "" {
			probs.Add(relayAddrKey, relayValue(r.addr), relayMessage(r.addr, why), hint)
		} else {
			relay.Addr = addr
		}
	}
	credsOK := true
	switch {
	case r.haveUser && !r.havePass:
		probs.Add(relayPassKey, "", relayPassKey+": not set; it must be set with "+relayUserKey, "")
		credsOK = false
	case r.havePass && !r.haveUser:
		probs.Add(relayUserKey, "", relayUserKey+": not set; it must be set with "+relayPassKey, "")
		credsOK = false
	}
	for _, c := range []struct {
		key, val string
		have     bool
	}{{relayUserKey, r.user, r.haveUser}, {relayPassKey, r.pass, r.havePass}} {
		switch {
		case !c.have:
		case c.val == "":
			probs.Add(c.key, "", c.key+": must not be empty", "")
			credsOK = false
		case len(c.val) > maxRelayCredential:
			probs.Add(c.key, "", fmt.Sprintf("%s: must be at most %d bytes", c.key, maxRelayCredential), "")
			credsOK = false
		}
	}
	// Valid credentials are kept beside an address that was given but is invalid, so that the
	// caller can still redact them from the error. Without an address they are ignored.
	addrGiven := r.haveAddr && r.addr != ""
	if credsOK && r.haveUser && r.havePass && addrGiven {
		relay.Username, relay.Password = r.user, Secret(r.pass)
	}
	return relay
}

// relayValue is the value a problem for egress.socks5 carries: the value itself, unless it
// might hold credentials.
func relayValue(val string) string {
	if strings.Contains(val, "@") {
		return ""
	}
	return val
}

// relayMessage words a problem for egress.socks5 without the value when it might hold credentials.
func relayMessage(val, why string) string {
	if v := relayValue(val); v != "" {
		return fmt.Sprintf("%s: invalid value %q: %s", relayAddrKey, v, why)
	}
	return fmt.Sprintf("%s: invalid value: %s", relayAddrKey, why)
}

// yamlLine finds the line number a YAML parse error names.
var yamlLine = regexp.MustCompile(`line (\d+)`)

// parseFailure words a failure to parse the config file without quoting its content, which a
// YAML error can echo, and the content may include a credential.
func parseFailure(path string) string {
	return fmt.Sprintf("config file %s: cannot be parsed as YAML", path)
}

// LoadRelay reads only the relay settings from the config file at path (the default path when
// explicit is false). A missing default file is no relay; an explicit missing file, an
// unreadable or unparseable file, or an invalid relay value is an error. Every other setting,
// including unknown keys, is ignored. The error is a clierr.Problems that quotes no credential.
func LoadRelay(path string, explicit bool, env Env) (Relay, error) {
	var probs clierr.Problems
	v, _ := readNetworkConfig(path, explicit, env, &probs)
	if v == nil {
		return Relay{}, probs.Err()
	}
	// With an invalid address the relay is not set, but its valid credentials are kept so that
	// the caller can redact them (see check).
	relay := readRelaySettings(v).check(&probs)
	return relay, probs.Err()
}

// readNetworkConfig reads the config file at path (the default path when explicit is false)
// for LoadRelay and LoadNetwork, returning it parsed and as bytes. It returns nil when there is
// no file to read, adding a problem when one is required, unreadable or unparseable. It adds a
// problem for each relay setting of the wrong shape too, but still returns the file.
func readNetworkConfig(path string, explicit bool, env Env, probs *clierr.Problems) (*viper.Viper, []byte) {
	v, data := readYAMLConfig(path, explicit, env, probs)
	if v != nil {
		checkRelayShape(v, probs)
	}
	return v, data
}

// readYAMLConfig reads and parses the config file at path (the default path when explicit is
// false), returning it parsed and as bytes. It returns nil when there is no file to read, adding
// a problem when one is required, unreadable or unparseable; no problem quotes the file's content.
func readYAMLConfig(path string, explicit bool, env Env, probs *clierr.Problems) (*viper.Viper, []byte) {
	if path == "" && !explicit {
		path = DefaultConfigPath(env)
	}
	if path == "" {
		return nil, nil
	}
	data, haveFile := readConfigAt(path, explicit, probs)
	if len(*probs) > 0 || !haveFile {
		return nil, nil
	}
	v := viper.New()
	v.SetConfigType("yaml")
	if err := v.ReadConfig(bytes.NewReader(data)); err != nil {
		msg := parseFailure(path)
		if m := yamlLine.FindString(err.Error()); m != "" {
			msg += " (" + m + ")"
		}
		probs.Add("config", path, msg, "")
		return nil, nil
	}
	return v, data
}

// checkRelayShape adds a problem for an egress that is not a section, and for each relay setting
// that is a list or section, which readRelaySettings would otherwise read as empty and so as no
// relay. Load reports these through checkFile; LoadRelay and LoadNetwork read no other setting.
// No problem quotes the value, which may hold a credential.
func checkRelayShape(v *viper.Viper, probs *clierr.Problems) {
	if e := v.Get("egress"); e != nil {
		if _, isSection := e.(map[string]any); !isSection {
			probs.Add("egress", "", "egress: must be a section holding socks5, socks5_username, socks5_password", "")
			return
		}
	}
	for _, key := range []string{relayAddrKey, relayUserKey, relayPassKey} {
		if why := shapeValue.problem(v.Get(key)); why != "" {
			probs.Add(key, "", key+": "+why, "")
		}
	}
}
