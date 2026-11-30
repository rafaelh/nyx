package cli_test

import (
	"slices"
	"strings"
	"testing"
)

// relaySectionHeading is the user guide's section on running through a SOCKS5 relay, on whichever
// page it lives.
const relaySectionHeading = "\n## SOCKS5 relay"

// relayCheck is one thing a section must say: a description for the failure, and a test of one
// normalised sentence, list item or table cell (see ghUnits).
type relayCheck struct {
	what  string
	match func(unit string) bool
}

// relayWords matches a unit that holds every word, as unitHas does ("|" separates alternatives).
func relayWords(ws ...string) func(string) bool {
	return func(u string) bool { return unitHas(u, ws...) }
}

// checkUnits reports each check that no unit of the section meets.
func checkUnits(t *testing.T, name, section string, checks []relayCheck) {
	t.Helper()
	units := ghUnits(section)
	for _, c := range checks {
		if !slices.ContainsFunc(units, c.match) {
			t.Errorf("the %s section has no sentence saying %s", name, c.what)
		}
	}
}

// The Configuration section documents the relay setting and its two credentials.
func TestRelayDocs_ConfigurationNamesTheSettings(t *testing.T) {
	t.Parallel()
	section, _ := docsSection(t, "\n## Configuration\n")
	for _, want := range []string{"egress.socks5", "socks5_username", "socks5_password"} {
		if !strings.Contains(section, want) {
			t.Errorf("the Configuration section does not document %s", want)
		}
	}
	checkUnits(t, "Configuration", section, []relayCheck{
		{"what egress.socks5 holds (host:port)", relayWords("socks5", "host:port")},
	})
}

// The Commands section documents --socks5 and that it overrides the config file's relay.
func TestRelayDocs_CommandsDocumentTheFlag(t *testing.T) {
	t.Parallel()
	section, _ := docsSection(t, "\n## Commands\n")
	if !strings.Contains(section, "--socks5") {
		t.Fatal("the Commands section does not document --socks5")
	}
	checkUnits(t, "Commands", section, []relayCheck{
		{"that --socks5 overrides the config file's relay", relayWords("--socks5", "overrid|instead of|in place of|replac")},
	})
}

// The Configuration section says that nyx ip and the threat-data update read the relay from the
// config file, and no page still says that the threat-data update reads no config file or ignores
// --config.
func TestRelayDocs_IPAndThreatUpdateReadTheRelay(t *testing.T) {
	t.Parallel()
	section, whole := docsSection(t, "\n## Configuration\n")
	fileWords := "config file|--config|the file"
	checkUnits(t, "Configuration", section, []relayCheck{
		{"that nyx ip reads the relay from the config file", relayWords("nyx ip", "relay", fileWords)},
		{"that the threat-data update reads the relay from the config file", relayWords("threat", "relay", fileWords)},
	})
	flat := flatWords(whole)
	for _, gone := range []string{"`--config` is accepted and ignored", "reads no config file"} {
		if strings.Contains(flat, gone) {
			t.Errorf("the docs still say %q of the threat-data update, which now reads the relay from the config file", gone)
		}
	}
}

// encryptedContent matches a unit that says a source's hostname reaches the relay while the call's
// content stays encrypted ("unencrypted" alone does not count).
func encryptedContent(u string) bool {
	return unitHas(u, "source|third part", "host") && strings.Contains(strings.ReplaceAll(u, "unencrypt", ""), "encrypt")
}

// The relay section says what the relay receives: every target address and port, every DNS query
// in readable form with candidate names and PTR addresses, every source hostname with the content
// encrypted, and the username and password unencrypted.
func TestRelayDocs_WhatTheRelayReceives(t *testing.T) {
	t.Parallel()
	section, _ := docsSection(t, relaySectionHeading)
	checkUnits(t, "SOCKS5 relay", section, []relayCheck{
		{"that the relay receives every target address and port", relayWords("target", "address", "port")},
		{"that the relay can read every DNS query", relayWords("dns", "readable|can read|plain text|plaintext|in the clear|unencrypted|cleartext|clear text")},
		{"that the DNS queries include candidate names", relayWords("candidate", "name")},
		{"that the DNS queries include the addresses asked for PTR", relayWords("ptr", "address")},
		{"that the relay receives every source hostname, though the content stays encrypted", encryptedContent},
		{"that the relay receives the username and password unencrypted", relayWords("username", "password", "unencrypted|in the clear|plain text|plaintext|cleartext|clear text|not encrypted")},
	})
}

// The relay section says that port results come only from the relay's reply codes, and lists the
// codes nyx relies on.
func TestRelayDocs_ReplyCodes(t *testing.T) {
	t.Parallel()
	section, _ := docsSection(t, relaySectionHeading)
	checkUnits(t, "SOCKS5 relay", section, []relayCheck{
		{"that port results come only from the relay's reply codes", relayWords("port", "only", "repl")},
	})
	for _, code := range []string{"0x00", "0x02", "0x03", "0x04", "0x05", "0x06", "0x08"} {
		if !strings.Contains(section, code) {
			t.Errorf("the SOCKS5 relay section does not list the reply code %s", code)
		}
	}
	for _, outcome := range []string{"open", "closed", "filtered"} {
		if !strings.Contains(section, outcome) {
			t.Errorf("the SOCKS5 relay section does not say which reply codes give %s", outcome)
		}
	}
}

// The relay section warns about three kinds of relay: one that reports success before it has
// connected, one that answers 0x01 to failed connects, and one that has lost its route or is slow
// to answer.
func TestRelayDocs_WarnedRelayKinds(t *testing.T) {
	t.Parallel()
	section, _ := docsSection(t, relaySectionHeading)
	checkUnits(t, "SOCKS5 relay", section, []relayCheck{
		{"that a relay that reports success before it has connected makes every port look open", relayWords("before", "success|succeed", "open")},
		{"that a relay that answers 0x01 to failed connects leaves those jobs failing", relayWords("0x01", "job", "fail")},
		{"that a relay that has lost its own route makes ports look filtered", relayWords("route", "filtered")},
		{"that a relay that is slow to answer connect requests makes ports look filtered", relayWords("slow", "filtered")},
	})
}

// The relay section says the relay must allow TCP port 53 to the three public resolvers.
func TestRelayDocs_ResolversThroughTheRelay(t *testing.T) {
	t.Parallel()
	section, _ := docsSection(t, relaySectionHeading)
	checkUnits(t, "SOCKS5 relay", section, []relayCheck{
		{"that the relay must allow TCP port 53 to 1.1.1.1, 8.8.8.8 and 9.9.9.9", relayWords("tcp", "53", "1.1.1.1", "8.8.8.8", "9.9.9.9")},
	})
}

// The relay section says that loopback and private addresses are those on the relay's network.
func TestRelayDocs_LoopbackAndPrivateAddresses(t *testing.T) {
	t.Parallel()
	section, _ := docsSection(t, relaySectionHeading)
	checkUnits(t, "SOCKS5 relay", section, []relayCheck{
		{"that loopback and private addresses are on the relay's network", relayWords("loopback", "private", "relay")},
	})
}

// The relay section says that nyx doesn't use the gh sign-in while a relay is set.
func TestRelayDocs_NoGHSignInBehindARelay(t *testing.T) {
	t.Parallel()
	section, _ := docsSection(t, relaySectionHeading)
	checkUnits(t, "SOCKS5 relay", section, []relayCheck{
		{"that nyx doesn't use the gh sign-in while a relay is set", relayWords(ghMarker, "sign-in|sign in", "not |n't|never")},
	})
}
