package docs_test

import (
	"strings"
	"testing"
)

// relaySectionHeading is the user guide's section on running through a SOCKS5 relay, on whichever
// page it lives.
const relaySectionHeading = "\n## SOCKS5 relay"

// No page still says that the threat-data update reads no config file or ignores --config.
func TestRelayDocs_ThreatUpdateReadsTheRelay(t *testing.T) {
	t.Parallel()
	flat := flatWords(docsText(t))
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
		{What: "that the relay receives every target address and port", Match: relayWords("target", "address", "port")},
		{What: "that the relay can read every DNS query", Match: relayWords("dns", "readable|can read|plain text|plaintext|in the clear|unencrypted|cleartext|clear text")},
		{What: "that the DNS queries include candidate names", Match: relayWords("candidate", "name")},
		{What: "that the DNS queries include the addresses asked for PTR", Match: relayWords("ptr", "address")},
		{What: "that the relay receives every source hostname, though the content stays encrypted", Match: encryptedContent},
		{What: "that the relay receives the username and password unencrypted", Match: relayWords("username", "password", "unencrypted|in the clear|plain text|plaintext|cleartext|clear text|not encrypted")},
	})
}

// The relay section says that port results come only from the relay's reply codes, and lists the
// codes nyx relies on.
func TestRelayDocs_ReplyCodes(t *testing.T) {
	t.Parallel()
	section, _ := docsSection(t, relaySectionHeading)
	checkUnits(t, "SOCKS5 relay", section, []relayCheck{
		{What: "that port results come only from the relay's reply codes", Match: relayWords("port", "only", "repl")},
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
		{What: "that a relay that reports success before it has connected makes every port look open", Match: relayWords("before", "success|succeed", "open")},
		{What: "that a relay that answers 0x01 to failed connects leaves those jobs failing", Match: relayWords("0x01", "job", "fail")},
		{What: "that a relay that has lost its own route makes ports look filtered", Match: relayWords("route", "filtered")},
		{What: "that a relay that is slow to answer connect requests makes ports look filtered", Match: relayWords("slow", "filtered")},
	})
}

// The relay section says the relay must allow TCP port 53 to the three public resolvers.
func TestRelayDocs_ResolversThroughTheRelay(t *testing.T) {
	t.Parallel()
	section, _ := docsSection(t, relaySectionHeading)
	checkUnits(t, "SOCKS5 relay", section, []relayCheck{
		{What: "that the relay must allow TCP port 53 to 1.1.1.1, 8.8.8.8 and 9.9.9.9", Match: relayWords("tcp", "53", "1.1.1.1", "8.8.8.8", "9.9.9.9")},
	})
}

// The relay section says that loopback and private addresses are those on the relay's network.
func TestRelayDocs_LoopbackAndPrivateAddresses(t *testing.T) {
	t.Parallel()
	section, _ := docsSection(t, relaySectionHeading)
	checkUnits(t, "SOCKS5 relay", section, []relayCheck{
		{What: "that loopback and private addresses are on the relay's network", Match: relayWords("loopback", "private", "relay")},
	})
}

// The relay section says that nyx doesn't use the gh sign-in while a relay is set.
func TestRelayDocs_NoGHSignInBehindARelay(t *testing.T) {
	t.Parallel()
	section, _ := docsSection(t, relaySectionHeading)
	checkUnits(t, "SOCKS5 relay", section, []relayCheck{
		{What: "that nyx doesn't use the gh sign-in while a relay is set", Match: relayWords(ghMarker, "sign-in|sign in", "not |n't|never")},
	})
}
