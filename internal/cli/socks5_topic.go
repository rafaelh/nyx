package cli

import "github.com/rafaelh/nyx/internal/term/layout"

// socks5Short is the socks5 topic's summary in the root help.
const socks5Short = "Configure a SOCKS5 relay, and see what it receives and how nyx reads its replies"

// socks5Sections is the socks5 topic: how to send nyx's traffic through a SOCKS5 relay, what the
// relay sees and must allow, and what its replies mean for results.
var socks5Sections = []guideSection{
	{"overview", "SOCKS5 relay", []guideItem{
		para("A SOCKS5 relay carries every connection nyx makes: DNS, third-party requests, permitted " +
			"target connections, setup key tests and threat-data updates. The same scope and " +
			"passive-mode rules apply with or without one. nyx uses the SOCKS5 CONNECT command, with no " +
			"authentication or with a username and password. It supports no other proxy type."),
	}},
	{"configure", "Set up a relay", []guideItem{
		para("Set egress.socks5 in the config file to the relay's host:port. The host must be an IP " +
			"address or localhost, which nyx takes as 127.0.0.1 without a name lookup. Put an IPv6 " +
			"address in brackets, as in [::1]:1080. Leave out any socks5:// prefix."),
		para("If the relay needs a username and password, set egress.socks5_username and " +
			"egress.socks5_password together. Each must be 1 to 255 bytes. nyx masks the password in " +
			"output and never quotes either credential in an error. The setup editor does not change " +
			"these settings, so edit the file directly."),
		command("nyx recon example.com --socks5 127.0.0.1:1080",
			"Use a relay for this run instead of egress.socks5. nyx recon, nyx ip and nyx cve take "+
				"--socks5. The credentials in the file apply only when the flag names the same address. "+
				"nyx setup always uses the file's relay."),
		para("Invalid relay settings stop recon, IP and CVE lookups and threat-data updates before any " +
			"network use. The setup editor still opens, but key tests and updates need valid settings. " +
			"Changing the relay alone does not repeat completed recon jobs."),
	}},
	{"receives", "What the relay receives", []guideItem{
		para("The relay receives target IPs and ports, source hostnames (or broker hostnames), DNS " +
			"queries in readable form, and any relay username and password in cleartext. The destination " +
			"hostname still appears in HTTP Host and TLS SNI where applicable. HTTPS encrypts the request " +
			"contents. A broker named localhost is sent as 127.0.0.1. Broker URLs must use HTTPS under a " +
			"relay."),
	}},
	{"allow", "What the relay must allow", []guideItem{
		para("DNS uses TCP port 53 through the relay to the configured resolvers (defaults 1.1.1.1, " +
			"8.8.8.8 and 9.9.9.9). dns.tcp_only adds no restriction here. Refusal of every resolver stops " +
			"further requests and reports a transient DNS failure."),
		para("Loopback and private destinations refer to the relay's network, not yours. Allow the ports " +
			"recon checks and the third-party sources you use."),
	}},
	{"replies", "Read the relay's replies", []guideItem{
		para("The connect timeout starts when nyx sends the SOCKS5 connect request, after relay setup and " +
			"authentication. Port results reflect what the relay reports."),
		para("0x00 success: port open. nyx reads the banner or continues the HTTP or TLS exchange."),
		para("0x05 connection refused: port closed. HTTP and TLS receive a refusal."),
		para("0x03 network unreachable, 0x04 host unreachable, 0x06 TTL expired, or connect timeout: port " +
			"filtered (no-answer in nyx ip). HTTP and TLS receive the corresponding unreachable or " +
			"timeout error."),
		para("0x02 ruleset refusal: HTTP can try the next address. Refused recon jobs remain pending " +
			"(exit 7). Active IP lookups report not-probed and a transient failure."),
		para("0x08 for an IPv6 target: nyx warns once and stops IPv6 target connections for this run. " +
			"Recon leaves work pending (exit 7). Active IP lookups mark remaining IPv6 entries not-probed."),
		para("0x01, 0x07, an unexpected reply or a disconnect during connect: the connection fails with a " +
			"relay error. Recon retries the job on the next run."),
	}},
	{"failures", "When the relay fails", []guideItem{
		para("An unreachable relay, failed SOCKS5 negotiation, missing required credentials, or 0x08 for " +
			"a source hostname stops further requests. Recon exits 7, IP and CVE lookups mark remaining " +
			"inputs as transient network failures, threat-data updates report NETWORK_ERROR, and key " +
			"tests show could not check. Rejected credentials give a non-transient AUTH_FAILED."),
		para("A relay that acknowledges connections early can make every port appear open. A relay that " +
			"returns general failure for refusals leaves jobs pending. Lost routes or slow replies can " +
			"make ports appear filtered. Check a new relay against known open and closed ports."),
	}},
	{"effects", "Other effects of a relay", []guideItem{
		para("With a relay, nyx ip disables local resolution, including dns.local_resolver. It rejects " +
			"single-label names, skips local retries and omits private PTR lookups. GitHub searches " +
			"require keys.github because nyx does not run gh to read its saved token."),
	}},
	{"seeing", "See the relay in output", []guideItem{
		para("Recon shows the relay's host:port in its header and summary. IP and CVE lookups and " +
			"threat-data updates write a relay note to stderr unless --quiet or --json is set. Their JSON " +
			"envelopes and recon's always include meta.relay, either host:port or null. Credentials are " +
			"omitted."),
	}},
}

// socks5Help is the socks5 topic for s.
func socks5Help(s layout.Stream) string { return renderHelp(guideBlocks(socks5Sections), s) }
