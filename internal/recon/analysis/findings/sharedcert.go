package findings

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/rafaelh/nyx/internal/recon/kinds"
)

// minSharedCertProducts is the fewest server products presenting one wildcard certificate that
// make a shared-certificate finding, and manySharedCertProducts the number that raises it a level.
const (
	minSharedCertProducts  = 2
	manySharedCertProducts = 3
)

// sharedCertificates derives one finding per wildcard certificate name, such as *.example.com,
// that services of two or more server products present: a load balancer and a VPN appliance, say.
// Each system that presents a certificate holds a private key for it, so a compromise of any one
// lets an attacker impersonate every host the name covers. A certificate is named by the common
// name of its subject; a product is the Server header's product (serverProduct), and a service
// with none counts towards no product, though it is listed. Names that exist only through a
// wildcard DNS record are left out, as they reach another name's server.
func (d *calc) sharedCertificates() []Finding {
	type group struct {
		keys     []string
		products map[string][]string // the hosts of each product
	}
	groups := map[string]*group{}
	wo := d.in.Inv.WildcardOnly()
	attrs := d.serviceAttrs()
	for _, key := range slices.Sorted(maps.Keys(attrs)) {
		a := attrs[key]
		name := wildcardSubject(a.TLSSubject)
		if name == "" || wo[a.Host] {
			continue
		}
		g := groups[name]
		if g == nil {
			g = &group{products: map[string][]string{}}
			groups[name] = g
		}
		g.keys = append(g.keys, key)
		if p := serverProduct(a.Server); p != "" && !slices.Contains(g.products[p], a.Host) {
			g.products[p] = append(g.products[p], a.Host)
		}
	}
	var out []Finding
	for _, name := range slices.Sorted(maps.Keys(groups)) {
		g := groups[name]
		if len(g.products) < minSharedCertProducts {
			continue
		}
		products := slices.Sorted(maps.Keys(g.products))
		hostSet := map[string]bool{}
		refs := make([]kinds.Ref, len(g.keys))
		for i, k := range g.keys {
			hostSet[attrs[k].Host] = true
			refs[i] = kinds.RefTo(kinds.WebService, k)
		}
		hosts := slices.Sorted(maps.Keys(hostSet))
		served := make([]string, len(products))
		for i, p := range products {
			ph := slices.Sorted(slices.Values(g.products[p]))
			served[i] = p + " at " + joinHosts(ph)
		}
		detail := fmt.Sprintf("The wildcard certificate %s is presented by %d server products: %s. "+
			"Each system that presents it holds a private key for %s, so a compromise of any one, such as an "+
			"internet-facing appliance, lets an attacker impersonate all %d hostnames seen with it and every other name it "+
			"covers. Check whether each system needs the wildcard, or give it a certificate of its own",
			name, len(products), strings.Join(served, "; "), name, len(hosts))
		sev := Severity(SharedCertificate, "wildcard")
		if len(products) >= manySharedCertProducts {
			sev = stepUp(sev)
		}
		out = append(out, newFinding(SharedCertificate, "wildcard", sev, name, detail,
			map[string]any{"wildcard": name, "servers": products, "hostnames": hosts, "urls": g.keys}, refs...))
	}
	return out
}

// wildcardSubject is the common name of a certificate subject, as crypto/x509 writes one
// ("CN=*.example.com,O=Example Ltd"), in lower case when it is a wildcard, and else "".
func wildcardSubject(subject string) string {
	for _, rdn := range splitRDNs(subject) {
		if cn, ok := strings.CutPrefix(strings.TrimSpace(rdn), "CN="); ok {
			if cn = strings.ToLower(strings.TrimSpace(cn)); strings.HasPrefix(cn, "*.") && len(cn) > 2 {
				return cn
			}
			return ""
		}
	}
	return ""
}

// splitRDNs splits a distinguished name at the commas that are not escaped with a backslash.
func splitRDNs(dn string) []string {
	var out []string
	start := 0
	for i := 0; i < len(dn); i++ {
		switch dn[i] {
		case '\\':
			i++
		case ',', '+':
			out = append(out, dn[start:i])
			start = i + 1
		}
	}
	return append(out, dn[start:])
}

// serverProduct is the product a Server header names, in lower case and without its version or
// comments: awselb for "awselb/2.0", apache for "Apache/2.4.41 (Ubuntu)". It is "" for none.
func serverProduct(server string) string {
	first, _, _ := strings.Cut(strings.TrimSpace(server), " ")
	product, _, _ := strings.Cut(first, "/")
	return strings.ToLower(product)
}
