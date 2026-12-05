package technology

import (
	"net/textproto"
	"strings"
)

// maxHeadLines caps how many header lines HeaderOf reads from a banner.
const maxHeadLines = 200

// HeaderOf reads the header of a raw HTTP response head, as a third party records a service's
// banner: a status line starting "HTTP/", then "Name: value" lines up to the first blank one.
// Keys are canonical, as a real response has them. It is nil when the banner is not an HTTP
// response.
func HeaderOf(banner string) map[string][]string {
	lines := strings.Split(strings.ReplaceAll(banner, "\r\n", "\n"), "\n")
	if !strings.HasPrefix(lines[0], "HTTP/") {
		return nil
	}
	header := map[string][]string{}
	for i, line := range lines[1:] {
		if line == "" || i >= maxHeadLines {
			break
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok || name == "" || strings.ContainsAny(name, " \t") {
			continue
		}
		key := textproto.CanonicalMIMEHeaderKey(name)
		header[key] = append(header[key], strings.TrimSpace(value))
	}
	return header
}
