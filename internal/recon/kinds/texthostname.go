package kinds

// TextHostname remembers a hostname taken from the text of a web service's responses (its probe,
// its crawl and the scripts it serves), so that the number of names one service gives is capped
// across the engagement. Keys use "<service>|<name>". One is written beside each hostname
// observation of a name taken from a web service's text. It has no output file, no summary
// category and no change label; it is shown only while the name is in scope.
var TextHostname = defineJoined(Kind{Name: "text_hostname", HostAttr: "name"},
	func(a *TextHostnameAttrs) []*string { return []*string{&a.Service, &a.Name} })

// TextHostnameAttrs names the service origin whose responses named a hostname, and the name.
type TextHostnameAttrs struct {
	Service string `json:"service"`
	Name    string `json:"name"`
}

// TextNames keeps the names a web job's responses spelled that were under no input root when it
// read them, so that the text-names procedure can take the ones below a root added later without
// requesting the pages again. Only a name some registrable root could have below it is kept
// (dnsname.BelowPublicDomain). Keys use "<procedure>|<job key>", one record for each job that
// kept a name. It has no output file, no summary category and no change label, and is never
// printed.
var TextNames = define[TextNamesAttrs](Kind{Name: "text_names"})

// TextNamesAttrs names the cap the names count against and lists them in the order they were
// read. Unit is a web service's origin when Service is true (the cap the service's text_hostname
// records keep), and otherwise the origin-check answer whose cap is its own.
type TextNamesAttrs struct {
	Unit    string   `json:"unit"`
	Service bool     `json:"service"`
	Names   []string `json:"names"`
}
