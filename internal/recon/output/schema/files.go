package schema

// The tabs, in order.
const (
	TabScope        = "Scope"
	TabHosts        = "Hosts"
	TabWeb          = "Web"
	TabServices     = "Services"
	TabThirdParties = "Third parties"
	TabFindings     = "Findings"
	TabChanges      = "Changes"
)

// c is a column typed by its name, as TypeOfName says.
func c(name string) Column { return Column{Name: name, Type: TypeOfName(name)} }

// l is a list column joined with ";", typed by its name.
func l(name string) Column { return Column{Name: name, Type: TypeOfName(name), Sep: ";"} }

// by is a host or address column whose type the column called typeCol says.
func by(name, typeCol string) Column { return Column{Name: name, Type: ByColumn, By: typeCol} }

// detail keeps col out of nyx view's table, for a row's detail only.
func detail(col Column) Column { col.DetailOnly = true; return col }

// as is a column of type t, whatever its name.
func as(name string, t Type) Column { return Column{Name: name, Type: t} }

// risk is a findings category's file, grouped by severity.
func risk(category string, columns ...Column) File {
	return File{Name: RiskFile(category), Format: CSV, Tab: TabFindings, Columns: columns, GroupBy: "severity"}
}

// link links a file's rows to the findings of category whose finding key equals the row's.
func link(category string, row, finding Key) Link {
	return Link{Category: category, Row: row, Finding: finding}
}

// col is the key that is one column's value.
func col(name string) Key { return Key{Column: name} }

// tabs are every file, by tab, in the order nyx view shows them and nyx recon writes them.
var tabs = []Tab{
	{Name: TabScope, Files: []File{
		{Name: "scope.csv", Columns: []Column{c("type"), by("value", "type"), c("source")}, GroupBy: "type"},
		{Name: "candidates.csv", Columns: []Column{c("type"), by("value", "type"), l("sources"), c("evidence_count"), c("confidence")}},
		{Name: "excluded.csv", Columns: []Column{as("value", ByContent), c("reason")}},
	}},
	{Name: TabHosts, Files: []File{
		{Name: "subdomains.txt", Format: TXT},
		{Name: "unresolved.txt", Format: TXT},
		{Name: "wildcard-excluded.txt", Format: TXT},
		{Name: "resolutions.csv", Columns: []Column{
			c("name"), c("type"), by("value", "type"), l("source"), c("self_hosted"), c("wildcard_match"), c("historical_first_seen"), c("historical_last_seen"),
		}, GroupBy: "name", Findings: []Link{link("threatfox", col("name"), col("asset")), link("exposure", col("name"), col("hostname"))}},
		{Name: "ips.csv", Columns: []Column{
			c("ip"), c("asn"), c("owner"), l("provider"), l("service"), c("in_scope"), c("port_eligible"), l("hostnames"),
			c("registrant"), c("registrant_netblock"), c("registry"), l("srv_ports"),
			detail(c("geo_country")), detail(c("geo_city")), detail(l("internetdb_tags")), detail(l("internetdb_cpes")),
			detail(l("internetdb_vulns")),
		}, Findings: []Link{
			link("abusive-network", col("ip"), col("ip")),
			link("origin-exposure", col("ip"), col("address")),
			link("threatfox", col("ip"), col("asset")),
		}},
		{Name: "provider-hosts.csv", Columns: []Column{c("hostname"), l("provider"), l("service"), c("evidence"), c("cname"), c("resolves")},
			Findings: []Link{
				link("takeover", col("hostname"), col("target")), link("exposure", col("hostname"), col("hostname")),
				link("threatfox", col("hostname"), col("asset")),
			}},
	}},
	{Name: TabWeb, Files: []File{
		{Name: "web-services.csv", Columns: []Column{
			c("url"), c("host"), c("port"), c("scheme"), c("status"), c("title"), c("environment"), c("challenge"), c("server"), l("technologies"), c("redirect"),
			c("final_url"), c("tls_subject"), l("tls_sans"), c("tls_issuer"), c("tls_expiry"), c("tls_version"), c("tls_cipher"), c("tls_trust"),
			c("hsts"), l("cookie_missing_flags"), c("directory_listing"), l("version_disclosure"), l("analytics_ids"), l("pixel_ids"),
			l("favicon_hash"), l("copyright"),
		}, GroupBy: "host", GroupFromURL: "url", Findings: []Link{
			link("web-posture", col("url"), col("url")),
			link("certificates", col("url"), col("url")),
			link("eol-software", col("url"), col("target")),
			link("sensitive-paths", col("url"), Key{Column: "url", Less: "path"}),
		}},
		{Name: "urls.csv", Columns: []Column{
			c("url"), c("host"), c("status"), c("title"), c("challenge"), {Name: "found_by", Sep: ","}, l("technologies"),
		}, GroupBy: "host", GroupFromURL: "url"},
		{Name: "technologies.csv", Columns: []Column{
			c("technology"), c("version"), l("categories"), c("cpe"), as("host", ByContent), c("port"), c("url"), l("found_by"),
		}, GroupBy: "technology", GroupNote: "categories",
			// A host's technologies are nearly always the same on port 80 as on 443: one row lists
			// both, and the host and its ports lead, as a version is seldom known.
			ViewOrder: []string{"technology", "host", "port", "version"}, Combine: []string{"port", "url", "found_by"},
			NoTechnologies: true},
		// The URLs nyx has no response from, which are mostly the many archived variants of a
		// page: last, and folded, so that they do not bury the URLs that answered. Each page's
		// variants show under its row of urls.csv when nyx fetched it, and else as one row.
		{Name: "unfetched-urls.csv", Columns: []Column{c("url"), c("host"), {Name: "found_by", Sep: ","}},
			GroupBy: "host", GroupFromURL: "url", Folded: true, NoTechnologies: true, Variants: "url", PagesIn: "urls.csv"},
	}},
	{Name: TabServices, Files: []File{
		{Name: "open-ports.csv", Columns: []Column{
			c("ip"), c("port"), c("banner"), l("hostnames"), l("source"), c("confirmed"), c("shodan_last_seen"), c("product"), c("version"),
			l("technologies"),
		}, GroupBy: "ip", Findings: []Link{
			link("ports", Key{Column: "ip", Port: "port"}, Key{Column: "ip", Port: "port"}),
			link("eol-software", Key{Column: "ip", Port: "port"}, col("target")),
		}},
		{Name: "email-posture.csv", Columns: []Column{
			c("root"), l("mx"), c("spf"), c("spf_lookups"), c("dmarc"), c("dmarc_policy"), l("dkim_selectors"), c("mta_sts"), l("mx_self_hosted"),
		}, Findings: []Link{link("email", col("root"), col("root"))}},
	}},
	{Name: TabThirdParties, Files: []File{
		{Name: "third-parties.csv", Columns: []Column{c("root"), c("mechanism"), c("domain"), c("provider"), c("depth")}, GroupBy: "root"},
		{Name: "code-mentions.csv", Columns: []Column{
			c("repository"), c("path"), c("url"), l("hostnames"), c("root"), {Name: "archived", DetailOnly: true},
			{Name: "snippet", Type: Code, By: "path", Match: "root", DetailOnly: true},
		}, GroupBy: "repository", GroupTag: "archived"},
	}},
	// The risk files come first: nyx view shows a risk file the schema does not know after them.
	{Name: TabFindings, Files: []File{
		risk("takeover", c("severity"), c("target"), l("type"), c("service"), c("cname"), c("detail")),
		risk("exposure", c("severity"), c("hostname"), c("type"), c("provider"), c("service"), c("cname"), l("addresses"), c("detail")),
		// A bucket's name is not a host name: its url column names the host that serves it.
		risk("storage", c("severity"), c("provider"), as("name", Text), c("url"), c("exists"), c("public"), c("listable"),
			c("object_count"), l("first_keys"), l("referenced_by")),
		risk("sensitive-paths", c("severity"), c("url"), c("path"), c("status"), c("size"), c("signature")),
		risk("email", c("severity"), as("root", Host), c("type"), c("detail")),
		risk("dns", c("severity"), as("root", Host), c("type"), c("detail")),
		risk("ports", c("severity"), c("ip"), c("port"), c("banner"), l("hostnames"), c("confirmed")),
		risk("certificates", c("severity"), c("url"), l("type"), c("tls_subject"), c("tls_issuer"), c("tls_expiry")),
		risk("web-posture", c("severity"), c("url"), c("type"), c("detail")),
		// The wildcard is a certificate's name, not a host name.
		risk("shared-certificate", c("severity"), c("wildcard"), c("type"), l("servers"), l("hostnames"),
			Column{Name: "urls", Type: URL, Sep: ";"}, c("detail")),
		// The url is the GitHub file's, not an asset of the engagement.
		risk("code-secret", c("severity"), c("url"), c("type"), l("secret_types"), c("repository"), c("path"), c("root"),
			l("hostnames"), Column{Name: "snippet", Type: Code, By: "path", Match: "root", DetailOnly: true}, c("detail")),
		// The zone is a wildcard's, and the url its representative's service.
		risk("wildcard", c("severity"), as("zone", Host), c("type"), c("url"), c("status"), c("title"),
			Column{Name: "same_page_as", Type: Host, Sep: ";"}, l("addresses"), c("cname"), c("detail")),
		// The hostname is the one the page likely belongs to, among the hostnames that serve it.
		risk("same-page", c("severity"), c("hostname"), c("type"), c("title"), c("favicon_hash"), l("hostnames"),
			Column{Name: "urls", Type: URL, Sep: ";"}, c("detail")),
		// The target is the web service's URL, or the ip:port of a banner.
		risk("eol-software", c("severity"), as("target", URL), l("hostnames"), c("type"), c("product"), c("version"), c("end_date"),
			c("seen"), c("confirmed"), l("cves")),
		risk("origin-exposure", c("severity"), c("hostname"), c("provider"), c("address"), l("found_by"), c("confirmed_by"),
			c("confirmed")),
		risk("abusive-network", c("severity"), c("ip"), l("hostnames"), c("type"), l("drop_networks"), l("drop_asn"), l("networks"),
			l("asn"), as("drop_networks_updated", Date), as("drop_asn_updated", Date), as("networks_updated", Date),
			as("asns_updated", Date)),
		// The asset is an address or a hostname, and each list holds one value per IOC, in one
		// order. The IOC dates are not first_seen and last_seen, which every file ends with.
		risk("threatfox", c("severity"), as("asset", ByContent), c("asset_type"), l("ioc"), l("ioc_type"), l("threat_type"),
			l("malware"), l("confidence_level"), l("is_compromised"), l("ioc_first_seen"), l("ioc_last_seen"), l("link")),
		{Name: "storage-unattributed.csv", Columns: []Column{
			c("provider"), as("name", Text), c("url"), c("exists"), c("public"), c("listable"), c("object_count"), l("first_keys"),
			l("generated_from"), c("severity"),
		}, GroupBy: "severity"},
	}},
	{Name: TabChanges, Files: []File{
		{Name: "changes.csv", Columns: []Column{c("change"), c("kind"), by("key", "kind"), c("scope"), c("severity")}, GroupBy: "change", NeverOld: true},
	}},
}

// files and byName index tabs, and fill in each file's tab and the descriptions of docs.go.
var files, byName = func() ([]File, map[string]File) {
	applyDocs()
	var all []File
	m := map[string]File{}
	for ti := range tabs {
		for fi := range tabs[ti].Files {
			f := &tabs[ti].Files[fi]
			f.Tab = tabs[ti].Name
			all = append(all, *f)
			m[f.Name] = *f
		}
	}
	return all, m
}()

// pagesFor holds the files another names as PagesIn, whose rows nyx view gives variants.
var pagesFor = func() map[string]bool {
	m := map[string]bool{}
	for _, f := range files {
		if f.PagesIn != "" {
			m[f.PagesIn] = true
		}
	}
	return m
}()
