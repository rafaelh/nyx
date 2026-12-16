package kinds

// SoftwareCVE records a CVE the NVD lists as affecting a product version that an end-of-life
// finding names, by the version's CPE name. Keys use "<cpe>|<cve id>". Only affecting CVEs are
// stored; the eol-software finding lists the current ones. It has no output file of its own, no
// summary category and no change label.
var SoftwareCVE = defineJoined(Kind{Name: "software_cve"},
	func(a *SoftwareCVEAttrs) []*string { return []*string{&a.CPE, &a.CVE} })

// SoftwareCVEAttrs holds the CPE 2.3 name of a product version, such as
// cpe:2.3:a:jqueryui:jquery_ui:1.12.1:*:*:*:*:*:*:*, and the ID of a CVE that affects it.
type SoftwareCVEAttrs struct {
	CPE string `json:"cpe"`
	CVE string `json:"cve"`
}
