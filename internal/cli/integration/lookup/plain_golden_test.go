package lookup_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
)

// longDescription is an NVD description of about 700 characters, with a URL in it.
const longDescription = "A flaw in the request parser of the Example Gateway allows a remote, unauthenticated attacker to " +
	"send a crafted sequence of chunked requests that desynchronise the front end and the back end, which can lead to " +
	"request smuggling, cache poisoning and the disclosure of other users' sessions. The flaw is present when the " +
	"optional streaming module is enabled, which it is by default on installations created before version 4.2. " +
	"Exploitation has been seen in the wild against the management interface; see https://advisories.example.com/2024/example-gateway-request-smuggling " +
	"for the vendor's analysis, indicators of compromise and the steps to take until a fixed release is installed. " +
	"Workarounds that disable the streaming module reduce but do not remove the exposure."

// richEntry exercises every CVE field, version-bound format and long tagged reference.
func richEntry() string {
	product := func(vendor, name, version, bounds string) string {
		return fmt.Sprintf(`{"vulnerable":true,"criteria":"cpe:2.3:a:%s:%s:%s:*:*:*:*:*:*:*"%s}`, vendor, name, version, bounds)
	}
	products := strings.Join([]string{
		product("example", "gateway", "*", `,"versionStartIncluding":"4.0.0","versionEndExcluding":"4.2.7"`),
		product("example", "gateway", "*", `,"versionStartExcluding":"3.9.9","versionEndIncluding":"3.9.14"`),
		product("example", "gateway_streaming_module_for_enterprise_deployments", "2.0.1", ""),
		product("international_business_corporation_of_example_holdings", "management_console_and_reporting_suite_enterprise_edition", "*",
			`,"versionStartIncluding":"10.0.0.1000","versionEndExcluding":"10.4.2.2024110101"`),
		product("acme", "widget", "-", ""),
	}, ",")
	refs := []string{
		`{"url":"https://advisories.example.com/2024/example-gateway-request-smuggling","tags":["Vendor Advisory","Patch"]}`,
		`{"url":"https://github.com/example-org/example-gateway/commit/0123456789abcdef0123456789abcdef01234567#diff-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","tags":["Patch","Third Party Advisory","Issue Tracking"]}`,
		`{"url":"https://example.com/writeup"}`,
		`{"url":"https://www.openwall.com/lists/oss-security/2024/11/02/1","tags":["Mailing List"]}`,
		`{"url":"https://nvd.example.net/redirect?target=https%3A%2F%2Fexample.org%2Fvery%2Flong%2Fpath%2Fthat%2Fkeeps%2Fgoing%2Fand%2Fgoing%2Fand%2Fgoing%2Fforever&token=abcdefghijklmnopqrstuvwxyz","tags":["Exploit","Technical Description"]}`,
	}
	return fmt.Sprintf(`{"id":"CVE-2024-10001","vulnStatus":"Analyzed","published":"2024-11-02T14:15:07.123","lastModified":"2025-02-20T19:20:44.907",`+
		`"descriptions":[{"lang":"en","value":%q}],`+
		`"metrics":{"cvssMetricV31":[{"source":"nvd@nist.gov","type":"Primary","cvssData":{"version":"3.1",`+
		`"vectorString":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H","baseScore":10.0,"baseSeverity":"CRITICAL"}}]},`+
		`"weaknesses":[{"source":"nvd@nist.gov","type":"Primary","description":[`+
		`{"lang":"en","value":"CWE-444"},{"lang":"en","value":"CWE-79: Improper Neutralisation of Input During Web Page Generation ('Cross-site Scripting') when the response is cached by an intermediary"},`+
		`{"lang":"en","value":"NVD-CWE-Other"}]}],`+
		`"configurations":[{"nodes":[{"operator":"OR","negate":false,"cpeMatch":[%s]}]}],`+
		`"references":[%s]}`, longDescription, products, strings.Join(refs, ","))
}

// bareEntry leaves only ID/status, exercising absent descriptions, scores and lists.
const bareEntry = `{"id":"CVE-2024-10002","vulnStatus":"Awaiting Analysis","published":"2024-11-10T00:15:00.000","lastModified":"2024-11-10T00:15:00.000",` +
	`"descriptions":[],"references":[]}`

// cveShapes are the --fields values whose layouts are captured; "" is no flag.
var cveShapes = []string{"", "all", "id", "id,cvss_severity", "id,description", "id,cvss_score,cvss_vector", "cvss_score", "cvss_score,cvss_severity",
	"cvss_version,cvss_source", "weaknesses", "affected_products", "references", "references_count", "status,published,last_modified"}

// cveGolden captures rich, bare, rejected and CVSS-v2 records for each selection at the
// requested width.
func cveGolden(t *testing.T, name, columns string) {
	t.Helper()
	clitest.GoldenPlain(t, name, func(tune func(*clitest.Harness)) (*clitest.Harness, string) {
		h := clitest.New(t)
		tune(h)
		h.SetEnv("COLUMNS", columns)
		h.StdoutWidth = 70 // a width the stream reports is not asked for off a terminal
		nvd := newNVD(t, h)
		nvd.mu.Lock()
		nvd.entries["CVE-2024-10001"], nvd.entries["CVE-2024-10002"] = richEntry(), bareEntry
		nvd.mu.Unlock()
		ids := []string{"CVE-2024-10001", "CVE-2024-10002", nvd.fixture("rejected.json"), nvd.fixture("only-v2.json")}
		var b strings.Builder
		for _, spec := range cveShapes {
			args := append([]string{"cve"}, ids...)
			if spec != "" {
				args = append(args, "--fields", spec)
			}
			if code := h.Run(args...); code != 0 || h.Stderr.Len() != 0 {
				t.Fatalf("--fields %q: exit %d, stderr %q", spec, code, h.Stderr.String())
			}
			fmt.Fprintf(&b, "$ nyx cve %s%s\n%s", strings.Join(ids, " "), map[bool]string{true: " --fields " + spec}[spec != ""], h.Stdout.String())
		}
		return h, b.String()
	})
}

// A record's layout off a terminal wraps at 100 cells when COLUMNS is unset or not a number.
func TestPlain_CVERecordsDefaultWidth(t *testing.T) {
	t.Parallel()
	cveGolden(t, "cve-columns-unset", "")
}

// COLUMNS sets the width a record wraps at, off a terminal too.
func TestPlain_CVERecordsColumns80(t *testing.T) {
	t.Parallel()
	cveGolden(t, "cve-columns-80", "80")
}

// A COLUMNS under 60 wraps at 60.
func TestPlain_CVERecordsColumns40(t *testing.T) {
	t.Parallel()
	cveGolden(t, "cve-columns-40", "40")
}
