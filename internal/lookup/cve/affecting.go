package cve

import (
	"context"
	"encoding/json"
	"net/url"
	"slices"
	"strconv"

	"github.com/rafaelh/nyx/internal/clierr"
	"github.com/rafaelh/nyx/internal/egress"
)

// pageSize is the most CVEs the NVD returns in one answer.
const pageSize = 2000

// Affecting returns the IDs of the CVEs the NVD lists as affecting cpe, a full CPE 2.3 name such
// as cpe:2.3:a:jqueryui:jquery_ui:1.12.1:*:*:*:*:*:*:*, sorted and without rejected CVEs. The NVD
// compares the name's version with each CVE's affected version ranges, so a version missing from
// its CPE dictionary still matches. No CVE is an empty list, not an error. A long list takes one
// request per page, each paced and retried as Get's request is; failures are as Get's.
func (c *Client) Affecting(ctx context.Context, cpe string) ([]string, error) {
	ids := []string{}
	for start := 0; ; {
		q := url.Values{"cpeName": {cpe}, "resultsPerPage": {strconv.Itoa(pageSize)}, "startIndex": {strconv.Itoa(start)}}
		var page idPage
		err := c.send(ctx, cpe, q.Encode()+"&noRejected", func(resp egress.ThirdPartyResponse) *clierr.Error {
			var fail *clierr.Error
			page, fail = decodeIDs(resp)
			return fail
		})
		if err != nil {
			return nil, err
		}
		for _, v := range page.Vulnerabilities {
			ids = append(ids, v.CVE.ID)
		}
		start += len(page.Vulnerabilities)
		if len(page.Vulnerabilities) == 0 || start >= page.TotalResults {
			break
		}
	}
	slices.Sort(ids)
	return slices.Compact(ids), nil
}

// idPage is one page of a CVE search, decoded only as far as the IDs.
type idPage struct {
	TotalResults    int `json:"totalResults"`
	Vulnerabilities []struct {
		CVE struct {
			ID string `json:"id"`
		} `json:"cve"`
	} `json:"vulnerabilities"`
}

// decodeIDs reads a search answer. An answer with no CVE is a result.
func decodeIDs(resp egress.ThirdPartyResponse) (idPage, *clierr.Error) {
	var page idPage
	if resp.Truncated {
		return page, &clierr.Error{Code: clierr.UpstreamError, Message: "the NVD's answer was cut off at 10 MiB"}
	}
	if err := json.Unmarshal(resp.Body, &page); err != nil {
		return page, &clierr.Error{Code: clierr.UpstreamError, Message: "the NVD sent an answer that does not decode: " + err.Error()}
	}
	return page, nil
}
