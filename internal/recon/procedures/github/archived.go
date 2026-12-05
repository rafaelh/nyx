package github

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/rafaelh/nyx/internal/egress"
)

// perQuery bounds the repositories one GraphQL query asks about, so that a query stays well
// within GitHub's node limit and costs one rate-limit point.
const perQuery = 100

// repoPart is what GitHub allows in an owner's or a repository's name.
var repoPart = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// archivedRepos asks GitHub's GraphQL API whether each of repos ("owner/name") is archived, as
// code search does not say. Repositories are asked about once each, perQuery at a time, as query
// variables, so no name is ever part of the query's text. A repository with an invalid name, or
// that GitHub does not answer for (gone, or turned private since the search), is left out of the
// map. A response that answers for no repository is a retryable failure, as is any status that
// fetch does not handle itself.
func archivedRepos(ctx context.Context, e egress.Clients, repos []string, keyFrom string) (map[string]bool, error) {
	var names [][2]string // owner, name
	for _, r := range slices.Compact(slices.Sorted(slices.Values(repos))) {
		owner, name, ok := strings.Cut(r, "/")
		if ok && repoPart.MatchString(owner) && repoPart.MatchString(name) {
			names = append(names, [2]string{owner, name})
		}
	}
	out := map[string]bool{}
	for batch := range slices.Chunk(names, perQuery) {
		var q strings.Builder
		params := make([]string, 0, 2*len(batch))
		vars := map[string]string{}
		for i, n := range batch {
			k := strconv.Itoa(i)
			params = append(params, "$o"+k+":String!", "$n"+k+":String!")
			fmt.Fprintf(&q, " r%[1]s:repository(owner:$o%[1]s,name:$n%[1]s){isArchived}", k)
			vars["o"+k], vars["n"+k] = n[0], n[1]
		}
		body, err := json.Marshal(map[string]any{
			"query":     "query(" + strings.Join(params, ",") + "){" + q.String() + "}",
			"variables": vars,
		})
		if err != nil {
			return nil, err
		}
		resp, err := fetch(ctx, e, egress.ThirdPartyRequest{
			Method: "POST", URL: "https://api.github.com/graphql", Body: body,
			ContentType: "application/json", Accept: "application/json", KeySource: "github",
		}, keyFrom)
		if err != nil {
			return nil, err
		}
		// A repository GitHub cannot find is null, with a NOT_FOUND error beside the data.
		var res struct {
			Data map[string]*struct {
				IsArchived bool `json:"isArchived"`
			} `json:"data"`
		}
		if err := json.Unmarshal(resp, &res); err != nil || res.Data == nil {
			return nil, errors.New("unreadable response")
		}
		for i, n := range batch {
			if r := res.Data["r"+strconv.Itoa(i)]; r != nil {
				out[n[0]+"/"+n[1]] = r.IsArchived
			}
		}
	}
	return out, nil
}
