package web

import (
	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/knowledge/challenge"
	"github.com/rafaelh/nyx/internal/knowledge/debugpage"
	"github.com/rafaelh/nyx/internal/recon/kinds"
)

// noteDebugPage adds the record of a response that is a framework's debug error page, under the
// service at the response's own origin, which after a redirect may not be the one asked. A bot
// challenge is never read as one, and none of the body is kept.
func noteDebugPage(obs *obsSet, r egress.Response) {
	if challenge.Detect(r.Header, r.Body) != "" {
		return
	}
	if o, ok := kinds.DebugPageObs(r.URL(), r.Status, debugpage.Detect(r.Header, r.Body)); ok {
		obs.add(o)
	}
}
