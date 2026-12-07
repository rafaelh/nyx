package recon_test

import (
	"testing"

	"github.com/rafaelh/nyx/internal/cli/clitest"
	"github.com/rafaelh/nyx/internal/knowledge/cloudstorage"
	"github.com/rafaelh/nyx/internal/recon/kinds"
	"github.com/rafaelh/nyx/internal/recon/run"
	"github.com/rafaelh/nyx/internal/testkit"
)

// The storage hosts of newScopeQStorageWorld. Each is named only by a storage reference on an
// in-scope page: no hostname, root or address record holds it.
const (
	scopeQStoragePage  = "https://www.a.com/"
	scopeQBlobHost     = "acmeassets.blob.core.windows.net"
	scopeQBlobRef      = "https://" + scopeQBlobHost + "/public/logo.png"
	scopeQS3Host       = "acme-assets.s3.amazonaws.com"
	scopeQS3Ref        = "https://" + scopeQS3Host + "/css/site.css"
	scopeQStorageWWWIP = "198.51.100.5"
)

// scopeQStorageRef is the storage reference the crawl records when the page refers to rawURL as an
// asset, keyed and filled in as the crawl's storageObservation does.
func scopeQStorageRef(t *testing.T, page, rawURL string) run.Observation {
	t.Helper()
	ref, ok := cloudstorage.ParseRef(rawURL)
	if !ok {
		t.Fatalf("precondition: %s is not a storage URL", rawURL)
	}
	return kinds.StorageRef.Obs(page+"|"+rawURL, kinds.StorageRefAttrs{
		Provider: ref.Provider, Name: ref.Name, Container: ref.Container, Object: ref.Object,
		URL: rawURL, Page: page, PageHost: "www.a.com", Via: "asset",
	})
}

// newScopeQStorageWorld is an engagement a.com whose passive run records www.a.com and, on its
// home page, storage references to an Azure blob host and an S3 virtual-hosted bucket. The real
// Target procedures are registered, so the run settings name real procedures.
func newScopeQStorageWorld(t *testing.T) *clitest.Harness {
	t.Helper()
	disc := testkit.Finder("disc",
		testkit.Obs("hostname", "www.a.com"), testkit.ResolutionObs("www.a.com", "A", scopeQStorageWWWIP),
		testkit.Obs("ip", scopeQStorageWWWIP),
		scopeQStorageRef(t, scopeQStoragePage, scopeQBlobRef),
		scopeQStorageRef(t, scopeQStoragePage, scopeQS3Ref),
	)
	procedures := []run.Procedure{disc}
	for _, p := range clitest.DefaultProcedureList() {
		if p.Contact() == run.Target {
			procedures = append(procedures, p)
		}
	}
	h := clitest.New(t, procedures...)
	if code := h.Recon(scopeQEng, "--passive"); code != 0 {
		t.Fatalf("run exit %d: %s", code, h.Stderr.String())
	}
	return h
}

// A hostname nyx knows only from a recorded storage reference is recorded, and a candidate: it is
// not under an input root. Its verdict names the storage provider as the third-party service it
// is contacted as, apart from target contact, which the candidate rule refuses. A URL to it gets
// its host's answer.
func TestScopeQuery_StorageReferenceHostIsARecordedCandidate(t *testing.T) {
	t.Parallel()
	h := newScopeQStorageWorld(t)
	items := []struct{ item, typ, provider string }{
		{scopeQBlobHost, scopeQTypeHostname, cloudstorage.Azure},
		{scopeQS3Host, scopeQTypeHostname, cloudstorage.S3},
		{scopeQBlobRef, scopeQTypeURL, cloudstorage.Azure},
	}
	args := []string{"-e", scopeQEng}
	for _, it := range items {
		args = append(args, it.item)
	}
	if code := scopeQRun(h, true, args...); code != 0 {
		t.Fatalf("exit %d, want 0\nstdout %q\nstderr %q", code, h.Stdout.String(), h.Stderr.String())
	}
	env := scopeQEnvelope(t, h)
	for _, it := range items {
		e := scopeQEntry(t, env, it.item)
		if got := scopeQStr(e, scopeQType); got != it.typ {
			t.Errorf("%s: type %q, want %q", it.item, got, it.typ)
		}
		if e[scopeQRecorded] != true {
			t.Errorf("%s: recorded = %v, want true: a storage reference names it", it.item, e[scopeQRecorded])
		}
		if got := scopeQStr(e, scopeQClass); got != scopeQCandClass {
			t.Errorf("%s: class %q (reason %q), want %q", it.item, got, scopeQStr(e, scopeQReason), scopeQCandClass)
		}
		if got := scopeQStr(scopeQObj(e, scopeQVerdict), "third_party"); got != it.provider {
			t.Errorf("%s: third_party %q, want %q", it.item, got, it.provider)
		}
		scopeQWantRefused(t, it.item+" http", scopeQHTTP(e), "candidate")
		scopeQNoPortAllowed(t, it.item, e)
	}
	if h.Network() != 0 {
		t.Errorf("the scope check made %d network requests", h.Network())
	}
}
