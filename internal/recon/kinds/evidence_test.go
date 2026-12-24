package kinds_test

import (
	"testing"

	"github.com/rafaelh/nyx/internal/recon/kinds"
)

// Evidence kinds remain uncounted so only derived findings affect totals.
func TestEvidenceKinds(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"takeover_http", "storage", "storage_account", "storage_object", "storage_ref", "sensitive_hit", "email_posture", "dns_posture", "web_posture"} {
		k, ok := kinds.Get(name)
		if !ok {
			t.Errorf("kind %s not registered", name)
			continue
		}
		if k.Category != "" || k.Printed || k.Entity() {
			t.Errorf("%s = %+v, want an internal kind with no category", name, k)
		}
	}
	// Page/root evidence follows current scope visibility.
	if k, _ := kinds.Get("storage_ref"); k.HostAttr != "page_host" {
		t.Errorf("storage_ref = %+v, want HostAttr \"page_host\"", k)
	}
	for _, name := range []string{"email_posture", "dns_posture"} {
		if k, _ := kinds.Get(name); !k.HostKey {
			t.Errorf("%s = %+v, want HostKey", name, k)
		}
	}
	// Web-posture visibility follows the service hostname.
	if k, _ := kinds.Get("web_posture"); k.HostAttr != "host" {
		t.Errorf("web_posture = %+v, want HostAttr \"host\"", k)
	}
	// CORS, debug-page and Firebase evidence is internal too. What a service or page showed
	// follows its host's visibility; a database's own answer belongs to no in-scope host.
	for _, name := range []string{"cors_check", "debug_page", "firebase_ref", "firebase_database"} {
		k, ok := kinds.Get(name)
		if !ok {
			t.Errorf("kind %s not registered", name)
			continue
		}
		if k.Category != "" || k.Printed || k.Entity() {
			t.Errorf("%s = %+v, want an internal kind with no category", name, k)
		}
		if hosted := name != "firebase_database"; hosted != (k.HostAttr != "") || k.HostKey {
			t.Errorf("%s = %+v, want a host attribute: %v, and a key that is no in-scope host", name, k, hosted)
		}
	}
	if k, _ := kinds.Get("finding"); !k.Printed || k.Category != "findings" {
		t.Errorf("finding = %+v", k)
	}
}
