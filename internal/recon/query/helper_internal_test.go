package query

import (
	"testing"

	"github.com/rafaelh/nyx/internal/recon/output/schema"
)

// schemaFile is the schema's file called name.
func schemaFile(t *testing.T, name string) schema.File {
	t.Helper()
	f, ok := schema.Lookup(name)
	if !ok {
		t.Fatalf("the schema has no %s", name)
	}
	return f
}
