package kinds

import "github.com/rafaelh/nyx/internal/recon/store"

// Ref names a record by kind and key.
type Ref = store.Ref

// RefTo names the record of kind k with key.
func RefTo(k Named, key string) Ref { return Ref{Kind: k.Name(), Key: key} }
