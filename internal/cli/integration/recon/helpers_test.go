package recon_test

import (
	"github.com/rafaelh/nyx/internal/recon/procedures/asn"
	"github.com/rafaelh/nyx/internal/recon/run"
	"github.com/rafaelh/nyx/internal/testkit"
)

func newASN() run.Procedure { return asn.New() }

// expander marks fake input-ASN expansion through the same interface as the real procedure.
type expander struct{ *testkit.Procedure }

func (expander) ExpandsInputASNs() {}
