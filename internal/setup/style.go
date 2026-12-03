package setup

import (
	"github.com/rafaelh/nyx/internal/term/layout"
	"github.com/rafaelh/nyx/internal/term/screen"
)

// line is a row of styled spans; styles are applied only after the row is cut to its width.
type line = screen.Line

// plain is an unstyled span.
func plain(s string) layout.Span { return screen.Plain(s) }

// paint is s in role.
func (m *model) paint(role, s string) layout.Span { return screen.Paint(m.o.Depth, role, s) }

// strong is s in role and bold.
func (m *model) strong(role, s string) layout.Span { return screen.Strong(m.o.Depth, role, s) }
