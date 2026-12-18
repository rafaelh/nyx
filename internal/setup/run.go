package setup

import (
	"context"
	"fmt"
	"runtime/debug"

	"github.com/rafaelh/nyx/internal/term/screen"
)

// New opens the config through b as the editor's screen, for screen.Run or a screen.Switcher.
// Stop it when the Program ends. A panic while opening becomes a clierr.PanicError with every
// key seen so far removed.
func New(ctx context.Context, b Backend, o Options) (_ screen.Screen, err error) {
	var m *model
	defer func() {
		if v := recover(); v != nil {
			err = scrubbedPanic(m, fmt.Sprint(v), debug.Stack())
		}
	}()
	m, err = newModel(ctx, b, o)
	if err != nil {
		return nil, err
	}
	return m, nil
}
