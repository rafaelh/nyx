package setup

import (
	"context"
	"fmt"
	"runtime/debug"

	"github.com/rafaelh/nyx/internal/term/screen"
)

// Run opens the config through b and runs the editor. Normal quit returns nil; cancellation
// wraps the context error. Panics become clierr.PanicError after restoring the terminal and
// redacting keys. Only explicit saves through b write the file.
func Run(ctx context.Context, b Backend, o Options) error {
	m, err := New(ctx, b, o)
	if err != nil {
		return err
	}
	defer m.Stop()
	return screen.Run(ctx, m, screen.Options{
		In: o.In, Out: o.Out, Env: o.Env, Depth: o.Depth,
		Width: o.Width, Height: o.Height, OnProgram: o.OnProgram,
	})
}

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
