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
func Run(ctx context.Context, b Backend, o Options) (err error) {
	var m *model
	defer func() {
		if v := recover(); v != nil {
			err = scrubbedPanic(m, fmt.Sprint(v), debug.Stack())
		}
	}()
	m, err = newModel(ctx, b, o)
	if err != nil {
		return err
	}
	defer m.stop()
	return screen.Run(ctx, m, screen.Options{
		In: o.In, Out: o.Out, Env: o.Env, Depth: o.Depth,
		Width: o.Width, Height: o.Height, OnProgram: o.OnProgram,
	})
}
