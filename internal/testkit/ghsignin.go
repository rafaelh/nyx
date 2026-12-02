package testkit

import (
	"context"
	"fmt"
	"iter"
	"sync"

	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/recon/run"
)

// GHSignIn wraps a Procedure so that it implements run.GHSignIn for the key source Source.
type GHSignIn struct {
	*Procedure
	Source string
}

// GHSignInKey names the key source the gh sign-in can fill.
func (g GHSignIn) GHSignInKey() string { return g.Source }

// KeyLeaker is a procedure whose key source the gh sign-in can fill, and which puts that key
// everywhere a procedure's text can go: a job key, an observation's key and attribute, a
// View.Warn text, a run.Warnf text, a returned job error and a summary note. A test that checks
// the key appears nowhere then proves that each of those paths redacts it.
type KeyLeaker struct {
	ProcedureName string
	Source        string
	// PanicInNotes makes Notes panic with a value that holds the key, so the run ends with an
	// unexpected error whose message carries it.
	PanicInNotes bool

	mu   sync.Mutex
	seen []string
}

func (*KeyLeaker) Contact() run.Contact      { return run.ThirdParty }
func (*KeyLeaker) Sources() []string         { return nil }
func (*KeyLeaker) Describe() run.Description { return run.Description{} }

// Name defaults to "leak".
func (l *KeyLeaker) Name() string {
	if l.ProcedureName == "" {
		return "leak"
	}
	return l.ProcedureName
}

// GHSignInKey names the key source the gh sign-in can fill.
func (l *KeyLeaker) GHSignInKey() string { return l.Source }

// Configured always runs: the leak does not depend on the key being set.
func (*KeyLeaker) Configured(run.Env) (bool, string) { return true, "" }

func (l *KeyLeaker) key(v run.View) string {
	k := v.Settings().Keys[l.Source].Reveal()
	l.mu.Lock()
	l.seen = append(l.seen, k)
	l.mu.Unlock()
	return k
}

// Seen lists the key values Jobs and Notes read, in order.
func (l *KeyLeaker) Seen() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.seen...)
}

// leakInput is a job's input: the key, and the root its hostname goes under.
type leakInput struct{ key, root string }

// Jobs warns the key through the View and yields two jobs whose keys hold it: "ok|<key>"
// completes with observations, and "fail|<key>" always fails.
func (l *KeyLeaker) Jobs(_ context.Context, v run.View) iter.Seq2[run.Job, error] {
	key := l.key(v)
	root := "example.com"
	if roots := v.InScopeRoots(); len(roots) > 0 {
		root = roots[0]
	}
	v.Warn("leak: view warning %s", key)
	in := leakInput{key: key, root: root}
	return run.JobsOf([]string{"ok|" + key, "fail|" + key}, func(k string) run.Job { return run.Job{Key: k, Input: in} })
}

// Run warns the key through run.Warnf, then either observes it or returns it in an error.
func (l *KeyLeaker) Run(ctx context.Context, c run.Job, _ egress.Clients) ([]run.Observation, error) {
	in := c.Input.(leakInput)
	run.Warnf(ctx, "leak: run warning %s", in.key)
	if c.Key == "fail|"+in.key {
		return nil, fmt.Errorf("leak: job error %s", in.key)
	}
	return []run.Observation{{Kind: "hostname", Key: "leak-" + in.key + "." + in.root, Attrs: map[string]any{"leak": in.key}}}, nil
}

// Notes adds a summary note that holds the key, or panics with it when PanicInNotes is set.
func (l *KeyLeaker) Notes(v run.View) []string {
	key := l.key(v)
	if l.PanicInNotes {
		panic("leak: panic " + key)
	}
	return []string{"leak: note " + key}
}
