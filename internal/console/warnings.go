package console

import "sync"

// Warnings safely collects only warning messages in emission order across goroutines.
type Warnings struct {
	mu   sync.Mutex
	msgs []string
}

// Emit keeps a warning's message.
func (w *Warnings) Emit(ev Event) {
	if ev.Type != "warning" {
		return
	}
	msg := str(ev.Fields, "message")
	w.mu.Lock()
	w.msgs = append(w.msgs, msg)
	w.mu.Unlock()
}

// List is a copy of the messages kept so far, never nil.
func (w *Warnings) List() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]string{}, w.msgs...)
}
