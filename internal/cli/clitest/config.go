package clitest

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/rafaelh/nyx/internal/config"
	"go.yaml.in/yaml/v3"
)

// SetEnv sets a variable in the environment of the runs that follow. To nyx, "" is the same as
// unset.
func (h *Harness) SetEnv(name, val string) { h.Env[name] = val }

// Set rewrites the test's default config with the supplied dotted setting; nil removes it.
func (h *Harness) Set(key string, val any) {
	h.T.Helper()
	if h.file == nil {
		h.file = map[string]any{}
	}
	parts := strings.Split(key, ".")
	m := h.file
	for _, p := range parts[:len(parts)-1] {
		next, ok := m[p].(map[string]any)
		if !ok {
			next = map[string]any{}
			m[p] = next
		}
		m = next
	}
	if val == nil {
		delete(m, parts[len(parts)-1])
	} else {
		m[parts[len(parts)-1]] = val
	}
	data, err := yaml.Marshal(h.file)
	if err != nil {
		h.T.Fatal(err)
	}
	p := h.ConfigPath()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		h.T.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0o600); err != nil {
		h.T.Fatal(err)
	}
}

// SetKey sets keys.<source> in the default config file, as set does; "" removes it.
func (h *Harness) SetKey(source, val string) {
	h.T.Helper()
	if val == "" {
		h.Set("keys."+source, nil)
		return
	}
	h.Set("keys."+source, val)
}

// Relay sets egress.socks5 in the default config file to addr, with the username and password
// when userPass gives them (a lone username sets only that), removing any it does not give.
// "" removes all three and leaves other egress settings alone.
func (h *Harness) Relay(addr string, userPass ...string) {
	h.T.Helper()
	var user, pass any
	if len(userPass) > 0 {
		user = userPass[0]
	}
	if len(userPass) > 1 {
		pass = userPass[1]
	}
	if addr == "" {
		user, pass = nil, nil
		h.Set("egress.socks5", nil)
	} else {
		h.Set("egress.socks5", addr)
	}
	h.Set("egress.socks5_username", user)
	h.Set("egress.socks5_password", pass)
}

// ConfigPath is the default config file of the runs that follow, found as nyx finds it. It fails
// the test when the environment gives nyx no default config file.
func (h *Harness) ConfigPath() string {
	h.T.Helper()
	p := config.DefaultConfigPath(config.Env(h.environ()))
	if p == "" {
		h.T.Fatal("the environment sets neither XDG_CONFIG_HOME nor HOME, so nyx has no default config file")
	}
	return p
}

func (h *Harness) environ() []string {
	env := make([]string, 0, len(h.Env))
	for k, v := range h.Env {
		env = append(env, k+"="+v)
	}
	return env
}
