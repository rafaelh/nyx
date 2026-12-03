package clitest

import (
	"os"
	"path/filepath"
	"strings"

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
	if err := os.WriteFile(h.ConfigPath(), data, 0o600); err != nil {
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
// when userPass gives them (a lone username sets only that). "" removes all three.
func (h *Harness) Relay(addr string, userPass ...string) {
	h.T.Helper()
	if addr == "" {
		h.Set("egress", nil)
		return
	}
	h.Set("egress.socks5", addr)
	if len(userPass) > 0 {
		h.Set("egress.socks5_username", userPass[0])
	}
	if len(userPass) > 1 {
		h.Set("egress.socks5_password", userPass[1])
	}
}

// ConfigPath is the default config file of the runs that follow.
func (h *Harness) ConfigPath() string {
	return filepath.Join(h.Env["XDG_CONFIG_HOME"], "nyx", "config.yaml")
}

func (h *Harness) environ() []string {
	env := make([]string, 0, len(h.Env))
	for k, v := range h.Env {
		env = append(env, k+"="+v)
	}
	return env
}
