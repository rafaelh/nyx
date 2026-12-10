package configedit_test

import (
	"strings"
	"testing"

	"github.com/rafaelh/nyx/internal/config"
	"github.com/rafaelh/nyx/internal/setup"
)

// The dns settings show as the loader reads them: the resolvers list as one line, and tcp_only as
// true or false however YAML spells it.
func TestStore_OpenShowsTheDNSSettings(t *testing.T) {
	t.Parallel()
	w := newWorld(t, new(`dns:
  resolvers:
    - 10.0.0.2
    - "[::1]:5353"
  tcp_only: true
  local_resolver: localhost
`))
	snap := w.open()
	for key, want := range map[string]setup.Value{
		"dns.resolvers":      {Text: "10.0.0.2, [::1]:5353", Set: true, Default: "1.1.1.1, 8.8.8.8, 9.9.9.9"},
		"dns.tcp_only":       {Text: "true", Set: true, Default: "false"},
		"dns.local_resolver": {Text: "localhost", Set: true, Default: "this machine's resolver"},
	} {
		if got := snap.Settings[key]; got != want {
			t.Errorf("Settings[%s] = %+v, want %+v", key, got, want)
		}
	}
	// A single address, as the loader also accepts, is the list of one.
	w2 := newWorld(t, new("dns:\n  resolvers: 10.0.0.2:53\n"))
	if got := w2.open().Settings["dns.resolvers"]; got.Text != "10.0.0.2:53" || got.Problem != "" {
		t.Errorf("a single address = %+v", got)
	}
}

// An invalid dns setting is marked with recon's message, as other settings are.
func TestStore_OpenMarksAnInvalidDNSSetting(t *testing.T) {
	t.Parallel()
	body := "dns:\n  resolvers: [10.0.0.2, 10.0.0.2:53]\n  tcp_only: sometimes\n  local_resolver: ns1.example.com\n"
	w := newWorld(t, &body)
	snap := w.open()
	p := problems(t, body, w.path, w.opts.Env)
	for _, key := range []string{"dns.resolvers", "dns.tcp_only", "dns.local_resolver"} {
		if got, want := snap.Settings[key].Problem, messageFor(p, key); want == "" || got != want {
			t.Errorf("%s problem = %q, want recon's %q", key, got, want)
		}
	}
}

// A dns section that is not a block of settings, or holds an unknown one, still opens, with no row
// marked invalid for it. A row of a dns section that is not a block can't be set.
func TestStore_OpenKeepsADNSSectionNoRowCanShow(t *testing.T) {
	t.Parallel()
	for _, body := range []string{"dns: 10.0.0.2\n", "dns:\n  resolvers: 10.0.0.2\n  resolver: 10.0.0.3\n"} {
		w := newWorld(t, &body)
		snap := w.open()
		for _, key := range []string{"dns.resolvers", "dns.tcp_only", "dns.local_resolver"} {
			if p := snap.Settings[key].Problem; p != "" {
				t.Errorf("%q: %s problem = %q", body, key, p)
			}
		}
	}
	w := newWorld(t, new("dns: 10.0.0.2\n"))
	w.open()
	if _, err := w.store.Check("dns.resolvers", "10.0.0.3"); err == nil || !strings.Contains(err.Error(), "not a block of settings") {
		t.Errorf("Check under a dns value that is not a block = %v", err)
	}
}

func TestStore_CheckReadsTheResolversAsAList(t *testing.T) {
	t.Parallel()
	w := newWorld(t, nil)
	for _, c := range []struct{ value, want string }{
		{"10.0.0.2", "10.0.0.2"},
		{"10.0.0.2,10.0.0.3:5353", "10.0.0.2, 10.0.0.3:5353"},
		{"10.0.0.2 , [::1]:53  ::2", "10.0.0.2, [::1]:53, ::2"},
		{"localhost", "localhost"},
	} {
		if got, err := w.store.Check("dns.resolvers", c.value); err != nil || got != c.want {
			t.Errorf("Check(dns.resolvers, %q) = %q, %v; want %q", c.value, got, err, c.want)
		}
	}
	for _, c := range []struct{ key, value string }{
		{"dns.tcp_only", "true"}, {"dns.tcp_only", "0"},
		{"dns.local_resolver", "10.0.0.53"}, {"dns.local_resolver", "[fd00::53]:5353"},
	} {
		if got, err := w.store.Check(c.key, c.value); err != nil || got != c.value {
			t.Errorf("Check(%s, %q) = %q, %v", c.key, c.value, got, err)
		}
	}
}

// A bad value is rejected with the message config.Check gives for the file that would hold it.
func TestStore_CheckRejectsABadDNSSettingWithReconsMessage(t *testing.T) {
	t.Parallel()
	w := newWorld(t, nil)
	for _, c := range []struct{ key, value, file string }{
		{"dns.resolvers", "ns1.example.com", "dns:\n  resolvers: [ns1.example.com]\n"},
		{"dns.resolvers", "10.0.0.2, 10.0.0.2:53", "dns:\n  resolvers: [10.0.0.2, 10.0.0.2:53]\n"},
		{"dns.resolvers", "udp://10.0.0.2", "dns:\n  resolvers: ['udp://10.0.0.2']\n"},
		{"dns.resolvers", "0.0.0.0", "dns:\n  resolvers: [0.0.0.0]\n"},
		{"dns.tcp_only", "sometimes", yamlFor("dns.tcp_only", "sometimes")},
		{"dns.local_resolver", "10.0.0.2:99999", yamlFor("dns.local_resolver", "10.0.0.2:99999")},
	} {
		_, err := w.store.Check(c.key, c.value)
		want := messageFor(problems(t, c.file, w.path, w.opts.Env), c.key)
		switch {
		case want == "":
			t.Errorf("config.Check has no problem for %s=%q", c.key, c.value)
		case err == nil:
			t.Errorf("Check(%s, %q) accepted it", c.key, c.value)
		case err.Error() != want:
			t.Errorf("Check(%s, %q) = %q, want %q", c.key, c.value, err.Error(), want)
		}
	}
}

// The resolvers are saved as a list that nyx recon reads back, and clearing them leaves no empty
// dns block behind.
func TestStore_SaveWritesTheResolversAsAList(t *testing.T) {
	t.Parallel()
	w := newWorld(t, new("concurrency: 4\n"))
	out := w.save(w.open(), setup.Edits{Set: map[string]string{
		"dns.resolvers": "10.0.0.2, 10.0.0.3:5353", "dns.tcp_only": "true", "dns.local_resolver": "10.0.0.53",
	}})
	want := `concurrency: 4
dns:
  resolvers:
    - 10.0.0.2
    - 10.0.0.3:5353
  tcp_only: "true"
  local_resolver: 10.0.0.53
`
	if got := w.contents(); got != want {
		t.Errorf("file:\n%s\nwant:\n%s", got, want)
	}
	if got := out.Settings["dns.resolvers"]; got.Text != "10.0.0.2, 10.0.0.3:5353" || got.Problem != "" {
		t.Errorf("dns.resolvers read back = %+v", got)
	}
	s, err := config.Check([]byte(w.contents()), w.path, w.opts.Env)
	if err != nil {
		t.Fatal(err)
	}
	if got := len(s.DNS.Resolvers); got != 2 || !s.DNS.TCPOnly || s.DNS.Local.String() != "10.0.0.53:53" {
		t.Errorf("recon reads %+v", s.DNS)
	}

	w.save(out, setup.Edits{Clear: []string{"dns.resolvers", "dns.tcp_only", "dns.local_resolver"}})
	if got := w.contents(); got != "concurrency: 4\n" {
		t.Errorf("after clearing the dns settings the file is:\n%s", got)
	}
}
