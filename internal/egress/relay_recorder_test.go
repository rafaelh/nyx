package egress_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/rafaelh/nyx/internal/egress"
	"github.com/rafaelh/nyx/internal/egress/egresstest"
)

// Every client method that returns a relay error records it in the job's recorder, so a caller
// that drops the error still can't complete the job as if nothing happened.
func TestRelayRecorderRecordsEveryClientsRelayError(t *testing.T) {
	t.Parallel()
	w := newRelayWorld(t, worldConfig{})
	refuse := egresstest.Action{Rep: egresstest.RepNotAllowed}
	w.script("192.0.2.10:22", refuse)
	w.script("192.0.2.10:80", refuse)
	w.script("192.0.2.20:443", refuse)
	w.relay.Script(w.resolvers[0].addr, egresstest.Action{Rep: egresstest.RepGeneralFailure})
	w.relay.Script("api.source.test:443", egresstest.Action{Rep: egresstest.RepGeneralFailure})

	for name, call := range map[string]func(ctx context.Context) error{
		"port check": func(ctx context.Context) error {
			_, err := w.tcp().Connect(ctx, addr("192.0.2.10"), 22)
			return err
		},
		"HTTP GET": func(ctx context.Context) error {
			_, err := w.http().Get(ctx, egress.Root("www.example.com", "http", 80))
			return err
		},
		"HTTP HEAD": func(ctx context.Context) error {
			_, err := w.http().Head(ctx, egress.Root("www.example.com", "http", 80))
			return err
		},
		"TLS probe": func(ctx context.Context) error {
			_, err := w.tls(addr("192.0.2.20"), 443).Handshake(ctx, addr("192.0.2.20"), 443, "tls.example.com")
			return err
		},
		"DNS": func(ctx context.Context) error {
			_, err := w.dnsc().Query(ctx, "www.example.com", egress.TypeA)
			return err
		},
		"DNSWithTimeout": func(ctx context.Context) error {
			_, err := w.eg.DNSWithTimeout(time.Second).Query(ctx, "www.example.com", egress.TypeA)
			return err
		},
		"third party": func(ctx context.Context) error {
			_, err := w.thirdParty("api.source.test").Do(ctx, sourceGet("api.source.test", "/"))
			return err
		},
	} {
		ctx, rec := egress.WithRelayRecorder(context.Background())
		err := call(ctx)
		var sentinel error
		for _, s := range relaySentinels {
			if errors.Is(err, s) {
				sentinel = s
				break
			}
		}
		switch got := rec.Err(); {
		case sentinel == nil:
			t.Errorf("%s: returned %v, want a relay error", name, err)
		case !errors.Is(got, sentinel):
			t.Errorf("%s: returned %v but the recorder holds %v", name, err, got)
		}
	}
}

// An unusable relay is recorded too, both when it fails and on every later call.
func TestRelayRecorderRecordsAnUnusableRelay(t *testing.T) {
	t.Parallel()
	w := newRelayWorld(t, worldConfig{})
	w.relay.SetHandshake(egresstest.HandshakeNoAcceptable)
	w.opts.DialMap["192.0.2.10:22"] = w.canary.addr
	for i := range 2 {
		ctx, rec := egress.WithRelayRecorder(context.Background())
		_, _ = w.tcp().Connect(ctx, addr("192.0.2.10"), 22)
		if err := rec.Err(); !errors.Is(err, egress.ErrRelayUnusable) {
			t.Errorf("call %d: recorder holds %v, want the relay unusable", i, err)
		}
	}
}

// A port state or a response is not a relay error, and an HTTP failure that the next address
// recovered from isn't recorded.
func TestRelayRecorderIgnoresWhatIsNotARelayError(t *testing.T) {
	t.Parallel()
	w := newRelayWorld(t, worldConfig{})
	w.script("192.0.2.10:22", egresstest.Action{Rep: egresstest.RepRefused})
	w.script("192.0.2.11:80", egresstest.Action{Rep: egresstest.RepNotAllowed})
	w.target("192.0.2.12:80", newWebServer(t, false).addr)
	w.script("[2001:db8::11]:80", egresstest.Action{Rep: egresstest.RepAddrNotSupported})
	w.target("192.0.2.13:80", newWebServer(t, false).addr)

	for name, call := range map[string]func(ctx context.Context) (any, error){
		"closed port": func(ctx context.Context) (any, error) {
			return w.tcp().Connect(ctx, addr("192.0.2.10"), 22)
		},
		"refused, then the next address": func(ctx context.Context) (any, error) {
			return w.http().Get(ctx, egress.Root("two.example.com", "http", 80))
		},
		"no IPv6, then IPv4": func(ctx context.Context) (any, error) {
			return w.http().Get(ctx, egress.Root("mixed6.example.com", "http", 80))
		},
	} {
		ctx, rec := egress.WithRelayRecorder(context.Background())
		res, err := call(ctx)
		if err != nil {
			t.Errorf("%s: %v; want a result", name, err)
		}
		if got := rec.Err(); got != nil {
			t.Errorf("%s: gave %#v but the recorder holds %v", name, res, got)
		}
	}
	if _, rec := egress.WithRelayRecorder(context.Background()); rec.Err() != nil {
		t.Errorf("a recorder nothing used holds %v", rec.Err())
	}
}

// Err is the first recorded relay error that isn't the IPv6 latch's, or the first IPv6 one when
// that's all there is.
func TestRelayRecorderErrPrefersOtherErrorsToIPv6(t *testing.T) {
	t.Parallel()
	w := newRelayWorld(t, worldConfig{})
	w.script("[2001:db8::10]:22", egresstest.Action{Rep: egresstest.RepAddrNotSupported})
	w.script("192.0.2.10:22", egresstest.Action{Rep: egresstest.RepGeneralFailure})
	w.script("192.0.2.11:22", egresstest.Action{Rep: egresstest.RepNotAllowed})
	connect := func(ctx context.Context, a string) { _, _ = w.tcp().Connect(ctx, addr(a), 22) }

	for _, c := range []struct {
		name  string
		addrs []string
		want  error
	}{
		{"only IPv6", []string{"2001:db8::10", "2001:db8::10"}, egress.ErrRelayNoIPv6},
		{"IPv6 then a refusal", []string{"2001:db8::10", "192.0.2.11"}, egress.ErrRelayRefused},
		{"IPv6, a failure, then a refusal", []string{"2001:db8::10", "192.0.2.10", "192.0.2.11"}, egress.ErrRelayFailed},
		{"a refusal, then a failure", []string{"192.0.2.11", "192.0.2.10"}, egress.ErrRelayRefused},
	} {
		ctx, rec := egress.WithRelayRecorder(context.Background())
		for _, a := range c.addrs {
			connect(ctx, a)
		}
		got := rec.Err()
		if !errors.Is(got, c.want) {
			t.Errorf("%s: Err() = %v, want an error wrapping %q", c.name, got, c.want)
		}
		if !errors.Is(c.want, egress.ErrRelayNoIPv6) && errors.Is(got, egress.ErrRelayNoIPv6) {
			t.Errorf("%s: Err() = %v, the IPv6 error, when another was recorded", c.name, got)
		}
	}
}
