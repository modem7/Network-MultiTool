package why

import (
	"context"
	"errors"
	"net/netip"
	"strconv"
	"testing"
	"time"
)

func TestStepsAreTimed(t *testing.T) {
	env := watchEnv("192.0.2.1")
	lookup := env.Lookup
	env.Lookup = func(ctx context.Context, h string) ([]netip.Addr, error) {
		time.Sleep(20 * time.Millisecond)
		return lookup(ctx, h)
	}
	env.Ping = func(context.Context, netip.Addr) (bool, error) { time.Sleep(20 * time.Millisecond); return true, nil }
	env.Ask = func(context.Context, string) error { time.Sleep(20 * time.Millisecond); return nil }
	r := round(t, "nas", env)
	for _, name := range []string{"dns", "gateway", "resolver"} {
		if c := find(r, name); !c.timed || c.took < 15*time.Millisecond {
			t.Errorf("%s: timed %v, took %s", name, c.timed, c.took)
		}
	}
	if find(r, "route").timed {
		t.Error("route is timed")
	}
}

func TestOnlySuccessesAreTimed(t *testing.T) {
	env := watchEnv("192.0.2.1")
	env.Resolvers = []string{"192.0.2.53", "192.0.2.54"}
	env.Ask = func(_ context.Context, s string) error {
		if s == "192.0.2.53" {
			time.Sleep(100 * time.Millisecond)
			return errors.New("boom")
		}
		return nil
	}
	env.Ping = func(context.Context, netip.Addr) (bool, error) { return false, errors.New("operation not permitted") }
	r := round(t, "nas", env)
	if c := find(r, "resolver"); !c.timed || c.took >= 50*time.Millisecond {
		t.Errorf("resolver: timed %v, took %s", c.timed, c.took)
	}
	if find(r, "gateway").timed {
		t.Error("a ping that could not tell was timed")
	}
}

func TestGatewayTimeCoversBothPings(t *testing.T) {
	env := watchEnv("192.0.2.1")
	pings := 0
	env.Ping = func(context.Context, netip.Addr) (bool, error) {
		time.Sleep(20 * time.Millisecond)
		pings++
		return pings == 2, nil
	}
	if c := find(round(t, "nas", env), "gateway"); !c.timed || c.took < 35*time.Millisecond {
		t.Errorf("timed %v, took %s", c.timed, c.took)
	}
}

func TestDirectAndSilentGatewaysAreNotTimed(t *testing.T) {
	env := watchEnv("192.0.2.1")
	env.Gateways = func(context.Context) ([]Route, error) { return []Route{{Dev: "tun0"}}, nil }
	if find(round(t, "nas", env), "gateway").timed {
		t.Error("a gateway with nothing to ping was timed")
	}
	env = watchEnv("192.0.2.1")
	env.Ping = func(context.Context, netip.Addr) (bool, error) { return false, nil }
	if find(round(t, "nas", env), "gateway").timed {
		t.Error("a gateway with no reply was timed")
	}
}

func TestSlowestTimedDetail(t *testing.T) {
	got, ok := slowest([]Detail{{took: 2, timed: true}, {took: 9}, {took: 5, timed: true}})
	if !ok || got != 5 {
		t.Errorf("slowest: %s, %v", got, ok)
	}
	if got, ok := slowest([]Detail{{took: 9}}); ok || got != 0 {
		t.Errorf("none timed: %s, %v", got, ok)
	}
}

func TestTCPIsTimedWhenOpen(t *testing.T) {
	if !find(check(t, "127.0.0.1:"+listen(t), fakeEnv()), "tcp").timed {
		t.Error("an open port is not timed")
	}
	if find(check(t, "127.0.0.1:"+closedPort(t), fakeEnv()), "tcp").timed {
		t.Error("a refused port is timed")
	}
}

func TestTLSIsTimedWhenGood(t *testing.T) {
	a := newAuthority(t)
	if !tlsCheck(t, a, a.issue(t, testNow.AddDate(0, -1, 0), testNow.AddDate(1, 0, 0))).timed {
		t.Error("a good handshake is not timed")
	}
	if tlsCheck(t, a, a.issue(t, testNow.AddDate(-1, 0, 0), testNow.AddDate(0, 0, -3))).timed {
		t.Error("an expired certificate is timed")
	}
}

func TestHTTPIsTimedWhenNotFailed(t *testing.T) {
	c := httpCheck(t, status(200))
	if want := "200 in " + strconv.FormatInt(c.took.Milliseconds(), 10) + " ms"; !c.timed || c.Evidence != want {
		t.Errorf("timed %v, took %s, evidence %q", c.timed, c.took, c.Evidence)
	}
	if httpCheck(t, status(500)).timed {
		t.Error("a 500 is timed")
	}
}
