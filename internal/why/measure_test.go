// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Alex Lane (modem7)

package why

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

var (
	far4 = netip.MustParseAddr("192.0.2.1")
	far6 = netip.MustParseAddr("2001:db8::1")
)

// probeEnv has an interface of the given MTU and the given ping.
func probeEnv(link int, probe func(ctx context.Context, a netip.Addr, size int) (bool, error)) Env {
	env := fakeEnv(far4.String())
	env.Probe = probe
	env.LinkMTU = func(string) (int, error) { return link, nil }
	return env
}

// path lets packets up to one size through.
func path(size int) func(context.Context, netip.Addr, int) (bool, error) {
	return func(_ context.Context, _ netip.Addr, n int) (bool, error) { return n <= size, nil }
}

// silent is path, where a packet that is too big gets no answer at all, as real pings do: they give
// up a little before the time they are given.
func silent(size int) func(context.Context, netip.Addr, int) (bool, error) {
	return func(ctx context.Context, _ netip.Addr, n int) (bool, error) {
		if n <= size {
			return true, nil
		}
		deadline, _ := ctx.Deadline()
		select {
		case <-time.After(time.Until(deadline) * 9 / 10):
		case <-ctx.Done():
		}
		return false, nil
	}
}

func measured(env Env) Check { return checkMTU(context.Background(), far4, env) }

func TestMTUFullSize(t *testing.T) {
	c := measured(probeEnv(1500, path(1500)))
	want(t, c, OK, "full-size packets (1500 bytes) reach", "192.0.2.1")
	if c.Name != "mtu" || c.Details == nil || len(c.Details) != 0 {
		t.Errorf("got %+v", c)
	}
}

func TestMTUSmaller(t *testing.T) {
	want(t, measured(probeEnv(1500, path(1400))), Warn, "1400 bytes", "below the interface MTU of 1500")
}

func TestMTUExact(t *testing.T) {
	for size := 576; size < 1500; size++ {
		c := measured(probeEnv(1500, path(size)))
		if c.Status != Warn || !strings.Contains(c.Evidence, fmt.Sprintf(" was %d bytes,", size)) {
			t.Fatalf("path %d: %s %s", size, c.Status, c.Evidence)
		}
	}
}

func TestMTULostOnce(t *testing.T) {
	var mu sync.Mutex
	tried := map[int]bool{}
	c := measured(probeEnv(1500, func(_ context.Context, _ netip.Addr, n int) (bool, error) {
		mu.Lock()
		defer mu.Unlock()
		again := tried[n]
		tried[n] = true
		return again, nil
	}))
	want(t, c, OK, "1500 bytes")
}

func TestMTUNoReply(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		want(t, measured(probeEnv(1500, silent(0))), Skip, "no reply to a ping of 576 bytes to", "192.0.2.1")
		if took := time.Since(start); took > 2*time.Second {
			t.Errorf("took %s", took)
		}
	})
}

func TestMTUCannotPing(t *testing.T) {
	fails := func(text string) Env {
		return probeEnv(1500, func(context.Context, netip.Addr, int) (bool, error) {
			return false, fmt.Errorf("%w: %s", errNoPing, text)
		})
	}
	want(t, measured(fails("Operation not permitted")), Skip, "cannot tell: ping is not permitted")
	want(t, measured(fails("no such file")), Skip, "cannot tell: ping failed")
}

func TestMTUUnreadable(t *testing.T) {
	env := probeEnv(1500, path(1500))
	env.LinkMTU = func(string) (int, error) { return 0, errors.New("no such interface") }
	want(t, measured(env), Skip, "cannot tell", "interface MTU")

	env = probeEnv(1500, path(1500))
	env.Route = func(context.Context, netip.Addr) (Route, error) { return Route{}, errRouteUnread }
	want(t, measured(env), Skip, "cannot tell", "route")
}

// Whenever the limit comes, there is the right number or none.
func TestMTUOutOfTime(t *testing.T) {
	shown := map[Status]int{}
	// A reply that takes a while is missed by a ping that is cut short.
	slow := func(ctx context.Context, a netip.Addr, n int) (bool, error) {
		deadline, _ := ctx.Deadline()
		if reply := 300 * time.Millisecond; n <= 1400 && time.Until(deadline)*9/10 > reply {
			time.Sleep(reply)
			return true, nil
		}
		return silent(0)(ctx, a, n)
	}
	for left := time.Duration(0); left <= 15*time.Second; left += 50 * time.Millisecond {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), left)
			defer cancel()
			start := time.Now()
			c := checkMTU(ctx, far4, probeEnv(1500, slow))
			shown[c.Status]++
			switch c.Status {
			case Warn:
				want(t, c, Warn, " was 1400 bytes")
			default:
				want(t, c, Skip, "no time left to measure")
			}
			if took := time.Since(start); took > max(left-time.Second, 0) {
				t.Errorf("%s left: took %s", left, took)
			}
		})
	}
	if shown[Warn] == 0 || shown[Skip] == 0 {
		t.Errorf("got %v", shown)
	}
}

// A large interface MTU takes more rounds, and there is still time for them.
func TestMTUJumbo(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, size := range []int{1400, 1500, 8950} {
			want(t, measured(probeEnv(9000, silent(size))), Warn, fmt.Sprintf(" was %d bytes", size), "MTU of 9000")
		}
	})
}

func TestMTUHasItsOwnLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		// Every ping is slow, and lost once.
		var mu sync.Mutex
		tried := map[int]bool{}
		want(t, measured(probeEnv(65535, func(_ context.Context, _ netip.Addr, n int) (bool, error) {
			time.Sleep(900 * time.Millisecond)
			mu.Lock()
			defer mu.Unlock()
			again := tried[n]
			tried[n] = true
			return again && n <= 1400, nil
		})), Skip, "no time left to measure")
		if took := time.Since(start); took > mtuLimit {
			t.Errorf("took %s", took)
		}
	})
}

func TestMTUStopped(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		time.AfterFunc(2500*time.Millisecond, cancel)
		start := time.Now()
		want(t, checkMTU(ctx, far4, probeEnv(1500, silent(1400))), Skip, "no time left to measure")
		if took := time.Since(start); took != 2500*time.Millisecond {
			t.Errorf("took %s", took)
		}
	})
}

// Every mix of outcomes for the sizes of one round ends, and says only what the pings showed.
func TestMTUEveryOutcome(t *testing.T) {
	const small, link = 576, 580
	// How many pings of a size are lost before one gets a reply; never is all of them.
	const never = 1 << 20
	kinds := []struct {
		lost   int
		silent bool // until its time is up, and not at once
		err    error
	}{{lost: 0}, {lost: 1}, {lost: 2}, {lost: never}, {lost: never, silent: true}, {err: errNoPing}}
	n := link - small + 1
	total := 1
	for range n {
		total *= len(kinds)
	}
	for mix := range total {
		at := map[int]int{}
		for i, rest := 0, mix; i < n; i, rest = i+1, rest/len(kinds) {
			at[small+i] = rest % len(kinds)
		}
		replies := func(size int) bool { return kinds[at[size]].err == nil && kinds[at[size]].lost < 2 }
		synctest.Test(t, func(t *testing.T) {
			var mu sync.Mutex
			tried := map[int]int{}
			c := measured(probeEnv(link, func(ctx context.Context, _ netip.Addr, size int) (bool, error) {
				mu.Lock()
				before := tried[size]
				tried[size]++
				mu.Unlock()
				kind := kinds[at[size]]
				if kind.silent {
					<-ctx.Done()
				}
				return kind.err == nil && before >= kind.lost, kind.err
			}))

			var status Status
			var evidence string
			largest, failed := small, false
			for size := small + 1; size <= link; size++ {
				if replies(size) {
					largest = size
				}
				failed = failed || kinds[at[size]].err != nil
			}
			lost := func(size int) bool { return kinds[at[size]].lost == 2 }
			switch {
			case kinds[at[small]].err != nil:
				status, evidence = Skip, "cannot tell"
			case !replies(small):
				status, evidence = Skip, "no reply"
			case replies(link):
				status, evidence = OK, "580 bytes"
			case failed:
				status, evidence = Skip, "cannot tell: ping failed"
			case lost(link) || lost(largest+1):
				status, evidence = Skip, "pings are being lost"
			default:
				status, evidence = Warn, fmt.Sprintf(" was %d bytes", largest)
			}
			if c.Status != status || !strings.Contains(c.Evidence, evidence) {
				t.Errorf("%v: %s %q, want %s %q", at, c.Status, c.Evidence, status, evidence)
			}
		})
		if t.Failed() {
			return
		}
	}
}

// A size that got a reply after all was not too big, so there is no number to give.
func TestMTULostPings(t *testing.T) {
	for _, unlucky := range []int{1500, 1401} {
		var mu sync.Mutex
		tried := 0
		c := measured(probeEnv(1500, func(_ context.Context, _ netip.Addr, n int) (bool, error) {
			mu.Lock()
			defer mu.Unlock()
			if n == unlucky {
				tried++
				return tried > 2, nil
			}
			return n <= 1400, nil
		}))
		want(t, c, Skip, "cannot tell: pings are being lost")
	}
}

// A route can have an MTU of its own, and then nothing larger is sent.
func TestMTUOfTheRoute(t *testing.T) {
	env := probeEnv(1500, path(1450))
	route := func(mtu int, err error) {
		env.RouteMTU = func(_ context.Context, a netip.Addr, dev string) (int, error) {
			if a != far4 || dev != "eth0" {
				t.Errorf("asked about %s dev %s", a, dev)
			}
			return mtu, err
		}
	}
	route(1450, nil)
	want(t, measured(env), OK, "full-size packets (1450 bytes, the route's MTU) reach")
	env.Probe = path(1400)
	want(t, measured(env), Warn, " was 1400 bytes, below the route's MTU of 1450")
	for _, none := range []int{0, 9000} {
		route(none, nil)
		want(t, measured(env), Warn, "below the interface MTU of 1500")
	}
	route(0, errors.New("no ip"))
	want(t, measured(env), Skip, "cannot tell", "route")
}

func TestParseRouteMTU(t *testing.T) {
	for _, c := range []struct {
		out  string
		want int
		ok   bool
	}{
		{`[{"dst":"default","gateway":"172.17.0.1","dev":"eth0","flags":[]}]`, 0, true},
		{`[{"dst":"default","gateway":"172.17.0.1","dev":"eth0","flags":[],"metrics":[{"mtu":1450}]}]`, 1450, true},
		{`[{"dst":"default","gateway":"fe80::1","dev":"eth0","metric":1024,"flags":[],"metrics":[{"mtu":1420,"advmss":1360}],"pref":"medium"}]`, 1420, true},
		{`[{"dst":"192.0.2.1","dev":"eth0","flags":[],"metrics":[{"window":100}]}]`, 0, true},
		// A cached path MTU is what the network said, not how the route is set.
		{`[{"dst":"192.0.2.1","gateway":"172.17.0.1","dev":"eth0","prefsrc":"172.17.0.2","flags":[],"uid":0,"cache":[],"expires":599,"metrics":[{"mtu":1400}]}]`, 0, false},
		{`[]`, 0, false},
		{`nonsense`, 0, false},
	} {
		got, err := parseRouteMTU([]byte(c.out))
		if got != c.want || (err == nil) != c.ok {
			t.Errorf("%s: got %d %v", c.out, got, err)
		}
	}
}

// Without fibmatch, ip gives a cached path MTU as if it were the route's.
func TestRouteMTUArgs(t *testing.T) {
	for a, want := range map[string]string{
		"192.0.2.1":    "-j route get fibmatch 192.0.2.1",
		"fe80::1%eth0": "-j route get fibmatch fe80::1 oif eth0",
	} {
		if got := strings.Join(routeMTUArgs(netip.MustParseAddr(a)), " "); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

func TestMTUIPv6(t *testing.T) {
	var mu sync.Mutex
	smallest := 1 << 20
	env := probeEnv(1500, func(_ context.Context, _ netip.Addr, n int) (bool, error) {
		mu.Lock()
		defer mu.Unlock()
		smallest = min(smallest, n)
		return n <= 1420, nil
	})
	want(t, checkMTU(context.Background(), far6, env), Warn, "1420 bytes", "2001:db8::1")
	if smallest != 1280 {
		t.Errorf("smallest ping %d", smallest)
	}
}

func TestMTUOddInterfaces(t *testing.T) {
	// Smaller than the small ping, and larger than a packet can be.
	want(t, measured(probeEnv(500, path(500))), OK, "(500 bytes)")
	want(t, measured(probeEnv(65536, path(65535))), OK, "(65535 bytes)")
}

func TestProbeArgs(t *testing.T) {
	for _, c := range []struct {
		a    netip.Addr
		want string
	}{
		{far4, "-n -c 1 -M do -s 1472 -W 0.9 192.0.2.1"},
		{far6, "-n -c 1 -M do -s 1452 -W 0.9 2001:db8::1"},
	} {
		if got := strings.Join(probeArgs(c.a, 1500, "0.9"), " "); got != c.want {
			t.Errorf("got %q, want %q", got, c.want)
		}
	}
}

func TestSystemEnvMeasures(t *testing.T) {
	env := SystemEnv()
	if env.Probe == nil || env.LinkMTU == nil || env.RouteMTU == nil {
		t.Fatal("the measurement is off")
	}
	if _, err := env.LinkMTU("no-such-device"); err == nil {
		t.Error("an unknown interface has an MTU")
	}
}
