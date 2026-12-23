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
	kinds := []string{"reply", "lost once", "lost", "silent once", "silent", "error"}
	n := link - small + 1
	total := 1
	for range n {
		total *= len(kinds)
	}
	for mix := range total {
		outcome := map[int]string{}
		for i, rest := 0, mix; i < n; i, rest = i+1, rest/len(kinds) {
			outcome[small+i] = kinds[rest%len(kinds)]
		}
		replies := func(size int) bool {
			return outcome[size] == "reply" || strings.HasSuffix(outcome[size], "once")
		}
		synctest.Test(t, func(t *testing.T) {
			var mu sync.Mutex
			tried := map[int]bool{}
			c := measured(probeEnv(link, func(ctx context.Context, _ netip.Addr, size int) (bool, error) {
				mu.Lock()
				again := tried[size]
				tried[size] = true
				mu.Unlock()
				switch outcome[size] {
				case "error":
					return false, errNoPing
				case "silent":
					<-ctx.Done()
				case "silent once":
					if !again {
						<-ctx.Done()
					}
				}
				return replies(size) && (again || outcome[size] == "reply"), nil
			}))

			var status Status
			var evidence string
			largest, failed := 0, false
			for size := small; size <= link; size++ {
				if replies(size) {
					largest = size
				}
				failed = failed || size > small && size < link && outcome[size] == "error"
			}
			switch {
			case outcome[small] == "error":
				status, evidence = Skip, "cannot tell"
			case !replies(small):
				status, evidence = Skip, "no reply"
			case outcome[link] == "error":
				status, evidence = Skip, "cannot tell"
			case replies(link):
				status, evidence = OK, "580 bytes"
			case failed:
				status, evidence = Skip, "cannot tell"
			default:
				status, evidence = Warn, fmt.Sprintf(" was %d bytes", largest)
			}
			if c.Status != status || !strings.Contains(c.Evidence, evidence) {
				t.Errorf("%v: %s %q, want %s %q", outcome, c.Status, c.Evidence, status, evidence)
			}
		})
		if t.Failed() {
			return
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
	if env.Probe == nil || env.LinkMTU == nil {
		t.Fatal("the measurement is off")
	}
	if _, err := env.LinkMTU("no-such-device"); err == nil {
		t.Error("an unknown interface has an MTU")
	}
}
