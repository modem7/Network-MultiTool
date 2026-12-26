// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Alex Lane (modem7)

package why

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/netip"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// wantTook fails when a timed check has no time. A loopback connect may read as 0 on Windows.
func wantTook(t *testing.T, c Check) {
	t.Helper()
	if runtime.GOOS != "windows" && c.took <= 0 {
		t.Errorf("%s: took %s", c.Name, c.took)
	}
}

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
	c := find(check(t, "127.0.0.1:"+listen(t), fakeEnv()), "tcp")
	if !c.timed {
		t.Error("an open port is not timed")
	}
	wantTook(t, c)
	if find(check(t, "127.0.0.1:"+closedPort(t), fakeEnv()), "tcp").timed {
		t.Error("a refused port is timed")
	}
}

func TestTLSIsTimedWhenGood(t *testing.T) {
	a := newAuthority(t)
	c := tlsCheck(t, a, a.issue(t, testNow.AddDate(0, -1, 0), testNow.AddDate(1, 0, 0)))
	if !c.timed {
		t.Error("a good handshake is not timed")
	}
	wantTook(t, c)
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

func TestSummariseTakesTheSlowestSuccess(t *testing.T) {
	addrs := []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.3")}
	c := summarise("tcp", addrs, []Detail{
		{Status: OK, took: 3 * time.Millisecond, timed: true},
		{Status: Fail, took: 9 * time.Millisecond},
		{Status: Warn, took: 5 * time.Millisecond, timed: true},
	})
	if !c.timed || c.took != 5*time.Millisecond {
		t.Errorf("timed %v, took %s", c.timed, c.took)
	}
}

// Only TLS 1.3 lets the handshake finish without the certificate the server asks for.
func TestTLSClientCertificateWarnIsTimed(t *testing.T) {
	a := newAuthority(t)
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{a.issue(t, testNow.AddDate(0, -1, 0), testNow.AddDate(1, 0, 0))},
		ClientAuth:   tls.RequireAnyClientCert, MinVersion: tls.VersionTLS13,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { c.(*tls.Conn).Handshake(); c.Close() }()
		}
	}()
	env := fakeEnv()
	env.Roots = a.pool
	c := find(check(t, "tls://"+l.Addr().String(), env), "tls")
	if c.Status != Warn || !c.timed {
		t.Errorf("%s: timed %v, %s", c.Status, c.timed, c.Evidence)
	}
	wantTook(t, c)
}

func TestFailedLookupIsNotTimed(t *testing.T) {
	env := lookupError(fakeEnv(), errors.New("boom"))
	if c := find(check(t, "nas", env), "dns"); c.Status != Fail || c.timed {
		t.Errorf("%s: timed %v", c.Status, c.timed)
	}
}

func timedRound(status Status, took time.Duration) Result {
	c := []Check{{Name: "tcp", Status: status, Evidence: "port 443 open", took: took, timed: status == OK || status == Warn}}
	return Result{marked: c, Checks: c}
}

func slowWatcher(limit time.Duration) *watcher {
	w := newWatcher(Target{Host: "nas", Port: 443}, false)
	w.slow = limit
	return w
}

// kinds of the events, in order.
func eventNames(events []Event) string {
	var names []string
	for _, e := range events {
		names = append(names, e.Event)
	}
	return strings.Join(names, " ")
}

func TestSlowPatch(t *testing.T) {
	const ms = time.Millisecond
	w := slowWatcher(500 * ms)
	w.add(testNow, timedRound(OK, 10*ms))
	got := w.add(testNow, timedRound(OK, 812*ms))
	if eventNames(got) != "slow" || got[0].Check != "tcp" || got[0].MS == nil || *got[0].MS != 812 || got[0].LimitMS != 500 {
		t.Fatalf("round 2: %+v", got)
	}
	if got := w.add(testNow, timedRound(OK, 900*ms)); len(got) != 0 {
		t.Errorf("round 3: %+v", got)
	}
	if got := w.add(testNow, timedRound(Skip, 0)); len(got) != 0 {
		t.Errorf("round 4: %+v", got)
	}
	got = w.add(testNow, timedRound(OK, 34*ms))
	if eventNames(got) != "recovered" || got[0].MS == nil || *got[0].MS != 34 || got[0].LimitMS != 500 {
		t.Errorf("round 5: %+v", got)
	}
	if w.changes != 0 || w.failed {
		t.Errorf("changes %d, failed %v", w.changes, w.failed)
	}
}

func TestSlowIsOverTheLimit(t *testing.T) {
	const limit = 500 * time.Millisecond
	w := slowWatcher(limit)
	if got := w.add(testNow, timedRound(OK, limit)); eventNames(got) != "state" {
		t.Errorf("at the limit: %s", eventNames(got))
	}
	if got := w.add(testNow, timedRound(OK, limit+1)); eventNames(got) != "slow" {
		t.Errorf("over it: %s", eventNames(got))
	}
	if got := w.add(testNow, timedRound(OK, limit)); eventNames(got) != "recovered" {
		t.Errorf("back to it: %s", eventNames(got))
	}
}

func TestFailEndsSlowPatch(t *testing.T) {
	const slow = 812 * time.Millisecond
	w := slowWatcher(500 * time.Millisecond)
	for i, step := range []struct {
		status Status
		want   string
	}{{OK, "state slow"}, {Fail, "change"}, {OK, "change slow"}} {
		if got := eventNames(w.add(testNow, timedRound(step.status, slow))); got != step.want {
			t.Errorf("round %d: %q, want %q", i+1, got, step.want)
		}
	}
}

func TestTimings(t *testing.T) {
	const ms = time.Millisecond
	w := slowWatcher(0)
	round := func(tcp Result, route, tls Status) {
		c := append(tcp.marked, Check{Name: "route", Status: route}, Check{Name: "tls", Status: tls})
		w.add(testNow, Result{marked: c, Checks: c})
	}
	round(timedRound(OK, 10*ms), OK, Skip)
	round(timedRound(Fail, 0), OK, Fail)
	round(timedRound(Skip, 0), Fail, Skip)
	round(timedRound(OK, 30*ms), OK, Skip)

	average, worst := int64(20), int64(30)
	want := []Timing{
		{Check: "tcp", Lost: 1, AverageMS: &average, WorstMS: &worst},
		{Check: "route", Lost: 1},
		{Check: "tls", Lost: 1},
	}
	if got := w.timings(); !reflect.DeepEqual(got, want) {
		out, _ := json.Marshal(got)
		t.Errorf("got %s", out)
	}
}

func TestNoSlowWithoutLimit(t *testing.T) {
	w := slowWatcher(0)
	w.add(testNow, timedRound(OK, time.Millisecond))
	if got := w.add(testNow, timedRound(OK, 9*time.Second)); len(got) != 0 {
		t.Errorf("%+v", got)
	}
}

func TestWriteSlowAndTimings(t *testing.T) {
	var out strings.Builder
	over, back := int64(812), int64(34)
	a1, w1, a2, w2 := int64(12), int64(40), int64(61), int64(812)
	rounds, changes := 25, 1
	WriteEvent(&out, Event{Event: "slow", Time: "2026-12-23T14:07:10Z", Check: "tcp", MS: &over, LimitMS: 500})
	WriteEvent(&out, Event{Event: "recovered", Time: "2026-12-23T14:09:40Z", Check: "tcp", MS: &back, LimitMS: 500})
	WriteEvent(&out, Event{Event: "stop", Elapsed: "4m12s", Rounds: &rounds, Changes: &changes, Timings: []Timing{
		{Check: "dns", AverageMS: &a1, WorstMS: &w1},
		{Check: "tcp", Lost: 2, AverageMS: &a2, WorstMS: &w2},
		{Check: "route"},
	}})
	want := `2026-12-23T14:07:10Z  slow  tcp       812 ms (limit 500 ms)
2026-12-23T14:09:40Z  ok    tcp       34 ms, no longer slow
Watched 4m12s, 25 rounds, 1 change.
check     lost  average  worst
dns       0     12 ms    40 ms
tcp       2     61 ms    812 ms
route     0     -        -
`
	if out.String() != want {
		t.Errorf("got\n%s", out.String())
	}

	out.Reset()
	none := 0
	WriteEvent(&out, Event{Event: "stop", Elapsed: "0s", Rounds: &none, Changes: &none})
	if want := "Watched 0s, 0 rounds, 0 changes.\n"; out.String() != want {
		t.Errorf("got %q", out.String())
	}
}

func TestWatchStopCarriesTimings(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	env := watchEnv("192.0.2.1")
	lookup := env.Lookup
	env.Lookup = func(ctx context.Context, h string) ([]netip.Addr, error) {
		time.Sleep(20 * time.Millisecond)
		return lookup(ctx, h)
	}
	rounds := 0
	env.Reload = func() Env {
		if rounds++; rounds == 2 {
			cancel()
		}
		return env
	}
	parsed, _ := ParseTarget("nas")
	var events []Event
	Watch(ctx, parsed, WatchOptions{Interval: time.Millisecond, Timeout: time.Second, Slow: time.Millisecond}, env,
		func(e Event) { events = append(events, e) })
	slow := false
	for _, e := range events {
		slow = slow || e.Event == "slow" && e.Check == "dns"
	}
	if !slow {
		t.Error("the limit given to Watch was not used")
	}
	last := events[len(events)-1]
	if last.Event != "stop" || len(last.Timings) == 0 || last.Timings[0].Check != "dns" || last.Timings[0].WorstMS == nil {
		t.Errorf("stop: %+v", last)
	}
}

func TestSlowAndStopJSON(t *testing.T) {
	marshal := func(e Event) map[string]any {
		t.Helper()
		out, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		var got map[string]any
		if err := json.Unmarshal(out, &got); err != nil {
			t.Fatal(err)
		}
		return got
	}
	ms, average, worst, rounds, changes := int64(812), int64(61), int64(812), 25, 1

	slow := marshal(Event{Schema: 1, Time: stamp(testNow), Event: "slow", Check: "tcp", MS: &ms, LimitMS: 500})
	want := map[string]any{"schema": 1.0, "time": stamp(testNow), "event": "slow", "check": "tcp",
		"ms": 812.0, "limit_ms": 500.0}
	if !reflect.DeepEqual(slow, want) {
		t.Errorf("slow: %v", slow)
	}

	stop := marshal(Event{Schema: 1, Time: stamp(testNow), Event: "stop", Rounds: &rounds, Changes: &changes,
		Timings: []Timing{{Check: "tcp", Lost: 2, AverageMS: &average, WorstMS: &worst}, {Check: "tls", Lost: 25}}})
	timings := []any{
		map[string]any{"check": "tcp", "lost": 2.0, "average_ms": 61.0, "worst_ms": 812.0},
		map[string]any{"check": "tls", "lost": 25.0}, // never succeeded, so no times
	}
	if !reflect.DeepEqual(stop["timings"], timings) {
		t.Errorf("stop: %v", stop)
	}
}
