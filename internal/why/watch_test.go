// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Alex Lane (modem7)

package why

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// watchEnv is fakeEnv with a gateway that replies and a resolver that answers.
func watchEnv(addrs ...string) Env {
	env := fakeEnv(addrs...)
	env.Gateways = func(context.Context) ([]Route, error) { return []Route{{Gateway: "192.168.7.1", Dev: "eth0"}}, nil }
	env.Ping = func(context.Context, netip.Addr) (bool, error) { return true, nil }
	env.Ask = func(context.Context, string) error { return nil }
	return env
}

func round(t *testing.T, target string, env Env) Result {
	t.Helper()
	parsed, err := ParseTarget(target)
	if err != nil {
		t.Fatal(err)
	}
	return Round(context.Background(), parsed, time.Second, env)
}

func TestRoundAddsGatewayAndResolver(t *testing.T) {
	r := round(t, "nas", watchEnv("192.0.2.1"))
	if got := names(r); got != "dns route gateway resolver" {
		t.Fatalf("checks %q", got)
	}
	want(t, find(r, "gateway"), OK, "192.168.7.1 replies")
	want(t, find(r, "resolver"), OK, "192.0.2.53 answers")
}

func TestGateway(t *testing.T) {
	env := watchEnv("192.0.2.1")
	pings := 0
	env.Ping = func(context.Context, netip.Addr) (bool, error) { pings++; return false, nil }
	want(t, find(round(t, "nas", env), "gateway"), Fail, "192.168.7.1 no reply")
	if pings != 2 {
		t.Errorf("%d pings, want 2", pings)
	}

	pings = 0
	env.Ping = func(context.Context, netip.Addr) (bool, error) { pings++; return pings > 1, nil }
	want(t, find(round(t, "nas", env), "gateway"), OK, "replies")

	env.Ping = func(context.Context, netip.Addr) (bool, error) { return false, errors.New("operation not permitted") }
	want(t, find(round(t, "nas", env), "gateway"), Warn, "cannot tell", "not permitted")

	env.Gateways = func(context.Context) ([]Route, error) { return nil, nil }
	want(t, find(round(t, "nas", env), "gateway"), Fail, "no default route")

	env.Gateways = func(context.Context) ([]Route, error) { return nil, errors.New("no ip") }
	want(t, find(round(t, "nas", env), "gateway"), Warn, "cannot tell")

	env.Gateways = func(context.Context) ([]Route, error) { return []Route{{Dev: "wg0"}}, nil }
	want(t, find(round(t, "nas", env), "gateway"), OK, "direct on dev wg0, no gateway to ping")
}

func TestTwoGatewaysOneSilent(t *testing.T) {
	env := watchEnv("192.0.2.1")
	env.Gateways = func(context.Context) ([]Route, error) {
		return []Route{{Gateway: "192.168.7.1", Dev: "eth0"}, {Gateway: "fe80::1%eth0", Dev: "eth0"}}, nil
	}
	env.Ping = func(_ context.Context, a netip.Addr) (bool, error) { return a.Is4(), nil }
	want(t, find(round(t, "nas", env), "gateway"), Warn, "192.168.7.1 replies", "fe80::1%eth0 no reply")
}

func TestResolver(t *testing.T) {
	env := watchEnv("192.0.2.1")
	env.Ask = func(context.Context, string) error { return errors.New("boom") }
	want(t, find(round(t, "nas", env), "resolver"), Fail, "192.0.2.53 failed: boom")

	env.Resolvers = []string{"192.0.2.53", "192.0.2.54", "192.0.2.55", "192.0.2.56"}
	env.Ask = func(_ context.Context, s string) error {
		if s == "192.0.2.53" {
			return errors.New("boom")
		}
		return nil
	}
	c := find(round(t, "nas", env), "resolver")
	want(t, c, Warn, "192.0.2.54 answers")
	if len(c.Details) != 3 {
		t.Errorf("%d resolvers asked, want 3", len(c.Details))
	}

	env.Resolvers = nil
	want(t, find(round(t, "nas", env), "resolver"), Fail, "no resolver is configured")
}

// watched feeds the watcher one round per env and returns the change lines of each after the first.
func watched(t *testing.T, target string, redact bool, envs ...Env) (lines []string) {
	t.Helper()
	parsed, err := ParseTarget(target)
	if err != nil {
		t.Fatal(err)
	}
	w := newWatcher(parsed, redact)
	for i, env := range envs {
		events := w.add(testNow, Round(context.Background(), parsed, time.Second, env))
		var text strings.Builder
		for _, e := range events {
			WriteEvent(&text, e)
		}
		if i > 0 {
			lines = append(lines, text.String())
		}
	}
	return lines
}

func TestWatcherFirstRoundIsState(t *testing.T) {
	parsed, _ := ParseTarget("nas")
	events := newWatcher(parsed, false).add(testNow, round(t, "nas", watchEnv("192.0.2.1")))
	if len(events) != 4 {
		t.Fatalf("%d events", len(events))
	}
	for _, e := range events {
		if e.Event != "state" || e.Time != "2026-12-22T12:00:00Z" {
			t.Errorf("%+v", e)
		}
	}
}

func TestWatcherChangeAndBack(t *testing.T) {
	up := watchEnv("192.0.2.1")
	down := watchEnv("192.0.2.1")
	down.Ping = func(context.Context, netip.Addr) (bool, error) { return false, nil }
	got := watched(t, "nas", false, up, up, down, down, up)
	if got[0] != "" || got[2] != "" {
		t.Errorf("unchanged rounds logged: %q", got)
	}
	if want := "2026-12-22T12:00:00Z  FAIL  gateway   192.168.7.1 no reply (was: 192.168.7.1 replies)\n"; got[1] != want {
		t.Errorf("got %q want %q", got[1], want)
	}
	if !strings.Contains(got[3], "ok    gateway   192.168.7.1 replies (was: 192.168.7.1 no reply)") {
		t.Errorf("recovery: %q", got[3])
	}
}

func TestWatcherRotatingAddressesOnce(t *testing.T) {
	a, b := watchEnv("192.0.2.1"), watchEnv("192.0.2.2")
	got := watched(t, "nas", false, a, b, a, b)
	if !strings.Contains(got[0], "dns") || !strings.Contains(got[0], "192.0.2.2") {
		t.Errorf("new address not logged: %q", got[0])
	}
	if got[1] != "" || got[2] != "" {
		t.Errorf("seen addresses logged again: %q", got)
	}
}

func TestWatchSilentTypeRotating(t *testing.T) {
	dns := func(env Env) string {
		parsed, _ := ParseTarget("nas")
		for _, c := range Round(context.Background(), parsed, time.Second, env).marked {
			if c.Name == "dns" {
				return compared(c).state
			}
		}
		return ""
	}
	a, b := silentV6(watchEnv("192.0.2.1")), silentV6(watchEnv("192.0.2.2"))
	if dns(a) != dns(b) {
		t.Errorf("rotating addresses differ: %q, %q", dns(a), dns(b))
	}
	if ok := watchEnv("192.0.2.1"); dns(ok) == dns(a) {
		t.Errorf("ok and warn are the same: %q", dns(a))
	}

	got := watched(t, "nas", false, a, b, a, b, watchEnv("192.0.2.1"))
	if !strings.Contains(got[0], "192.0.2.2") || got[1] != "" || got[2] != "" {
		t.Errorf("want each address logged once: %q", got)
	}
	if !strings.Contains(got[3], "ok    dns") {
		t.Errorf("recovery not logged: %q", got[3])
	}
}

func TestWatcherRouteChangesBothWays(t *testing.T) {
	a, b := watchEnv("192.0.2.1"), watchEnv("192.0.2.1")
	b.Route = func(context.Context, netip.Addr) (Route, error) {
		return Route{Gateway: "10.9.9.9", Dev: "wg0"}, nil
	}
	got := watched(t, "nas", false, a, b, a)
	for _, line := range got {
		if !strings.Contains(line, "route") {
			t.Errorf("route change not logged: %q", got)
		}
	}
}

func TestSteady(t *testing.T) {
	for _, pair := range [][2]string{
		{"200 in 5 ms", "200 in 900 ms"},
		{"301 in 5 ms, redirects to " + mark(markName, "/a"), "301 in 6 ms, redirects to " + mark(markName, "/b")},
		{"200 in 5 ms; the clocks differ by 10m0s", "200 in 5 ms; the clocks differ by 10m1s"},
		{"certificate expires in 5 days (2026-12-27)", "certificate expires in 4 days (2026-12-27)"},
		{"failed: " + mark(markError, "read 10.0.0.1:5000: connection reset by peer"), "failed: " + mark(markError, "read 10.0.0.1:5001: connection reset by peer")},
	} {
		if a, b := steady(pair[0]), steady(pair[1]); a != b {
			t.Errorf("%q != %q", a, b)
		}
	}
	for _, pair := range [][2]string{
		{"200 in 5 ms", "404 in 5 ms"},
		{"port 443 refused", "port 443 timed out"},
		{"TLS 1.3, certificate expires 2027-01-02", "TLS 1.2, certificate expires 2027-01-02"},
	} {
		if a := steady(pair[0]); a == steady(pair[1]) {
			t.Errorf("%q and %q are the same: %q", pair[0], pair[1], a)
		}
	}
}

func TestWatcherSkippedRecordsNothing(t *testing.T) {
	ok := watchEnv("192.0.2.1")
	noDNS := lookupError(ok, errors.New("x"))
	got := watched(t, "nas", false, ok, noDNS, ok)
	if strings.Contains(got[0], "skip") || strings.Contains(got[0], "route") {
		t.Errorf("skipped route logged: %q", got[0])
	}
	if strings.Contains(got[1], "route") {
		t.Errorf("unchanged route logged after a skip: %q", got[1])
	}
}

func TestWatcherRedactsAndKeepsPlaceholders(t *testing.T) {
	a, b := watchEnv("192.168.5.5"), watchEnv("192.168.5.6")
	b.Ping = func(context.Context, netip.Addr) (bool, error) { return false, nil }
	a.Ask = func(context.Context, string) error { return errors.New("dial 192.168.9.9: secret") }
	got := watched(t, "secretnas", true, a, b)
	hides(t, got[0], "192.168", "172.17", "192.0.2", "eth0", "secret")
	shows(t, got[0], "gateway", "no reply", "private-ip-")
	parsed, _ := ParseTarget("secretnas")
	w := newWatcher(parsed, true)
	first := w.add(testNow, Round(context.Background(), parsed, time.Second, a))
	second := w.add(testNow, Round(context.Background(), parsed, time.Second, b))
	gateway := func(events []Event) string {
		for _, e := range events {
			if e.Check == "gateway" {
				return strings.Fields(e.Evidence)[0]
			}
		}
		return ""
	}
	if gateway(first) == "" || gateway(first) != gateway(second) {
		t.Errorf("placeholder moved: %q %q", gateway(first), gateway(second))
	}
}

func TestWatch(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	env := watchEnv("192.0.2.1")
	rounds := 0
	env.Reload = func() Env {
		rounds++
		e := env
		if rounds == 2 {
			e.Ping = func(context.Context, netip.Addr) (bool, error) { return false, nil }
		}
		if rounds == 3 {
			cancel() // the round cut short is thrown away
		}
		return e
	}
	parsed, _ := ParseTarget("nas")
	var events []Event
	failed := Watch(ctx, parsed, WatchOptions{Interval: time.Millisecond, Timeout: time.Second}, env,
		func(e Event) { events = append(events, e) })
	if !failed {
		t.Error("a failed round must be reported")
	}
	first, last := events[0], events[len(events)-1]
	if first.Event != "start" || first.Target != "nas" {
		t.Errorf("start: %+v", first)
	}
	if last.Event != "stop" || *last.Rounds != 2 || *last.Changes != 1 {
		t.Errorf("stop: %+v", last)
	}
	out, err := json.Marshal(events[len(events)-2])
	if err != nil {
		t.Fatal(err)
	}
	shows(t, string(out), `"schema":1`, `"event":"change"`, `"check":"gateway"`, `"status":"fail"`, `"was":{"status":"ok"`)
}

func TestWriteStartAndStop(t *testing.T) {
	var out strings.Builder
	rounds, changes := 25, 1
	WriteEvent(&out, Event{Event: "start", Target: "nas", Interval: "10s"})
	WriteEvent(&out, Event{Event: "stop", Elapsed: "4m12s", Rounds: &rounds, Changes: &changes})
	if want := "Watching nas every 10s. Times are UTC.\nWatched 4m12s, 25 rounds, 1 change.\n"; out.String() != want {
		t.Errorf("got %q", out.String())
	}
}

func TestParseDefaultRoutes(t *testing.T) {
	got, err := parseDefaultRoutes([]byte(`[{"dst":"default","gateway":"192.168.1.1","dev":"eth0"},
		{"dst":"default","gateway":"192.168.1.1","dev":"eth0","metric":100},
		{"dst":"default","gateway":"fe80::1","dev":"eth0"},
		{"dst":"default","dev":"wg0"},
		{"dst":"default","nexthops":[{"gateway":"10.0.0.1","dev":"eth1"},{"gateway":"10.0.0.2","dev":"eth2"}]}]`))
	if err != nil {
		t.Fatal(err)
	}
	var text []string
	for _, r := range got {
		text = append(text, r.Gateway+" "+r.Dev)
	}
	if s := strings.Join(text, ","); s != "192.168.1.1 eth0,fe80::1%eth0 eth0, wg0,10.0.0.1 eth1,10.0.0.2 eth2" {
		t.Errorf("got %q", s)
	}
	if _, err := parseDefaultRoutes([]byte("nonsense")); err == nil {
		t.Error("no error")
	}
}

func TestPingResult(t *testing.T) {
	for _, c := range []struct {
		code       int
		stderr     string
		up, cannot bool
	}{
		{0, "", true, false},
		{1, "", false, false},
		{2, "ping: connect: Network is unreachable", false, false},
		{2, "ping: socktype: SOCK_RAW\nping: socket: Operation not permitted", false, true},
		{2, "ping: something else", false, true},
	} {
		up, err := pingResult(c.code, c.stderr)
		if up != c.up || (err != nil) != c.cannot {
			t.Errorf("%d %q: %v %v", c.code, c.stderr, up, err)
		}
	}
}

// dnsServer answers each query with reply(query); nil is no answer.
func dnsServer(t *testing.T, reply func([]byte) []byte) string {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			if out := reply(buf[:n]); out != nil {
				conn.WriteTo(out, from)
			}
		}
	}()
	return conn.LocalAddr().String()
}

func TestAskDNS(t *testing.T) {
	ask := func(addr string) error {
		ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
		defer cancel()
		return askDNS(ctx, addr)
	}
	// Any response counts, here "server failure". The question is for the root's name servers.
	var mu sync.Mutex // question and queries belong to the server goroutines too
	var question []byte
	up := dnsServer(t, func(q []byte) []byte {
		mu.Lock()
		defer mu.Unlock()
		question = append([]byte{}, q[12:]...)
		out := append([]byte{}, q...)
		out[2] |= 0x80
		out[3] = 2
		return out
	})
	if err := ask(up); err != nil {
		t.Errorf("up: %v", err)
	}
	mu.Lock()
	if string(question) != "\x00\x00\x02\x00\x01" {
		t.Errorf("question %q", question)
	}
	mu.Unlock()

	queries := 0
	second := dnsServer(t, func(q []byte) []byte {
		mu.Lock()
		defer mu.Unlock()
		if queries++; queries == 1 {
			return nil // a lost datagram
		}
		out := append([]byte{}, q...)
		out[2] |= 0x80
		return out
	})
	if err := ask(second); err != nil {
		t.Errorf("after one lost query: %v", err)
	}

	wrongID := dnsServer(t, func(q []byte) []byte {
		out := append([]byte{}, q...)
		binary.BigEndian.PutUint16(out, binary.BigEndian.Uint16(out)+1)
		out[2] |= 0x80
		return out
	})
	if err := ask(wrongID); err == nil || dialError(err) != "timed out" {
		t.Errorf("wrong id: %v", err)
	}

	if runtime.GOOS == "windows" {
		return // Go hides a UDP "port closed" error there: https://go.dev/issue/5834
	}
	gone, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := gone.LocalAddr().String()
	gone.Close()
	if err := ask(addr); err == nil || dialError(err) != "refused" {
		t.Errorf("closed port: %v", err)
	}
}

// Rotating addresses that fail in the same way are not a change; the same address changing is.
func TestWatcherRotatingFailures(t *testing.T) {
	noV6 := func(addrs ...string) Env {
		env := watchEnv(addrs...)
		env.Route = func(_ context.Context, a netip.Addr) (Route, error) {
			if a.Is6() {
				return Route{}, errors.New("network is unreachable")
			}
			return Route{Gateway: "192.168.7.1", Dev: "eth0"}, nil
		}
		return env
	}
	a, b := noV6("192.0.2.1", "2001:db8::1"), noV6("192.0.2.1", "2001:db8::2")
	got := watched(t, "nas", false, a, b, a, b)
	if strings.Contains(got[1]+got[2], "route") || strings.Contains(got[0], "route") {
		t.Errorf("rotating failures logged: %q", got)
	}
}

// states feeds marked checks to a watcher and returns how many change events each round after the first gave.
func states(rounds ...Check) (n []int) {
	w := newWatcher(Target{Host: "nas"}, false)
	for i, c := range rounds {
		events := w.add(testNow, Result{Checks: []Check{c}, marked: []Check{c}})
		if i > 0 {
			n = append(n, len(events))
		}
	}
	return n
}

func TestWatcherWhatCounts(t *testing.T) {
	tls := func(days, date string) Check {
		return Check{Name: "tls", Status: Warn, Details: []Detail{{Address: "192.0.2.1", Status: Warn,
			Evidence: "certificate expires in " + days + " days (" + date + ")"}}}
	}
	if got := states(tls("5", "2026-12-27"), tls("4", "2026-12-28"), tls("4", "2026-12-27")); got[0] != 1 || got[1] != 0 {
		t.Errorf("warn dates: %v", got)
	}

	dns := func(addr string) Check {
		return Check{Name: "dns", Status: OK, Evidence: "nas -> " + mark(markAddr, addr) + " (resolver " + mark(markAddr, "192.168.7.1") + ")"}
	}
	if got := states(dns("192.0.2.1"), dns("192.168.7.1")); got[0] != 1 {
		t.Errorf("a name answering with the resolver's address: %v", got)
	}

	tcp := func(text string) Check {
		return Check{Name: "tcp", Status: Fail, Evidence: "port 443 failed: " + mark(markError, text)}
	}
	if got := states(tcp("read: EOF"), tcp("remote error: tls: handshake failure")); got[0] != 1 {
		t.Errorf("error kinds: %v", got)
	}

	http := func(status Status, evidence string) Check {
		return Check{Name: "http", Status: status, Evidence: evidence}
	}
	if got := states(http(OK, "200 in 5 ms"), http(Warn, "200 in 5 ms; the clocks differ by 5m1s"), http(OK, "200 in 5 ms")); got[0] != 0 || got[1] != 0 {
		t.Errorf("clock difference: %v", got)
	}
	if got := states(http(OK, "200 in 5 ms"), http(Warn, "404 in 5 ms; the clocks differ by 5m1s")); got[0] != 1 {
		t.Errorf("status with clock difference: %v", got)
	}
}

func TestWriteEventFailingAddresses(t *testing.T) {
	var out strings.Builder
	WriteEvent(&out, Event{Event: "change", Time: "T", Check: "tcp", Status: Warn, Evidence: "1 of 2 addresses failed; x",
		Details: []Detail{{Address: "192.0.2.1", Status: OK, Evidence: "port 443 open"}, {Address: "192.0.2.3", Status: Fail, Evidence: "port 443 refused"}}})
	shows(t, out.String(), "FAIL  192.0.2.3  port 443 refused")
	hides(t, out.String(), "192.0.2.1")
}

func TestWatchNoRoundIsNotSuccess(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	parsed, _ := ParseTarget("nas")
	if !Watch(ctx, parsed, WatchOptions{Interval: time.Second, Timeout: time.Second}, watchEnv("192.0.2.1"), func(Event) {}) {
		t.Error("nothing was checked, so it must not report success")
	}
}

func TestAskDNSCancelled(t *testing.T) {
	silent := dnsServer(t, func([]byte) []byte { return nil })
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	time.AfterFunc(50*time.Millisecond, cancel)
	began := time.Now()
	if err := askDNS(ctx, silent); err == nil || time.Since(began) > 2*time.Second {
		t.Errorf("after %s: %v", time.Since(began), err)
	}
}

func TestParseDefaultRoutesNotAWayOut(t *testing.T) {
	got, err := parseDefaultRoutes([]byte(`[{"type":"unreachable","dst":"default","dev":"lo"},
		{"type":"blackhole","dst":"default"},
		{"dst":"default","via":{"family":"inet6","host":"fe80::2"},"dev":"eth0"}]`))
	if err != nil || len(got) != 1 || got[0].Gateway != "fe80::2%eth0" {
		t.Errorf("got %+v %v", got, err)
	}
}

func TestWatchSTARTTLSTimings(t *testing.T) {
	a := newAuthority(t)
	port, _, err := serveSTARTTLS(t, "127.0.0.1:0", goodCert(t, a), goodScripts(t)["smtp"])
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	env := watchEnv()
	env.Roots = a.pool
	rounds := 0
	env.Reload = func() Env {
		if rounds++; rounds == 2 {
			cancel()
		}
		return env
	}
	parsed, _ := ParseTarget("smtp://127.0.0.1:" + strconv.Itoa(port))
	var events []Event
	Watch(ctx, parsed, WatchOptions{Interval: time.Millisecond, Timeout: time.Second}, env,
		func(e Event) { events = append(events, e) })
	var timed []string
	for _, x := range events[len(events)-1].Timings {
		if x.AverageMS != nil && x.Check == "starttls" {
			timed = append(timed, x.Check)
		}
	}
	if len(timed) != 1 {
		t.Errorf("stop: %+v", events[len(events)-1].Timings)
	}
}

func TestWatcherRefusalWordingIsNoChange(t *testing.T) {
	var round atomic.Int32
	port, _, err := serveSTARTTLS(t, "127.0.0.1:0", tls.Certificate{}, func(c net.Conn) bool {
		return hold("554 try later, ticket " + strconv.Itoa(int(round.Load())) + "\r\n")(c)
	})
	if err != nil {
		t.Fatal(err)
	}
	parsed, _ := ParseTarget("smtp://127.0.0.1:" + strconv.Itoa(port))
	w := newWatcher(parsed, false)
	for i := range 2 {
		round.Store(int32(i))
		r := Round(context.Background(), parsed, time.Second, watchEnv())
		shows(t, find(r, "starttls").Evidence, "ticket "+strconv.Itoa(i))
		events := w.add(testNow, r)
		if i > 0 && len(events) != 0 {
			t.Errorf("events: %+v", events)
		}
	}
}
