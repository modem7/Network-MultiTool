// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Alex Lane (modem7)

package why

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// silentPort opens and then never says anything, which is how lost large packets look from here.
func silentPort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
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
			defer c.Close()
		}
	}()
	return l.Addr().String()
}

func TestSilentTLSPortHintsAtMTU(t *testing.T) {
	r := check(t, "tls://"+silentPort(t), fakeEnv("127.0.0.1"))
	if !strings.Contains(r.Verdict, "MTU") || !strings.Contains(r.Verdict, "tracepath") {
		t.Errorf("got %q", r.Verdict)
	}
}

func TestSilentHTTPVerdict(t *testing.T) {
	silent := Check{Name: "http", Status: Fail, Evidence: "no response within 5s"}
	plain := verdict(Result{Checks: []Check{{Name: "tcp", Status: OK}, silent}}, Target{Port: 80})
	if !strings.Contains(plain, "slow or stuck") || !strings.Contains(plain, "MTU") {
		t.Errorf("http: got %q", plain)
	}
	// A finished TLS handshake already carried large packets.
	secure := verdict(Result{Checks: []Check{{Name: "tls", Status: OK}, silent}}, Target{Port: 443})
	if !strings.Contains(secure, "slow or stuck") || strings.Contains(secure, "MTU") {
		t.Errorf("https: got %q", secure)
	}
}

const (
	silentTLSVerdict  = "The port opens but the TLS handshake gets no answer. Likely: large packets are lost on the way (an MTU problem, common with a VPN or tunnel), or the port does not speak TLS. tracepath can show the path MTU."
	silentHTTPVerdict = "The port opens but no response came in time. Likely: the application is slow or stuck, or large replies are lost on the way (an MTU problem; tracepath can show the path MTU)."
)

func TestSilentTLSMeasuresMTU(t *testing.T) {
	r := check(t, "tls://"+silentPort(t), probeEnv(1500, path(1400)))
	if got := names(r); got != "route tcp tls mtu" {
		t.Fatalf("checks %q", got)
	}
	want(t, find(r, "mtu"), Warn, "to 127.0.0.1 was 1400 bytes")
	if !strings.Contains(r.Verdict, "handshake gets no answer") || !strings.Contains(r.Verdict, "up to 1400 of 1500 bytes") ||
		!strings.Contains(r.Verdict, "an MTU problem") || !strings.Contains(r.Verdict, "or the port does not speak TLS") ||
		strings.Contains(r.Verdict, "tracepath") {
		t.Errorf("verdict %q", r.Verdict)
	}
	if r.ExitCode() != 1 {
		t.Errorf("exit code %d", r.ExitCode())
	}
}

func TestSilentTLSFullSizeKeepsHint(t *testing.T) {
	r := check(t, "tls://"+silentPort(t), probeEnv(1500, path(1500)))
	want(t, find(r, "mtu"), OK)
	for _, part := range []string{"ull-size packets reach the target", "way back", "MTU", "tracepath", "does not speak TLS"} {
		if !strings.Contains(r.Verdict, part) {
			t.Errorf("verdict %q lacks %q", r.Verdict, part)
		}
	}
}

func TestSilentTLSNoPingKeepsVerdict(t *testing.T) {
	r := check(t, "tls://"+silentPort(t), probeEnv(1500, path(0)))
	want(t, find(r, "mtu"), Skip, "no reply")
	if r.Verdict != silentTLSVerdict {
		t.Errorf("verdict %q", r.Verdict)
	}
	env := probeEnv(1500, path(0))
	env.Probe = nil
	r = check(t, "tls://"+silentPort(t), env)
	if got := names(r); got != "route tcp tls" || r.Verdict != silentTLSVerdict {
		t.Errorf("not measured: %q %q", got, r.Verdict)
	}
}

func TestHTTPSilentMeasures(t *testing.T) {
	r := check(t, "http://"+silentPort(t), probeEnv(1500, path(1400)))
	want(t, find(r, "mtu"), Warn, "to 127.0.0.1 was 1400 bytes")
	if !strings.Contains(r.Verdict, "no response came in time") || !strings.Contains(r.Verdict, "up to 1400 of 1500 bytes") ||
		!strings.Contains(r.Verdict, "an MTU problem") || !strings.Contains(r.Verdict, "or the application is slow or stuck") ||
		strings.Contains(r.Verdict, "tracepath") {
		t.Errorf("verdict %q", r.Verdict)
	}

	r = check(t, "http://"+silentPort(t), probeEnv(1500, path(1500)))
	for _, part := range []string{"ull-size packets reach the target", "slow or stuck", "way back", "tracepath"} {
		if !strings.Contains(r.Verdict, part) {
			t.Errorf("verdict %q lacks %q", r.Verdict, part)
		}
	}

	r = check(t, "http://"+silentPort(t), probeEnv(1500, path(0)))
	want(t, find(r, "mtu"), Skip)
	if r.Verdict != silentHTTPVerdict {
		t.Errorf("verdict %q", r.Verdict)
	}
}

// After STARTTLS, a handshake without an answer looks the same.
func TestSTARTTLSSilentHandshakeMeasures(t *testing.T) {
	greet := dialog(t, smtpHello, smtpEHLO, smtpOffer, "STARTTLS", smtpGo)
	port, _, err := serveSTARTTLS(t, "127.0.0.1:0", tls.Certificate{}, func(c net.Conn) bool {
		return greet(c) && hold("")(c)
	})
	if err != nil {
		t.Fatal(err)
	}
	r := check(t, "smtp://127.0.0.1:"+strconv.Itoa(port), probeEnv(1500, path(1400)))
	if got := names(r); got != "route tcp starttls tls mtu" {
		t.Fatalf("checks %q", got)
	}
	want(t, find(r, "mtu"), Warn, "1400 bytes")
}

func TestNoMTUCheckWhenNotSuspect(t *testing.T) {
	env := probeEnv(1500, func(context.Context, netip.Addr, int) (bool, error) {
		t.Error("pinged")
		return true, nil
	})
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	refused := l.Addr().String()
	l.Close()
	page := serve(t, status(http.StatusOK))
	for _, target := range []string{"tls://" + refused, page, "tls://" + strings.TrimPrefix(page, "http://")} {
		if r := check(t, target, env); find(r, "mtu").Name != "" {
			t.Errorf("%s: %s", target, names(r))
		}
	}
}

// A finished handshake already carried large packets, so a slow application is not measured.
func TestSilentHTTPAfterTLSIsNotMeasured(t *testing.T) {
	a := newAuthority(t)
	stuck := make(chan struct{})
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-stuck }))
	s.TLS = &tls.Config{Certificates: []tls.Certificate{goodCert(t, a)}}
	s.StartTLS()
	defer s.Close()
	defer close(stuck)
	env := probeEnv(1500, func(context.Context, netip.Addr, int) (bool, error) {
		t.Error("pinged")
		return true, nil
	})
	env.Roots = a.pool
	r := check(t, s.URL, env)
	want(t, find(r, "tls"), OK)
	want(t, find(r, "http"), Fail, "no response within")
	if got := names(r); got != "route tcp tls http" {
		t.Errorf("checks %q", got)
	}
	if r.Verdict != "The port opens but no response came in time. Likely: the application is slow or stuck." {
		t.Errorf("verdict %q", r.Verdict)
	}
}

// Nothing gets too big for a path on the loopback interface.
func TestLoopbackIsNotMeasured(t *testing.T) {
	env := probeEnv(65536, func(context.Context, netip.Addr, int) (bool, error) {
		t.Error("pinged")
		return true, nil
	})
	env.Route = func(context.Context, netip.Addr) (Route, error) { return Route{Dev: "lo", Source: "127.0.0.1"}, nil }
	for scheme, verdict := range map[string]string{"tls://": silentTLSVerdict, "http://": silentHTTPVerdict} {
		r := check(t, scheme+silentPort(t), env)
		if find(r, "mtu").Name != "" || r.Verdict != verdict {
			t.Errorf("%s: %q %q", scheme, names(r), r.Verdict)
		}
	}
}

// The measurement goes to the address that failed, and only where the verdict suggests an MTU problem.
func TestMTUSuspect(t *testing.T) {
	const silent = "handshake failed: no answer in time"
	first, second := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	tlsFailed := func(evidence ...string) Check {
		var details []Detail
		for i, e := range evidence {
			details = append(details, Detail{Address: []string{"192.0.2.1", "192.0.2.2"}[i], Status: Fail, Evidence: e})
		}
		return summarise("tls", []netip.Addr{first, second}[:len(details)], details)
	}
	noResponse := Check{Name: "http", Status: Fail, Evidence: "no response within 5s", to: second}
	for _, c := range []struct {
		name   string
		checks []Check
		want   netip.Addr
	}{
		{"silent", []Check{tlsFailed(silent, silent)}, first},
		{"one silent of two that failed", []Check{tlsFailed(silent, "handshake failed: EOF")}, first},
		{"wants a client certificate", []Check{tlsFailed(silent + "; the server asks for a client certificate")}, netip.Addr{}},
		{"old TLS", []Check{tlsFailed("handshake failed: remote error: tls: protocol version not supported")}, netip.Addr{}},
		{"bad certificate, then no response", []Check{tlsFailed("certificate expired on 2015-04-12"), noResponse}, netip.Addr{}},
		{"http", []Check{{Name: "tcp", Status: OK}, noResponse}, second},
		{"http after tls", []Check{{Name: "tls", Status: OK}, noResponse}, netip.Addr{}},
		{"one address answers", []Check{{Name: "tls", Status: Warn, Evidence: "1 of 2 addresses failed; " + silent}}, netip.Addr{}},
	} {
		r := Result{Checks: c.checks}
		got, suspect := mtuSuspect(r)
		if got != c.want || suspect != c.want.IsValid() {
			t.Errorf("%s: got %s %t", c.name, got, suspect)
		}
		if said := strings.Contains(verdict(r, Target{Port: 443}), "MTU"); said != suspect {
			t.Errorf("%s: suspect %t, verdict says so %t", c.name, suspect, said)
		}
	}
}

func TestMTURedacted(t *testing.T) {
	target := Target{Scheme: "tls", Host: "nas.acme.lan", Port: 443}
	r := Result{marked: []Check{
		{Name: "tls", Status: Fail, Evidence: "handshake failed: no answer in time", Details: []Detail{
			{Address: far4.String(), Status: Fail, Evidence: "handshake failed: no answer in time"}}},
		measured(probeEnv(1500, path(1400))),
	}}
	got := Redact(r, target)
	want(t, got.Checks[1], Warn, "to public-ip-1 was 1400 bytes")
	if !strings.Contains(got.Verdict, "up to 1400 of 1500 bytes") {
		t.Errorf("verdict %q", got.Verdict)
	}
	hides(t, printed(got), far4.String(), "acme")
}

// A watch repeats its checks, so it never measures: not in its first round and not after a reload.
func TestWatchDoesNotMeasure(t *testing.T) {
	env := watchEnv("127.0.0.1")
	var pinged atomic.Int32
	env.LinkMTU = func(string) (int, error) { return 1500, nil }
	env.Probe = func(context.Context, netip.Addr, int) (bool, error) { pinged.Add(1); return true, nil }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	reloads := 0
	watched := env
	watched.Reload = func() Env {
		if reloads++; reloads == 3 {
			cancel()
		}
		return env
	}
	target, err := ParseTarget("tls://" + silentPort(t))
	if err != nil {
		t.Fatal(err)
	}
	silent := false
	Watch(ctx, target, WatchOptions{Interval: time.Millisecond, Timeout: 100 * time.Millisecond}, watched, func(e Event) {
		silent = silent || e.Check == "tls" && strings.Contains(e.Evidence, "no answer in time")
		if e.Check == "mtu" {
			t.Errorf("%+v", e)
		}
	})
	if !silent || pinged.Load() != 0 {
		t.Errorf("silent %t, %d pings", silent, pinged.Load())
	}
}
