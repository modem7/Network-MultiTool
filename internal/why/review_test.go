// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Alex Lane (modem7)

package why

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestQueryNotPrinted(t *testing.T) {
	addr := serve(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", "https://u:hidden@nas/x?token=s3cret#f")
		w.WriteHeader(http.StatusFound)
	})
	out := printed(check(t, "http://"+addr+"/x?token=s3cret#s3cret", fakeEnv()))
	if strings.Contains(out, "s3cret") || strings.Contains(out, "hidden") || !strings.Contains(out, "https://nas/x?redacted") {
		t.Errorf("got %s", out)
	}
}

func TestClientCertificateRequired(t *testing.T) {
	a := newAuthority(t)
	for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
			Certificates: []tls.Certificate{a.issue(t, testNow.AddDate(0, -1, 0), testNow.AddDate(1, 0, 0))},
			ClientAuth:   tls.RequireAnyClientCert, MinVersion: version, MaxVersion: version,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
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
		r := check(t, "tls://"+l.Addr().String(), env)
		c := find(r, "tls")
		if c.Status == OK || !strings.Contains(c.Evidence, "asks for a client certificate") {
			t.Errorf("%x: %s %s", version, c.Status, c.Evidence)
		}
		if !strings.Contains(r.Verdict, "client certificate") || strings.Contains(r.Verdict, "does not speak TLS") {
			t.Errorf("%x verdict: %s", version, r.Verdict)
		}
	}
}

func TestVerdictOldTLS(t *testing.T) {
	for _, evidence := range []string{
		"handshake failed: remote error: tls: protocol version not supported",
		"handshake failed: tls: server selected unsupported protocol version 301",
		"handshake failed: remote error: tls: handshake failure",
	} {
		got := verdict(Result{Checks: []Check{{Name: "tls", Status: Fail, Evidence: evidence}}}, Target{Port: 443})
		if !strings.Contains(got, "TLS version or ciphers") || strings.Contains(got, "does not speak TLS") {
			t.Errorf("%s: %s", evidence, got)
		}
	}
}

func TestHTTPUnreadableLocation(t *testing.T) {
	c := httpCheck(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Date", testNow.Format(http.TimeFormat))
		w.Header().Set("Location", "/50%zz")
		w.WriteHeader(http.StatusFound)
	})
	want(t, c, OK, "302", "redirects to /50%zz")
}

func TestDNSBudgetPerServer(t *testing.T) {
	env := fakeEnv("192.0.2.1")
	env.Resolvers = []string{"192.0.2.53", "192.0.2.54"}
	var left time.Duration
	env.Lookup = func(ctx context.Context, _ string) ([]netip.Addr, error) {
		deadline, _ := ctx.Deadline()
		left = time.Until(deadline)
		return []netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil
	}
	check(t, "nas", env)
	if left < 1500*time.Millisecond || left > 2*time.Second {
		t.Errorf("lookup had %s for two servers and a 1s timeout", left)
	}
}

func TestRouteArgs(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.1":    "-j route get 192.0.2.1",
		"fe80::1%eth0": "-j route get fe80::1 oif eth0",
	} {
		if got := strings.Join(routeArgs(netip.MustParseAddr(in)), " "); got != want {
			t.Errorf("%s: %q", in, got)
		}
	}
}

func TestRouteUnreadableIsNotNoRoute(t *testing.T) {
	env := fakeEnv()
	env.Route = func(context.Context, netip.Addr) (Route, error) {
		return Route{}, errors.Join(errRouteUnread, errors.New("signal: killed"))
	}
	r := check(t, "127.0.0.1:"+listen(t), env)
	want(t, find(r, "route"), Warn, "could not read the route")
	want(t, find(r, "tcp"), OK)
}

func TestSomeIPv6Routed(t *testing.T) {
	env := fakeEnv("fd00::1", "2001:db8::1")
	env.Route = func(_ context.Context, a netip.Addr) (Route, error) {
		if a.String() == "2001:db8::1" {
			return Route{}, errors.New("Network unreachable")
		}
		return Route{Dev: "eth0"}, nil
	}
	c := find(check(t, "nas", env), "route")
	want(t, c, Warn, "no route to some addresses")
}

func TestNoNullLists(t *testing.T) {
	out, _ := json.Marshal(check(t, "nas:1", fakeEnv("127.0.0.1")))
	if strings.Contains(string(out), "null") {
		t.Errorf("got %s", out)
	}
}
