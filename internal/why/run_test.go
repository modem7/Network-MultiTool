// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Alex Lane (modem7)

package why

import (
	"context"
	"errors"
	"maps"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

var testNow = time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

// fakeEnv resolves every name to the given addresses and has a route to all of them.
func fakeEnv(addrs ...string) Env {
	return Env{
		Lookup: func(context.Context, string) ([]netip.Addr, error) {
			var out []netip.Addr
			for _, a := range addrs {
				out = append(out, netip.MustParseAddr(a))
			}
			return out, nil
		},
		Route: func(context.Context, netip.Addr) (Route, error) {
			return Route{Gateway: "172.17.0.1", Dev: "eth0", Source: "172.17.0.2"}, nil
		},
		Resolvers: []string{"192.0.2.53"},
		Hosts:     map[string]bool{},
		Now:       func() time.Time { return testNow },
		Getenv:    func(string) string { return "" },
	}
}

func check(t *testing.T, target string, env Env) Result {
	t.Helper()
	parsed, err := ParseTarget(target)
	if err != nil {
		t.Fatal(err)
	}
	return Run(context.Background(), parsed, time.Second, env)
}

func find(r Result, name string) Check {
	for _, c := range r.Checks {
		if c.Name == name {
			return c
		}
	}
	return Check{}
}

func names(r Result) string {
	var out []string
	for _, c := range r.Checks {
		out = append(out, c.Name)
	}
	return strings.Join(out, " ")
}

func want(t *testing.T, c Check, status Status, parts ...string) {
	t.Helper()
	if c.Status != status {
		t.Errorf("%s: status %q, want %q (%s)", c.Name, c.Status, status, c.Evidence)
	}
	for _, p := range parts {
		if !strings.Contains(c.Evidence, p) {
			t.Errorf("%s: evidence %q lacks %q", c.Name, c.Evidence, p)
		}
	}
}

func lookupError(e Env, err error) Env {
	e.Lookup = func(context.Context, string) ([]netip.Addr, error) { return nil, err }
	return e
}

func TestDNS(t *testing.T) {
	r := check(t, "nas", fakeEnv("192.0.2.1", "::ffff:192.0.2.2", "192.0.2.1"))
	want(t, find(r, "dns"), OK, "nas -> 192.0.2.1, 192.0.2.2 ", "resolver 192.0.2.53")
}

func TestDNSNotFound(t *testing.T) {
	r := check(t, "https://nas", lookupError(fakeEnv(), &net.DNSError{Err: "no such host", IsNotFound: true}))
	want(t, find(r, "dns"), Fail, "no such name", "192.0.2.53")
	for _, name := range []string{"route", "tcp", "tls", "http"} {
		want(t, find(r, name), Skip)
	}
	if r.ExitCode() != 1 {
		t.Error("exit code")
	}
}

func TestDNSTimeout(t *testing.T) {
	r := check(t, "nas", lookupError(fakeEnv(), &net.DNSError{Err: "i/o timeout", IsTimeout: true}))
	want(t, find(r, "dns"), Fail, "timed out", "192.0.2.53")
}

func TestDNSNoAddresses(t *testing.T) {
	r := check(t, "nas", fakeEnv())
	want(t, find(r, "dns"), Fail, "no addresses")
}

func TestDNSHostsFile(t *testing.T) {
	env := fakeEnv("192.0.2.1")
	env.Hosts["nas"] = true
	env.Hosts["box.lan"] = true
	for _, host := range []string{"NAS", "Box.LAN."} {
		c := find(check(t, host, env), "dns")
		want(t, c, OK, "/etc/hosts")
		if strings.Contains(c.Evidence, "resolver") {
			t.Errorf("%s credits a resolver: %s", host, c.Evidence)
		}
	}
	// A final dot matters for a single label, so Go asks the resolver for this one.
	if c := find(check(t, "nas.", env), "dns"); strings.Contains(c.Evidence, "/etc/hosts") {
		t.Errorf("credits the file: %s", c.Evidence)
	}
}

// ParseTarget refuses some of these names, so the target is built by hand.
func TestDNSNeverSent(t *testing.T) {
	const onion = "not looked up: .onion names are not sent to DNS servers"
	const typo = "The name is not a valid host name. Likely: a typo."
	const unasked = "The name was not looked up, so nothing else could be tested."
	gone := &net.DNSError{Err: "no such host", IsNotFound: true}
	for _, c := range []struct{ host, evidence, verdict string }{
		{"a..b", "not a valid name", typo},
		{"bücher.lan", "not a valid name", typo},
		{"x.onion", onion, unasked},
		{"X.ONION.", onion, unasked},
	} {
		for how, env := range map[string]Env{"not found": lookupError(fakeEnv(), gone), "empty": fakeEnv()} {
			r := Run(context.Background(), Target{Host: c.host}, time.Second, env)
			dns := find(r, "dns")
			if dns.Status != Fail || dns.Evidence != c.evidence || r.Verdict != c.verdict || r.ExitCode() != 1 {
				t.Errorf("%s, %s: %s %q, exit %d, verdict %q", c.host, how, dns.Status, dns.Evidence, r.ExitCode(), r.Verdict)
			}
		}
		if _, _, none := checkDNS(context.Background(), c.host, time.Second, lookupError(fakeEnv(), gone)); none {
			t.Errorf("%s: counted as an answer of none", c.host)
		}
	}
}

// What a lookup finds, or how it fails, is still reported for such a name.
func TestDNSNeverSentButFound(t *testing.T) {
	want(t, find(check(t, "a..b", fakeEnv("192.0.2.1")), "dns"), OK, "192.0.2.1")
	env := lookupError(fakeEnv(), context.DeadlineExceeded)
	want(t, find(check(t, "a..b", env), "dns"), Fail, "timed out")
}

func TestValidName(t *testing.T) {
	long := strings.Repeat("a", 63)
	full := strings.Repeat(long+".", 3) + strings.Repeat("a", 61) // 253 bytes
	for name, valid := range map[string]bool{
		"nas": true, "nas.": true, "a_b.lan": true, long: true, long + ".lan": true, ".": true,
		full: true, full + ".": true, full + "a": false,
		"": false, "a..b": false, ".a": false, "-a": false, "a.-b": false, "a-.b": false, "a-": false,
		"1.2.3": false, long + "a": false, long + "a.lan": false, "bücher.lan": false, "a b": false,
	} {
		if validName(name) != valid {
			t.Errorf("%q: valid %v, want %v", name, !valid, valid)
		}
	}
}

func TestIPTargetHasNoDNSCheck(t *testing.T) {
	r := check(t, "192.0.2.9", fakeEnv())
	if names(r) != "route" {
		t.Errorf("checks: %s", names(r))
	}
}

func TestParseRoute(t *testing.T) {
	got, err := parseRoute([]byte(`[{"dst":"1.1.1.1","gateway":"172.17.0.1","dev":"eth0","prefsrc":"172.17.0.2"}]`))
	if err != nil || got != (Route{Gateway: "172.17.0.1", Dev: "eth0", Source: "172.17.0.2"}) {
		t.Errorf("got %+v, %v", got, err)
	}
	if got, err = parseRoute([]byte(`[{"dev":"lo"}]`)); err != nil || got.Gateway != "" || got.Dev != "lo" {
		t.Errorf("got %+v, %v", got, err)
	}
	for _, bad := range []string{`[]`, `nope`} {
		if _, err := parseRoute([]byte(bad)); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

func TestRouteEvidence(t *testing.T) {
	env := fakeEnv()
	want(t, find(check(t, "192.0.2.9", env), "route"), OK, "via 172.17.0.1 dev eth0 from 172.17.0.2")
	env.Route = func(context.Context, netip.Addr) (Route, error) { return Route{Dev: "eth0"}, nil }
	want(t, find(check(t, "192.0.2.9", env), "route"), OK, "direct on dev eth0")
}

func TestNoRouteAtAll(t *testing.T) {
	env := fakeEnv()
	env.Route = func(context.Context, netip.Addr) (Route, error) {
		return Route{}, errors.New("RTNETLINK answers: Network unreachable")
	}
	r := check(t, "192.0.2.9:22", env)
	want(t, find(r, "route"), Fail, "no route", "Network unreachable")
	want(t, find(r, "tcp"), Skip)
}

func TestBareHostStopsAfterRoute(t *testing.T) {
	r := check(t, "nas", fakeEnv("192.0.2.1"))
	if names(r) != "dns route" || !strings.Contains(r.Verdict, "No port was given") || r.ExitCode() != 0 {
		t.Errorf("checks %q, verdict %q", names(r), r.Verdict)
	}
}

func TestProxyNote(t *testing.T) {
	env := fakeEnv("192.0.2.1")
	env.Getenv = func(k string) string {
		if k == "HTTPS_PROXY" {
			return "http://u:s3cret@proxy:8080"
		}
		return ""
	}
	r := check(t, "nas", env)
	if len(r.Notes) != 1 || !strings.Contains(r.Notes[0], "HTTPS_PROXY") || strings.Contains(r.Notes[0], "proxy:8080") {
		t.Errorf("notes: %q", r.Notes)
	}
}

func TestParseResolvConfAndHosts(t *testing.T) {
	got := parseResolvers("# nameserver 9.9.9.9\nsearch lan\nnameserver 192.0.2.1\nnameserver fd00::1\n")
	if strings.Join(got, " ") != "192.0.2.1 fd00::1" {
		t.Errorf("resolvers %q", got)
	}
	hosts := parseHosts("127.0.0.1\tlocalhost NAS.lan # old\n# 1.2.3.4 gone\n")
	if !hosts["localhost"] || !hosts["nas.lan"] || hosts["gone"] || hosts["old"] {
		t.Errorf("hosts %v", hosts)
	}
}

// Go ignores a line whose address netip.ParseAddr rejects. An IPv6 zone is accepted.
func TestParseHostsBadAddress(t *testing.T) {
	hosts := parseHosts("300.1.1.1 a.lan\n192.168.001.005 b.lan\n10.1 c.lan\nfe80::1% d.lan\n192.0.2.1%eth0 e.lan\nnonsense f.lan\n" +
		"fe80::1%eth0 zoned.lan\n::1 six.lan\n::ffff:192.0.2.1 mapped.lan\n")
	want := map[string]bool{"zoned.lan": true, "six.lan": true, "mapped.lan": true}
	if !maps.Equal(hosts, want) {
		t.Errorf("hosts %v, want %v", hosts, want)
	}
}
