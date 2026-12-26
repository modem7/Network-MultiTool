// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Alex Lane (modem7)

package why

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"
)

func encoded(t *testing.T, target string, r Result) string {
	t.Helper()
	parsed, err := ParseTarget(target)
	if err != nil {
		t.Fatal(err)
	}
	if r.marked == nil {
		r.marked = r.Checks
	}
	out, err := json.Marshal(Redact(r, parsed))
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(string(out), `\u003e`, ">")
}

// ran runs the checks for real and redacts what they found.
func ran(t *testing.T, target string, env Env) string {
	t.Helper()
	return encoded(t, target, check(t, target, env))
}

func hides(t *testing.T, got string, secrets ...string) {
	t.Helper()
	for _, s := range secrets {
		if strings.Contains(strings.ToLower(got), strings.ToLower(s)) {
			t.Errorf("%q is still in %s", s, got)
		}
	}
}

func shows(t *testing.T, got string, wanted ...string) {
	t.Helper()
	for _, s := range wanted {
		if !strings.Contains(got, s) {
			t.Errorf("%q is not in %s", s, got)
		}
	}
}

// reply serves every connection the same bytes once something has arrived.
func reply(t *testing.T, answer string) string {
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
			go func() {
				defer c.Close()
				if _, err := c.Read(make([]byte, 4096)); err == nil {
					c.Write([]byte(answer))
				}
			}()
		}
	}()
	_, port, _ := net.SplitHostPort(l.Addr().String())
	return port
}

func TestRedactAddressesNamesAndDevices(t *testing.T) {
	env := fakeEnv("127.0.0.1")
	env.Resolvers = []string{"192.168.9.53"}
	env.Route = func(context.Context, netip.Addr) (Route, error) {
		return Route{Gateway: "192.168.9.1", Dev: "wg(acme)", Source: "100.64.0.9"}, nil
	}
	port := reply(t, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
	got := ran(t, "http://intranet.acme.lan:"+port+"/payroll?id=7", env)
	hides(t, got, "intranet", "acme", "192.168.9", "100.64", "payroll", "wg(")
	shows(t, got, "http://host-1:"+port, "host-1 -> 127.0.0.1", "private-ip-1", "via private-ip-2 dev dev-1 from private-ip-3", "Every check passed.")
}

func TestRedactShortNameKeepsTheWording(t *testing.T) {
	port := reply(t, "HTTP/1.1 500 Oops\r\nContent-Length: 0\r\n\r\n")
	got := ran(t, "http://server:"+port, fakeEnv("127.0.0.1"))
	shows(t, got, "host-1 -> ", "The server answered with an error.")
}

func TestRedactErrorTextFromElsewhere(t *testing.T) {
	banner := reply(t, "220 mail.acme.lan ESMTP\r\n\r\n")
	got := ran(t, "http://127.0.0.1:"+banner, fakeEnv())
	hides(t, got, "acme", "ESMTP")
	shows(t, got, "no response: malformed HTTP\"", "The web request failed")

	env := fakeEnv("10.1.2.3")
	env.Route = func(context.Context, netip.Addr) (Route, error) {
		return Route{}, errors.New(`Cannot find device "wg-acme"`)
	}
	hides(t, ran(t, "db.acme.lan:5432", env), "acme", "10.1.2.3")

	env = fakeEnv()
	env.Lookup = func(context.Context, string) ([]netip.Addr, error) {
		return nil, errors.New("open /srv/acme/resolv: refused by db.acme.lan")
	}
	got = ran(t, "db.acme.lan:5432", env)
	hides(t, got, "acme")
	shows(t, got, "the lookup failed: details hidden (resolver ", "The lookup failed.")
}

func TestRedactRedirect(t *testing.T) {
	port := reply(t, "HTTP/1.1 302 Found\r\nLocation: /a; https://sso.acme.lan/x\r\nContent-Length: 0\r\n\r\n")
	got := ran(t, "http://127.0.0.1:"+port, fakeEnv())
	hides(t, got, "acme", "sso")
	shows(t, got, "redirects to hidden")
}

func TestRedactCertificate(t *testing.T) {
	names := certNames(&x509.Certificate{DNSNames: []string{"*.internal.acme.lan", "a); the issuer Payroll"}}, Env{})
	cn := certNames(&x509.Certificate{Subject: pkix.Name{CommonName: "Bob no route: Smith"}}, Env{})
	tls := "certificate is not for " + mark(markHost, "wiki.acme.lan") + " (it names " + names + "); " +
		"the issuer is not trusted: " + mark(markName, "CN=Acme Root handshake failed: x") + " (self-signed, private CA or missing intermediate)"
	got := encoded(t, "wiki.acme.lan:443", Result{Checks: []Check{
		{Name: "tls", Status: Fail, Evidence: tls},
		{Name: "tls", Status: Fail, Evidence: "(it names no host, only CN " + cn + "); the chain does not verify: " + mark(markError, "x509: ca secretca says no")},
		{Name: "tls", Status: Fail, Evidence: "handshake failed: " + mark(markError, `x509: cannot parse URI "remote error: tls: acme"`)},
	}})
	hides(t, got, "acme", "Payroll", "Bob", "Smith", "secretca")
	shows(t, got, "certificate is not for host-1 (it names hidden); the issuer is not trusted: hidden (self-signed",
		"only CN hidden)", "the chain does not verify: details hidden", "handshake failed: details hidden")
	got = encoded(t, "192.0.2.7:443", Result{Checks: []Check{{Name: "tls", Status: Fail, Evidence: "certificate is not for " + mark(markHost, "192.0.2.7")}}})
	shows(t, got, "certificate is not for public-ip-1")
}

func TestRedactOddTargets(t *testing.T) {
	for _, target := range []string{"http://caf%C3%A9.acme.lan/", "http://%FFacme/", "http://[fe80::1%25acme0]:8/"} {
		got := encoded(t, target, Result{Checks: []Check{{Name: "tcp", Status: Fail, Evidence: "port 8 failed: " + mark(markError, "dial fe80::1%acme0")}}})
		hides(t, got, "acme", "caf", "fe80")
	}
}

func TestRedactKeepsWhatDoesNotIdentify(t *testing.T) {
	got := encoded(t, "127.0.0.1:443", Result{Checks: []Check{
		{Name: "tls", Status: OK, Evidence: "TLS 1.3, certificate expires 2027-03-01"},
		{Name: "tcp", Status: Fail, Evidence: "2 of 3 addresses failed; " + mark(markAddr, "::ffff:10.1.2.3") + " port 443 refused; " + mark(markAddr, "10.1.2.3") + " and " + mark(markAddr, "127.0.0.1")},
	}})
	shows(t, got, "TLS 1.3", "2027-03-01", "127.0.0.1", "2 of 3 addresses failed; private-ip-1 port 443 refused; private-ip-1 and")
}

func TestRedactKeepsTheVerdict(t *testing.T) {
	for _, evidence := range []string{
		"handshake failed: remote error: tls: protocol version not supported",
		"handshake failed: tls: server selected unsupported protocol version 301",
		"handshake failed: remote error: tls: bad record MAC",
		"handshake failed: no answer in time",
	} {
		text := strings.TrimPrefix(evidence, "handshake failed: ")
		r := Result{Checks: []Check{{Name: "tls", Status: Fail, Evidence: evidence}}}
		r.marked = []Check{{Name: "tls", Status: Fail, Evidence: "handshake failed: " + mark(markError, text)}}
		parsed, _ := ParseTarget("tls://db.acme.lan")
		want, got := verdict(r, parsed), Redact(r, parsed)
		if got.Checks[0].Evidence != evidence && !strings.Contains(evidence, "301") {
			t.Errorf("evidence %q became %q", evidence, got.Checks[0].Evidence)
		}
		if strings.Contains(want, "only an old TLS") != strings.Contains(got.Verdict, "only an old TLS") {
			t.Errorf("verdict %q became %q", want, got.Verdict)
		}
	}
}

func TestRedactRouteErrors(t *testing.T) {
	got := encoded(t, "db.acme.lan:1", Result{Checks: []Check{
		{Name: "route", Status: Fail, Evidence: "no route: " + mark(markError, "RTNETLINK answers: Network unreachable") + "; 1 more addresses not tested"},
	}})
	shows(t, got, "no route: Network unreachable; 1 more addresses not tested")
}

func TestRedactZonesAndResolvers(t *testing.T) {
	got := encoded(t, "[fe80::1%wg(acme)]:8", Result{Checks: []Check{
		{Name: "dns", Status: OK, Evidence: mark(markHost, "x.acme.lan") + " -> " + mark(markAddr, "fe80::1") + " (resolver " + mark(markAddr, "dns.acme.lan") + ", " + mark(markAddr, "fe80::2%wg;acme") + ")"},
		{Name: "tcp", Status: OK, Evidence: "port 8 open", Details: []Detail{{Address: "fe80::1%wg(acme)", Status: OK, Evidence: "port 8 open"}}},
	}})
	hides(t, got, "acme")
	shows(t, got, `"target":"link-local-ip-1:8"`, `"address":"link-local-ip-1"`, "resolver hidden, link-local-ip-2)")
	shows(t, encoded(t, "http://[::1]/", Result{}), `"target":"http://[::1]"`)
}

// Only the alerts of the TLS library are kept, each in full: any other words may be a server's.
func TestRedactKeepsOnlyTLSAlerts(t *testing.T) {
	for n := range 256 {
		said := "remote error: " + tls.AlertError(n).Error()
		want, _, _ := strings.Cut(said, "(") // a number with no name keeps only the word
		if got := kinds.FindString(said); got != want {
			t.Errorf("alert %d: %q kept as %q", n, said, got)
		}
	}
	for said, want := range map[string]string{
		"remote error: tls: secretcorp mailhost":       "",
		"remote error: tls: internal error secretcorp": "remote error: tls: internal error",
	} {
		if got := kinds.FindString(said); got != want {
			t.Errorf("%q kept as %q, want %q", said, got, want)
		}
	}
}

func TestRedactSTARTTLS(t *testing.T) {
	a := newAuthority(t)
	env := fakeEnv("127.0.0.1")
	env.Roots = a.pool
	for what, c := range map[string]struct {
		plain script
		shows string
	}{
		"refusal":     {hold("554 go away from relay.acme.lan\r\n"), "STARTTLS refused: 554 details hidden"},
		"certificate": {goodScripts(t)["smtp"], "certificate is not for host-1 (it names hidden)"},
	} {
		cert := goodCert(t, a)
		port, _, err := serveSTARTTLS(t, "127.0.0.1:0", cert, c.plain)
		if err != nil {
			t.Fatal(err)
		}
		target := "smtp://mail.acme.lan:" + strconv.Itoa(port)
		r := check(t, target, env)
		got := encoded(t, target, r)
		leaf, err := x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		if what == "certificate" {
			shows(t, find(r, "tls").Evidence, leaf.DNSNames...)
		}
		hides(t, got, append([]string{"acme", "go away", "relay"}, leaf.DNSNames...)...)
		shows(t, got, `"target":"smtp://host-1:`+strconv.Itoa(port)+`"`, c.shows)
	}
	shows(t, encoded(t, "smtp://mail.acme.lan", Result{}), `"target":"smtp://host-1"`)
}
