// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Alex Lane (modem7)

package why

import (
	"bufio"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const proxySecret = `s3cr3t"pass`

// fakeProxy is a proxy that really tunnels. It listens on 127.0.0.1 unless at says otherwise.
type fakeProxy struct {
	port int

	mu       sync.Mutex
	requests []string // the first line of each
	auths    []string // the Proxy-Authorization of each
	read     int      // bytes read, inside TLS when it speaks TLS
}

func (p *fakeProxy) seen() (requests, auths []string, read int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string{}, p.requests...), append([]string{}, p.auths...), p.read
}

type countedConn struct {
	net.Conn
	p *fakeProxy
}

func (c countedConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.p.mu.Lock()
	c.p.read += n
	c.p.mu.Unlock()
	return n, err
}

// startProxy answers each request with answer, or, when it is nil, connects to backend and relays.
func startProxy(t *testing.T, at string, cert *tls.Certificate, backend string, answer func(net.Conn, *http.Request)) *fakeProxy {
	t.Helper()
	l, err := net.Listen("tcp", at)
	if err != nil {
		t.Fatal(err)
	}
	p := &fakeProxy{port: l.Addr().(*net.TCPAddr).Port}
	if cert != nil {
		l = tls.NewListener(l, &tls.Config{Certificates: []tls.Certificate{*cert}})
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go p.handle(countedConn{c, p}, backend, answer)
		}
	}()
	return p
}

func (p *fakeProxy) handle(c net.Conn, backend string, answer func(net.Conn, *http.Request)) {
	defer c.Close()
	br := bufio.NewReader(c)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	p.mu.Lock()
	p.requests = append(p.requests, req.Method+" "+req.RequestURI)
	p.auths = append(p.auths, req.Header.Get("Proxy-Authorization"))
	p.mu.Unlock()
	if answer != nil {
		answer(c, req)
		return
	}
	up, err := net.Dial("tcp", backend)
	if err != nil {
		io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
		return
	}
	defer up.Close()
	if req.Method == http.MethodConnect {
		io.WriteString(c, "HTTP/1.1 200 Connection established\r\nX-Any: thing\r\n\r\n")
	} else {
		req.Write(up)
	}
	go func() {
		io.Copy(up, br)
		up.Close()
	}()
	io.Copy(c, up)
}

func says(answer string) func(net.Conn, *http.Request) {
	return func(c net.Conn, _ *http.Request) { io.WriteString(c, answer) }
}

// waits answers nothing until the test ends.
func waits(t *testing.T) func(net.Conn, *http.Request) {
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	return func(net.Conn, *http.Request) { <-release }
}

// proxyEnv resolves only proxy.lan, to the given addresses, and fails the test for any other name.
func proxyEnv(t *testing.T, proxy string, addrs ...string) Env {
	t.Helper()
	if len(addrs) == 0 {
		addrs = []string{"127.0.0.1"}
	}
	env := fakeEnv(addrs...)
	lookup := env.Lookup
	env.Lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
		if host != "proxy.lan" {
			t.Errorf("looked up %q", host)
		}
		return lookup(ctx, host)
	}
	p, err := ParseProxy(proxy)
	if err != nil {
		t.Fatal(err)
	}
	env.Proxy = p
	return env
}

func (p *fakeProxy) url(scheme, user string) string {
	return scheme + "://" + user + "proxy.lan:" + strconv.Itoa(p.port)
}

func withPassword() string { return url.UserPassword("user", proxySecret).String() + "@" }

func proxyCert(t *testing.T, a authority, names ...string) *tls.Certificate {
	c := a.issue(t, testNow.AddDate(0, -1, 0), testNow.AddDate(1, 0, 0), names...)
	return &c
}

// httpsServer answers 200 as nas, with a certificate that verifies.
func httpsServer(t *testing.T, a authority) string {
	t.Helper()
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{*proxyCert(t, a)}})
	if err != nil {
		t.Fatal(err)
	}
	s := &http.Server{Handler: status(200)}
	go s.Serve(l)
	t.Cleanup(func() { s.Close() })
	return l.Addr().String()
}

func wantOrder(t *testing.T, r Result, order string) {
	t.Helper()
	if names(r) != order {
		t.Errorf("checks %q, want %q\n%s", names(r), order, printed(r))
	}
}

func wantVerdict(t *testing.T, r Result, part string) {
	t.Helper()
	if !strings.Contains(r.Verdict, part) {
		t.Errorf("verdict %q lacks %q", r.Verdict, part)
	}
}

func TestParseProxy(t *testing.T) {
	for in, want := range map[string]Proxy{
		"http://proxy.lan":            {scheme: "http", host: "proxy.lan", port: 80},
		"HTTPS://proxy.lan/":          {scheme: "https", host: "proxy.lan", port: 443},
		"http://proxy.lan:3128":       {scheme: "http", host: "proxy.lan", port: 3128},
		"https://[2001:db8::1]:8443/": {scheme: "https", host: "2001:db8::1", port: 8443},
		"http://192.0.2.1":            {scheme: "http", host: "192.0.2.1", port: 80},
		"http://@proxy.lan":           {scheme: "http", host: "proxy.lan", port: 80},
	} {
		got, err := ParseProxy(in)
		if err != nil || *got != want {
			t.Errorf("%s: got %+v, %v", in, got, err)
		}
	}
	p, err := ParseProxy("http://user:p%40ss@proxy.lan")
	if err != nil || p.authorization() != "Basic "+base64.StdEncoding.EncodeToString([]byte("user:p@ss")) {
		t.Errorf("credentials: %v", err)
	}
	for _, bad := range []string{
		"", "s3cret", "s3cret:3128", "socks5://u:s3cret@proxy.lan", "http://u:s3cret@", "http://u:s3cret@proxy.lan/path",
		"http://u:s3cret@proxy.lan?q", "http://u:s3cret@proxy.lan?", "http://u:s3cret@proxy.lan#f", "http://u:s3cret@proxy.lan#",
		"http://u:s3cret@proxy.lan:0", "http://u:s3cret@proxy.lan:s3cret", "http://u:s3cret@proxy.lan:70000",
		"http://u:s3cret @proxy.lan", "http://u:s3cret\n@proxy.lan", "http://u:s3cret/x@proxy.lan", "http://u:s3cret#x@proxy.lan",
		"http://u:s3cret%zz@proxy.lan", "http://u:s3cret@pro_xy..lan", "http://u:s3cret@pröxy.lan", "http://u:s3cret@a,b",
	} {
		if p, err := ParseProxy(bad); err == nil || p != nil {
			t.Errorf("%q accepted", bad)
		} else if strings.Contains(err.Error(), "s3cret") {
			t.Errorf("%q: the error repeats it: %v", bad, err)
		}
	}
}

func TestProxyTargetKinds(t *testing.T) {
	for in, ok := range map[string]bool{
		"http://nas": true, "https://nas": true, "tls://nas": true, "nas:22": true, "192.0.2.1:22": true,
		"smtp://nas": false, "imap://nas": false, "ldap://nas": false, "nas": false, "192.0.2.1": false,
	} {
		target, err := ParseTarget(in)
		if err != nil {
			t.Fatal(err)
		}
		if err := ProxyTarget(target); (err == nil) != ok {
			t.Errorf("%s: %v", in, err)
		}
	}
}

func TestProxyHTTPSTarget(t *testing.T) {
	a := newAuthority(t)
	p := startProxy(t, "127.0.0.1:0", nil, httpsServer(t, a), nil)
	env := proxyEnv(t, p.url("http", withPassword()))
	env.Roots = a.pool
	r := check(t, "https://nas", env)
	wantOrder(t, r, "dns route tcp proxy tls http")
	for _, c := range r.Checks {
		want(t, c, OK)
	}
	for _, name := range []string{"dns", "route", "tcp"} {
		if e := find(r, name).Evidence; !strings.HasPrefix(e, "proxy: ") {
			t.Errorf("%s: %s", name, e)
		}
	}
	for _, name := range []string{"tls", "http"} {
		if d := find(r, name).Details; d == nil || len(d) != 0 {
			t.Errorf("%s: details %+v", name, d)
		}
	}
	if r.Verdict != "Every check passed." || r.ExitCode() != 0 {
		t.Errorf("verdict %q", r.Verdict)
	}
	requests, auths, _ := p.seen()
	for i := range requests {
		if requests[i] != "CONNECT nas:443" || auths[i] != env.Proxy.authorization() {
			t.Errorf("request %q with %q", requests[i], auths[i])
		}
	}
	if len(requests) != 3 {
		t.Errorf("%d requests", len(requests))
	}
}

func TestProxyTLSProxy(t *testing.T) {
	a := newAuthority(t)
	p := startProxy(t, "127.0.0.1:0", proxyCert(t, a, "proxy.lan"), httpsServer(t, a), nil)
	env := proxyEnv(t, p.url("https", ""))
	env.Roots = a.pool
	r := check(t, "https://nas", env)
	wantOrder(t, r, "dns route tcp proxy tls http")
	for _, c := range r.Checks {
		want(t, c, OK)
	}
	want(t, find(r, "proxy"), OK, "certificate expires 2027-12-22")

	// A plain target still has the check, for the certificate, but no CONNECT.
	p = startProxy(t, "127.0.0.1:0", proxyCert(t, a, "proxy.lan"), serve(t, status(200)), nil)
	env = proxyEnv(t, p.url("https", ""))
	env.Roots = a.pool
	r = check(t, "http://nas/x", env)
	wantOrder(t, r, "dns route tcp proxy http")
	want(t, find(r, "proxy"), OK, "certificate expires 2027-12-22")
	want(t, find(r, "http"), OK, "200")
	if requests, _, _ := p.seen(); strings.Join(requests, " ") != "GET http://nas/x" {
		t.Errorf("requests %q", requests)
	}
}

func TestProxyTLSExpiringSoon(t *testing.T) {
	a := newAuthority(t)
	cert := a.issue(t, testNow.AddDate(0, -1, 0), testNow.AddDate(0, 0, 10), "proxy.lan")
	p := startProxy(t, "127.0.0.1:0", &cert, httpsServer(t, a), nil)
	env := proxyEnv(t, p.url("https", ""))
	env.Roots = a.pool
	r := check(t, "https://nas", env)
	want(t, find(r, "proxy"), Warn, "expires in 10 days")
	want(t, find(r, "http"), OK)
}

func TestProxyBadCertSendsNothing(t *testing.T) {
	a := newAuthority(t)
	for _, target := range []string{"https://nas", "http://nas"} {
		p := startProxy(t, "127.0.0.1:0", proxyCert(t, a, "other.lan"), "127.0.0.1:1", nil)
		env := proxyEnv(t, p.url("https", withPassword()))
		env.Roots = a.pool
		r := check(t, target, env)
		want(t, find(r, "proxy"), Fail, "certificate is not for proxy.lan", "other.lan")
		want(t, find(r, "http"), Skip)
		wantVerdict(t, r, "The proxy's certificate is at fault")
		if requests, _, read := p.seen(); len(requests) != 0 || read != 0 {
			t.Errorf("the proxy read %d bytes, %q", read, requests)
		}
	}
}

func TestProxyNotTLS(t *testing.T) {
	p := startProxy(t, "127.0.0.1:0", nil, "127.0.0.1:1", nil)
	r := check(t, "https://nas", proxyEnv(t, p.url("https", "")))
	want(t, find(r, "proxy"), Fail, "handshake failed")
	wantVerdict(t, r, "The TLS handshake with the proxy failed")
}

// refusedBy runs an https target through a proxy that gives one answer to CONNECT.
func refusedBy(t *testing.T, user, answer string) Result {
	t.Helper()
	p := startProxy(t, "127.0.0.1:0", nil, "", says(answer))
	r := check(t, "https://nas", proxyEnv(t, p.url("http", user)))
	wantOrder(t, r, "dns route tcp proxy tls http")
	want(t, find(r, "tls"), Skip)
	want(t, find(r, "http"), Skip)
	if r.ExitCode() != 1 {
		t.Error("exit code")
	}
	return r
}

func TestProxy407NoCredentials(t *testing.T) {
	r := refusedBy(t, "", "HTTP/1.1 407 Reason\r\n\r\n")
	if e := find(r, "proxy").Evidence; e != "407: the proxy needs credentials" {
		t.Errorf("evidence %q", e)
	}
	wantVerdict(t, r, "The proxy needs a user name and password")
}

func TestProxy407Refused(t *testing.T) {
	r := refusedBy(t, "user:wrong@", "HTTP/1.1 407 Reason\r\n\r\n")
	if e := find(r, "proxy").Evidence; e != "407: the proxy refused the credentials" {
		t.Errorf("evidence %q", e)
	}
	wantVerdict(t, r, "The proxy refused the user name or password")
}

func TestProxy403(t *testing.T) {
	r := refusedBy(t, "", "HTTP/1.1 403 Reason\r\n\r\n")
	if e := find(r, "proxy").Evidence; e != "403: the proxy does not allow this target" {
		t.Errorf("evidence %q", e)
	}
	wantVerdict(t, r, "The proxy does not allow this target")
}

func TestProxy502(t *testing.T) {
	for _, code := range []string{"502", "503", "504"} {
		r := refusedBy(t, "", "HTTP/1.1 "+code+" Reason\r\n\r\n")
		if e := find(r, "proxy").Evidence; e != code+": the proxy cannot reach the target" {
			t.Errorf("evidence %q", e)
		}
		wantVerdict(t, r, "The proxy cannot reach the target")
	}
	r := refusedBy(t, "", "HTTP/1.1 418 Reason\r\n\r\n")
	if e := find(r, "proxy").Evidence; e != "the proxy answered 418" {
		t.Errorf("evidence %q", e)
	}
	wantVerdict(t, r, "418")
}

func TestProxyNoAnswer(t *testing.T) {
	p := startProxy(t, "127.0.0.1:0", nil, "", waits(t))
	start := time.Now()
	r := check(t, "https://nas", proxyEnv(t, p.url("http", "")))
	if e := find(r, "proxy").Evidence; e != "no answer to CONNECT within 1s" {
		t.Errorf("evidence %q", e)
	}
	wantVerdict(t, r, "The proxy did not answer")
	if time.Since(start) > 4*time.Second {
		t.Error("hung past the timeout")
	}
	// Closed without a word, and words that are not HTTP.
	want(t, find(refusedBy(t, "", ""), "proxy"), Fail, "no usable answer to CONNECT")
	r = refusedBy(t, "", "220 mail ready\r\n\r\n")
	want(t, find(r, "proxy"), Fail, "no usable answer to CONNECT")
	wantVerdict(t, r, "Likely: the port is not an HTTP proxy")
}

func TestProxyHugeHeaders(t *testing.T) {
	line := "X-Filler: " + strings.Repeat("a", 1000) + "\r\n"
	for name, filler := range map[string]string{"lines": line, "one line": strings.Repeat("a", 1000)} {
		p := startProxy(t, "127.0.0.1:0", nil, "", func(c net.Conn, _ *http.Request) {
			io.WriteString(c, "HTTP/1.1 200 OK\r\nX: ")
			for {
				if _, err := io.WriteString(c, filler); err != nil {
					return
				}
			}
		})
		start := time.Now()
		r := check(t, "https://nas", proxyEnv(t, p.url("http", "")))
		want(t, find(r, "proxy"), Fail, "larger than 64 KiB")
		if time.Since(start) > 3*time.Second {
			t.Errorf("%s: hung", name)
		}
	}
	// Endless and slow ends with the timeout.
	p := startProxy(t, "127.0.0.1:0", nil, "", func(c net.Conn, _ *http.Request) {
		io.WriteString(c, "HTTP/1.1 200 OK\r\n")
		for {
			if _, err := io.WriteString(c, "X: a\r\n"); err != nil {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
	})
	want(t, find(check(t, "https://nas", proxyEnv(t, p.url("http", ""))), "proxy"), Fail, "no answer to CONNECT within 1s")
}

func TestProxyEchoesPassword(t *testing.T) {
	encoded := base64.StdEncoding.EncodeToString([]byte("user:" + proxySecret))
	for _, password := range []string{"hunter2secret?x", "hunter2secret#x", "hunter2secret@x"} {
		p := startProxy(t, "127.0.0.1:0", nil, "", says("HTTP/1.1 302 Found\r\nLocation: /"+password+"\r\n\r\n"))
		out := printed(check(t, "http://nas", proxyEnv(t, p.url("http", url.UserPassword("user", password).String()+"@"))))
		if strings.Contains(out, "hunter2") || strings.Contains(out, "secret") {
			t.Errorf("%q printed: %s", password, out)
		}
	}
	quoted := strings.Trim(strconv.Quote(proxySecret), `"`)
	secrets := []string{proxySecret, quoted, encoded, strings.TrimRight(encoded, "="), url.QueryEscape(proxySecret), "s3cr3t"}
	all := strings.Join([]string{proxySecret, encoded, url.QueryEscape(proxySecret), "s3\x01cr3t\"pass"}, " ")
	safe := func(name string, r Result, target string) {
		t.Helper()
		parsed, _ := ParseTarget(target)
		both := printed(r) + printed(Redact(r, parsed)) + printed(NewRedactor().Redact(r, parsed))
		for _, s := range secrets {
			j, _ := json.Marshal(s)
			if strings.Contains(both, s) || strings.Contains(both, strings.Trim(string(j), `"`)) {
				t.Errorf("%s: printed %q:\n%s", name, s, both)
			}
		}
	}
	for name, answer := range map[string]string{
		"reason":        "HTTP/1.1 407 " + all + "\r\nX-Echo: " + all + "\r\nLocation: http://" + all + "\r\n\r\n",
		"not HTTP":      all + "\r\n\r\n",
		"version":       all + " 200 OK\r\n\r\n",
		"status":        "HTTP/1.1 " + all + "\r\n\r\n",
		"header":        "HTTP/1.1 200 OK\r\n" + all + "\r\n\r\n",
		"encoding":      "HTTP/1.1 200 OK\r\nTransfer-Encoding: " + proxySecret + "\r\n\r\n",
		"length":        "HTTP/1.1 200 OK\r\nContent-Length: " + encoded + "\r\n\r\n",
		"past the cut":  strings.Repeat("x", 175) + encoded + "\r\n\r\n",
		"past the cut2": strings.Repeat("x", 170) + proxySecret + "\r\n\r\n",
	} {
		p := startProxy(t, "127.0.0.1:0", nil, "", says(answer))
		env := proxyEnv(t, p.url("http", withPassword()))
		safe(name, check(t, "https://nas", env), "https://nas")
		safe(name+", plain", check(t, "http://nas", env), "http://nas")
	}

	// In a redirect, and in the certificate of a proxy that answers for the target.
	p := startProxy(t, "127.0.0.1:0", nil, "", says("HTTP/1.1 302 Found\r\nLocation: /"+strings.ReplaceAll(all, "\x01", "\u202e")+"\r\n\r\n"))
	r := check(t, "http://nas", proxyEnv(t, p.url("http", withPassword())))
	want(t, find(r, "http"), OK, "302", "redirects to")
	safe("redirect", r, "http://nas")

	a := newAuthority(t)
	p = startProxy(t, "127.0.0.1:0", nil, tlsAddr(t, *proxyCert(t, a, "s3cr3t.lan")), nil)
	env := proxyEnv(t, p.url("http", "user:s3cr3t@"))
	env.Roots = a.pool
	r = check(t, "tls://nas", env)
	want(t, find(r, "tls"), Fail, "certificate is not for nas")
	safe("certificate", r, "tls://nas")
}

func tlsAddr(t *testing.T, cert tls.Certificate) string { return "127.0.0.1:" + tlsListen(t, cert) }

// Taking a secret out must not put another one together.
func TestProxyClean(t *testing.T) {
	p, err := ParseProxy("http://user:abc@proxy.lan")
	if err != nil {
		t.Fatal(err)
	}
	env := Env{Proxy: p}
	for _, in := range []string{"xababccx", "ABC", "a\x01bc", "a\u202ebc"} {
		if got := env.clean(in); strings.Contains(strings.ToLower(got), "abc") {
			t.Errorf("%q: %q", in, got)
		}
	}
	// A password that is not valid UTF-8.
	if p, err = ParseProxy("http://user:%ff%fe@proxy.lan"); err != nil {
		t.Fatal(err)
	}
	if got := (Env{Proxy: p}).clean("a\xff\xfeb"); strings.Contains(got, "\ufffd") {
		t.Errorf("%q", got)
	}
	// A long one, such as a token.
	long := strings.Repeat("aB3-", 500)
	if p, err = ParseProxy("http://user:" + long + "@proxy.lan"); err != nil {
		t.Fatal(err)
	}
	if got := (Env{Proxy: p}).clean("x" + long + "y"); got != "x[removed]y" {
		t.Errorf("%q", got)
	}
	start := time.Now()
	if got := (Env{Proxy: p}).clean(strings.Repeat(long, 1000)); got != "[removed]" || time.Since(start) > time.Second {
		t.Errorf("%q after %s", got, time.Since(start))
	}
	if got := (Env{}).clean("abc"); got != "abc" {
		t.Errorf("without a proxy: %q", got)
	}
}

func TestProxyPlainHTTP(t *testing.T) {
	p := startProxy(t, "127.0.0.1:0", nil, serve(t, status(200)), nil)
	env := proxyEnv(t, p.url("http", withPassword()))
	r := check(t, "http://nas:8080/a?b=c", env)
	wantOrder(t, r, "dns route tcp http")
	want(t, find(r, "http"), OK, "200 in ")
	requests, auths, _ := p.seen()
	if len(requests) != 1 || requests[0] != "GET http://nas:8080/a?b=c" || auths[0] != env.Proxy.authorization() {
		t.Errorf("requests %q, %q", requests, auths)
	}
}

func TestProxyPlainHTTP407(t *testing.T) {
	p := startProxy(t, "127.0.0.1:0", nil, "", says("HTTP/1.1 407 Reason\r\n\r\n"))
	for user, c := range map[string][2]string{
		"":        {"407: the proxy needs credentials", "The proxy needs a user name and password"},
		"user:x@": {"407: the proxy refused the credentials", "The proxy refused the user name or password"},
	} {
		r := check(t, "http://nas", proxyEnv(t, p.url("http", user)))
		if h := find(r, "http"); h.Status != Fail || h.Evidence != c[0] {
			t.Errorf("%s %q", h.Status, h.Evidence)
		}
		wantVerdict(t, r, c[1])
	}
}

func TestProxyPlainHTTP502Verdict(t *testing.T) {
	for _, code := range []string{"502", "503", "504"} {
		p := startProxy(t, "127.0.0.1:0", nil, "", says("HTTP/1.1 "+code+" Reason\r\n\r\n"))
		r := check(t, "http://nas", proxyEnv(t, p.url("http", "")))
		want(t, find(r, "http"), Fail, code+" in ")
		wantVerdict(t, r, "The proxy or the server")
	}
}

func TestProxyHostPort(t *testing.T) {
	p := startProxy(t, "127.0.0.1:0", nil, "127.0.0.1:"+listen(t), nil)
	r := check(t, "nas:8443", proxyEnv(t, p.url("http", "")))
	wantOrder(t, r, "dns route tcp proxy")
	want(t, find(r, "proxy"), OK)
	if requests, _, _ := p.seen(); strings.Join(requests, " ") != "CONNECT nas:8443" {
		t.Errorf("requests %q", requests)
	}
	if r.Verdict != "Every check passed." {
		t.Errorf("verdict %q", r.Verdict)
	}
}

// A proxy given as an address has no dns check, and an IPv6 target is written in brackets.
func TestProxyByAddress(t *testing.T) {
	p := startProxy(t, "127.0.0.1:0", nil, "127.0.0.1:"+listen(t), nil)
	r := check(t, "[2001:db8::1]:22", proxyEnv(t, "http://127.0.0.1:"+strconv.Itoa(p.port)))
	wantOrder(t, r, "route tcp proxy")
	if requests, _, _ := p.seen(); strings.Join(requests, " ") != "CONNECT [2001:db8::1]:22" {
		t.Errorf("requests %q", requests)
	}
}

func TestProxySecondAddress(t *testing.T) {
	if runtime.GOOS == "darwin" {
		t.Skip("only 127.0.0.1 is set up there")
	}
	a := newAuthority(t)
	good := startProxy(t, "127.0.0.1:0", nil, httpsServer(t, a), nil)
	run := func() Result {
		env := proxyEnv(t, good.url("http", ""), "127.0.0.2", "127.0.0.1")
		env.Roots = a.pool
		return check(t, "https://nas", env)
	}
	// Nothing listens on the first address.
	r := run()
	want(t, find(r, "tcp"), Warn, "proxy: 1 of 2 addresses failed")
	for _, name := range []string{"proxy", "tls", "http"} {
		want(t, find(r, name), OK)
	}
	// It listens there and refuses.
	startProxy(t, "127.0.0.2:"+strconv.Itoa(good.port), nil, "", says("HTTP/1.1 502 Reason\r\n\r\n"))
	r = run()
	want(t, find(r, "tcp"), OK)
	want(t, find(r, "proxy"), Warn, "1 of 2 addresses failed")
	for _, name := range []string{"tls", "http"} {
		want(t, find(r, name), OK)
	}
}

func TestProxySilentTarget(t *testing.T) {
	silent, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	p := startProxy(t, "127.0.0.1:0", nil, silent.Addr().String(), nil)
	env := proxyEnv(t, p.url("http", ""))
	env.Probe = func(context.Context, netip.Addr, int) (bool, error) {
		t.Error("pinged")
		return false, nil
	}
	env.LinkMTU = func(string) (int, error) { return 1500, nil }
	for _, target := range []string{"https://nas", "tls://nas", "http://nas"} {
		r := check(t, target, env)
		parsed, _ := ParseTarget(target)
		for _, r := range []Result{r, Redact(r, parsed), NewRedactor().Redact(r, parsed)} {
			if find(r, "mtu").Name != "" || strings.Contains(r.Verdict, "tracepath") || strings.Contains(r.Verdict, "MTU") {
				t.Errorf("%s: %s %q", target, names(r), r.Verdict)
			}
			wantVerdict(t, r, "The target gave no answer through the proxy")
		}
	}
}

// The proxy lets the check through and then not the next connection.
func TestProxySecondTunnelRefused(t *testing.T) {
	var once sync.Once
	p := startProxy(t, "127.0.0.1:0", nil, "", func(c net.Conn, _ *http.Request) {
		answer := "HTTP/1.1 503 Reason\r\n\r\n"
		once.Do(func() { answer = "HTTP/1.1 200 OK\r\n\r\n" })
		io.WriteString(c, answer)
	})
	r := check(t, "https://nas", proxyEnv(t, p.url("http", "")))
	want(t, find(r, "proxy"), OK)
	want(t, find(r, "tls"), Fail, "503: the proxy cannot reach the target")
	want(t, find(r, "http"), Fail, "503: the proxy cannot reach the target")
	wantVerdict(t, r, "The proxy worked at first")
}

func TestProxyEarlierFailures(t *testing.T) {
	const proxy = "http://proxy.lan:3128"
	r := check(t, "https://nas", lookupError(proxyEnv(t, proxy), &net.DNSError{Err: "no such host", IsNotFound: true}))
	want(t, find(r, "dns"), Fail, "proxy: no such name")
	wantOrder(t, r, "dns route tcp proxy tls http")
	wantVerdict(t, r, "The proxy's name does not resolve")
	r = check(t, "https://nas", lookupError(proxyEnv(t, proxy), errors.New("broken")))
	wantVerdict(t, r, "The lookup of the proxy's name failed")

	env := proxyEnv(t, proxy)
	env.Route = func(context.Context, netip.Addr) (Route, error) { return Route{}, errors.New("unreachable") }
	r = check(t, "https://nas", env)
	want(t, find(r, "route"), Fail, "proxy: no route")
	wantVerdict(t, r, "No route to the proxy")

	r = check(t, "https://nas", proxyEnv(t, "http://proxy.lan:"+closedPort(t)))
	want(t, find(r, "tcp"), Fail, "proxy: port ")
	want(t, find(r, "proxy"), Skip)
	wantVerdict(t, r, "the proxy's port")
}

func TestProxyRedacted(t *testing.T) {
	a := newAuthority(t)
	for _, name := range []string{"proxy.lan", "other.lan"} {
		p := startProxy(t, "127.0.0.1:0", proxyCert(t, a, name), httpsServer(t, a), nil)
		env := proxyEnv(t, p.url("https", withPassword()))
		env.Roots = a.pool
		r := check(t, "https://nas", env)
		parsed, _ := ParseTarget("https://nas")
		for _, red := range []Result{Redact(r, parsed), NewRedactor().Redact(r, parsed)} {
			if red.Target != "https://host-1" {
				t.Errorf("target %s", red.Target)
			}
			for _, c := range red.Checks[:4] {
				if strings.Contains(c.Evidence, "host-1") {
					t.Errorf("%s names the target: %s", c.Name, c.Evidence)
				}
			}
			if out := printed(red); strings.Contains(out, ".lan") || strings.Contains(out, "nas") {
				t.Errorf("not redacted: %s", out)
			}
			wantOrder(t, red, "dns route tcp proxy tls http")
		}
	}
	// The same words in the verdict of a redacted result.
	r := refusedBy(t, "", "HTTP/1.1 403 Reason\r\n\r\n")
	parsed, _ := ParseTarget("https://nas")
	wantVerdict(t, Redact(r, parsed), "The proxy does not allow this target")
	// Addresses, in the check that has them.
	env := proxyEnv(t, "http://proxy.lan:3128", "192.0.2.77")
	env.Route = func(context.Context, netip.Addr) (Route, error) { return Route{}, errors.New("unreachable") }
	if out := printed(Redact(check(t, "https://nas", env), parsed)); strings.Contains(out, "192.0.2.77") {
		t.Errorf("address shown: %s", out)
	}
}

func TestProxyBadTargetHost(t *testing.T) {
	p := startProxy(t, "127.0.0.1:0", nil, "", says("HTTP/1.1 200 OK\r\n\r\n"))
	for _, host := range []string{"nas\r\nX-Evil: 1", "nas\n", "na s", "nas/x", "nas@x", "", "fe80::1%a b", "fe80::1%eth0"} {
		for _, scheme := range []string{"http", "https", ""} {
			target := Target{Scheme: scheme, Host: host, Port: 443}
			last := "proxy"
			if scheme != "" {
				target.URL = &url.URL{Scheme: scheme, Host: host}
				if scheme == "http" {
					last = "http"
				}
			}
			r := Run(context.Background(), target, time.Second, proxyEnv(t, p.url("http", "")))
			want(t, find(r, last), Fail, "the target's name cannot be sent to a proxy")
			wantVerdict(t, r, "The target's name is not one that can be sent to a proxy")
		}
	}
	if _, _, read := p.seen(); read != 0 {
		t.Errorf("%d bytes were sent", read)
	}
}

func TestProxyNoteWithProxy(t *testing.T) {
	p := startProxy(t, "127.0.0.1:0", nil, "127.0.0.1:"+listen(t), nil)
	env := proxyEnv(t, p.url("http", ""))
	env.Getenv = func(k string) string {
		if k == "HTTPS_PROXY" || k == "http_proxy" {
			return "http://u:s3cret@elsewhere:8080"
		}
		return ""
	}
	r := check(t, "nas:22", env)
	if len(r.Notes) != 1 || r.Notes[0] != "these are set and not used; only --proxy is: HTTPS_PROXY, http_proxy" {
		t.Errorf("notes %q", r.Notes)
	}
	env.Proxy = nil
	if got := proxyNotes(env); got[0] != "these are set and not used, so the checks go direct: HTTPS_PROXY, http_proxy" {
		t.Errorf("notes %q", got)
	}
}

// What the proxy sends with its answer belongs to the tunnel.
func TestProxyEarlyBytes(t *testing.T) {
	near, far := net.Pipe()
	defer near.Close()
	go func() {
		http.ReadRequest(bufio.NewReader(far))
		io.WriteString(far, "HTTP/1.1 200 OK\r\n\r\nhello")
		io.WriteString(far, " there")
		far.Close()
	}()
	p := &Proxy{}
	conn, code, err := p.connect(near, "nas:22")
	if err != nil || code != 200 {
		t.Fatal(code, err)
	}
	if got, _ := io.ReadAll(conn); !bytes.Equal(got, []byte("hello there")) {
		t.Errorf("got %q", got)
	}
}

// keyUpdater writes TLS 1.3 records of its own after a server's handshake, which crypto/tls does not offer.
type keyUpdater struct {
	w      io.Writer
	secret []byte
	aead   cipher.AEAD
	iv     []byte
	seq    uint64
}

func expandLabel(secret []byte, label string, n int) []byte {
	label = "tls13 " + label
	info := append([]byte{0, byte(n), byte(len(label))}, label...)
	out, err := hkdf.Expand(sha256.New, secret, string(append(info, 0)), n)
	if err != nil {
		panic(err)
	}
	return out
}

func (k *keyUpdater) use(secret []byte, seq uint64) {
	block, err := aes.NewCipher(expandLabel(secret, "key", 16))
	if err != nil {
		panic(err)
	}
	k.aead, _ = cipher.NewGCM(block)
	k.secret, k.iv, k.seq = secret, expandLabel(secret, "iv", 12), seq
}

func (k *keyUpdater) record(kind byte, body []byte) []byte {
	nonce := bytes.Clone(k.iv)
	for i := range 8 {
		nonce[4+i] ^= byte(k.seq >> (56 - 8*i))
	}
	k.seq++
	head := []byte{23, 3, 3, 0, byte(len(body) + 1 + 16)}
	return append(head, k.aead.Seal(nil, nonce, append(bytes.Clone(body), kind), head)...)
}

// flood asks for a key update without end, with a byte of text after every ten, and reads nothing.
func (k *keyUpdater) flood(text func(int) byte) {
	for i := 0; ; i++ {
		var out []byte
		for range 10 {
			out = append(out, k.record(22, []byte{24, 0, 0, 1, 1})...)
			k.use(expandLabel(k.secret, "traffic upd", 32), 0)
		}
		if _, err := k.w.Write(append(out, k.record(23, []byte{text(i)})...)); err != nil {
			return
		}
	}
}

// A proxy whose certificate is good fills the way back with replies to key updates, so that a write of
// this side blocks, and with it a polite close.
func TestProxyKeyUpdateFlood(t *testing.T) {
	a := newAuthority(t)
	cert := *proxyCert(t, a, "proxy.lan")
	for _, c := range []struct{ target, before string }{
		{"tls://nas", "HTTP/1.1 200 OK\r\n\r\n"},
		{"https://nas", "HTTP/1.1 200 OK\r\n\r\n"},
		{"http://nas", "HTTP/1.1 200 OK\r\nX: "},
		{"nas:22", "HTTP/1.1 200 OK\r\nX: "}, // during CONNECT
	} {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		go func() {
			for {
				raw, err := l.Accept()
				if err != nil {
					return
				}
				go func() {
					defer raw.Close()
					raw.(*net.TCPConn).SetReadBuffer(2048)
					var log bytes.Buffer
					conn := tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{cert}, SessionTicketsDisabled: true, KeyLogWriter: &log})
					if _, err := http.ReadRequest(bufio.NewReader(conn)); err != nil {
						return
					}
					if conn.ConnectionState().CipherSuite != tls.TLS_AES_128_GCM_SHA256 {
						t.Error("another cipher suite, so nothing was tested")
						return
					}
					io.WriteString(conn, c.before)
					k := &keyUpdater{w: raw}
					for line := range strings.Lines(log.String()) {
						if f := strings.Fields(line); f[0] == "SERVER_TRAFFIC_SECRET_0" {
							secret, _ := hex.DecodeString(f[2])
							k.use(secret, 1)
						}
					}
					k.flood(func(i int) byte {
						// A TLS record that takes long to arrive, or a long header.
						if start := "\x16\x03\x03\x40\x00\x02\x00\x3f\xf0"; !strings.Contains(c.before, "X: ") {
							if i < len(start) {
								return start[i]
							}
							return 0
						}
						return 'a'
					})
				}()
			}
		}()
		env := proxyEnv(t, "https://proxy.lan:"+strconv.Itoa(l.Addr().(*net.TCPAddr).Port))
		env.Roots = a.pool
		target, _ := ParseTarget(c.target)
		done := make(chan Result, 1)
		start := time.Now()
		go func() { done <- Run(context.Background(), target, 2*time.Second, env) }()
		select {
		case r := <-done:
			if took := time.Since(start); took > 6*time.Second {
				t.Errorf("%s: took %s", c.target, took)
			}
			if r.ExitCode() != 1 {
				t.Errorf("%s: no failure\n%s", c.target, printed(r))
			}
			t.Logf("%s: %s\n%s", c.target, time.Since(start), printed(r))
		case <-time.After(20 * time.Second):
			t.Errorf("%s: hangs", c.target)
		}
	}
}

// Passwords that the code which reads an answer cuts, escapes or joins.
func TestProxyEchoesAwkwardPassword(t *testing.T) {
	for _, password := range []string{
		"hunter2secret?x", "hunter2secret#x", "hunter2secret@x", "?hunter2secret", "//hunter2@secret",
		"hunter2,secret+1", `hunter2"sec\ret`, "hunter2 secret", " hunter2secret ", "hunter2  secret", "hunter2\tsecret", "hunter2;<secret>!",
	} {
		user := url.UserPassword("user", password).String() + "@"
		encoded := base64.StdEncoding.EncodeToString([]byte("user:" + password))
		safe := func(name string, r Result, target string) {
			t.Helper()
			parsed, _ := ParseTarget(target)
			out := printed(r) + printed(Redact(r, parsed))
			for _, part := range []string{"hunter2", "secret", encoded[:12]} {
				if strings.Contains(out, part) {
					t.Errorf("%q, %s: printed %q:\n%s", password, name, part, out)
				}
			}
		}
		for name, answer := range map[string]string{
			"location": "HTTP/1.1 302 Found\r\nLocation: /" + password + "\r\n\r\n",
			"escaped":  "HTTP/1.1 302 Found\r\nLocation: /" + url.PathEscape(password) + "/" + encoded + "\r\n\r\n",
			"folded":   "HTTP/1.1 302 Found\r\nLocation: /" + strings.ReplaceAll(password, " ", "\r\n ") + "\r\n\r\n",
			"status":   "HTTP/1.1 " + password + "\r\n\r\n",
			"first":    password + "\r\n\r\n",
			"header":   "HTTP/1.1 200 OK\r\n" + password + "\r\n\r\n",
		} {
			p := startProxy(t, "127.0.0.1:0", nil, "", says(answer))
			env := proxyEnv(t, p.url("http", user))
			safe(name, check(t, "http://nas", env), "http://nas")
			safe(name+", CONNECT", check(t, "https://nas", env), "https://nas")
		}

		// The issuer and the common name of the certificate that the proxy shows for the target.
		a := newAuthority(t)
		for _, name := range []string{password, "x" + password, encoded} {
			subject := pkix.Name{CommonName: name, Organization: []string{name}}
			cert, key := certificate(t, &x509.Certificate{SerialNumber: big.NewInt(3), Subject: subject,
				NotBefore: testNow.AddDate(0, -1, 0), NotAfter: testNow.AddDate(1, 0, 0)}, nil, nil)
			backend := tlsAddr(t, tls.Certificate{Certificate: [][]byte{cert.Raw}, PrivateKey: key})
			env := proxyEnv(t, startProxy(t, "127.0.0.1:0", nil, backend, nil).url("http", user))
			env.Roots = a.pool
			r := check(t, "tls://nas", env)
			want(t, find(r, "tls"), Fail, "the issuer is not trusted", "only CN")
			safe("issuer", r, "tls://nas")
		}
	}
}

func TestProxyErrorKindOnly(t *testing.T) {
	p := startProxy(t, "127.0.0.1:0", nil, "", says("HTTP/1.1 hello there\r\n\r\n"))
	for user, evidence := range map[string]string{
		"":     `no usable answer to CONNECT: malformed HTTP status code "hello"`,
		"u:p@": "no usable answer to CONNECT: malformed HTTP",
	} {
		if e := find(check(t, "https://nas", proxyEnv(t, p.url("http", user))), "proxy").Evidence; e != evidence {
			t.Errorf("%q", e)
		}
	}
}

func TestProxyWantsClientCertificate(t *testing.T) {
	a := newAuthority(t)
	for i := range 60 { // how the end of the connection shows differs from run to run
		// The last kind takes the request and hangs up without a word.
		version, auth := uint16(tls.VersionTLS12), tls.RequireAnyClientCert
		if i%3 > 0 {
			version = tls.VersionTLS13
		}
		if i%3 == 2 {
			auth = tls.RequestClientCert
		}
		l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{*proxyCert(t, a, "proxy.lan")},
			ClientAuth: auth, MaxVersion: version})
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
				go func() {
					if c.(*tls.Conn).Handshake() == nil {
						http.ReadRequest(bufio.NewReader(c))
					}
					c.Close()
				}()
			}
		}()
		for _, user := range []string{"", "u:p@"} {
			for _, target := range []string{"https://nas", "http://nas"} {
				env := proxyEnv(t, "https://"+user+"proxy.lan:"+strconv.Itoa(l.Addr().(*net.TCPAddr).Port))
				env.Roots = a.pool
				r := check(t, target, env)
				parsed, _ := ParseTarget(target)
				for _, r := range []Result{r, Redact(r, parsed)} {
					if !strings.HasPrefix(r.Verdict, "The connection to the proxy failed: ") || strings.Contains(printed(r), "the server asks") ||
						!strings.HasSuffix(r.Verdict, " Likely: the proxy requires a client certificate, and why has none to send.") {
						t.Errorf("%x %d %q %s: %s", version, auth, user, target, printed(r))
					}
				}
			}
		}
	}
}

// A proxy that asks for a client certificate and does not insist fails for its own reasons.
func TestProxyOptionalClientCertificate(t *testing.T) {
	a := newAuthority(t)
	const notHTTP = "The proxy did not answer as an HTTP proxy does"
	for _, c := range []struct{ name, answer, evidence, verdict string }{
		{"other.lan", "", "certificate is not for proxy.lan", "The proxy's certificate is at fault"},
		{"proxy.lan", "220 mail ready\r\n\r\n", "no usable answer to CONNECT", notHTTP},
		{"proxy.lan", "HTTP/1.1 200 OK\r\nX: " + strings.Repeat("a", maxAnswer), "larger than 64 KiB", notHTTP},
		{"proxy.lan", "HTTP/1.1 403 Reason\r\n\r\n", "403: ", "The proxy does not allow this target"},
	} {
		l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
			Certificates: []tls.Certificate{*proxyCert(t, a, c.name)}, ClientAuth: tls.RequestClientCert})
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		go func() {
			for {
				conn, err := l.Accept()
				if err != nil {
					return
				}
				go func() {
					defer conn.Close()
					if _, err := http.ReadRequest(bufio.NewReader(conn)); err == nil {
						io.WriteString(conn, c.answer)
					}
				}()
			}
		}()
		env := proxyEnv(t, "https://proxy.lan:"+strconv.Itoa(l.Addr().(*net.TCPAddr).Port))
		env.Roots = a.pool
		r := check(t, "https://nas", env)
		want(t, find(r, "proxy"), Fail, c.evidence, "the proxy asks for a client certificate")
		wantVerdict(t, r, c.verdict)
		if c.name == "other.lan" {
			wantVerdict(t, r, "Nothing was sent to the proxy.")
		}
	}
}

// An interim answer comes before the real one, and does not lift the limits.
func TestProxyInterimAnswer(t *testing.T) {
	const interim = "HTTP/1.1 100 Continue\r\nX: y\r\n\r\nHTTP/1.1 103 Early Hints\r\n\r\n"
	p := startProxy(t, "127.0.0.1:0", nil, "", says(interim+"HTTP/1.1 200 OK\r\n\r\n"))
	want(t, find(check(t, "nas:22", proxyEnv(t, p.url("http", ""))), "proxy"), OK, "200: the proxy opened a tunnel")

	want(t, find(refusedBy(t, "", interim+"HTTP/1.1 403 Reason\r\n\r\n"), "proxy"), Fail, "403: the proxy does not allow")
	want(t, find(refusedBy(t, "", interim), "proxy"), Fail, connectEnded)
	want(t, find(refusedBy(t, "", strings.Repeat(interim, maxAnswer/len(interim)+1)), "proxy"), Fail, "larger than 64 KiB")

	p = startProxy(t, "127.0.0.1:0", nil, "", func(c net.Conn, _ *http.Request) {
		for {
			if _, err := io.WriteString(c, interim); err != nil {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
	})
	want(t, find(check(t, "nas:22", proxyEnv(t, p.url("http", ""))), "proxy"), Fail, "no answer to CONNECT within 1s")
}
