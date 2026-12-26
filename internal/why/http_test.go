// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Alex Lane (modem7)

package why

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func serve(t *testing.T, h http.HandlerFunc) string {
	t.Helper()
	s := httptest.NewServer(h)
	t.Cleanup(s.Close)
	return strings.TrimPrefix(s.URL, "http://")
}

func status(code int) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Date", testNow.Format(http.TimeFormat))
		w.WriteHeader(code)
	}
}

func httpCheck(t *testing.T, h http.HandlerFunc) Check {
	t.Helper()
	return find(check(t, "http://"+serve(t, h), fakeEnv()), "http")
}

func printed(r Result) string {
	var b bytes.Buffer
	WriteText(&b, r)
	j, _ := json.Marshal(r)
	return b.String() + string(j)
}

func TestHTTPOK(t *testing.T) {
	want(t, httpCheck(t, status(200)), OK, "200 in ", " ms")
}

func TestHTTPRedirect(t *testing.T) {
	followed := false
	c := httpCheck(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/next" {
			followed = true
		}
		w.Header().Set("Date", testNow.Format(http.TimeFormat))
		http.Redirect(w, r, "/next", http.StatusFound)
	})
	want(t, c, OK, "302", "redirects to /next")
	if followed {
		t.Error("the redirect was followed")
	}
}

func TestHTTPStatus(t *testing.T) {
	want(t, httpCheck(t, status(401)), Warn, "401")
	want(t, httpCheck(t, status(503)), Fail, "503")
}

func TestHTTPAfterBadCertificate(t *testing.T) {
	a := newAuthority(t)
	s := httptest.NewUnstartedServer(status(200))
	s.TLS = &tls.Config{Certificates: []tls.Certificate{a.issue(t, testNow.AddDate(-1, 0, 0), testNow.AddDate(0, 0, -3))}}
	s.StartTLS()
	defer s.Close()
	env := fakeEnv()
	env.Roots = a.pool
	r := check(t, s.URL, env)
	want(t, find(r, "tls"), Fail, "expired")
	want(t, find(r, "http"), OK, "200", "(certificate not verified)")
}

func TestHTTPClockSkew(t *testing.T) {
	c := httpCheck(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Date", testNow.Add(time.Hour).Format(http.TimeFormat))
	})
	want(t, c, Warn, "clocks differ by 1h0m0s")
}

func TestHTTPNoAnswer(t *testing.T) {
	release := make(chan struct{})
	addr := serve(t, func(http.ResponseWriter, *http.Request) { <-release })
	defer close(release)
	want(t, find(check(t, "http://"+addr, fakeEnv()), "http"), Fail, "no response")
}

func TestHTTPIgnoresProxy(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:"+closedPort(t))
	env := fakeEnv("127.0.0.1")
	addr := serve(t, status(200))
	want(t, find(check(t, "http://nas"+addr[strings.LastIndex(addr, ":"):], env), "http"), OK, "200")
}

func TestHTTPSendsTheName(t *testing.T) {
	var host string
	addr := serve(t, func(_ http.ResponseWriter, r *http.Request) { host = r.Host })
	port := addr[strings.LastIndex(addr, ":"):]
	check(t, "http://nas"+port, fakeEnv("127.0.0.1"))
	if host != "nas"+port {
		t.Errorf("Host was %q", host)
	}
}

func TestHTTPCleansLocation(t *testing.T) {
	addr := serve(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header()["Location"] = []string{"/a\u009b31m\u202eb"}
		w.WriteHeader(http.StatusFound)
	})
	out := printed(check(t, "http://"+addr, fakeEnv()))
	if strings.ContainsAny(out, "\u009b\u202e") || !strings.Contains(out, "/a31mb") {
		t.Errorf("got %q", out)
	}
}

func TestHTTPPasswordNotPrinted(t *testing.T) {
	var got string
	addr := serve(t, func(_ http.ResponseWriter, r *http.Request) { _, got, _ = r.BasicAuth() })
	out := printed(check(t, "http://u:s3cret@"+addr, fakeEnv()))
	if got != "s3cret" {
		t.Errorf("the server got %q", got)
	}
	release := make(chan struct{})
	slow := serve(t, func(http.ResponseWriter, *http.Request) { <-release })
	defer close(release)
	out += printed(check(t, "http://u:s3cret@"+slow, fakeEnv()))
	if strings.Contains(out, "s3cret") {
		t.Errorf("password printed: %s", out)
	}
}

func TestHTTPWithholdsSecretsWhenUnverified(t *testing.T) {
	a := newAuthority(t)
	var auth, query string
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		auth, query = r.Header.Get("Authorization"), r.URL.RawQuery
	}))
	s.TLS = &tls.Config{Certificates: []tls.Certificate{a.issue(t, testNow.AddDate(-1, 0, 0), testNow.AddDate(0, 0, -3))}}
	s.StartTLS()
	defer s.Close()
	env := fakeEnv()
	env.Roots = a.pool
	r := check(t, strings.Replace(s.URL, "https://", "https://u:s3cret@", 1)+"/x?token=abc", env)
	if auth != "" || query != "" {
		t.Errorf("sent over an unverified connection: %q %q", auth, query)
	}
	if e := find(r, "http").Evidence; !strings.Contains(e, "user name, password and query not sent") {
		t.Errorf("evidence: %s", e)
	}
}
