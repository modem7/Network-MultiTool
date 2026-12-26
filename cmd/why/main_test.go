// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Alex Lane (modem7)

package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/modem7/Network-MultiTool/internal/why"
)

func call(args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := run(args, &out, &errOut, why.Env{
		Route: func(context.Context, netip.Addr) (why.Route, error) { return why.Route{}, errors.New("none") },
	})
	return code, out.String(), errOut.String()
}

func TestRunUsage(t *testing.T) {
	for _, args := range [][]string{{}, {"a", "b"}, {"--nope", "a"}, {"ftp://a"}, {"--timeout", "0s", "a"}} {
		if code, _, errOut := call(args...); code != 2 || errOut == "" {
			t.Errorf("%v: code %d, stderr %q", args, code, errOut)
		}
	}
	if code, out, _ := call("--help"); code != 0 || !strings.Contains(out, "usage: why") {
		t.Errorf("--help: code %d, out %q", code, out)
	}
}

func TestCompareDNSUsage(t *testing.T) {
	for _, value := range []string{"nonsense", "", "1.1.1.1:53", "dns.example"} {
		code, _, errOut := call("--compare-dns="+value, "a")
		if code != 2 || errOut == "" || value != "" && strings.Contains(errOut, value) {
			t.Errorf("%q: code %d, stderr %q", value, code, errOut)
		}
	}
	code, out, errOut := call("--compare-dns", "192.0.2.99", "192.0.2.1", "--json")
	if code == 2 || !strings.Contains(out, `"name": "compare"`) {
		t.Errorf("code %d, out %q, stderr %q", code, out, errOut)
	}
}

func TestRunErrorsHidePassword(t *testing.T) {
	const url = "https://u:s3cret@nas/"
	for _, args := range [][]string{{"--timeout", url}, {"--json=" + url, "nas"}, {"-" + url}, {"--timeout=" + url}} {
		code, out, errOut := call(args...)
		if code != 2 || strings.Contains(out+errOut, "s3cret") {
			t.Errorf("%v: code %d, %q", args, code, out+errOut)
		}
	}
}

func TestRunOptionsAfterTarget(t *testing.T) {
	code, out, errOut := call("192.0.2.1:443", "--json", "--timeout", "10ms")
	if code == 2 || !strings.Contains(out, `"schema": 1`) {
		t.Errorf("code %d, out %q, stderr %q", code, out, errOut)
	}
}

func allowEnv(value string) why.Env {
	return why.Env{Getenv: func(k string) string {
		if k == "WHY_ALLOW" {
			return value
		}
		return ""
	}}
}

func TestMCPExtraArgs(t *testing.T) {
	var out, errOut strings.Builder
	if code := run([]string{"mcp", "nas"}, &out, &errOut, allowEnv("")); code != 2 || out.Len() != 0 || !strings.Contains(errOut.String(), "takes no") {
		t.Errorf("%d %q %q", code, out.String(), errOut.String())
	}
}

func TestMCPBadAllow(t *testing.T) {
	var out, errOut strings.Builder
	if code := run([]string{"mcp"}, &out, &errOut, allowEnv("10.0.0.0/33")); code != 2 || out.Len() != 0 || !strings.Contains(errOut.String(), "10.0.0.0/33") {
		t.Errorf("%d %q %q", code, out.String(), errOut.String())
	}
}

func TestMCPHostStillTestable(t *testing.T) {
	env := allowEnv("")
	env.Lookup = func(context.Context, string) ([]netip.Addr, error) { return nil, errors.New("no") }
	var out, errOut strings.Builder
	if code := run([]string{"mcp:443"}, &out, &errOut, env); code != 1 || !strings.Contains(out.String(), "dns") {
		t.Errorf("%d %q %q", code, out.String(), errOut.String())
	}
}

func TestUsageNamesMCP(t *testing.T) {
	if _, out, _ := call("--help"); !strings.Contains(out, "why mcp") {
		t.Errorf("usage: %s", out)
	}
}

func TestUsageNamesSTARTTLSSchemes(t *testing.T) {
	_, out, _ := call("--help")
	_, line, _ := strings.Cut(out, "TARGET is ")
	line, _, _ = strings.Cut(line, "\n")
	for _, scheme := range []string{"smtp", "imap", "ldap"} {
		if !strings.Contains(line, scheme) {
			t.Errorf("TARGET line lacks %s: %q", scheme, line)
		}
	}
	if code, _, errOut := call("smtp://u@h"); code != 2 || errOut == "" {
		t.Errorf("smtp://u@h: code %d, stderr %q", code, errOut)
	}
}

func TestRunRedact(t *testing.T) {
	for _, args := range [][]string{{"--redact", "--json", "192.0.2.77"}, {"192.0.2.77", "--json", "--redact"}} {
		_, stdout, _ := call(args...)
		if strings.Contains(stdout, "192.0.2.77") || !strings.Contains(stdout, "public-ip-1") {
			t.Errorf("%v: got %q", args, stdout)
		}
	}
}

func TestProxyFlag(t *testing.T) {
	// A plain http:// target is sent to the proxy as it is, so this server answers as both.
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "target.invalid" || r.Header.Get("Proxy-Authorization") == "" {
			w.WriteHeader(http.StatusTeapot)
		}
	}))
	defer proxy.Close()
	defer log.SetOutput(log.Writer())
	at := strings.Replace(proxy.URL, "://", "://u:s3cret@", 1)

	for _, args := range [][]string{
		{"--proxy", at, "http://target.invalid/"},
		{"http://target.invalid/", "--proxy=" + at},
	} {
		env := why.SystemEnv()
		env.Getenv = func(string) string { return "" }
		var out, errOut bytes.Buffer
		code := run(args, &out, &errOut, env)
		got := out.String() + errOut.String()
		if code != 0 || !strings.Contains(got, "proxy: port") || !strings.Contains(got, "200 in") || strings.Contains(got, "s3cret") {
			t.Errorf("%v: code %d, got %q", args, code, got)
		}
	}
}

func TestProxyUsageErrors(t *testing.T) {
	const proxy = "http://u:s3cret@192.0.2.1:3128"
	sent := func() { t.Error("something was sent") }
	env := why.Env{
		Getenv: func(string) string { return "" },
		Lookup: func(context.Context, string) ([]netip.Addr, error) { sent(); return nil, errors.New("no") },
		Route:  func(context.Context, netip.Addr) (why.Route, error) { sent(); return why.Route{}, errors.New("no") },
	}
	for _, c := range []struct {
		args []string
		says string
	}{
		{[]string{"--proxy", "ftp://u:s3cret@h", "http://a/"}, "the proxy must start with"},
		{[]string{"http://a/", "--proxy", "u:s3cret@h:3128"}, "the proxy must start with"},
		{[]string{"--proxy=" + proxy + "/s3cret", "http://a/"}, "the proxy takes only"},
		{[]string{"--proxy", "", "http://a/"}, "the proxy must start with"},
		{[]string{"--proxy", proxy, "nas"}, "needs a port"},
		{[]string{"--proxy", proxy, "smtp://mail.example.com"}, "cannot be tested through a proxy"},
		{[]string{"imap://mail.example.com", "--proxy", proxy}, "cannot be tested through a proxy"},
		{[]string{"--proxy", proxy, "ldap://dir.example.com"}, "cannot be tested through a proxy"},
		{[]string{"--proxy", proxy, "--compare-dns", "192.0.2.53", "http://a/"}, "--compare-dns cannot be used with --proxy"},
		{[]string{"--compare-dns", "192.0.2.53", "http://a/", "--proxy", proxy}, "--compare-dns cannot be used with --proxy"},
		{[]string{"--proxy", proxy}, "give one target"},
		{[]string{"http://a/", "--proxy"}, "unknown option or bad value"},
		{[]string{"watch", "--proxy", proxy, "http://a/"}, "unknown option or bad value"},
		{[]string{"tui", "--proxy=" + proxy, "http://a/"}, "unknown option or bad value"},
		{[]string{"mcp", "--proxy", proxy}, "takes no arguments"},
		{[]string{"link", "--proxy", proxy}, ""},
	} {
		var out, errOut bytes.Buffer
		code := run(c.args, &out, &errOut, env)
		if code != 2 || out.Len() != 0 || !strings.Contains(errOut.String(), c.says) || strings.Contains(errOut.String(), "s3cret") {
			t.Errorf("%q: code %d, stdout %q, stderr %q", c.args, code, out.String(), errOut.String())
		}
	}
}

// net/http logs some of what a server sends, in which a proxy could repeat its password.
func TestProxyDiscardsLog(t *testing.T) {
	defer log.SetOutput(log.Writer())
	for _, c := range []struct {
		args []string
		kept bool
	}{
		{[]string{"192.0.2.1:443"}, true},
		{[]string{"--proxy", "http://192.0.2.1:3128", "192.0.2.2:443"}, false},
	} {
		var logged bytes.Buffer
		log.SetOutput(&logged)
		run(append(c.args, "--timeout", "10ms"), io.Discard, io.Discard, why.Env{
			Route: func(context.Context, netip.Addr) (why.Route, error) { return why.Route{}, errors.New("none") },
		})
		log.Print("after")
		if kept := logged.Len() > 0; kept != c.kept {
			t.Errorf("%v: log kept %v", c.args, kept)
		}
	}
}

func TestUsageNamesProxy(t *testing.T) {
	_, out, _ := call("--help")
	for _, want := range []string{"[--proxy URL]", "--proxy URL         test through this HTTP or HTTPS proxy; not for watch, tui or mcp\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("usage lacks %q", want)
		}
	}
}

func TestMCPBadCompareList(t *testing.T) {
	for _, value := range []string{"dns.example", "169.254.169.254"} {
		env := why.Env{Getenv: func(k string) string {
			if k == "WHY_COMPARE_DNS" {
				return value
			}
			return ""
		}}
		var out, errOut strings.Builder
		if code := run([]string{"mcp"}, &out, &errOut, env); code != 2 || out.Len() != 0 || !strings.Contains(errOut.String(), "WHY_COMPARE_DNS") {
			t.Errorf("%s: %d %q %q", value, code, out.String(), errOut.String())
		}
	}
}
