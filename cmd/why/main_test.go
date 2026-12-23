package main

import (
	"bytes"
	"context"
	"errors"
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
