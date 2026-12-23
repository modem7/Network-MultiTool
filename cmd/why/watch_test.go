package main

import (
	"context"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/modem7/Network-MultiTool/internal/why"
)

func watchable() why.Env {
	return why.Env{
		Route:    func(context.Context, netip.Addr) (why.Route, error) { return why.Route{Dev: "eth0"}, nil },
		Gateways: func(context.Context) ([]why.Route, error) { return nil, nil },
		Ask:      func(context.Context, string) error { return nil },
		Now:      time.Now,
		Getenv:   func(string) string { return "" },
	}
}

func watching(args ...string) (int, string, string) {
	var out, errOut strings.Builder
	code := run(append([]string{"watch"}, args...), &out, &errOut, watchable())
	return code, out.String(), errOut.String()
}

func TestWatchUsage(t *testing.T) {
	for _, args := range [][]string{{}, {"a", "b"}, {"--interval", "500ms", "a"}, {"--for", "-1s", "a"},
		{"--timeout", "0s", "a"}, {"--nope", "a"}, {"ftp://a"}, {"--interval=https://u:s3cret@nas/", "a"}} {
		code, out, errOut := watching(args...)
		if code != 2 || out != "" || errOut == "" || strings.Contains(errOut, "s3cret") {
			t.Errorf("%v: code %d, out %q, stderr %q", args, code, out, errOut)
		}
	}
	if code, out, _ := watching("--help"); code != 0 || !strings.Contains(out, "why watch") {
		t.Errorf("--help: code %d, out %q", code, out)
	}
}

func TestWatchFor(t *testing.T) {
	// No default route, so the gateway check fails and the exit code says so.
	code, out, errOut := watching("192.0.2.1", "--for", "300ms", "--timeout", "100ms")
	if code != 1 {
		t.Errorf("code %d, stderr %q", code, errOut)
	}
	for _, s := range []string{"Watching 192.0.2.1 every 10s.", "gateway   no default route", "1 round, 0 changes."} {
		if !strings.Contains(out, s) {
			t.Errorf("%q is not in %q", s, out)
		}
	}
}

func TestWatchJSON(t *testing.T) {
	_, out, _ := watching("--json", "--redact", "--for", "300ms", "192.168.3.4")
	lines := strings.Split(strings.TrimSpace(out), "\n")
	var events []string
	for _, line := range lines {
		var e map[string]any
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("%q: %v", line, err)
		}
		events = append(events, e["event"].(string))
	}
	got := strings.Join(events, " ")
	if got != "start state state state stop" || strings.Contains(out, "192.168") {
		t.Errorf("%s in %s", got, out)
	}
}

func TestWatchHostStillTestable(t *testing.T) {
	var out, errOut strings.Builder
	env := watchable()
	env.Lookup = func(context.Context, string) ([]netip.Addr, error) { return nil, context.DeadlineExceeded }
	if code := run([]string{"watch:443"}, &out, &errOut, env); code != 1 || !strings.Contains(out.String(), "dns") {
		t.Errorf("%d %q %q", code, out.String(), errOut.String())
	}
}
