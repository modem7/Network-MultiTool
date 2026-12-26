// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Alex Lane (modem7)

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

func TestWatchSlowUsage(t *testing.T) {
	for _, value := range []string{"0", "-1s", "100us", "1500us", "x"} {
		// Given before and after the target, and each must be refused.
		for _, args := range [][]string{{"--slow", value, "a"}, {"a", "--slow=" + value}} {
			code, out, errOut := watching(append(args, "--for", "100ms")...)
			if code != 2 || out != "" || errOut == "" {
				t.Errorf("%v: code %d, out %q, stderr %q", args, code, out, errOut)
			}
		}
	}
	var out, errOut strings.Builder
	if code := run([]string{"--slow", "1s", "a"}, &out, &errOut, watchable()); code != 2 {
		t.Errorf("plain why took --slow: code %d", code)
	}
	if _, help, _ := watching("--help"); !strings.Contains(help, "--slow DURATION") {
		t.Errorf("--slow is not in the usage: %q", help)
	}
}

func TestWatchSlow(t *testing.T) {
	args := []string{"192.0.2.1", "--json", "--for", "1500ms", "--interval", "1s", "--timeout", "100ms"}
	without, _, _ := watching(args...)
	code, out, errOut := watching(append(args, "--slow", "1h")...)
	if code != without {
		t.Errorf("code %d, without --slow %d, stderr %q", code, without, errOut)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	var stop why.Event
	for _, line := range lines {
		stop = why.Event{}
		if err := json.Unmarshal([]byte(line), &stop); err != nil {
			t.Fatalf("%q: %v", line, err)
		}
		if stop.Event == "slow" {
			t.Errorf("slow under a 1h limit: %s", line)
		}
	}
	if stop.Event != "stop" || len(stop.Timings) == 0 {
		t.Errorf("last line: %s", lines[len(lines)-1])
	}
}

func TestWatchSlowIsWired(t *testing.T) {
	var out, errOut strings.Builder
	env := watchable()
	env.Lookup = func(context.Context, string) ([]netip.Addr, error) {
		time.Sleep(20 * time.Millisecond)
		return []netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil
	}
	run([]string{"watch", "nas", "--json", "--slow", "1ms", "--for", "300ms"}, &out, &errOut, env)
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		var e why.Event
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("%q: %v", line, err)
		}
		if e.Event == "slow" && e.Check == "dns" {
			return
		}
	}
	t.Errorf("no slow event for dns: %q, stderr %q", out.String(), errOut.String())
}
