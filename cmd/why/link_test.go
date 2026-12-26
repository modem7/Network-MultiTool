// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Alex Lane (modem7)

package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/modem7/Network-MultiTool/internal/why"
)

// linkEnv is a /sys with one virtual interface, and a clock that ticks as fast as it is read.
func linkEnv(t *testing.T) why.LinkEnv {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, "class/net/wg0")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{"operstate": "up", "carrier": "1", "carrier_down_count": "0"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(value), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Date(2026, 12, 22, 22, 41, 0, 0, time.UTC)
	return why.LinkEnv{
		Sys: root,
		Run: func(context.Context, string, ...string) ([]byte, error) { return nil, errors.New("no") },
		Now: func() time.Time { now = now.Add(time.Second); return now },
		Ticks: func() (<-chan time.Time, func()) {
			c := make(chan time.Time)
			close(c)
			return c, func() {}
		},
	}
}

func runLink(t *testing.T, ctx context.Context, env why.LinkEnv, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr strings.Builder
	code := link(ctx, args, &stdout, &stderr, env)
	return code, stdout.String(), stderr.String()
}

func TestLinkReportOnly(t *testing.T) {
	code, out, errs := runLink(t, context.Background(), linkEnv(t), "wg0", "--for", "0")
	if code != 0 || errs != "" || !strings.Contains(out, "Verdict: ") || strings.Contains(out, "watching") {
		t.Errorf("code %d, out %q, err %q", code, out, errs)
	}
}

func TestLinkWatchesForATime(t *testing.T) {
	code, out, _ := runLink(t, context.Background(), linkEnv(t), "--for", "3s", "wg0")
	for _, want := range []string{"Watching wg0 every 1s, Ctrl-C to stop. Times are UTC.\n", "Watched 3s, 0 drops, 0 changes.\n",
		"2026-12-22T22:41:01Z  ok    state     up\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("out %q lacks %q", out, want)
		}
	}
	if code != 0 || strings.Count(out, "Verdict: ") != 2 {
		t.Errorf("code %d, out %q", code, out)
	}
}

func TestLinkPrintsEventsAndSummaryWhenStopped(t *testing.T) {
	env := linkEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	ticks := make(chan time.Time)
	// Ticks are asked for once the first report is made, so the drop comes after it.
	env.Ticks = func() (<-chan time.Time, func()) {
		os.WriteFile(filepath.Join(env.Sys, "class/net/wg0/carrier"), []byte("0"), 0o644)
		go func() {
			ticks <- time.Time{}
			ticks <- time.Time{} // the first reading has been taken
			cancel()
		}()
		return ticks, func() {}
	}
	code, out, _ := runLink(t, ctx, env, "wg0")
	if code != 1 || !strings.Contains(out, "Z  FAIL  state     down\n") || !strings.Contains(out, ", 1 drop, 1 change") {
		t.Errorf("code %d, out %q", code, out)
	}
}

// records reads --json output, one object a line.
func records(t *testing.T, out string) []why.LinkRecord {
	t.Helper()
	var all []why.LinkRecord
	for _, line := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
		var r why.LinkRecord
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatalf("%v in %q", err, line)
		}
		if r.Schema != 1 || !strings.HasSuffix(r.Time, "Z") {
			t.Errorf("schema or time in %q", line)
		}
		all = append(all, r)
	}
	return all
}

func TestLinkJSON(t *testing.T) {
	code, out, _ := runLink(t, context.Background(), linkEnv(t), "--json", "--for", "2s", "wg0")
	var kinds []string
	all := records(t, out)
	for _, r := range all {
		kinds = append(kinds, r.Event)
	}
	if got, want := strings.Join(kinds, " "), "start state state state state state stop"; code != 0 || got != want {
		t.Fatalf("code %d, events %q", code, got)
	}
	if all[0].Interface != "wg0" || all[0].Interval != "1s" || all[2].Check != "state" || all[2].Status != why.OK {
		t.Errorf("out %q", out)
	}
	if !strings.Contains(all[6].Verdict, "No drop seen") || !strings.Contains(out, `"watched_seconds":2,"drops":0,"changes":0`) {
		t.Errorf("out %q", out)
	}
}

func TestLinkJSONChange(t *testing.T) {
	env := linkEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	env.Ticks = func() (<-chan time.Time, func()) {
		os.WriteFile(filepath.Join(env.Sys, "class/net/wg0/carrier"), []byte("0"), 0o644)
		cancel()
		return nil, func() {}
	}
	_, out, _ := runLink(t, ctx, env, "--json", "wg0")
	all := records(t, out)
	c := all[len(all)-2]
	if c.Event != "change" || c.Check != "state" || c.Status != why.Fail || c.State != "down" ||
		c.Was == nil || c.Was.Status != why.OK || c.Was.Evidence != "up" {
		t.Errorf("out %q", out)
	}
}

func TestLinkUsage(t *testing.T) {
	for _, args := range [][]string{{"wg0", "eth0"}, {"--for", "-1s", "wg0"}, {"--nope"}, {"eth9"},
		{"--timeout", "0", "wg0"}, {"--redact", "eth9"}, {"--redact", "eth9", "eth8"}, {"--redact", "--eth9"}} {
		code, out, errs := runLink(t, context.Background(), linkEnv(t), args...)
		if code != 2 || out != "" || errs == "" {
			t.Errorf("%q: code %d, out %q, err %q", args, code, out, errs)
		}
		if strings.Contains(strings.Join(args, " "), "--redact") && (strings.Contains(errs, "eth9") || strings.Contains(errs, "eth8")) {
			t.Errorf("%q names the interface: %q", args, errs)
		}
	}
	code, out, _ := runLink(t, context.Background(), linkEnv(t), "--help")
	if code != 0 || !strings.Contains(out, "why link") {
		t.Errorf("help: code %d, out %q", code, out)
	}
}

func TestLinkReadsOnceMoreWhenStopped(t *testing.T) {
	env := linkEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	env.Ticks = func() (<-chan time.Time, func()) {
		os.WriteFile(filepath.Join(env.Sys, "class/net/wg0/carrier"), []byte("0"), 0o644)
		cancel() // stopped before the next reading was due
		return nil, func() {}
	}
	code, out, _ := runLink(t, ctx, env, "wg0")
	if code != 1 || !strings.Contains(out, "Z  FAIL  state     down\n") || !strings.Contains(out, ", 1 drop, 1 change") {
		t.Errorf("code %d, out %q", code, out)
	}
}
