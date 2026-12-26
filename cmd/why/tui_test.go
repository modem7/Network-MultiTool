// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Alex Lane (modem7)

package main

import (
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/modem7/Network-MultiTool/internal/why"
)

// callTUI runs "why tui" with plain files in place of the terminal.
func callTUI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	dir := t.TempDir()
	open := func(name string) *os.File {
		f, err := os.Create(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.Close() })
		return f
	}
	in, out := open("in"), open("out")
	var errOut strings.Builder
	code := runTUI(args, in, out, &errOut, why.Env{Getenv: func(string) string { return "" }})
	written, err := os.ReadFile(out.Name())
	if err != nil {
		t.Fatal(err)
	}
	return code, string(written), errOut.String()
}

func TestTUIHelp(t *testing.T) {
	if code, out, _ := callTUI(t, "--help"); code != 0 || !strings.Contains(out, "usage: why tui") {
		t.Errorf("%d %q", code, out)
	}
	if _, out, _ := call("--help"); !strings.Contains(out, "why tui") {
		t.Errorf("usage: %s", out)
	}
}

func TestTUIUsage(t *testing.T) {
	for _, args := range [][]string{
		{"--nope"}, {"--timeout", "0s"}, {"ftp://x"}, {"--file", filepath.Join(t.TempDir(), "none")},
		{"https://u:s3cret@x/ y"}, {"--timeout=https://u:s3cret@x/"},
	} {
		code, out, errOut := callTUI(t, args...)
		if code != 2 || errOut == "" || strings.Contains(errOut, "docker run -it") || strings.Contains(out+errOut, "s3cret") {
			t.Errorf("%v: %d %q %q", args, code, out, errOut)
		}
	}
}

func TestTUINeedsTerminal(t *testing.T) {
	code, out, errOut := callTUI(t, "nas", "--redact", "db:5432")
	if code != 2 || out != "" || !strings.Contains(errOut, "docker run -it") {
		t.Errorf("%d %q %q", code, out, errOut)
	}
}

func TestReadTargets(t *testing.T) {
	file := filepath.Join(t.TempDir(), "targets")
	write := func(s string) {
		if err := os.WriteFile(file, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// As saved by a Windows editor.
	write("\ufeff# the NAS\r\nhttps://nas.lan\r\n\r\n  db.lan:5432  \r\n")
	got, err := readTargets(file)
	if err != nil || len(got) != 2 || got[0].String() != "https://nas.lan" || got[1].String() != "db.lan:5432" {
		t.Errorf("%v %v", got, err)
	}
	write("a\n\nhttps://u:s3cret@x/ y\n")
	if _, err := readTargets(file); err == nil || !strings.Contains(err.Error(), "line 3") || strings.Contains(err.Error(), "s3cret") {
		t.Errorf("error: %v", err)
	}
}

// The board can test many targets at once, and says that it does not ping.
func TestTUIDoesNotMeasureMTU(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	env := why.Env{
		Route:   func(context.Context, netip.Addr) (why.Route, error) { return why.Route{Dev: "eth0"}, nil },
		Now:     time.Now,
		Getenv:  func(string) string { return "" },
		LinkMTU: func(string) (int, error) { return 1500, nil },
		Probe: func(context.Context, netip.Addr, int) (bool, error) {
			t.Error("pinged")
			return true, nil
		},
	}
	target, err := why.ParseTarget("tls://" + l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	r := boardCheck(100*time.Millisecond, env)(context.Background(), target)
	if last := r.Checks[len(r.Checks)-1]; last.Name != "tls" || !strings.Contains(last.Evidence, "no answer in time") {
		t.Errorf("got %+v", r.Checks)
	}
}
