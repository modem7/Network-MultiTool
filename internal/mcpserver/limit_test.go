// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Alex Lane (modem7)

package mcpserver

import (
	"context"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/modem7/Network-MultiTool/internal/why"
)

func slow(t *testing.T, lookup func(ctx context.Context, host string) ([]netip.Addr, error)) *mcp.ClientSession {
	t.Helper()
	allow, _ := why.ParseAllow("*")
	env := why.Env{Lookup: lookup, Now: time.Now, Getenv: func(string) string { return "" }}
	server, client := mcp.NewInMemoryTransports()
	if _, err := New(allow, nil, env, "test").Connect(context.Background(), server, nil); err != nil {
		t.Fatal(err)
	}
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "t", Version: "1"}, nil).Connect(context.Background(), client, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cs.Close() })
	return cs
}

func shortLimit(t *testing.T, d time.Duration) {
	old := callLimit
	callLimit = d
	t.Cleanup(func() { callLimit = old })
}

func TestCallLimitIsReported(t *testing.T) {
	shortLimit(t, 100*time.Millisecond)
	cs := slow(t, func(ctx context.Context, _ string) ([]netip.Addr, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	})
	if out, failed := call(t, cs, "why_dns", map[string]any{"name": "nas"}); !failed || !strings.Contains(out, "time limit") {
		t.Errorf("%s", out)
	}
}

func TestWaitingDoesNotUseTheCallTime(t *testing.T) {
	shortLimit(t, 600*time.Millisecond)
	var left time.Duration
	cs := slow(t, func(ctx context.Context, host string) ([]netip.Addr, error) {
		if host == "last" {
			deadline, _ := ctx.Deadline()
			left = time.Until(deadline)
		} else {
			time.Sleep(400 * time.Millisecond)
		}
		return []netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil
	})
	var wg sync.WaitGroup
	for range atOnce {
		wg.Go(func() { call(t, cs, "why_dns", map[string]any{"name": "first"}) })
	}
	time.Sleep(100 * time.Millisecond)
	call(t, cs, "why_dns", map[string]any{"name": "last", "timeout_seconds": 30})
	wg.Wait()
	if left < 450*time.Millisecond {
		t.Errorf("the waiting call had only %s", left)
	}
}
