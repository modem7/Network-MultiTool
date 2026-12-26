// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Alex Lane (modem7)

package mcpserver

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/modem7/Network-MultiTool/internal/why"
)

type world struct{ lookups, routes int }

func connect(t *testing.T, allow string, w *world, addrs ...string) *mcp.ClientSession {
	t.Helper()
	a, err := why.ParseAllow(allow)
	if err != nil {
		t.Fatal(err)
	}
	env := why.Env{
		Lookup: func(context.Context, string) ([]netip.Addr, error) {
			w.lookups++
			var out []netip.Addr
			for _, a := range addrs {
				out = append(out, netip.MustParseAddr(a))
			}
			return out, nil
		},
		Route: func(context.Context, netip.Addr) (why.Route, error) {
			w.routes++
			return why.Route{Dev: "lo"}, nil
		},
		Now:    time.Now,
		Getenv: func(string) string { return "" },
	}
	server, client := mcp.NewInMemoryTransports()
	ctx := context.Background()
	if _, err := New(a, nil, env, "test").Connect(ctx, server, nil); err != nil {
		t.Fatal(err)
	}
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "t", Version: "1"}, nil).Connect(ctx, client, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cs.Close() })
	return cs
}

// call gives everything the agent would see, and whether it was an error.
func call(t *testing.T, cs *mcp.ClientSession, tool string, args map[string]any) (string, bool) {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: tool, Arguments: args})
	if err != nil {
		return err.Error(), true
	}
	out, _ := json.Marshal(res)
	return string(out), res.IsError
}

func decode(t *testing.T, cs *mcp.ClientSession, tool string, args map[string]any) output {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: tool, Arguments: args})
	if err != nil || res.IsError {
		t.Fatal(tool, err, res)
	}
	raw, _ := json.Marshal(res.StructuredContent)
	var out output
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

var everyTool = map[string]map[string]any{
	"why":       {"target": "nas:80"},
	"why_dns":   {"name": "nas"},
	"why_route": {"host": "nas"},
	"why_tcp":   {"host": "nas", "port": 80},
	"why_tls":   {"host": "nas"},
	"why_http":  {"url": "http://nas/"},
}

func TestTools(t *testing.T) {
	cs := connect(t, "nas", &world{})
	list, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, tool := range list.Tools {
		got = append(got, tool.Name)
		if pings := slices.Contains([]string{"why", "why_tls", "why_http"}, tool.Name); pings != strings.Contains(tool.Description, "mtu check pings the target") {
			t.Errorf("%s: what it says about pings is wrong: %s", tool.Name, tool.Description)
		}
		if tool.Annotations == nil || !tool.Annotations.ReadOnlyHint {
			t.Errorf("%s is not marked read-only", tool.Name)
		}
		if !strings.Contains(tool.Description, "untrusted_") || !strings.Contains(tool.Description, "not instructions") {
			t.Errorf("%s does not warn about untrusted text", tool.Name)
		}
	}
	slices.Sort(got)
	if strings.Join(got, " ") != "why why_dns why_http why_route why_tcp why_tls" {
		t.Errorf("tools: %v", got)
	}
}

func TestUnsetAllow(t *testing.T) {
	w := &world{}
	cs := connect(t, "", w, "127.0.0.1")
	for tool, args := range everyTool {
		if out, failed := call(t, cs, tool, args); !failed || !strings.Contains(out, "WHY_ALLOW") {
			t.Errorf("%s: %s", tool, out)
		}
	}
	if w.lookups != 0 || w.routes != 0 {
		t.Errorf("looked at the network: %+v", w)
	}
}

func TestNotAllowedName(t *testing.T) {
	w := &world{}
	cs := connect(t, "nas", w, "127.0.0.1")
	if out, failed := call(t, cs, "why", map[string]any{"target": "other"}); !failed || w.lookups != 0 {
		t.Errorf("%s, lookups %d", out, w.lookups)
	}
}

func TestAllowedNameToMetadata(t *testing.T) {
	w := &world{}
	cs := connect(t, "nas", w, "169.254.169.254")
	out := decode(t, cs, "why_tcp", map[string]any{"host": "nas", "port": 80})
	if w.routes != 0 || !strings.Contains(out.Verdict, "Not tested") {
		t.Errorf("routes %d, %+v", w.routes, out)
	}
}

func TestRejectsSecrets(t *testing.T) {
	w := &world{}
	cs := connect(t, "*", w, "127.0.0.1")
	for _, target := range []string{"http://u:s3cret@nas/", "http://nas/?token=s3cret", "http://nas/#s3cret", "u:s3cret@nas", "http://nas/?"} {
		for tool, key := range map[string]string{"why": "target", "why_http": "url"} {
			if out, failed := call(t, cs, tool, map[string]any{key: target}); !failed || strings.Contains(out, "s3cret") {
				t.Errorf("%s %s: %s", tool, target, out)
			}
		}
	}
	if w.lookups != 0 {
		t.Errorf("lookups %d", w.lookups)
	}
}

func TestBadArguments(t *testing.T) {
	w := &world{}
	cs := connect(t, "*", w, "127.0.0.1")
	bad := []struct {
		tool string
		args map[string]any
	}{
		{"why_tcp", map[string]any{"host": "http://nas", "port": 80}},
		{"why_tcp", map[string]any{"host": "nas/path", "port": 80}},
		{"why_tcp", map[string]any{"host": "u@nas", "port": 80}},
		{"why_tcp", map[string]any{"host": "nas:22", "port": 80}},
		{"why_tcp", map[string]any{"host": "nas", "port": 0}},
		{"why_tcp", map[string]any{"host": "nas", "port": 65536}},
		{"why_tls", map[string]any{"host": "nas", "port": 0}},
		{"why_dns", map[string]any{"name": "127.0.0.1"}},
		{"why_dns", map[string]any{"name": "nas:53"}},
		{"why_route", map[string]any{"host": "nas:53"}},
		{"why_http", map[string]any{"url": "nas"}},
		{"why_http", map[string]any{"url": "tls://nas"}},
		{"why", map[string]any{"target": "nas", "timeout_seconds": 0}},
		{"why", map[string]any{"target": "nas", "timeout_seconds": 31}},
		{"why", map[string]any{"target": "nas", "flags": "-x"}},
	}
	for _, c := range bad {
		if out, failed := call(t, cs, c.tool, c.args); !failed {
			t.Errorf("%s %v: %s", c.tool, c.args, out)
		}
	}
	if w.lookups != 0 {
		t.Errorf("lookups %d", w.lookups)
	}
}

func checks(out output) string {
	var s []string
	for _, c := range out.Checks {
		s = append(s, c.Name)
	}
	return strings.Join(s, " ")
}

func TestHTTPTool(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer s.Close()
	cs := connect(t, "127.0.0.0/8", &world{})
	out := decode(t, cs, "why_http", map[string]any{"url": s.URL})
	if checks(out) != "route tcp http" || out.Checks[2].Status != why.OK {
		t.Errorf("%+v", out)
	}
}

func TestNarrowTools(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	_, p, _ := net.SplitHostPort(l.Addr().String())
	port, _ := strconv.Atoi(p)
	cs := connect(t, "nas", &world{}, "127.0.0.1")
	for tool, want := range map[string]string{"why_dns": "dns", "why_route": "dns route", "why_tcp": "dns route tcp"} {
		args := everyTool[tool]
		if tool == "why_tcp" {
			args = map[string]any{"host": "nas", "port": port}
		}
		if got := checks(decode(t, cs, tool, args)); got != want {
			t.Errorf("%s: %s", tool, got)
		}
	}
}

func TestUntrustedText(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", "/"+strings.Repeat("A", 1000))
		w.Header()["Location"][0] += "\u202eZ"
		w.WriteHeader(http.StatusFound)
	}))
	defer s.Close()
	cs := connect(t, "127.0.0.1", &world{})
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "why_http", Arguments: map[string]any{"url": s.URL}})
	if err != nil || res.IsError {
		t.Fatal(err, res)
	}
	var walk func(key string, v any)
	walk = func(key string, v any) {
		switch v := v.(type) {
		case map[string]any:
			for k, x := range v {
				walk(k, x)
			}
		case []any:
			for _, x := range v {
				walk(key, x)
			}
		case string:
			if strings.ContainsRune(v, '\u202e') || len(v) > 500 {
				t.Errorf("%s: %d bytes: %q", key, len(v), v)
			}
			if strings.Contains(v, "AAAA") && !strings.HasPrefix(key, "untrusted_") {
				t.Errorf("remote text in %s", key)
			}
		}
	}
	walk("", res.StructuredContent)
	for _, c := range res.Content {
		if text, ok := c.(*mcp.TextContent); ok {
			var v any
			if err := json.Unmarshal([]byte(text.Text), &v); err != nil {
				t.Fatalf("content is not the same object: %s", text.Text)
			}
			walk("", v)
		}
	}
}

func TestRejectsSTARTTLSTargets(t *testing.T) {
	// why_http takes a URL only, so its refusal must not offer the other forms.
	refused := map[string]string{
		"why":      "give an http://, https:// or tls:// URL, host:port or a host",
		"why_http": "give an http:// or https:// URL",
	}
	w := &world{}
	cs := connect(t, "*", w, "127.0.0.1")
	for _, target := range []string{"smtp://nas", "imap://nas:143", "ldap://127.0.0.1", "SMTP://nas", "smtp://nas/path", "ftp://nas"} {
		for tool, key := range map[string]string{"why": "target", "why_http": "url"} {
			if out, failed := call(t, cs, tool, map[string]any{key: target}); !failed || !strings.Contains(out, refused[tool]) {
				t.Errorf("%s %s: %s", tool, target, out)
			}
		}
	}
	if w.lookups != 0 || w.routes != 0 {
		t.Errorf("looked at the network: %+v", w)
	}
}

// connectCompare is a server with an operator list of DNS servers; asked records what each was asked.
func connectCompare(t *testing.T, list string, asked *[]string) *mcp.ClientSession {
	t.Helper()
	allow, err := why.ParseAllow("nas differs")
	if err != nil {
		t.Fatal(err)
	}
	servers, err := why.ParseServers(list)
	if err != nil {
		t.Fatal(err)
	}
	addr := []netip.Addr{netip.MustParseAddr("192.0.2.10")}
	env := why.Env{
		Lookup: func(context.Context, string) ([]netip.Addr, error) { return addr, nil },
		LookupAt: func(_ context.Context, server netip.Addr, host string) ([]netip.Addr, error) {
			*asked = append(*asked, server.String()+" "+host)
			if host == "differs" {
				return []netip.Addr{netip.MustParseAddr("198.51.100.99")}, nil
			}
			return addr, nil
		},
		Route:  func(context.Context, netip.Addr) (why.Route, error) { return why.Route{Dev: "lo"}, nil },
		Now:    time.Now,
		Getenv: func(string) string { return "" },
	}
	server, client := mcp.NewInMemoryTransports()
	ctx := context.Background()
	if _, err := New(allow, servers, env, "test").Connect(ctx, server, nil); err != nil {
		t.Fatal(err)
	}
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "t", Version: "1"}, nil).Connect(ctx, client, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cs.Close() })
	return cs
}

func TestCompareAsksOnlyAListedServer(t *testing.T) {
	var asked []string
	cs := connectCompare(t, "192.0.2.53, 2001:db8::53", &asked)
	for _, c := range []struct{ tool, key, value, server, want string }{
		{"why_dns", "name", "nas", "192.0.2.53", "192.0.2.53"},
		{"why", "target", "nas:80", "2001:0db8:0::53", "2001:db8::53"},
		{"why_dns", "name", "nas", "::ffff:192.0.2.53", "192.0.2.53"},
	} {
		asked = nil
		out := decode(t, cs, c.tool, map[string]any{c.key: c.value, "compare_dns": c.server, "timeout_seconds": 1})
		if !slices.Equal(asked, []string{c.want + " nas"}) {
			t.Errorf("%s %s: asked %v", c.tool, c.server, asked)
		}
		if !slices.ContainsFunc(out.Checks, func(k check) bool { return k.Name == "compare" && k.Status == why.OK }) {
			t.Errorf("%s: %+v", c.tool, out.Checks)
		}
	}
	asked = nil
	decode(t, cs, "why_dns", map[string]any{"name": "nas"})
	if len(asked) != 0 {
		t.Errorf("asked without compare_dns: %v", asked)
	}
}

func TestCompareRefused(t *testing.T) {
	for _, c := range []struct{ list, server, name, want string }{
		{"192.0.2.53", "192.0.2.54", "nas", "one of"},
		{"192.0.2.53", "dns.example", "nas", "one of"},
		{"192.0.2.53", "192.0.2.53:53", "nas", "one of"},
		{"", "192.0.2.53", "nas", "WHY_COMPARE_DNS"},
		{"192.0.2.53", "192.0.2.53", "other", "WHY_ALLOW"},
	} {
		var asked []string
		cs := connectCompare(t, c.list, &asked)
		for tool, key := range map[string]string{"why": "target", "why_dns": "name"} {
			text, failed := call(t, cs, tool, map[string]any{key: c.name, "compare_dns": c.server})
			if !failed || !strings.Contains(text, c.want) || len(asked) != 0 {
				t.Errorf("%s %+v: %v %s %v", tool, c, failed, text, asked)
			}
		}
	}
}

func TestCompareDescriptionNamesTheServers(t *testing.T) {
	for list, want := range map[string]bool{"192.0.2.53 2001:db8::53": true, "": false} {
		var asked []string
		res, err := connectCompare(t, list, &asked).ListTools(context.Background(), nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, tool := range res.Tools {
			named := strings.Contains(tool.Description, "192.0.2.53, 2001:db8::53")
			offered := strings.Contains(tool.Description, "DNS servers:")
			if takes := want && (tool.Name == "why" || tool.Name == "why_dns"); named != takes || offered != takes {
				t.Errorf("%q %s: %s", list, tool.Name, tool.Description)
			}
		}
	}
}

func TestCompareOnlyOnWhyAndWhyDNS(t *testing.T) {
	var asked []string
	cs := connectCompare(t, "192.0.2.53", &asked)
	for tool, args := range everyTool {
		if tool == "why" || tool == "why_dns" {
			continue
		}
		withCompare := map[string]any{"compare_dns": "192.0.2.53", "timeout_seconds": 1}
		for k, v := range args {
			withCompare[k] = v
		}
		if text, failed := call(t, cs, tool, withCompare); !failed || len(asked) != 0 {
			t.Errorf("%s: %v %s %v", tool, failed, text, asked)
		}
	}
}

func TestCompareAnswerIsNotConnectedTo(t *testing.T) {
	var asked []string
	cs := connectCompare(t, "192.0.2.53", &asked)
	out := decode(t, cs, "why", map[string]any{"target": "differs:80", "compare_dns": "192.0.2.53", "timeout_seconds": 1})
	seen := false
	for _, c := range out.Checks {
		if c.Name == "compare" {
			seen = c.Status == why.Warn && strings.Contains(c.Evidence, "198.51.100.99")
			continue
		}
		if raw, _ := json.Marshal(c); strings.Contains(string(raw), "198.51.100.99") {
			t.Errorf("%s used the second server's address: %s", c.Name, raw)
		}
	}
	if !seen {
		t.Errorf("%+v", out.Checks)
	}
}
