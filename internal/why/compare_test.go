// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Alex Lane (modem7)

package why

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

const other = "192.0.2.99"

// compareEnv is a resolver answering ours and a second server answering theirs.
func compareEnv(env Env, theirs []string, err error) Env {
	env.Compare = netip.MustParseAddr(other)
	env.LookupAt = func(context.Context, netip.Addr, string) ([]netip.Addr, error) {
		var out []netip.Addr
		for _, a := range theirs {
			out = append(out, netip.MustParseAddr(a))
		}
		return out, err
	}
	return env
}

func TestCompare(t *testing.T) {
	gone := &net.DNSError{Err: "no such host", IsNotFound: true}
	ours := func() Env { return fakeEnv("192.0.2.1") }
	none := func() Env { return lookupError(fakeEnv(), gone) }
	for _, c := range []struct {
		name   string
		env    Env
		status Status
		text   string
	}{
		{"shared", compareEnv(ours(), []string{"::ffff:192.0.2.1", "192.0.2.2", "192.0.2.1"}, nil), OK,
			other + " agrees: 192.0.2.1, 192.0.2.2"},
		{"both none", compareEnv(none(), nil, gone), OK, other + " agrees: no such name"},
		{"different", compareEnv(ours(), []string{"192.0.2.7"}, nil), Warn, other + " says: 192.0.2.7"},
		{"only theirs gone", compareEnv(ours(), nil, gone), Warn, other + " says: no such name"},
		{"only theirs empty", compareEnv(ours(), nil, nil), Warn, other + " says: no such name"},
		{"only ours gone", compareEnv(none(), []string{"192.0.2.7"}, nil), Warn, other + " says: 192.0.2.7"},
		{"ours failed, theirs gone", compareEnv(lookupError(fakeEnv(), context.DeadlineExceeded), nil, gone), Warn,
			other + " says: no such name"},
		{"silent", compareEnv(ours(), nil, context.DeadlineExceeded), Warn, other + " did not answer in time"},
		{"refused", compareEnv(ours(), nil, &net.DNSError{Err: "server misbehaving", Server: "192.0.2.53:53"}), Warn,
			other + " could not be asked: server misbehaving"},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := find(check(t, "nas", c.env), "compare")
			want(t, got, c.status, c.text)
			if strings.Contains(got.Evidence, "192.0.2.53") {
				t.Errorf("names the configured resolver: %s", got.Evidence)
			}
		})
	}
}

func TestCompareSkips(t *testing.T) {
	env := compareEnv(fakeEnv("192.0.2.1"), nil, nil)
	env.LookupAt = func(context.Context, netip.Addr, string) ([]netip.Addr, error) {
		t.Error("the server was asked")
		return nil, nil
	}
	env.Hosts = parseHosts("192.0.2.5 nas.lan\n")
	want(t, find(check(t, "NAS.lan.", env), "compare"), Skip, "not compared: the name is in /etc/hosts")
	env.Until = "route"
	r := check(t, "192.0.2.1", env)
	want(t, find(r, "compare"), Skip, "not compared: the target is an address")
}

func TestCompareNeverSent(t *testing.T) {
	env := compareEnv(lookupError(fakeEnv(), &net.DNSError{Err: "no such host", IsNotFound: true}), nil, nil)
	env.LookupAt = func(context.Context, netip.Addr, string) ([]netip.Addr, error) {
		t.Error("the server was asked")
		return nil, nil
	}
	for host, text := range map[string]string{
		"a..b":    "not compared: not a valid name",
		"x.onion": "not compared: not looked up: .onion names are not sent to DNS servers",
	} {
		c := find(check(t, host, env), "compare")
		want(t, c, Skip, text)
		if strings.Contains(c.Evidence, "no such name") {
			t.Errorf("%s: %s", host, c.Evidence)
		}
	}
	env.Hosts = parseHosts("192.0.2.5 x.onion\n")
	want(t, find(check(t, "x.onion", env), "compare"), Skip, "not compared: the name is in /etc/hosts")
}

func TestCompareOrder(t *testing.T) {
	gone := &net.DNSError{Err: "no such host", IsNotFound: true}
	for _, env := range []Env{
		compareEnv(fakeEnv("192.0.2.1"), []string{"192.0.2.1"}, nil),
		compareEnv(lookupError(fakeEnv(), gone), []string{"192.0.2.1"}, nil),
	} {
		if got := names(check(t, "nas", env)); !strings.HasPrefix(got, "dns compare route") {
			t.Errorf("checks %q", got)
		}
	}
	env := compareEnv(fakeEnv("192.0.2.1"), []string{"192.0.2.7"}, nil)
	env.Until = "dns"
	if r := check(t, "nas", env); names(r) != "dns compare" || r.ExitCode() != 0 {
		t.Errorf("checks %q, exit %d", names(r), r.ExitCode())
	}
	if got := names(check(t, "nas", fakeEnv("192.0.2.1"))); strings.Contains(got, "compare") {
		t.Errorf("compared without being asked: %q", got)
	}
}

func TestCompareRedacted(t *testing.T) {
	for _, env := range []Env{
		compareEnv(fakeEnv("192.0.2.1"), []string{"192.0.2.7"}, nil),
		compareEnv(fakeEnv("192.0.2.1"), nil, fmt.Errorf("dial 192.0.2.99:53: secret.acme.lan")),
	} {
		target, err := ParseTarget("nas")
		if err != nil {
			t.Fatal(err)
		}
		r := Redact(Run(context.Background(), target, time.Second, env), target)
		all := find(r, "compare").Evidence + r.Verdict
		for _, secret := range []string{other, "192.0.2.7", "acme"} {
			if strings.Contains(all, secret) {
				t.Errorf("%q shows in %q", secret, all)
			}
		}
	}
}

// A one-answer DNS server, to prove the named server is the one asked.
func TestLookupVia(t *testing.T) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			end := 12
			for end < n && buf[end] != 0 {
				end += int(buf[end]) + 1
			}
			end += 5
			isA := binary.BigEndian.Uint16(buf[end-4:]) == 1
			reply := append([]byte{buf[0], buf[1], 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0}, buf[12:end]...)
			if isA {
				reply[7] = 1
				reply = append(reply, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 7)
			}
			conn.WriteTo(reply, from)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	got, err := lookupVia(ctx, conn.LocalAddr().String(), "nas.test.", searchList{})
	if err != nil || len(got) != 1 || got[0].Unmap().String() != "192.0.2.7" {
		t.Errorf("got %v, %v", got, err)
	}
}

func TestCompareColumns(t *testing.T) {
	var out strings.Builder
	WriteText(&out, check(t, "nas", compareEnv(fakeEnv("192.0.2.1", "192.0.2.2"), []string{"192.0.2.1"}, nil)))
	text := out.String()
	for _, line := range []string{"ok    dns     nas ->", "ok    compare " + other + " agrees", "\n              ok    192.0.2.1"} {
		if !strings.Contains(text, line) {
			t.Errorf("no %q in\n%s", line, text)
		}
	}
}

// As Go reads the file: a final dot matters for a single label and not for a longer name.
func TestHostsNames(t *testing.T) {
	hosts := parseHosts("192.0.2.5 nas. NAS.lan. box.lan pc\n")
	for name, listed := range map[string]bool{
		"nas.": true, "nas": false, "pc": true, "PC": true, "pc.": false,
		"nas.lan": true, "nas.lan.": true, "Box.LAN.": true,
	} {
		if inHosts(hosts, name) != listed {
			t.Errorf("%q: listed %v, want %v", name, !listed, listed)
		}
	}
}
