// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Alex Lane (modem7)

package why

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"
)

// listen accepts and closes connections on 127.0.0.1 and returns the port.
func listen(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	return strconv.Itoa(l.Addr().(*net.TCPAddr).Port)
}

func closedPort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := strconv.Itoa(l.Addr().(*net.TCPAddr).Port)
	l.Close()
	return port
}

func TestTCPOpen(t *testing.T) {
	port := listen(t)
	r := check(t, "127.0.0.1:"+port, fakeEnv())
	want(t, find(r, "tcp"), OK, "port "+port+" open")
	if names(r) != "route tcp" {
		t.Errorf("checks: %s", names(r))
	}
}

func TestTCPRefused(t *testing.T) {
	r := check(t, "https://127.0.0.1:"+closedPort(t), fakeEnv())
	want(t, find(r, "tcp"), Fail, "refused")
	want(t, find(r, "tls"), Skip)
	want(t, find(r, "http"), Skip)
}

func TestTCPSomeAddressesFail(t *testing.T) {
	c := find(check(t, "nas:"+listen(t), fakeEnv("127.0.0.2", "127.0.0.1")), "tcp")
	want(t, c, Warn, "1 of 2 addresses failed", "127.0.0.1 port")
	if len(c.Details) != 2 || c.Details[0].Status != Fail || c.Details[1].Status != OK {
		t.Errorf("details: %+v", c.Details)
	}
}

func TestNoIPv6Route(t *testing.T) {
	env := fakeEnv("127.0.0.1", "2001:db8::1")
	env.Route = func(_ context.Context, a netip.Addr) (Route, error) {
		if a.Is6() {
			return Route{}, errors.New("Network unreachable")
		}
		return Route{Dev: "lo"}, nil
	}
	r := check(t, "nas:"+listen(t), env)
	want(t, find(r, "route"), Warn, "no IPv6 route from here")
	want(t, find(r, "tcp"), OK)
	if len(find(r, "tcp").Details) != 1 || r.ExitCode() != 0 {
		t.Errorf("tcp details %+v", find(r, "tcp").Details)
	}
}

func TestManyAddresses(t *testing.T) {
	var addrs []string
	for i := 1; i <= 12; i++ {
		addrs = append(addrs, "127.0.0."+strconv.Itoa(i))
	}
	r := check(t, "nas:"+listen(t), fakeEnv(addrs...))
	if n := len(find(r, "tcp").Details); n != 8 {
		t.Errorf("%d addresses tested", n)
	}
	if !strings.Contains(find(r, "route").Evidence, "4 more addresses not tested") {
		t.Errorf("route: %s", find(r, "route").Evidence)
	}
}
