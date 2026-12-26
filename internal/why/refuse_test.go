// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Alex Lane (modem7)

package why

import (
	"context"
	"net/netip"
	"strings"
	"testing"
)

func refusing(t *testing.T, addrs ...string) (Env, *[]string) {
	env := fakeEnv(addrs...)
	env.Refuse = Refused
	routed := &[]string{}
	route := env.Route
	env.Route = func(ctx context.Context, a netip.Addr) (Route, error) {
		*routed = append(*routed, a.String())
		return route(ctx, a)
	}
	return env, routed
}

func TestRefuseAll(t *testing.T) {
	for _, target := range []string{"http://meta/", "169.254.169.254:80"} {
		env, routed := refusing(t, "169.254.169.254")
		r := check(t, target, env)
		want(t, find(r, "route"), Fail, "refused:")
		want(t, find(r, "tcp"), Skip)
		if len(*routed) != 0 || !strings.Contains(r.Verdict, "Not tested") {
			t.Errorf("%s: routed %v, verdict %s", target, *routed, r.Verdict)
		}
	}
}

func TestRefuseSomeAddresses(t *testing.T) {
	port := listen(t)
	env, _ := refusing(t, "169.254.169.254", "127.0.0.1")
	r := check(t, "meta:"+port, env)
	want(t, find(r, "route"), OK, "1 refused")
	tcp := find(r, "tcp")
	want(t, tcp, OK)
	if len(tcp.Details) != 1 || tcp.Details[0].Address != "127.0.0.1" {
		t.Errorf("tcp details: %v", tcp.Details)
	}
}

func TestNilRefuse(t *testing.T) {
	env, routed := refusing(t, "169.254.1.1")
	env.Refuse = nil
	env.Until = "route"
	check(t, "nas:80", env)
	if len(*routed) != 1 {
		t.Errorf("routed %v", *routed)
	}
}

func TestUntil(t *testing.T) {
	addr := "127.0.0.1:" + listen(t)
	for _, c := range []struct{ until, target, checks string }{
		{"dns", "http://nas/", "dns"},
		{"route", "http://nas/", "dns route"},
		{"tcp", "http://" + addr + "/", "route tcp"},
		{"tls", "https://" + addr + "/", "route tcp tls"},
	} {
		env := fakeEnv("127.0.0.1")
		env.Until = c.until
		if got := names(check(t, c.target, env)); got != c.checks {
			t.Errorf("until %s: %s", c.until, got)
		}
	}
}
