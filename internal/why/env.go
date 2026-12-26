// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Alex Lane (modem7)

package why

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"time"
)

// Env is the outside world the checks look at.
type Env struct {
	Lookup    func(ctx context.Context, host string) ([]netip.Addr, error)
	Route     func(ctx context.Context, a netip.Addr) (Route, error)
	Resolvers []string        // from /etc/resolv.conf
	Hosts     map[string]bool // names in /etc/hosts
	Roots     *x509.CertPool  // nil means the system's
	Now       func() time.Time
	Getenv    func(string) string

	Proxy *Proxy // test the target through this proxy; nil goes direct

	Compare  netip.Addr // a second DNS server to ask for the name; the zero value asks none
	LookupAt func(ctx context.Context, server netip.Addr, host string) ([]netip.Addr, error)

	Refuse func(netip.Addr) bool // addresses that must not be reached; nil refuses none
	Until  string                // the last check to run: dns, route, tcp, proxy, starttls, tls or http; "" is all

	// What measures the path MTU; nil measures nothing. Probe sends one ping that may not be fragmented,
	// of size bytes with its headers. False is no reply or too big; an error means it could not tell.
	Probe    func(ctx context.Context, a netip.Addr, size int) (bool, error)
	LinkMTU  func(dev string) (int, error)
	RouteMTU func(ctx context.Context, a netip.Addr, dev string) (int, error) // as set on the route, 0 for not set; nil is 0

	// Only a watch uses these.
	Gateways func(ctx context.Context) ([]Route, error)            // the default routes
	Ping     func(ctx context.Context, a netip.Addr) (bool, error) // an error means it could not tell
	Ask      func(ctx context.Context, server string) error        // nil when a DNS server answers
	Reload   func() Env                                            // the outside world read again; nil keeps this one
}

// SystemEnv is the real thing.
func SystemEnv() Env {
	resolvConf, _ := os.ReadFile("/etc/resolv.conf")
	hostsFile, _ := os.ReadFile("/etc/hosts")
	hosts := parseHosts(string(hostsFile))
	hostname, _ := os.Hostname()
	search := parseSearch(string(resolvConf), hostname)
	search.hosts = hosts
	return Env{
		Lookup: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return lookupIP(ctx, net.DefaultResolver, host, search)
		},
		LookupAt: func(ctx context.Context, server netip.Addr, host string) ([]netip.Addr, error) {
			return lookupVia(ctx, net.JoinHostPort(server.String(), "53"), host, search)
		},
		Route:     systemRoute,
		Resolvers: parseResolvers(string(resolvConf)),
		Hosts:     hosts,
		Now:       time.Now,
		Getenv:    os.Getenv,
		Probe:     systemProbe,
		LinkMTU:   systemLinkMTU,
		RouteMTU:  systemRouteMTU,
		Gateways:  systemGateways,
		Ping:      systemPing,
		Ask:       systemAsk,
		Reload:    SystemEnv,
	}
}

func systemRoute(ctx context.Context, a netip.Addr) (Route, error) {
	out, err := exec.CommandContext(ctx, "ip", routeArgs(a)...).Output()
	var exit *exec.ExitError
	if errors.As(err, &exit) && len(exit.Stderr) > 0 && ctx.Err() == nil {
		return Route{}, errors.New(strings.TrimSpace(string(exit.Stderr)))
	}
	if err != nil {
		return Route{}, errors.Join(errRouteUnread, err)
	}
	r, err := parseRoute(out)
	if err != nil {
		return Route{}, errors.Join(errRouteUnread, err)
	}
	return r, nil
}

// errRouteUnread marks a failure to ask, as opposed to an answer of "no route".
var errRouteUnread = errors.New("ip did not answer")

func routeArgs(a netip.Addr) []string {
	args := []string{"-j", "route", "get", a.WithZone("").String()}
	if zone := a.Zone(); zone != "" {
		args = append(args, "oif", zone)
	}
	return args
}

func parseResolvers(conf string) []string {
	var out []string
	for line := range strings.Lines(conf) {
		if f := strings.Fields(line); len(f) > 1 && f[0] == "nameserver" {
			out = append(out, f[1])
		}
	}
	return out
}

func parseHosts(file string) map[string]bool {
	out := map[string]bool{}
	for line := range strings.Lines(file) {
		line, _, _ = strings.Cut(line, "#")
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		// Go ignores a line whose address does not parse.
		if _, err := netip.ParseAddr(f[0]); err != nil {
			continue
		}
		for _, name := range f[1:] {
			out[strings.ToLower(name)] = true
		}
	}
	return out
}
