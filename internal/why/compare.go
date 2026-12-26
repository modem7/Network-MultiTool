// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Alex Lane (modem7)

package why

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// checkCompare asks a second DNS server for the name and sets its answer against the resolver's:
// ours are the addresses that gave, and none says it answered that there are none. A difference is
// often normal, so this never fails.
func checkCompare(ctx context.Context, host string, ours []netip.Addr, none bool, timeout time.Duration, env Env) Check {
	c := Check{Name: "compare", Status: Skip, Details: []Detail{}}
	// Go answers these from the file without asking any server.
	if inHosts(env.Hosts, host) {
		c.Evidence = "not compared: the name is in /etc/hosts"
		return c
	}
	if why := unsent(host); why != "" {
		c.Evidence = "not compared: " + why
		return c
	}
	server := mark(markAddr, env.Compare.String())

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	found, err := env.LookupAt(ctx, env.Compare, host)
	theirs := unique(found)
	var silent *silentType
	if errors.As(err, &silent) || errors.Is(err, errLate) {
		err = nil // the addresses that did come are the answer
	}

	var dnsErr *net.DNSError
	isDNS := errors.As(err, &dnsErr)
	missing := isDNS && dnsErr.IsNotFound || err == nil && len(theirs) == 0
	c.Status = Warn
	switch {
	case missing && none:
		c.Status, c.Evidence = OK, server+" agrees: no such name"
	case missing:
		c.Evidence = server + " says: no such name"
	case timedOut(err):
		c.Evidence = server + " did not answer in time"
	case err != nil:
		// A DNSError's text names the resolv.conf server, not the one dialled, so keep only the cause.
		cause := err.Error()
		if isDNS {
			cause = dnsErr.Err
		}
		c.Evidence = server + " could not be asked: " + mark(markError, clean(cause))
	default:
		text := make([]string, len(theirs))
		for i, a := range theirs {
			text[i] = mark(markAddr, a.String())
		}
		says := " says: "
		if slices.ContainsFunc(theirs, func(a netip.Addr) bool { return slices.Contains(ours, a) }) {
			c.Status, says = OK, " agrees: "
		}
		c.Evidence = server + says + strings.Join(text, ", ")
	}
	return c
}

// inHosts matches as Go does when it reads /etc/hosts: without case, and a final dot matters only for
// a name of one label.
func inHosts(hosts map[string]bool, name string) bool {
	name = strings.ToLower(name)
	bare := strings.TrimSuffix(name, ".")
	return hosts[name] || strings.Contains(bare, ".") && (hosts[bare] || hosts[bare+"."])
}

// lookupVia looks the name up at one server, given as host:port, in place of the configured ones. The
// domains of s are added as lookupIP does.
func lookupVia(ctx context.Context, server, host string, s searchList) ([]netip.Addr, error) {
	r := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, server)
		},
	}
	return lookupIP(ctx, r, host, s)
}
