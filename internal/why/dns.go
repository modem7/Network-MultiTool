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

// checkDNS looks the name up and returns each address once.
func checkDNS(ctx context.Context, host string, timeout time.Duration, env Env) (Check, []netip.Addr, bool) {
	servers := make([]string, len(env.Resolvers))
	for i, s := range env.Resolvers {
		servers[i] = mark(markAddr, clean(s))
	}
	source := "resolver " + strings.Join(servers, ", ")
	if len(env.Resolvers) == 0 {
		source = "no resolver is configured"
	}
	if inHosts(env.Hosts, host) {
		source = "from /etc/hosts"
	}

	// Each server gets the timeout, so a dead first one leaves time for the next. Go asks them in turn.
	ctx, cancel := context.WithTimeout(ctx, timeout*time.Duration(min(max(len(env.Resolvers), 1), 3)))
	defer cancel()
	start := time.Now()
	found, err := env.Lookup(ctx, host)
	took := time.Since(start)

	c := Check{Name: "dns", Status: Fail, Details: []Detail{}}
	addrs := unique(found)
	none := false // the resolver answered, with nothing
	var silent *silentType
	if errors.As(err, &silent) {
		err = nil // the addresses that did come are the answer
	}
	late := errors.Is(err, errLate)
	if late {
		err = nil
	}

	var suffix *suffixFailed
	var dnsErr *net.DNSError
	// With no name to send, as for .onion, Go reports an AddrError and not "not found".
	var addrErr *net.AddrError
	nothing := err == nil && len(addrs) == 0 || errors.As(err, &dnsErr) && dnsErr.IsNotFound ||
		errors.As(err, &addrErr) && unsent(host) != ""
	switch {
	case nothing && unsent(host) != "":
		c.Evidence = unsent(host) // no resolver gave this answer
	case errors.As(err, &suffix):
		c.Evidence, none = suffixEvidence(suffix, source), !suffix.short
	case errors.As(err, &dnsErr) && dnsErr.IsNotFound:
		c.Evidence, none = "no such name ("+source+")", true
	case timedOut(err):
		c.Evidence = "the lookup timed out (" + source + ")"
	case err != nil:
		c.Evidence = "the lookup failed: " + mark(markError, clean(err.Error())) + " (" + source + ")"
	case len(addrs) == 0:
		c.Evidence, none = "no addresses for the name ("+source+")", true
	default:
		text := make([]string, len(addrs))
		for i, a := range addrs {
			text[i] = mark(markAddr, a.String())
		}
		c.Status = OK
		c.took, c.timed = took, !late // late, the time is only the limit
		c.Evidence = mark(markHost, clean(host)) + " -> " + strings.Join(text, ", ") + " (" + source + ")"
		if silent != nil {
			// Not timed: the time is that of the silence.
			c.Status, c.timed = Warn, false
			c.Evidence += "; " + silent.Error()
		}
	}
	return c, addrs, none
}

// suffixEvidence says what failed with a search domain added, and for a name that is not short, that the
// name itself is not there.
func suffixEvidence(e *suffixFailed, source string) string {
	name := mark(markName, clean(e.name))
	switch {
	case !e.short && e.empty:
		return "no addresses for the name (" + source + "); the lookup failed for " + name
	case !e.short:
		return "no such name (" + source + "); the lookup failed for " + name
	case timedOut(e.cause):
		return "the lookup timed out for " + name + " (" + source + ")"
	}
	return "the lookup failed for " + name + ": " + mark(markError, clean(e.cause.Error())) + " (" + source + ")"
}

// unsent says why no query is sent for a name, or "" when one is.
func unsent(host string) string {
	switch {
	case !validName(host):
		return "not a valid name"
	case strings.HasSuffix(strings.ToLower(strings.TrimSuffix(host, ".")), ".onion"):
		return "not looked up: .onion names are not sent to DNS servers"
	}
	return ""
}

// validName keeps the rules of isDomainName in Go's net package, which does not export it.
func validName(host string) bool {
	if host == "." {
		return true
	}
	// 253 bytes, or 254 with the final dot.
	if len(host) == 0 || len(host) > 254 || len(host) == 254 && host[253] != '.' {
		return false
	}
	last, label, nonNumeric := byte('.'), 0, false
	for i := range len(host) {
		c := host[i]
		switch {
		case 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || c == '_':
			nonNumeric = true
			label++
		case '0' <= c && c <= '9':
			label++
		case c == '-':
			if last == '.' {
				return false
			}
			nonNumeric = true
			label++
		case c == '.':
			if last == '.' || last == '-' || label > 63 || label == 0 {
				return false
			}
			label = 0
		default:
			return false
		}
		last = c
	}
	return last != '-' && label <= 63 && nonNumeric
}

// unique returns each address once, an IPv4-mapped one as IPv4.
func unique(found []netip.Addr) []netip.Addr {
	var out []netip.Addr
	for _, a := range found {
		if a = a.Unmap(); !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	return out
}
