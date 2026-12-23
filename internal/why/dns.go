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
	if env.Hosts[strings.ToLower(strings.TrimSuffix(host, "."))] {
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

	var dnsErr *net.DNSError
	switch {
	case errors.As(err, &dnsErr) && dnsErr.IsNotFound:
		c.Evidence, none = "no such name ("+source+")", true
	case errors.Is(err, context.DeadlineExceeded) || errors.As(err, &dnsErr) && dnsErr.IsTimeout:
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
		c.took, c.timed = took, true
		c.Evidence = mark(markHost, clean(host)) + " -> " + strings.Join(text, ", ") + " (" + source + ")"
	}
	return c, addrs, none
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
