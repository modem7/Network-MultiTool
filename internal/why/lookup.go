package why

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
)

// ipLookup is the part of *net.Resolver that lookupIP uses.
type ipLookup interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// silentType says that one question got no answer in time while the other gave the addresses returned
// with it.
type silentType struct {
	question string // "IPv4 (A)" or "IPv6 (AAAA)"
	cause    error
}

func (e *silentType) Error() string {
	return "the " + e.question + " question got no answer in time"
}

func (e *silentType) Unwrap() error { return e.cause }

// lookupIP is r.LookupNetIP for both record types, except in two cases. It says there is nothing only
// when the IPv4 and IPv6 questions were each answered so: when one of the two fails and the other is
// empty, the combined lookup reports only the empty one. And when only one of them stays silent, it
// returns the addresses of the other with a *silentType: the combined lookup drops them at the deadline.
// So each is also asked on its own, at the same time, as no time is left for that after a timeout.
//
// A .onion name is asked with a final dot: Go then sends nothing for it, while without one it adds each
// search domain and sends that. /etc/hosts still matches.
//
// When there is nothing, host is asked again with each domain of s added: Go adds them too, but says "not
// found" for host even when one of those failed. See lookupSuffixed.
func lookupIP(ctx context.Context, r ipLookup, host string, s searchList) ([]netip.Addr, error) {
	if strings.HasSuffix(strings.ToLower(host), ".onion") {
		host += "."
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		addrs []netip.Addr
		err   error
	}
	ask := func(network string) <-chan result {
		c := make(chan result, 1) // nobody may be left to receive it
		go func() {
			addrs, err := r.LookupNetIP(ctx, network, host)
			c <- result{addrs, err}
		}()
		return c
	}
	ask4, ask6 := ask("ip4"), ask("ip6")
	found, err := r.LookupNetIP(ctx, "ip", host)
	if len(found) > 0 || err != nil && !notFound(err) && !timedOut(err) {
		return found, err
	}
	v4, v6 := <-ask4, <-ask6
	if timedOut(err) {
		switch {
		case len(v4.addrs) > 0 && timedOut(v6.err):
			return v4.addrs, &silentType{"IPv6 (AAAA)", v6.err}
		case len(v6.addrs) > 0 && timedOut(v4.err):
			return v6.addrs, &silentType{"IPv4 (A)", v4.err}
		}
		return found, err
	}
	if both := append(v4.addrs, v6.addrs...); len(both) > 0 {
		return both, nil
	}
	for _, e := range []error{v4.err, v6.err} {
		if e != nil && !notFound(e) {
			return nil, e
		}
	}
	return lookupSuffixed(ctx, r, host, s, err)
}

func notFound(err error) bool {
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr) && dnsErr.IsNotFound
}
