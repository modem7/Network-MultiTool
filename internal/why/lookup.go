package why

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
)

// ipLookup is the part of *net.Resolver that lookupIP uses.
type ipLookup interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// lookupIP is r.LookupNetIP for both record types, except that it says there is nothing only when the
// IPv4 and IPv6 questions were each answered so. When one of the two fails and the other is empty, the
// combined lookup reports only the empty one, so each is then asked on its own.
//
// A .onion name is asked with a final dot: Go then sends nothing for it, while without one it adds each
// search domain and sends that. /etc/hosts still matches.
func lookupIP(ctx context.Context, r ipLookup, host string) ([]netip.Addr, error) {
	if strings.HasSuffix(strings.ToLower(host), ".onion") {
		host += "."
	}
	found, err := r.LookupNetIP(ctx, "ip", host)
	if len(found) > 0 || err != nil && !notFound(err) {
		return found, err
	}
	var addrs [2][]netip.Addr
	var errs [2]error
	var wg sync.WaitGroup
	for i, network := range []string{"ip4", "ip6"} {
		wg.Go(func() { addrs[i], errs[i] = r.LookupNetIP(ctx, network, host) })
	}
	wg.Wait()
	if both := append(addrs[0], addrs[1]...); len(both) > 0 {
		return both, nil
	}
	for _, e := range errs {
		if e != nil && !notFound(e) {
			return nil, e
		}
	}
	return found, err
}

func notFound(err error) bool {
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr) && dnsErr.IsNotFound
}
