// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Alex Lane (modem7)

package why

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"time"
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

// errLate comes with the addresses that came though the combined lookup timed out, when neither question
// did: the other may have been answered too, or have failed. The time the lookup took says nothing.
var errLate = errors.New("the combined lookup timed out")

// lookupReply is what one lookup gave.
type lookupReply struct {
	addrs []netip.Addr
	err   error
}

// inBackground runs a lookup whose reply nobody may be left to receive.
func inBackground(lookup func() ([]netip.Addr, error)) <-chan lookupReply {
	c := make(chan lookupReply, 1)
	go func() {
		addrs, err := lookup()
		c <- lookupReply{addrs, err}
	}()
	return c
}

// lookupIP is r.LookupNetIP for both record types, except in three cases. It says there is nothing only
// when the IPv4 and IPv6 questions were each answered so: when one of the two fails and the other is
// empty, the combined lookup reports only the empty one. And when the combined lookup times out, which
// drops what it had, it returns the addresses that came, with a *silentType if the other question timed out
// and errLate if not. So each is also asked on its own, at the same time, as no time is left for that after
// a timeout.
//
// A .onion name is asked with a final dot: Go then sends nothing for it, while without one it adds each
// search domain and sends that. /etc/hosts still matches.
//
// The third is a name to which the domains of s are added. Go adds them too, one after the other, but says
// "not found" for host even when one of those names failed, and names none when it times out. So when there
// is nothing, each is asked for on its own (see lookupSuffixed), and already after half the time when there
// is no answer by then (see silentSuffix).
func lookupIP(ctx context.Context, r ipLookup, host string, s searchList) ([]netip.Addr, error) {
	if strings.HasSuffix(strings.ToLower(host), ".onion") {
		host += "."
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	ask := func(network string) <-chan lookupReply {
		return inBackground(func() ([]netip.Addr, error) { return r.LookupNetIP(ctx, network, host) })
	}
	ask4, ask6, combined := ask("ip4"), ask("ip6"), ask("ip")

	names := s.names(host)
	var half <-chan time.Time // never, unless there are names to ask for and a limit
	if deadline, ok := ctx.Deadline(); ok && len(names) > 0 && !inHosts(s.hosts, host) {
		half = time.After(time.Until(deadline) / 2)
	}
	var both lookupReply
	var bare waiting
	var suffixed []waiting
	select {
	case both = <-combined:
	case <-half:
		bare = askRooted(ctx, r, host+".")
		suffixed = askEach(ctx, r, names)
		both = <-combined
	}
	found, err := both.addrs, both.err
	if len(found) > 0 || err != nil && !notFound(err) && !timedOut(err) {
		return found, err
	}
	v4, v6 := <-ask4, <-ask6
	if all := append(v4.addrs, v6.addrs...); len(all) > 0 {
		switch {
		case !timedOut(err):
			return all, nil
		case timedOut(v6.err):
			return all, &silentType{"IPv6 (AAAA)", v6.err}
		case timedOut(v4.err):
			return all, &silentType{"IPv4 (A)", v4.err}
		}
		return all, errLate
	}
	// Past the limit Go may give "not found" for host in place of the timeout, for any of the three, so the
	// replies for the names on their own decide. Before it, "not found" from all three means that host was
	// answered, and it stands even if host, asked again on its own at half time, was not.
	if bare != nil && (ctx.Err() != nil || timedOut(err) || timedOut(v4.err) || timedOut(v6.err)) {
		if failed := silentSuffix(host, s, names, bare, suffixed); failed != nil {
			return nil, failed
		}
		if own := bare(); len(own.addrs) == 0 && timedOut(own.err) {
			return nil, own.err
		}
	}
	if timedOut(err) {
		return found, err
	}
	for _, e := range []error{v4.err, v6.err} {
		if e != nil && !notFound(e) {
			return nil, e
		}
	}
	if suffixed == nil {
		suffixed = askEach(ctx, r, names)
	}
	return lookupSuffixed(host, s, names, suffixed, err)
}

func notFound(err error) bool {
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr) && dnsErr.IsNotFound
}
