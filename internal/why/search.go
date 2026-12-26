// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Alex Lane (modem7)

package why

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
)

// searchList is what the resolver adds to a name that has no final dot. The zero value adds nothing.
type searchList struct {
	domains []string // without the final dot
	ndots   int      // a name with fewer dots than this is tried with the domains first
	hosts   map[string]bool
}

// parseSearch reads the list from the text of resolv.conf as dnsReadConfig in Go's net package does,
// which does not export it. Without the file there is no list. That differs from Go on purpose: Go then
// falls back to the hostname's domain.
func parseSearch(conf, hostname string) searchList {
	if conf == "" {
		return searchList{}
	}
	s := searchList{ndots: 1}
	for line := range strings.Lines(conf) {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		switch f[0] {
		case "domain":
			if len(f) > 1 {
				s.domains = []string{strings.TrimSuffix(f[1], ".")}
			}
		case "search":
			s.domains = nil
			for _, d := range f[1:] {
				if d != "." {
					s.domains = append(s.domains, strings.TrimSuffix(d, "."))
				}
			}
		case "options":
			for _, o := range f[1:] {
				if v, ok := strings.CutPrefix(o, "ndots:"); ok {
					s.ndots = parseNdots(v)
				}
			}
		}
	}
	if len(s.domains) == 0 {
		if _, d, _ := strings.Cut(hostname, "."); d != "" {
			s.domains = []string{strings.TrimSuffix(d, ".")}
		}
	}
	return s
}

// parseNdots takes the digits v begins with, or 0 without any, up to 15.
func parseNdots(v string) int {
	end := 0
	for end < len(v) && '0' <= v[end] && v[end] <= '9' {
		end++
	}
	n, _ := strconv.Atoi(v[:end]) // the largest int when it is too big, and 0 for ""
	return min(n, 15)
}

// short is true for a name that is tried with the domains first.
func (s searchList) short(host string) bool { return strings.Count(host, ".") < s.ndots }

// names gives host with each domain added, with a final dot so that nothing more is. It leaves out names
// that are not sent, and those in /etc/hosts, which a lookup would answer from there.
func (s searchList) names(host string) []string {
	if strings.HasSuffix(host, ".") || !validName(host) {
		return nil
	}
	var out []string
	for _, d := range s.domains {
		if name := host + "." + d + "."; unsent(name) == "" && !inHosts(s.hosts, name) {
			out = append(out, name)
		}
	}
	return out
}

// suffixFailed says that the lookup failed for a name with a search domain added, which Go's resolver does
// not say.
type suffixFailed struct {
	name   string // the one that failed, without the final dot
	cause  error  // why
	answer error  // what the name itself gave: "not found", unless short
	short  bool   // the name has fewer dots than ndots, so it is most likely meant to have a domain added
	empty  bool   // the name itself exists, with no addresses; means nothing if short
}

func (e *suffixFailed) Error() string {
	return "the lookup failed for " + e.name + ": " + e.cause.Error()
}

// Unwrap gives what the lookup comes to: the failure for a short name, else "not found".
func (e *suffixFailed) Unwrap() error {
	if e.short {
		return e.cause
	}
	return e.answer
}

// newSuffixFailed is the failure for name; own is what host itself gave: "not found", or nil for no addresses.
func newSuffixFailed(host string, s searchList, name string, cause, own error) *suffixFailed {
	e := &suffixFailed{
		name:   strings.TrimSuffix(name, "."),
		cause:  cause,
		answer: own,
		short:  s.short(host),
		empty:  own == nil,
	}
	if e.empty {
		e.answer = &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	return e
}

// waiting waits for a reply. It can be called any number of times: a channel gives the reply only once, and
// receiving again would block for ever.
type waiting func() lookupReply

// askRooted asks for a name with a final dot, to which no search domain is added.
func askRooted(ctx context.Context, r ipLookup, name string) waiting {
	c := inBackground(func() ([]netip.Addr, error) { return lookupIP(ctx, r, name, searchList{}) })
	return sync.OnceValue(func() lookupReply { return <-c })
}

func askEach(ctx context.Context, r ipLookup, names []string) []waiting {
	out := make([]waiting, len(names))
	for i, name := range names {
		out[i] = askRooted(ctx, r, name)
	}
	return out
}

// lookupSuffixed is for when host itself gave err or, when that is nil, no addresses. From the replies for
// names it returns the first addresses in the order of the list, else the first failure as a
// *suffixFailed, else err.
func lookupSuffixed(host string, s searchList, names []string, replies []waiting, err error) ([]netip.Addr, error) {
	var failed *suffixFailed
	for i, name := range names {
		got := replies[i]()
		if len(got.addrs) > 0 {
			return got.addrs, got.err
		}
		if failed == nil && got.err != nil && !notFound(got.err) {
			failed = newSuffixFailed(host, s, name, got.err, err)
		}
	}
	if failed == nil {
		return nil, err
	}
	return nil, failed
}

// silentSuffix is for when the time ran out. It gives the first of names to blame, or nil when that is not
// known: for a short host one that timed out, unless all did, host itself included; else one that failed in
// any way, if bare says that host itself is not there.
func silentSuffix(host string, s searchList, names []string, bare waiting, replies []waiting) *suffixFailed {
	own := bare()
	if !s.short(host) && (len(own.addrs) > 0 || own.err != nil && !notFound(own.err)) {
		return nil
	}
	var failed *suffixFailed
	allSilent := len(own.addrs) == 0 && timedOut(own.err)
	for i, name := range names {
		got := replies[i]()
		silent := len(got.addrs) == 0 && timedOut(got.err)
		allSilent = allSilent && silent
		if len(got.addrs) > 0 || got.err == nil || notFound(got.err) || s.short(host) && !silent {
			continue
		}
		if failed == nil {
			failed = newSuffixFailed(host, s, name, got.err, own.err)
		}
	}
	if allSilent {
		return nil // the server, and not one name
	}
	return failed
}
