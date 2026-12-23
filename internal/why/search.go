package why

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"strings"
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

// suffixFailed says that a name was not found, but that the lookup failed for it with a search domain
// added. Go's resolver reports only the first.
type suffixFailed struct {
	name   string // the one that failed, without the final dot
	cause  error  // why
	answer error  // "not found", for the name itself
	short  bool   // the name has fewer dots than ndots, so it is most likely meant to have a domain added
	empty  bool   // the name itself exists, with no addresses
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

// lookupSuffixed asks for host with each search domain added, all at once, after host itself gave err or,
// when that is nil, no addresses. It returns the first addresses in the order of the list, else the first
// failure as a *suffixFailed, else err.
func lookupSuffixed(ctx context.Context, r ipLookup, host string, s searchList, err error) ([]netip.Addr, error) {
	type result struct {
		addrs []netip.Addr
		err   error
	}
	names := s.names(host)
	answers := make([]chan result, len(names))
	for i, name := range names {
		answers[i] = make(chan result, 1) // nobody may be left to receive it
		go func() {
			addrs, err := lookupIP(ctx, r, name, searchList{})
			answers[i] <- result{addrs, err}
		}()
	}
	var failed *suffixFailed
	for i, name := range names {
		got := <-answers[i]
		if len(got.addrs) > 0 {
			return got.addrs, got.err
		}
		if failed == nil && got.err != nil && !notFound(got.err) {
			failed = &suffixFailed{
				name:   strings.TrimSuffix(name, "."),
				cause:  got.err,
				answer: err,
				short:  strings.Count(host, ".") < s.ndots,
				empty:  err == nil,
			}
		}
	}
	if failed == nil {
		return nil, err
	}
	if failed.empty {
		failed.answer = &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	return nil, failed
}
