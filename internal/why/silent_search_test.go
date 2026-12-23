package why

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// slowAnswer comes after a time, or never.
type slowAnswer struct {
	after  time.Duration
	silent bool
	limit  bool // it comes when the time runs out, in place of a timeout
	dnsAnswer
}

// slowNames is a resolver that answers by name, at once and "not found" unless listed, and counts what it
// is asked. As in Go, a name without a final dot stands for the whole search, so it is listed on its own.
type slowNames struct {
	answers map[string]slowAnswer
	mu      sync.Mutex
	asked   map[string]int // the "ip" lookups
}

func (r *slowNames) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	if network == "ip" {
		r.mu.Lock()
		if r.asked == nil {
			r.asked = map[string]int{}
		}
		r.asked[host]++
		r.mu.Unlock()
	}
	a, ok := r.answers[host]
	if !ok {
		a.err = &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	var answered <-chan time.Time
	if !a.silent && !a.limit {
		answered = time.After(a.after)
	}
	select {
	case <-answered:
		return a.addrs, a.err
	case <-ctx.Done():
		if a.limit {
			return a.addrs, a.err
		}
		return nil, &net.DNSError{Err: "i/o timeout", Name: host, IsTimeout: true}
	}
}

var silentName = slowAnswer{silent: true}

func TestSilentSearchName(t *testing.T) {
	const from = " (resolver 192.0.2.53)"
	full := "www.example.test"
	for _, c := range []struct {
		title, host string
		answers     map[string]slowAnswer
		evidence    string
	}{
		{"short", "nas", map[string]slowAnswer{"nas": silentName, "nas.b.test.": silentName},
			"the lookup timed out for nas.b.test" + from},
		{"short, all silent", "nas", map[string]slowAnswer{"nas": silentName, "nas.": silentName, "nas.a.test.": silentName,
			"nas.b.test.": silentName}, "the lookup timed out" + from},
		{"short, one search name answers", "nas", map[string]slowAnswer{"nas": silentName, "nas.": silentName, "nas.a.test.": silentName},
			"the lookup timed out for nas.a.test" + from},
		{"short, a later one has addresses", "nas", map[string]slowAnswer{"nas": silentName, "nas.a.test.": silentName,
			"nas.b.test.": {dnsAnswer: atSeven}}, "the lookup timed out for nas.a.test" + from},
		{"full, a later one has addresses", full, map[string]slowAnswer{full: silentName, full + ".a.test.": silentName,
			full + ".b.test.": {dnsAnswer: atSeven}}, "no such name" + from + "; the lookup failed for " + full + ".a.test"},
		{"short, only the bare name silent", "nas", map[string]slowAnswer{"nas": silentName, "nas.": silentName},
			"the lookup timed out" + from},
		{"short, the search name fails and the bare one is silent", "nas", map[string]slowAnswer{"nas": silentName,
			"nas.": silentName, "nas.a.test.": {dnsAnswer: misbehaving}}, "the lookup timed out" + from},
		{"full", full, map[string]slowAnswer{full: silentName, full + ".a.test.": silentName},
			"no such name" + from + "; the lookup failed for " + full + ".a.test"},
		{"full, one failed", full, map[string]slowAnswer{full: silentName, full + ".a.test.": {dnsAnswer: misbehaving},
			full + ".b.test.": silentName}, "no such name" + from + "; the lookup failed for " + full + ".a.test"},
		{"full, no addresses", full, map[string]slowAnswer{full: silentName, full + ".": {}, full + ".a.test.": silentName},
			"no addresses for the name" + from + "; the lookup failed for " + full + ".a.test"},
		{"full, all silent", full, map[string]slowAnswer{full: silentName, full + ".": silentName, full + ".a.test.": silentName,
			full + ".b.test.": silentName}, "the lookup timed out" + from},
		// The combined lookup can give what the bare name got in the moment the time runs out.
		{"full, not found at the limit", full, map[string]slowAnswer{full: {after: time.Second - 1, dnsAnswer: notThere},
			full + ".a.test.": silentName}, "no such name" + from + "; the lookup failed for " + full + ".a.test"},
	} {
		t.Run(c.title, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				env := fakeEnv()
				r := &slowNames{answers: c.answers}
				env.Lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
					return lookupIP(ctx, r, host, twoDomains)
				}
				start := time.Now()
				result := check(t, c.host, env)
				if got := find(result, "dns"); got.Evidence != c.evidence || got.Status != Fail {
					t.Errorf("got %s %q, want %q", got.Status, got.Evidence, c.evidence)
				}
				if took := time.Since(start); took > time.Second {
					t.Errorf("took %v with a limit of 1s", took)
				}
				target, _ := ParseTarget(c.host)
				if got := find(Redact(result, target), "dns").Evidence; strings.Contains(got, ".test") {
					t.Errorf("redacted: %q", got)
				}
			})
		})
	}
}

// Go can give "not found" in place of the timeout when the time runs out. What the names gave on their own
// decides then. synctest fails at once if the lookup hangs.
func TestNotFoundAtTheLimit(t *testing.T) {
	full := "www.example.test"
	for title, first := range map[string]slowAnswer{
		"just before": {after: time.Second - 1, dnsAnswer: notThere},
		"just after":  {limit: true, dnsAnswer: notThere},
	} {
		for _, c := range []struct {
			title, host string
			answers     map[string]slowAnswer
			evidence    string
		}{
			{"short, all silent", "nas", map[string]slowAnswer{"nas.": silentName, "nas.a.test.": silentName, "nas.b.test.": silentName},
				"the lookup timed out ("},
			{"short, only the bare name silent", "nas", map[string]slowAnswer{"nas.": silentName}, "the lookup timed out ("},
			{"short, a search name silent", "nas", map[string]slowAnswer{"nas.b.test.": silentName}, "the lookup timed out for nas.b.test ("},
			{"short, a search name fails", "nas", map[string]slowAnswer{"nas.a.test.": {dnsAnswer: misbehaving}},
				"the lookup failed for nas.a.test: "},
			{"short, nothing to blame", "nas", nil, "no such name (resolver 192.0.2.53)"},
			{"full, all silent", full, map[string]slowAnswer{full + ".": silentName, full + ".a.test.": silentName,
				full + ".b.test.": silentName}, "the lookup timed out ("},
			{"full, the bare name fails", full, map[string]slowAnswer{full + ".": {dnsAnswer: misbehaving}},
				"no such name (resolver 192.0.2.53)"},
			{"full, nothing to blame", full, nil, "no such name (resolver 192.0.2.53)"},
		} {
			t.Run(c.title+", "+title, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					r := &slowNames{answers: map[string]slowAnswer{c.host: first}}
					for name, a := range c.answers {
						r.answers[name] = a
					}
					env := fakeEnv()
					env.Lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
						return lookupIP(ctx, r, host, twoDomains)
					}
					got := find(check(t, c.host, env), "dns")
					if !strings.HasPrefix(got.Evidence, c.evidence) || strings.Contains(got.Evidence, ";") {
						t.Errorf("got %q, want %q", got.Evidence, c.evidence)
					}
				})
			})
		}
	}
}

var notThere = dnsAnswer{err: &net.DNSError{Err: "no such host", IsNotFound: true}}

// The names are asked for on their own only after half the time, and each once.
func TestSearchNamesAsked(t *testing.T) {
	listed := twoDomains
	listed.hosts = map[string]bool{"nas": true}
	each := map[string]int{"nas": 1, "nas.": 1, "nas.a.test.": 1, "nas.b.test.": 1}
	for _, c := range []struct {
		title string
		host  string
		list  searchList
		limit time.Duration
		first slowAnswer
		want  map[string]int
	}{
		{"answered before half", "nas", twoDomains, time.Second, slowAnswer{after: 400 * time.Millisecond, dnsAnswer: atSeven},
			map[string]int{"nas": 1}},
		{"answered after half", "nas", twoDomains, time.Second, slowAnswer{after: 600 * time.Millisecond, dnsAnswer: atSeven}, each},
		{"not found after half", "nas", twoDomains, time.Second, slowAnswer{after: 600 * time.Millisecond, dnsAnswer: notThere}, each},
		{"not found before half", "nas", twoDomains, time.Second, slowAnswer{dnsAnswer: notThere},
			map[string]int{"nas": 1, "nas.a.test.": 1, "nas.b.test.": 1}},
		{"no deadline", "nas", twoDomains, 0, slowAnswer{after: time.Hour, dnsAnswer: atSeven}, map[string]int{"nas": 1}},
		{"no search list", "nas", searchList{}, time.Second, silentName, map[string]int{"nas": 1}},
		{"in /etc/hosts", "nas", listed, time.Second, silentName, map[string]int{"nas": 1}},
		{"final dot", "nas.", twoDomains, time.Second, silentName, map[string]int{"nas.": 1}},
		{".onion", "x.onion", twoDomains, time.Second, silentName, map[string]int{"x.onion.": 1}},
	} {
		t.Run(c.title, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				first := c.host
				if first == "x.onion" {
					first += "."
				}
				r := &slowNames{answers: map[string]slowAnswer{first: c.first}}
				ctx := context.Background()
				if c.limit > 0 {
					var cancel context.CancelFunc
					ctx, cancel = context.WithTimeout(ctx, c.limit)
					defer cancel()
				}
				lookupIP(ctx, r, c.host, c.list)
				synctest.Wait()
				if len(r.asked) != len(c.want) {
					t.Errorf("asked %v, want %v", r.asked, c.want)
				}
				for name, n := range c.want {
					if r.asked[name] != n {
						t.Errorf("asked %v, want %v", r.asked, c.want)
						break
					}
				}
			})
		})
	}
}

// Addresses that came though the combined lookup timed out: ok, without the time.
func TestLateLookupIsNotTimed(t *testing.T) {
	for _, other := range []dnsAnswer{misbehaving, notThere, {}, atEight} {
		r := lookupFunc(func(_ context.Context, network string) ([]netip.Addr, error) {
			a := map[string]dnsAnswer{"ip": late, "ip4": atSeven, "ip6": other}[network]
			return a.addrs, a.err
		})
		env := compareEnv(fakeEnv(), nil, nil)
		env.Lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return lookupIP(ctx, r, host, searchList{})
		}
		env.LookupAt = func(ctx context.Context, _ netip.Addr, host string) ([]netip.Addr, error) {
			return lookupIP(ctx, r, host, searchList{})
		}
		result := check(t, "nas", env)
		c := find(result, "dns")
		want(t, c, OK, "nas -> 192.0.2.7")
		if c.timed || strings.Contains(c.Evidence, ";") {
			t.Errorf("timed %v, %q", c.timed, c.Evidence)
		}
		want(t, find(result, "compare"), OK, " agrees: 192.0.2.7")

		found, err := lookupIP(context.Background(), r, "nas", searchList{})
		var silent *silentType
		if !slices.Contains(found, atSeven.addrs[0]) || errors.As(err, &silent) {
			t.Errorf("got %v, %v", found, err)
		}
	}
}
