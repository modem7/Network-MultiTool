// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Alex Lane (modem7)

package why

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestParseSearch(t *testing.T) {
	for _, c := range []struct {
		conf, hostname string
		domains        []string
		ndots          int
	}{
		{"", "box.lan.test", nil, 0},
		{"search a.test b.test\n", "box.lan.test", []string{"a.test", "b.test"}, 1},
		{"search a.test. .\n", "", []string{"a.test"}, 1},
		{"search a.test b.test\ndomain c.test\n", "", []string{"c.test"}, 1},
		{"domain c.test\nsearch a.test b.test\n", "", []string{"a.test", "b.test"}, 1},
		{"search a.test\ndomain\n", "", []string{"a.test"}, 1},
		{"#search a.test\n; search b.test\nnameserver 192.0.2.1\n", "box", nil, 1},
		{"nameserver 192.0.2.1\n", "box.lan.test", []string{"lan.test"}, 1},
		{"search a.test\nsearch\n", "box.lan.test.", []string{"lan.test"}, 1},
		{"nameserver 192.0.2.1\n", "box.", nil, 1},
		{"search a.test\noptions edns0 ndots:5\n", "", []string{"a.test"}, 5},
		{"search a.test\noptions ndots:99\n", "", []string{"a.test"}, 15},
		{"search a.test\noptions ndots:99999999999999999999\n", "", []string{"a.test"}, 15},
		{"search a.test\noptions ndots:-1\n", "", []string{"a.test"}, 0},
		{"search a.test\noptions ndots:2x\n", "", []string{"a.test"}, 2},
	} {
		got := parseSearch(c.conf, c.hostname)
		if !slices.Equal(got.domains, c.domains) || got.ndots != c.ndots {
			t.Errorf("%q on %q: got %q, ndots %d, want %q, %d", c.conf, c.hostname, got.domains, got.ndots, c.domains, c.ndots)
		}
	}
}

func TestSearchNames(t *testing.T) {
	s := searchList{domains: []string{"a.test", "b.test"}, ndots: 1}
	listed := s
	listed.hosts = map[string]bool{"nas.a.test": true}
	for _, c := range []struct {
		list searchList
		host string
		want []string
	}{
		{s, "nas", []string{"nas.a.test.", "nas.b.test."}},
		{s, "www.example.test", []string{"www.example.test.a.test.", "www.example.test.b.test."}},
		{s, "nas.", nil},
		{s, "a..b", nil},
		{listed, "NAS", []string{"NAS.b.test."}},
		{searchList{domains: []string{"", "a_b!", "x.onion", "b.test"}}, "nas", []string{"nas.b.test."}},
		{searchList{}, "nas", nil},
	} {
		if got := c.list.names(c.host); !slices.Equal(got, c.want) {
			t.Errorf("%s with %q: got %q, want %q", c.host, c.list.domains, got, c.want)
		}
	}
}

type dnsAnswer struct {
	addrs []netip.Addr
	err   error
}

// nameLookup is a resolver that answers by name, whatever the type. Any other name is not found.
type nameLookup map[string]dnsAnswer

func (l nameLookup) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if a, ok := l[host]; ok {
		return a.addrs, a.err
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

var (
	misbehaving = dnsAnswer{err: &net.DNSError{Err: "server misbehaving", Name: "nas.a.test.", Server: "192.0.2.53:53"}}
	late        = dnsAnswer{err: &net.DNSError{Err: "i/o timeout", Name: "nas.a.test.", IsTimeout: true}}
	atSeven     = dnsAnswer{addrs: []netip.Addr{netip.MustParseAddr("192.0.2.7")}}
	atEight     = dnsAnswer{addrs: []netip.Addr{netip.MustParseAddr("192.0.2.8")}}
	twoDomains  = searchList{domains: []string{"a.test", "b.test"}, ndots: 1}
)

func TestSuffixFailure(t *testing.T) {
	for _, c := range []struct {
		title, host  string
		r            nameLookup
		name         string
		short, empty bool
	}{
		{"short", "nas", nameLookup{"nas.a.test.": misbehaving}, "nas.a.test", true, false},
		{"the first failure counts", "nas", nameLookup{"nas.a.test.": misbehaving, "nas.b.test.": late}, "nas.a.test", true, false},
		{"the second domain", "nas", nameLookup{"nas.b.test.": late}, "nas.b.test", true, false},
		{"full", "www.example.test", nameLookup{"www.example.test.a.test.": misbehaving}, "www.example.test.a.test", false, false},
		{"full and empty", "www.example.test", nameLookup{"www.example.test": {}, "www.example.test.a.test.": misbehaving},
			"www.example.test.a.test", false, true},
	} {
		got, err := lookupIP(context.Background(), c.r, c.host, twoDomains)
		var failed *suffixFailed
		if !errors.As(err, &failed) || len(got) != 0 {
			t.Errorf("%s: got %v, %v", c.title, got, err)
			continue
		}
		if failed.name != c.name || failed.short != c.short || failed.empty != c.empty || !notFound(failed.answer) {
			t.Errorf("%s: got %+v", c.title, *failed)
		}
		if notFound(err) == c.short {
			t.Errorf("%s: not found is %v", c.title, notFound(err))
		}
	}

	r := nameLookup{"nas.a.test.": misbehaving, "nas.b.test.": atSeven}
	if got, err := lookupIP(context.Background(), r, "nas", twoDomains); err != nil || !slices.Equal(got, atSeven.addrs) {
		t.Errorf("one has addresses: got %v, %v", got, err)
	}
	r = nameLookup{"nas.a.test.": atEight, "nas.b.test.": atSeven}
	if got, err := lookupIP(context.Background(), r, "nas", twoDomains); err != nil || !slices.Equal(got, atEight.addrs) {
		t.Errorf("both have addresses: got %v, %v", got, err)
	}

	var failed *suffixFailed
	if _, err := lookupIP(context.Background(), nameLookup{}, "nas", twoDomains); !notFound(err) || errors.As(err, &failed) {
		t.Errorf("all not found: got %v", err)
	}
	if got, err := lookupIP(context.Background(), nameLookup{"nas": {}}, "nas", twoDomains); err != nil || len(got) != 0 {
		t.Errorf("empty, the rest not found: got %v, %v", got, err)
	}
	if _, err := lookupIP(context.Background(), nameLookup{"nas": late}, "nas", twoDomains); err != late.err {
		t.Errorf("the name itself timed out: got %v", err)
	}
}

// suffixSilent finds only nas.a.test, with no answer to its IPv6 question.
type suffixSilent struct{}

func (suffixSilent) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	if host != "nas.a.test." {
		return nameLookup{}.LookupNetIP(ctx, network, host)
	}
	if network == "ip4" {
		return atSeven.addrs, nil
	}
	return nil, late.err
}

func TestSuffixSilentType(t *testing.T) {
	got, err := lookupIP(context.Background(), suffixSilent{}, "nas", twoDomains)
	var silent *silentType
	if !errors.As(err, &silent) || !slices.Equal(got, atSeven.addrs) {
		t.Errorf("got %v, %v", got, err)
	}
}

// Through lookupVia and Go's own resolver: the name is not found, and with a.test added one type fails.
func TestSuffixOneTypeFails(t *testing.T) {
	for _, pair := range [][2]string{{servfailInATest, empty}, {empty, servfailInATest}} {
		server := typedDNS(t, pair[0], pair[1])
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		got, err := lookupVia(ctx, server, "nas", searchList{domains: []string{"a.test"}, ndots: 1})
		cancel()
		var failed *suffixFailed
		if !errors.As(err, &failed) || failed.name != "nas.a.test" || !failed.short || notFound(err) {
			t.Errorf("A %s, AAAA %s: got %v, %v", pair[0], pair[1], got, err)
		}
	}
}

func TestSuffixEvidence(t *testing.T) {
	const down, gone = "The lookup failed.", "The name does not resolve."
	for _, c := range []struct {
		host             string
		r                nameLookup
		evidence, answer string
	}{
		{"nas", nameLookup{"nas.a.test.": late}, "the lookup timed out for nas.a.test (resolver 192.0.2.53)", down},
		{"nas", nameLookup{"nas.a.test.": misbehaving},
			"the lookup failed for nas.a.test: lookup nas.a.test. on 192.0.2.53:53: server misbehaving (resolver 192.0.2.53)", down},
		{"www.example.test", nameLookup{"www.example.test.a.test.": misbehaving},
			"no such name (resolver 192.0.2.53); the lookup failed for www.example.test.a.test", gone},
		{"www.example.test", nameLookup{"www.example.test": {}, "www.example.test.a.test.": misbehaving},
			"no addresses for the name (resolver 192.0.2.53); the lookup failed for www.example.test.a.test", down},
	} {
		env := fakeEnv()
		env.Lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return lookupIP(ctx, c.r, host, twoDomains)
		}
		r := check(t, c.host, env)
		dns := find(r, "dns")
		want(t, dns, Fail)
		if dns.Evidence != c.evidence {
			t.Errorf("%s: got %q, want %q", c.host, dns.Evidence, c.evidence)
		}
		if !strings.Contains(r.Verdict, c.answer) {
			t.Errorf("%s: verdict %q lacks %q", c.host, r.Verdict, c.answer)
		}
		target, _ := ParseTarget(c.host)
		out, err := json.Marshal(Redact(r, target))
		if err != nil || strings.Contains(string(out), "a.test") {
			t.Errorf("%s: redacted: %s, %v", c.host, out, err)
		}
	}
}

// The name itself is not there, so a second server that says so agrees.
func TestSuffixCompare(t *testing.T) {
	r := nameLookup{"www.example.test.a.test.": misbehaving, "nas.a.test.": misbehaving}
	env := fakeEnv()
	env.Compare = netip.MustParseAddr(other)
	env.Lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
		return lookupIP(ctx, r, host, twoDomains)
	}
	env.LookupAt = func(ctx context.Context, _ netip.Addr, host string) ([]netip.Addr, error) {
		return lookupIP(ctx, r, host, twoDomains)
	}
	want(t, find(check(t, "www.example.test", env), "compare"), OK, other+" agrees: no such name")
	c := find(check(t, "nas", env), "compare")
	want(t, c, Warn, other+" could not be asked: server misbehaving")
}
