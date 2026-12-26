// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Alex Lane (modem7)

package why

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"unicode"
)

// Allow says what an agent may test. The zero value allows nothing.
type Allow struct {
	all      bool
	names    []string
	suffixes []string // each begins with a dot
	ranges   []netip.Prefix
}

const allowHelp = "set WHY_ALLOW to names (nas), suffixes (.home.lan), ranges (10.0.0.0/8) or * for any target"

// entries splits a list setting at commas and spaces.
func entries(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\n' })
}

// ParseServers reads WHY_COMPARE_DNS, the DNS servers an agent may have a name compared at.
func ParseServers(s string) ([]netip.Addr, error) {
	var servers []netip.Addr
	for _, e := range entries(s) {
		a, err := netip.ParseAddr(e)
		switch {
		case err == nil && Refused(a):
			return nil, fmt.Errorf("%q is a link-local, metadata or other address that is never used here", clean(e))
		case err != nil || a.Zone() != "":
			return nil, fmt.Errorf("%q is not an IP address", clean(e))
		}
		if a = a.Unmap(); !slices.Contains(servers, a) {
			servers = append(servers, a)
		}
	}
	return servers, nil
}

// ParseAllow reads WHY_ALLOW: entries separated by commas or spaces.
func ParseAllow(s string) (Allow, error) {
	var a Allow
	for _, e := range entries(s) {
		if e == "*" {
			a.all = true
			continue
		}
		if p, err := netip.ParsePrefix(e); err == nil && !p.Addr().Is4In6() {
			a.ranges = append(a.ranges, p.Masked())
			continue
		}
		if ip, err := netip.ParseAddr(e); err == nil && ip.Zone() == "" {
			a.ranges = append(a.ranges, netip.PrefixFrom(ip.Unmap(), ip.Unmap().BitLen()))
			continue
		}
		name := normalise(strings.TrimPrefix(e, "*"))
		if rest, ok := strings.CutPrefix(name, "."); ok && isName(rest) {
			a.suffixes = append(a.suffixes, name)
		} else if !strings.HasPrefix(e, "*") && isName(name) {
			a.names = append(a.names, name)
		} else {
			return Allow{}, fmt.Errorf("%q is not a name, suffix or range; %s", clean(e), allowHelp)
		}
	}
	return a, nil
}

func normalise(name string) string { return strings.TrimSuffix(strings.ToLower(name), ".") }

// isName also turns down a last label that is all digits: that is a mistyped address, not a name.
func isName(s string) bool {
	labels := strings.Split(s, ".")
	for _, label := range labels {
		if label == "" || strings.Trim(label, "abcdefghijklmnopqrstuvwxyz0123456789-_") != "" {
			return false
		}
	}
	return strings.Trim(labels[len(labels)-1], "0123456789") != ""
}

// Empty reports whether nothing is allowed.
func (a Allow) Empty() bool { return a.Size() == 0 }

// Size is the number of entries.
func (a Allow) Size() int {
	n := len(a.names) + len(a.suffixes) + len(a.ranges)
	if a.all {
		n++
	}
	return n
}

// Host says whether a name, or an address written as such, may be tested.
func (a Allow) Host(host string) error {
	if a.Empty() {
		return errors.New("nothing may be tested yet: " + allowHelp)
	}
	// Lower-casing turns some other letters into ASCII ones, so those are turned down first.
	if strings.ContainsFunc(host, func(r rune) bool { return r > unicode.MaxASCII }) {
		return errors.New("write an international name in its xn-- form")
	}
	if a.all && host != "" {
		return nil
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Zone() == "" && slices.ContainsFunc(a.ranges, func(p netip.Prefix) bool { return p.Contains(ip.Unmap()) }) {
			return nil
		}
	} else if name := normalise(host); slices.Contains(a.names, name) ||
		slices.ContainsFunc(a.suffixes, func(s string) bool { return strings.HasSuffix(name, s) && isName(name) }) {
		return nil
	}
	return fmt.Errorf("%q is not in WHY_ALLOW, which the person who set up this server controls; %s", clean(host), allowHelp)
}

// metadata holds the addresses, beyond link-local ones, where clouds serve credentials.
var metadata = []netip.Addr{
	netip.MustParseAddr("fd20:ce::254"), netip.MustParseAddr("100.100.100.200"),
	netip.MustParseAddr("168.63.129.16"), netip.MustParseAddr("192.0.0.192"),
	// Oracle, Scaleway and Akamai over IPv6.
	netip.MustParseAddr("fd00:c1::a9fe:a9fe"), netip.MustParseAddr("fd00:42::42"), netip.MustParseAddr("fd00:a9fe:a9fe::1"),
}

// refusedRanges are refused whole. fd00:ec2::/32 is AWS's instance services (metadata, pod identity, DNS, time).
// 64:ff9b:1::/48 is local NAT64, which can carry an IPv4 address at several positions, so none of it is trusted.
var refusedRanges = []netip.Prefix{netip.MustParsePrefix("fd00:ec2::/32"), netip.MustParsePrefix("64:ff9b:1::/48")}

// The well-known NAT64 prefix, whose last four bytes are an IPv4 address.
var nat64 = netip.MustParsePrefix("64:ff9b::/96")

// Refused reports an address an agent may never reach.
func Refused(a netip.Addr) bool {
	a = a.WithZone("").Unmap()
	if slices.ContainsFunc(refusedRanges, func(p netip.Prefix) bool { return p.Contains(a) }) {
		return true
	}
	if nat64.Contains(a) {
		b := a.As16()
		a = netip.AddrFrom4([4]byte(b[12:]))
	}
	return a.IsLinkLocalUnicast() || a.IsMulticast() || a.IsUnspecified() || slices.Contains(metadata, a)
}
