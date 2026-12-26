// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Alex Lane (modem7)

package why

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestParseAllow(t *testing.T) {
	for _, s := range []string{"", " , "} {
		if a, err := ParseAllow(s); err != nil || !a.Empty() {
			t.Errorf("%q: %v %v", s, a, err)
		}
	}
	for _, s := range []string{"10.0.0.0/33", "a b/c", "http://nas", "*.*", "nas:443", ".", "*.", "-x y:z", "a..b"} {
		if _, err := ParseAllow(s); err == nil {
			t.Errorf("%q was accepted", s)
		}
	}
}

func TestAllowHost(t *testing.T) {
	a, err := ParseAllow("nas .home.lan,*.lab 10.0.0.0/8 192.0.2.7")
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"nas", "NAS.", "a.home.lan", "b.a.HOME.lan.", "x.lab", "10.1.2.3", "192.0.2.7", "::ffff:10.1.2.3"} {
		if err := a.Host(h); err != nil {
			t.Errorf("%s: %v", h, err)
		}
	}
	for _, h := range []string{"home.lan", "evilhome.lan", "a.home.lan.evil.com", "nas2", "lab", "11.0.0.1", "192.0.2.8", "fe80::1%eth0", ""} {
		if a.Host(h) == nil {
			t.Errorf("%s was allowed", h)
		}
	}
}

func TestAllowStar(t *testing.T) {
	a, _ := ParseAllow("*")
	for _, h := range []string{"example.com", "203.0.113.1"} {
		if err := a.Host(h); err != nil {
			t.Errorf("%s: %v", h, err)
		}
	}
}

func TestEmptyAllow(t *testing.T) {
	var a Allow
	for _, h := range []string{"nas", "10.0.0.1"} {
		if err := a.Host(h); err == nil || !strings.Contains(err.Error(), "WHY_ALLOW") {
			t.Errorf("%s: %v", h, err)
		}
	}
}

func TestRefused(t *testing.T) {
	for _, s := range []string{"169.254.169.254", "169.254.170.2", "fe80::1", "fe80::1%eth0", "fd00:ec2::254", "fd20:ce::254",
		"100.100.100.200", "168.63.129.16", "192.0.0.192", "0.0.0.0", "::", "224.0.0.1", "ff02::1",
		"::ffff:169.254.169.254", "64:ff9b::a9fe:a9fe", "64:ff9b:1::a9fe:a9fe",
		"fd00:ec2::23", "64:ff9b:1:a9fe:a9:fe00::", "64:ff9b:1:a9:fea9:fe00::", "64:ff9b:1::808:808"} {
		if !Refused(netip.MustParseAddr(s)) {
			t.Errorf("%s was not refused", s)
		}
	}
	for _, s := range []string{"127.0.0.1", "10.0.0.1", "::1", "fd00::1", "100.100.100.201", "64:ff9b::808:808"} {
		if Refused(netip.MustParseAddr(s)) {
			t.Errorf("%s was refused", s)
		}
	}
}

func TestParseServers(t *testing.T) {
	got, err := ParseServers(" 192.0.2.53,2001:db8::53\t::ffff:192.0.2.53 127.0.0.1 ")
	want := []netip.Addr{netip.MustParseAddr("192.0.2.53"), netip.MustParseAddr("2001:db8::53"), netip.MustParseAddr("127.0.0.1")}
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("%v %v", got, err)
	}
	if got, err := ParseServers(""); err != nil || len(got) != 0 {
		t.Errorf("empty: %v %v", got, err)
	}
	for _, bad := range []string{"dns.example", "192.0.2.0/24", "*", "192.0.2.53:53", "2001:db8::53%eth0",
		"169.254.169.254", "fe80::1%eth0", "::ffff:169.254.169.254", "fd00:ec2::253", "168.63.129.16", "224.0.0.1", "0.0.0.0"} {
		if got, err := ParseServers("192.0.2.53 " + bad); err == nil {
			t.Errorf("%s: accepted as %v", bad, got)
		}
	}
}
