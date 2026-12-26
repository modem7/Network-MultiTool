// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Alex Lane (modem7)

package why

import (
	"net/netip"
	"testing"
)

func TestMoreMetadataRefused(t *testing.T) {
	for _, s := range []string{"fd00:c1::a9fe:a9fe", "fd00:42::42", "fd00:a9fe:a9fe::1"} {
		if !Refused(netip.MustParseAddr(s)) {
			t.Errorf("%s was not refused", s)
		}
	}
}

func TestAllowNonASCII(t *testing.T) {
	for _, list := range []string{"kube", "*"} {
		a, _ := ParseAllow(list)
		if a.Host("\u212Aube") == nil {
			t.Errorf("%s allowed a Kelvin sign", list)
		}
	}
}

func TestParseAllowMistakes(t *testing.T) {
	for _, s := range []string{"10.0.0.256", "192.168.1", "10.0.0.0-10.0.0.255", ".168.1", "::ffff:10.0.0.0/104"} {
		if _, err := ParseAllow(s); err == nil {
			t.Errorf("%q was accepted", s)
		}
	}
}

func TestShortenDropsVariationSelectors(t *testing.T) {
	if got := Shorten("a\ufe01b\U000E0101c", 10); got != "abc" {
		t.Errorf("%q", got)
	}
}
