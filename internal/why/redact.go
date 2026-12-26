// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Alex Lane (modem7)

package why

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// tlsAlerts are the texts crypto/tls gives for an alert, and "alert" for one it has no name for. Only
// these are kept: error text can begin with words a server chose. A text that begins another comes after it.
const tlsAlerts = `close notify|unexpected message|bad record MAC|decryption failed|record overflow|` +
	`decompression failure|handshake failure|bad certificate status response|bad certificate hash value|` +
	`bad certificate|unsupported certificate|revoked certificate|expired certificate|` +
	`unknown certificate authority|unknown certificate|illegal parameter|access denied|error decoding message|` +
	`error decrypting message|export restriction|protocol version not supported|insufficient security level|` +
	`internal error|inappropriate fallback|user canceled|no renegotiation|missing extension|` +
	`unsupported extension|certificate unobtainable|unrecognized name|unknown PSK identity|` +
	`certificate required|no application protocol|encrypted client hello required|alert`

var (
	kinds = regexp.MustCompile(`(?i)no answer in time|connection refused|connection reset by peer|broken pipe|i/o timeout|` +
		`network (is )?unreachable|no route to host|host is unreachable|server misbehaving|unexpected EOF|EOF$|` +
		`first record does not look like a TLS handshake|protocol version not supported|^remote error: tls: (` + tlsAlerts + `)|` +
		`unsupported protocol version|server gave HTTP response to HTTPS client|malformed HTTP|permission denied`)
	sharedNet = netip.MustParsePrefix("100.64.0.0/10")
)

type redactor struct {
	names map[string]string
	count map[string]int
}

// name gives one value the same placeholder every time.
func (x *redactor) name(kind, value string) string {
	if p, ok := x.names[kind+" "+value]; ok {
		return p
	}
	x.count[kind]++
	p := fmt.Sprintf("%s-%d", kind, x.count[kind])
	x.names[kind+" "+value] = p
	return p
}

// address keeps what says nothing about the network. The zone is a device name, so it goes.
func (x *redactor) address(s string) string {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return "hidden"
	}
	a = a.Unmap().WithZone("")
	kind := "public-ip"
	switch {
	case a.IsLoopback() || a.IsUnspecified():
		return a.String()
	case a.IsLinkLocalUnicast():
		kind = "link-local-ip"
	case a.IsPrivate() || sharedNet.Contains(a):
		kind = "private-ip"
	}
	return x.name(kind, a.String())
}

// evidence replaces each marked part; host is what the target is called in this result.
func (x *redactor) evidence(s, host string) string {
	return marked.ReplaceAllStringFunc(s, func(m string) string {
		part := marked.FindStringSubmatch(m)
		switch kind, value := rune(part[1][0]), part[2]; kind {
		case markAddr:
			return x.address(value)
		case markDevice:
			return x.name("dev", value)
		case markMAC:
			return x.name("mac", value)
		case markHost:
			return host
		case markError:
			// The kinds are matched without case, so keep the text as it was written.
			if found := kinds.FindString(value); found != "" {
				return found
			}
			return "details hidden"
		}
		return "hidden"
	})
}

// host is the placeholder for the target's name or address.
func (x *redactor) host(t Target) string {
	if _, err := netip.ParseAddr(t.Host); err == nil {
		return x.address(t.Host)
	}
	return "host-1"
}

// target is rebuilt from placeholders, so nothing of the one given can slip through.
func target(t Target, host string) string {
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	port := ""
	if t.URL != nil {
		port = t.URL.Port()
	} else if t.Port != 0 {
		port = strconv.Itoa(t.Port)
	}
	if port != "" {
		host += ":" + port
	}
	if t.URL != nil {
		return t.URL.Scheme + "://" + host
	}
	return host
}

// checks redacts a copy of marked checks.
func (x *redactor) checks(marked []Check, host string) []Check {
	out := slices.Clone(marked)
	for i := range out {
		c := &out[i]
		c.Details = slices.Clone(c.Details)
		for j := range c.Details {
			d := &c.Details[j]
			if d.Address != "" {
				d.Address = x.address(d.Address)
			}
			d.Evidence = x.evidence(d.Evidence, host)
		}
		c.Evidence = x.evidence(c.Evidence, host)
	}
	return out
}

// Redact swaps what identifies the network or the target for placeholders, to make a result fit to share.
// It works from the marked checks that Run keeps, and the verdict is worked out again from the
// redacted ones, so it holds nothing they do not.
func Redact(r Result, t Target) Result {
	x := &redactor{names: map[string]string{}, count: map[string]int{}}
	host := x.host(t)
	r.Target = target(t, host)
	r.Checks = x.checks(r.marked, host)
	r.Verdict = strings.TrimSpace(verdict(r, t))
	return r
}
