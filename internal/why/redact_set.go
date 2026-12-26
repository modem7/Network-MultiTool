// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Alex Lane (modem7)

package why

import (
	"net/netip"
	"slices"
	"strings"
)

// Redactor redacts several results with one set of placeholders, so that the same address or name
// reads the same in all of them. It is not safe for concurrent use.
type Redactor struct{ x *redactor }

// NewRedactor starts an empty set of placeholders.
func NewRedactor() *Redactor {
	return &Redactor{&redactor{names: map[string]string{}, count: map[string]int{}}}
}

// host is the placeholder for the target's name or address.
func (s *Redactor) host(t Target) string {
	if _, err := netip.ParseAddr(t.Host); err == nil {
		return s.x.address(t.Host)
	}
	return s.x.name("host", strings.ToLower(t.Host))
}

// Target is the target as a redacted result shows it, for use before there is a result.
func (s *Redactor) Target(t Target) string { return target(t, s.host(t)) }

// Redact is like the function Redact, with the placeholders of this set.
func (s *Redactor) Redact(r Result, t Target) Result {
	host := s.host(t)
	r.Target = target(t, host)
	r.Checks = slices.Clone(r.marked)
	for i := range r.Checks {
		c := &r.Checks[i]
		c.Details = slices.Clone(c.Details)
		for j := range c.Details {
			d := &c.Details[j]
			d.Address = s.x.address(d.Address)
			d.Evidence = s.x.evidence(d.Evidence, host)
		}
		c.Evidence = s.x.evidence(c.Evidence, host)
	}
	r.Verdict = strings.TrimSpace(verdict(r, t))
	return r
}
