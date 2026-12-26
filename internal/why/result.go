// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Alex Lane (modem7)

package why

import (
	"fmt"
	"io"
	"net/netip"
	"strings"
	"time"
	"unicode"
)

// Status of one check.
type Status string

const (
	OK   Status = "ok"
	Warn Status = "warn"
	Fail Status = "fail"
	Skip Status = "skip"
)

// Detail is the outcome for one address.
type Detail struct {
	Address  string `json:"address"`
	Status   Status `json:"status"`
	Evidence string `json:"evidence"`

	took  time.Duration // how long the probe took, when timed
	timed bool          // the probe succeeded, so took means something
}

// Check is one step, with one line of evidence.
type Check struct {
	Name     string   `json:"name"`
	Status   Status   `json:"status"`
	Evidence string   `json:"evidence"`
	Details  []Detail `json:"details"`

	took  time.Duration // how long the step took, when timed
	timed bool
	to    netip.Addr // of http: the address the request went to

	passed, link int // of an mtu warning: the largest ping that got through, and the MTU it is below
}

// Result is everything found about a target.
type Result struct {
	Schema  int      `json:"schema"`
	Target  string   `json:"target"`
	Verdict string   `json:"verdict"`
	Notes   []string `json:"notes"`
	Checks  []Check  `json:"checks"`

	marked  []Check // Checks with their marks, for Redact
	proxied bool    // tested through a proxy
}

// ExitCode is 1 when a check failed.
func (r Result) ExitCode() int {
	for _, c := range r.Checks {
		if c.Status == Fail {
			return 1
		}
	}
	return 0
}

func label(s Status) string {
	if s == Fail {
		return "FAIL"
	}
	return string(s)
}

// WriteText prints the result for a person.
func WriteText(w io.Writer, r Result) {
	for _, n := range r.Notes {
		fmt.Fprintf(w, "note  %s\n", n)
	}
	width := 7 // of the name column, with a space after the longest name
	for _, c := range r.Checks {
		width = max(width, len(c.Name)+1)
	}
	for _, c := range r.Checks {
		fmt.Fprintf(w, "%-6s%-*s%s\n", label(c.Status), width, c.Name, c.Evidence)
		if len(c.Details) > 1 {
			for _, d := range c.Details {
				fmt.Fprintf(w, "%*s%-6s%s  %s\n", 6+width, "", label(d.Status), d.Address, d.Evidence)
			}
		}
	}
	fmt.Fprintf(w, "Verdict: %s\n", r.Verdict)
}

// clean makes text from the other end safe to print, in at most 200 characters.
func clean(s string) string { return Shorten(s, 200) }

// Shorten removes control and format characters and keeps at most max characters.
func Shorten(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp, unicode.Variation_Selector) {
			return -1
		}
		return r
	}, s)
	if r := []rune(s); len(r) > max {
		return string(r[:max])
	}
	return s
}
