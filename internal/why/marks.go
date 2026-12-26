// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Alex Lane (modem7)

package why

import (
	"regexp"
	"slices"
)

// why marks what identifies a network or a target as it writes it, so that redaction never has to
// find it again by its wording. Marks are control characters, which clean removes from anything that
// comes from outside, so they cannot be forged.
const (
	markAddr   = 'a' // an address
	markDevice = 'd' // a network device
	markError  = 'e' // error text, of which redaction keeps only the kind
	markHost   = 'h' // the target's name
	markMAC    = 'm' // a hardware address
	markName   = 'n' // any other name
)

var marked = regexp.MustCompile("\x01([a-z])([^\x02]*)\x02")

func mark(kind rune, s string) string { return "\x01" + string(kind) + s + "\x02" }

// unmark gives the checks as they are shown when nothing is redacted.
func unmark(checks []Check) []Check {
	out := slices.Clone(checks)
	for i := range out {
		out[i].Evidence = marked.ReplaceAllString(out[i].Evidence, "$2")
		out[i].Details = slices.Clone(out[i].Details)
		for j := range out[i].Details {
			out[i].Details[j].Evidence = marked.ReplaceAllString(out[i].Details[j].Evidence, "$2")
		}
	}
	return out
}
