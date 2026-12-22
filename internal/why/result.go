package why

import (
	"fmt"
	"io"
	"strings"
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
}

// Check is one step, with one line of evidence.
type Check struct {
	Name     string   `json:"name"`
	Status   Status   `json:"status"`
	Evidence string   `json:"evidence"`
	Details  []Detail `json:"details"`
}

// Result is everything found about a target.
type Result struct {
	Schema  int      `json:"schema"`
	Target  string   `json:"target"`
	Verdict string   `json:"verdict"`
	Notes   []string `json:"notes"`
	Checks  []Check  `json:"checks"`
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
	for _, c := range r.Checks {
		fmt.Fprintf(w, "%-6s%-7s%s\n", label(c.Status), c.Name, c.Evidence)
		if len(c.Details) > 1 {
			for _, d := range c.Details {
				fmt.Fprintf(w, "             %-6s%s  %s\n", label(d.Status), d.Address, d.Evidence)
			}
		}
	}
	fmt.Fprintf(w, "Verdict: %s\n", r.Verdict)
}

// clean makes text from the other end safe to print, in at most 200 characters.
func clean(s string) string { return Shorten(s, 200) }

// field makes text from the other end safe to put before more of the same line. What why adds
// there starts with "; ", so without semicolons it cannot be imitated, which redaction relies on.
func field(s string) string { return strings.ReplaceAll(clean(s), ";", ",") }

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
