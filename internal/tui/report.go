// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Alex Lane (modem7)

package tui

import (
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/modem7/Network-MultiTool/internal/why"
)

// Report prints the board and what is wrong with each row, to stay on the screen after quitting.
func (m *Model) Report(w io.Writer) {
	if len(m.rows) == 0 {
		return
	}
	l := m.fit(1000)
	fmt.Fprintf(w, "why tui: %s\n%s\n", m.summary(), l.header())
	var wrong []string
	for _, r := range m.rows {
		if r.running {
			fmt.Fprintf(w, "  %s not finished\n", pad(r.label, l.target))
			continue
		}
		fmt.Fprintln(w, strings.TrimRight(l.row("  ", r, false), " "))
		bad := func(c why.Check) bool { return c.Status == why.Fail || c.Status == why.Warn }
		if slices.ContainsFunc(r.result.Checks, bad) {
			wrong = append(wrong, r.label+": "+r.result.Verdict)
		}
	}
	for _, s := range wrong {
		fmt.Fprintln(w, s)
	}
}

// ExitCode is 1 when the last completed run of any row failed.
func (m *Model) ExitCode() int {
	for _, r := range m.rows {
		if r.done && r.result.ExitCode() == 1 {
			return 1
		}
	}
	return 0
}
