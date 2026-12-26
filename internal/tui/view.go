// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Alex Lane (modem7)

package tui

import (
	"fmt"
	"strings"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"
	"github.com/modem7/Network-MultiTool/internal/why"
)

var (
	columns = []string{"dns", "route", "tcp", "tls", "http"}
	colours = map[why.Status]lipgloss.Style{
		why.OK:   lipgloss.NewStyle().Foreground(lipgloss.Color("2")),
		why.Warn: lipgloss.NewStyle().Foreground(lipgloss.Color("3")),
		why.Fail: lipgloss.NewStyle().Foreground(lipgloss.Color("1")).Bold(true),
	}
)

// layout is the width of the table's columns.
type layout struct {
	target, cell int
	time         bool
}

// fit shortens the target column first, then drops the time, then narrows the cells.
func (m *Model) fit(width int) layout {
	longest := len("target")
	for _, r := range m.rows {
		longest = max(longest, ansi.StringWidth(r.label))
	}
	l := layout{cell: 7, time: true}
	room := func() int { return width - 3 - len(columns)*l.cell }
	if l.target = min(longest, room()-8); l.target >= min(longest, 8) {
		return l
	}
	l.time = false
	if l.target = min(longest, room()); l.target >= min(longest, 8) {
		return l
	}
	l.cell = 6
	l.target = max(min(longest, room()), 4)
	return l
}

func pad(s string, width int) string {
	return s + strings.Repeat(" ", max(width-ansi.StringWidth(s), 0))
}

func (l layout) header() string {
	s := "  " + pad("target", l.target) + " "
	for _, c := range columns {
		s += pad(c, l.cell)
	}
	if l.time {
		s += "checked"
	}
	return s
}

// shorten drops the scheme before cutting, so that rows can still be told apart.
func shorten(label string, width int) string {
	if ansi.StringWidth(label) > width {
		if _, rest, found := strings.Cut(label, "://"); found {
			label = rest
		}
	}
	return ansi.Truncate(label, width, "…")
}

func (l layout) row(cursor string, r *row, color bool) string {
	s := cursor + pad(shorten(r.label, l.target), l.target) + " "
	for _, name := range columns {
		text := "-"
		var style lipgloss.Style
		if r.running {
			text = "..."
		} else {
			if c, changed, ran := r.cell(name); ran {
				text = string(c.Status)
				if c.Status == why.Fail {
					text = "FAIL"
				}
				if changed {
					text += "*"
				}
				if color {
					style = colours[c.Status]
				}
			}
		}
		s += style.Render(text) + pad("", l.cell-len(text))
	}
	if l.time && r.done && !r.running {
		s += r.at.Format("15:04:05")
	}
	return s
}

// cell gives the check a column shows, and whether anything behind the column changed. STARTTLS has no
// column of its own: its failure, or its warning unless tls failed, shows as tls, which it runs before.
func (r *row) cell(column string) (shown why.Check, changed, ran bool) {
	for _, c := range r.result.Checks {
		if c.Name != column && (column != "tls" || c.Name != "starttls") {
			continue
		}
		changed, ran = changed || r.changed(c), true
		if shown.Status != why.Fail && (shown.Status != why.Warn || c.Status == why.Fail) {
			shown = c
		}
	}
	return shown, changed, ran
}

func failedAt(r *row) string {
	for _, c := range r.result.Checks {
		if c.Status == why.Fail {
			return c.Name
		}
	}
	return ""
}

// summary counts the failures, and names the check only when they all fail first at the same one.
func (m *Model) summary() string {
	failing, testing, common := 0, 0, ""
	same := true
	for _, r := range m.rows {
		if r.running {
			testing++
		} else if at := failedAt(r); at != "" {
			failing++
			same = same && (common == "" || common == at)
			common = at
		}
	}
	s := fmt.Sprintf("%d of %d targets fail", failing, len(m.rows))
	if failing >= 2 && same {
		s += " at " + common
	}
	if testing > 0 {
		s += fmt.Sprintf(", %d testing", testing)
	}
	return s
}

func wrap(s string, width int) []string {
	return strings.Split(ansi.Wrap(s, max(width, 1), ""), "\n")
}

func (m *Model) boardLines() []string {
	title := "why tui"
	if len(m.rows) > 0 {
		s := m.summary()
		title += pad("", max(min(m.width, 80)-len(title)-len(s), 1)) + s
	}
	lines := []string{title}

	var below, keys []string
	switch {
	case m.mode == adding:
		below = wrap("add target: "+m.input+"_", m.width)
		if m.wrong != "" {
			below = append(below, wrap(m.wrong, m.width)...)
		}
		keys = wrap("enter add  esc cancel", m.width)
	default:
		if len(m.rows) > 0 {
			switch r := m.rows[m.sel]; {
			case r.running:
				below = []string{"testing..."}
			case r.done:
				below = wrap("Verdict: "+r.result.Verdict, m.width)
			}
		}
		keys = wrap("a add  d delete  r rerun  R rerun all  enter details  q quit", m.width)
	}

	if len(m.rows) == 0 {
		lines = append(lines, wrap("No targets yet. Press a to add one.", m.width)...)
		return append(append(lines, below...), keys...)
	}

	l := m.fit(m.width)
	lines = append(lines, l.header())
	// The verdict gives way to the rows, and the rows to the keys.
	below = below[:max(min(len(below), m.height-len(lines)-len(keys)-1), 0)]
	visible := max(m.height-len(lines)-len(below)-len(keys), 1)
	top := max(m.sel-visible+1, 0)
	for i := top; i < len(m.rows) && i < top+visible; i++ {
		cursor := "  "
		if i == m.sel {
			cursor = "> "
		}
		lines = append(lines, l.row(cursor, m.rows[i], m.color))
	}
	return append(append(lines, below...), keys...)
}

// details is what "why TARGET" prints for the selected row, with what changed.
func (m *Model) details() []string {
	r := m.rows[m.sel]
	text := r.label + "\n"
	switch {
	case r.running:
		text += "testing...\n"
	case r.done:
		var b strings.Builder
		why.WriteText(&b, r.result)
		text += b.String()
		for _, c := range r.result.Checks {
			if was, ran := r.before[c.Name]; r.changed(c) && ran {
				text += fmt.Sprintf("changed: %s was %s\n", c.Name, was)
			}
		}
	}
	return wrap(strings.TrimRight(text, "\n"), m.width)
}

func (m *Model) detailKeys() []string {
	return wrap("up/down scroll  r rerun  esc back  q quit", m.width)
}

func (m *Model) maxScroll() int {
	return max(len(m.details())-max(m.height-len(m.detailKeys()), 1), 0)
}

// View draws the screen.
func (m *Model) View() tea.View {
	var lines []string
	if m.mode == inDetails && len(m.rows) > 0 {
		body, keys := m.details(), m.detailKeys()
		top := min(m.scroll, m.maxScroll())
		lines = append(body[top:min(len(body), top+max(m.height-len(keys), 1))], keys...)
	} else {
		lines = m.boardLines()
	}
	for i := range lines {
		lines[i] = ansi.Truncate(lines[i], m.width, "")
	}
	v := tea.NewView(strings.Join(lines, "\n"))
	v.AltScreen = true
	return v
}
