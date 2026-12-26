// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Alex Lane (modem7)

// Package tui is the board of "why tui": several targets side by side.
package tui

import (
	"context"
	"slices"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/modem7/Network-MultiTool/internal/why"
)

// atOnce is how many targets are tested at the same time.
const atOnce = 8

// Options is what the board needs from outside.
type Options struct {
	Check   func(context.Context, why.Target) why.Result
	Targets []why.Target
	Now     func() time.Time
	Redact  bool // show placeholders, one set for the whole session
	Color   bool
}

type row struct {
	id      int
	target  why.Target
	label   string
	running bool
	done    bool                  // result holds the last completed run
	result  why.Result            // redacted, if the board is
	before  map[string]why.Status // the statuses of the run before that
	at      time.Time
}

// changed says whether the check differs from the run before.
func (r *row) changed(c why.Check) bool { return r.before != nil && r.before[c.Name] != c.Status }

type mode int

const (
	onBoard mode = iota
	adding
	inDetails
)

// Model is the state of the board. It is a tea.Model.
type Model struct {
	check         func(context.Context, why.Target) why.Result
	now           func() time.Time
	redactor      *why.Redactor // nil when nothing is redacted
	color         bool
	ctx           context.Context
	stop          context.CancelFunc
	slots         chan struct{}
	rows          []*row
	lastID, sel   int
	width, height int
	mode          mode
	input, wrong  string // the add field and why it was not accepted
	scroll        int    // in the details
	quitting      bool   // later results come from cancelled checks
}

// New makes the board; Init starts testing its targets.
func New(o Options) *Model {
	m := &Model{check: o.Check, now: o.Now, color: o.Color, width: 80, height: 24, slots: make(chan struct{}, atOnce)}
	m.ctx, m.stop = context.WithCancel(context.Background())
	if o.Redact {
		m.redactor = why.NewRedactor()
	}
	for _, t := range o.Targets {
		m.add(t)
	}
	m.sel = 0
	return m
}

func (m *Model) add(t why.Target) *row {
	m.lastID++
	r := &row{id: m.lastID, target: t, label: t.String()}
	if m.redactor != nil {
		r.label = m.redactor.Target(t)
	}
	m.rows = append(m.rows, r)
	m.sel = len(m.rows) - 1
	return r
}

// resultMsg is the outcome of one run. It names its row by id, as rows can be removed meanwhile.
type resultMsg struct {
	id     int
	result why.Result
}

// test starts a run of the row, unless one is under way.
func (m *Model) test(r *row) tea.Cmd {
	if r.running {
		return nil
	}
	r.running = true
	id, t := r.id, r.target
	return func() tea.Msg {
		m.slots <- struct{}{}
		defer func() { <-m.slots }()
		return resultMsg{id, m.check(m.ctx, t)}
	}
}

func (m *Model) testAll() tea.Cmd {
	var cmds []tea.Cmd
	for _, r := range m.rows {
		cmds = append(cmds, m.test(r))
	}
	return tea.Batch(cmds...)
}

// Init tests every target.
func (m *Model) Init() tea.Cmd { return m.testAll() }

// Update takes one event.
func (m *Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
	case resultMsg:
		m.arrived(msg)
	case tea.PasteMsg:
		if m.mode == adding {
			// One line, so that several pasted targets are refused and not joined into one.
			s := strings.Join(strings.Fields(msg.Content), " ")
			m.type_(why.Shorten(s, len(s)))
		}
	case tea.KeyPressMsg:
		return m, m.press(msg)
	}
	return m, nil
}

func (m *Model) arrived(msg resultMsg) {
	i := slices.IndexFunc(m.rows, func(r *row) bool { return r.id == msg.id })
	if i < 0 || m.quitting {
		return
	}
	r := m.rows[i]
	if r.done {
		r.before = map[string]why.Status{}
		for _, c := range r.result.Checks {
			r.before[c.Name] = c.Status
		}
	}
	r.result = msg.result
	if m.redactor != nil {
		r.result = m.redactor.Redact(msg.result, r.target)
	}
	r.running, r.done, r.at = false, true, m.now()
}

// maxInput limits the add field. What does not fit is refused whole, as a cut target is another target.
const maxInput = 2000

func (m *Model) type_(s string) {
	if len(m.input)+len(s) > maxInput {
		m.wrong = "too long to add"
		return
	}
	m.input, m.wrong = m.input+s, ""
}

func (m *Model) press(msg tea.KeyPressMsg) tea.Cmd {
	k := msg.String()
	if k == "ctrl+c" {
		return m.quit()
	}
	if m.mode == adding {
		return m.pressAdding(k, msg.Text)
	}
	var selected *row
	if len(m.rows) > 0 {
		selected = m.rows[m.sel]
	}
	switch k {
	case "q":
		return m.quit()
	case "up", "k":
		if m.mode == inDetails {
			m.scroll = max(m.scroll-1, 0)
		} else {
			m.sel = max(m.sel-1, 0)
		}
	case "down", "j":
		if m.mode == inDetails {
			m.scroll = min(m.scroll+1, m.maxScroll())
		} else {
			m.sel = max(min(m.sel+1, len(m.rows)-1), 0)
		}
	case "r":
		if selected != nil {
			return m.test(selected)
		}
	case "R":
		return m.testAll()
	case "esc":
		m.mode = onBoard
	case "enter":
		if selected != nil && m.mode == onBoard {
			m.mode, m.scroll = inDetails, 0
		}
	case "a":
		if m.mode == onBoard {
			m.mode, m.input, m.wrong = adding, "", ""
		}
	case "d":
		if selected != nil && m.mode == onBoard {
			m.rows = slices.Delete(m.rows, m.sel, m.sel+1)
			m.sel = max(min(m.sel, len(m.rows)-1), 0)
		}
	}
	return nil
}

func (m *Model) pressAdding(k, text string) tea.Cmd {
	switch k {
	case "esc":
		m.mode = onBoard
	case "backspace":
		if r := []rune(m.input); len(r) > 0 {
			m.input, m.wrong = string(r[:len(r)-1]), ""
		}
	case "enter":
		t, err := why.ParseTarget(strings.TrimSpace(m.input))
		if err != nil {
			m.wrong = err.Error()
			return nil
		}
		m.mode = onBoard
		return m.test(m.add(t))
	default:
		m.type_(text)
	}
	return nil
}

func (m *Model) quit() tea.Cmd {
	m.quitting = true
	m.stop()
	return tea.Quit
}
