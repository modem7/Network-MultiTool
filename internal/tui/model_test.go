// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Alex Lane (modem7)

package tui

import (
	"context"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"
	"github.com/modem7/Network-MultiTool/internal/why"
)

var at = time.Date(2026, 12, 22, 14, 3, 12, 0, time.UTC)

// result builds a result from "name status" pairs, such as "dns ok", "tls fail".
func result(verdict string, checks ...string) why.Result {
	r := why.Result{Verdict: verdict}
	for _, c := range checks {
		name, status, _ := strings.Cut(c, " ")
		r.Checks = append(r.Checks, why.Check{Name: name, Status: why.Status(status), Evidence: name + " evidence"})
	}
	return r
}

// results answers each target, by its String, with the next of its results; the last one repeats.
type results struct {
	mu sync.Mutex
	by map[string][]why.Result
}

func (f *results) check(_ context.Context, t why.Target) why.Result {
	f.mu.Lock()
	defer f.mu.Unlock()
	list := f.by[t.String()]
	if len(list) == 0 {
		r := result("Every check passed.", "route ok")
		r.Target = t.String()
		return r
	}
	r := list[0]
	if len(list) > 1 {
		f.by[t.String()] = list[1:]
	}
	r.Target = t.String()
	return r
}

func targets(t *testing.T, names ...string) []why.Target {
	t.Helper()
	var out []why.Target
	for _, n := range names {
		parsed, err := why.ParseTarget(n)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, parsed)
	}
	return out
}

func board(t *testing.T, by map[string][]why.Result, names ...string) *Model {
	t.Helper()
	m := New(Options{Check: (&results{by: by}).check, Targets: targets(t, names...), Now: func() time.Time { return at }})
	run(m, m.Init())
	return m
}

// run carries out a command and everything that follows from it.
func run(m *Model, cmd tea.Cmd) {
	if cmd == nil {
		return
	}
	switch msg := cmd().(type) {
	case nil, tea.QuitMsg:
	case tea.BatchMsg:
		for _, c := range msg {
			run(m, c)
		}
	default:
		_, next := m.Update(msg)
		run(m, next)
	}
}

func drive(m *Model, msgs ...tea.Msg) {
	for _, msg := range msgs {
		_, cmd := m.Update(msg)
		run(m, cmd)
	}
}

func key(s string) tea.KeyPressMsg {
	switch s {
	case "enter":
		return tea.KeyPressMsg{Code: tea.KeyEnter}
	case "esc":
		return tea.KeyPressMsg{Code: tea.KeyEscape}
	case "up":
		return tea.KeyPressMsg{Code: tea.KeyUp}
	case "down":
		return tea.KeyPressMsg{Code: tea.KeyDown}
	case "backspace":
		return tea.KeyPressMsg{Code: tea.KeyBackspace}
	case "ctrl+c":
		return tea.KeyPressMsg{Code: 'c', Mod: tea.ModCtrl}
	}
	return tea.KeyPressMsg{Code: []rune(s)[0], Text: s}
}

func typed(m *Model, s string) {
	for _, r := range s {
		drive(m, key(string(r)))
	}
}

func screen(m *Model) string { return m.View().Content }

// line is the first line of the screen that holds s, with runs of spaces made one.
func line(screen, s string) string {
	for l := range strings.Lines(screen) {
		if strings.Contains(l, s) {
			return strings.Join(strings.Fields(l), " ")
		}
	}
	return ""
}

func shows(t *testing.T, got string, wanted ...string) {
	t.Helper()
	for _, w := range wanted {
		if !strings.Contains(got, w) {
			t.Errorf("%q is not in:\n%s", w, got)
		}
	}
}

func lacks(t *testing.T, got string, unwanted ...string) {
	t.Helper()
	for _, u := range unwanted {
		if strings.Contains(got, u) {
			t.Errorf("%q is in:\n%s", u, got)
		}
	}
}

func wantRow(t *testing.T, m *Model, target, want string) {
	t.Helper()
	if got := line(screen(m), target); got != want {
		t.Errorf("row %q, want %q\n%s", got, want, screen(m))
	}
}

var three = map[string][]why.Result{
	"https://nas.lan": {result("The certificate has expired.", "dns ok", "route ok", "tcp ok", "tls fail", "http ok")},
	"db.lan:5432":     {result("No answer on the port.", "dns ok", "route ok", "tcp fail")},
	"192.168.1.1":     {result("No port was given.", "route ok")},
}

func TestBoardShowsEachCheck(t *testing.T) {
	m := board(t, three, "https://nas.lan", "db.lan:5432", "192.168.1.1")
	shows(t, line(screen(m), "why tui"), "2 of 3 targets fail")
	lacks(t, line(screen(m), "why tui"), " at ")
	if got := line(screen(m), "target "); got != "target dns route tcp tls http checked" {
		t.Errorf("header %q", got)
	}
	wantRow(t, m, "https://nas.lan", "> https://nas.lan ok ok ok FAIL ok 14:03:12")
	wantRow(t, m, "db.lan:5432", "db.lan:5432 ok ok FAIL - - 14:03:12")
	wantRow(t, m, "192.168.1.1", "192.168.1.1 - ok - - - 14:03:12")
	shows(t, screen(m), "The certificate has expired.", "a add", "q quit")
	drive(m, key("down"))
	shows(t, screen(m), "No answer on the port.")
}

func TestSummaryNamesACommonCheck(t *testing.T) {
	no := []why.Result{result("The name does not resolve.", "dns fail", "route skip", "tcp skip")}
	m := board(t, map[string][]why.Result{"a:1": no, "b:1": no}, "a:1", "b:1")
	shows(t, line(screen(m), "why tui"), "2 of 2 targets fail at dns")
	wantRow(t, m, "a:1", "> a:1 FAIL skip skip - - 14:03:12")
}

func TestEmptyBoard(t *testing.T) {
	m := board(t, nil)
	shows(t, screen(m), "No targets yet. Press a to add one.")
	drive(m, key("d"), key("r"), key("R"), key("enter"), key("down"), key("up"))
	shows(t, screen(m), "No targets yet.")
}

func TestRunningRowShowsNoOldResult(t *testing.T) {
	m := board(t, three, "https://nas.lan")
	m.Update(key("r")) // the check is not run
	wantRow(t, m, "https://nas.lan", "> https://nas.lan ... ... ... ... ...")
	lacks(t, screen(m), "certificate has expired")
	shows(t, screen(m), "1 testing")
	if _, cmd := m.Update(key("r")); cmd != nil {
		t.Error("a running row was started again")
	}
}

func TestRerunMarksChanges(t *testing.T) {
	m := board(t, map[string][]why.Result{"a:1": {
		result("Every check passed.", "route ok", "tcp ok"),
		result("No answer on the port.", "route ok", "tcp fail"),
	}}, "a:1")
	wantRow(t, m, "a:1", "> a:1 - ok ok - - 14:03:12")
	drive(m, key("R"))
	wantRow(t, m, "a:1", "> a:1 - ok FAIL* - - 14:03:12")
	drive(m, key("enter"))
	shows(t, screen(m), "tcp evidence", "Verdict: No answer on the port.", "tcp was ok", "esc back")
	drive(m, key("esc"))
	shows(t, screen(m), "target ")
}

func TestAddByKeysAndPaste(t *testing.T) {
	m := board(t, nil)
	drive(m, key("a"))
	typed(m, "nas:23")
	drive(m, key("backspace"))
	typed(m, "2")
	drive(m, key("enter"))
	wantRow(t, m, "nas:22", "> nas:22 - ok - - - 14:03:12")

	drive(m, key("a"), tea.PasteMsg{Content: "  db:5432\r\n"}, key("enter"))
	wantRow(t, m, "db:5432", "> db:5432 - ok - - - 14:03:12") // the new row is selected

	drive(m, key("a"))
	typed(m, "ftp://x")
	drive(m, key("enter"))
	shows(t, screen(m), "ftp://x", "must start with http://")
	drive(m, key("esc"))
	lacks(t, screen(m), "ftp://x")

	drive(m, tea.PasteMsg{Content: "dd\n"}) // a paste outside the field is not keys
	shows(t, screen(m), "nas:22", "db:5432")
}

func TestPasteCannotReachTheTerminal(t *testing.T) {
	m := board(t, nil)
	drive(m, key("a"), tea.PasteMsg{Content: "a\x1b]0;x\x07b"})
	lacks(t, screen(m), "\x1b", "\x07")
}

func TestDeletedRowIgnoresLateResult(t *testing.T) {
	m := board(t, three, "https://nas.lan", "db.lan:5432")
	_, late := m.Update(key("r"))
	drive(m, key("d"))
	run(m, late)
	lacks(t, screen(m), "https://nas.lan")
	wantRow(t, m, "db.lan:5432", "> db.lan:5432 ok ok FAIL - - 14:03:12")
}

func TestLongBoardKeepsSelectionVisible(t *testing.T) {
	var names []string
	for i := range 30 {
		names = append(names, fmt.Sprintf("host%02d:1", i))
	}
	m := board(t, nil, names...)
	drive(m, tea.WindowSizeMsg{Width: 80, Height: 10})
	for range 29 {
		drive(m, key("down"))
	}
	shows(t, screen(m), "> host29:1", "why tui", "q quit")
	if n := len(strings.Split(strings.TrimRight(screen(m), "\n"), "\n")); n > 10 {
		t.Errorf("%d lines on a 10-line terminal", n)
	}
	for range 29 {
		drive(m, key("up"))
	}
	shows(t, screen(m), "> host00:1")
}

func fits(t *testing.T, s string, width int) {
	t.Helper()
	for l := range strings.Lines(s) {
		if w := ansi.StringWidth(strings.TrimRight(l, "\n")); w > width {
			t.Errorf("%d cells: %q", w, l)
		}
	}
}

func TestNarrowTerminal(t *testing.T) {
	long := "https://a-very-long-name.example.internal.lan:8443/path"
	m := board(t, map[string][]why.Result{long: {result(strings.Repeat("words ", 40), "dns ok", "route ok", "tcp ok", "tls fail", "http ok")}}, long)
	drive(m, tea.WindowSizeMsg{Width: 40, Height: 24})
	fits(t, screen(m), 40)
	shows(t, screen(m), "FAIL", "http")
	drive(m, key("enter"))
	fits(t, screen(m), 40)
	drive(m, key("esc"), key("a"))
	typed(m, long)
	fits(t, screen(m), 40)
}

func TestDetailsScroll(t *testing.T) {
	m := board(t, three, "https://nas.lan")
	drive(m, tea.WindowSizeMsg{Width: 80, Height: 5}, key("enter"))
	lacks(t, screen(m), "Verdict:")
	for range 10 {
		drive(m, key("down"))
	}
	shows(t, screen(m), "Verdict:", "esc back")
}

func TestAtMostEightAtOnce(t *testing.T) {
	var names []string
	for i := range 20 {
		names = append(names, fmt.Sprintf("h%d:1", i))
	}
	var mu sync.Mutex
	var now, peak int
	release := make(chan struct{})
	m := New(Options{Targets: targets(t, names...), Now: time.Now, Check: func(context.Context, why.Target) why.Result {
		mu.Lock()
		now++
		peak = max(peak, now)
		mu.Unlock()
		<-release
		mu.Lock()
		now--
		mu.Unlock()
		return why.Result{}
	}})
	var wg sync.WaitGroup
	for _, c := range m.Init()().(tea.BatchMsg) {
		wg.Go(func() { c() })
	}
	time.Sleep(200 * time.Millisecond)
	close(release)
	wg.Wait()
	if peak != 8 {
		t.Errorf("peak %d, want 8", peak)
	}
}

func report(m *Model) string {
	var b strings.Builder
	m.Report(&b)
	return b.String()
}

func TestReportAndExitCode(t *testing.T) {
	ok := []why.Result{result("Every check passed.", "route ok")}
	by := map[string][]why.Result{
		"db.lan:5432": three["db.lan:5432"],
		"good:1":      ok,
		"warned:1":    {result("No failure, but tls: soon.", "route ok", "tls warn")},
	}
	m := board(t, by, "db.lan:5432", "good:1", "warned:1")
	got := report(m)
	shows(t, got, "target", "db.lan:5432: No answer on the port.", "warned:1: No failure, but tls: soon.")
	lacks(t, got, "good:1: ", "> ", "a add")
	if m.ExitCode() != 1 {
		t.Errorf("exit %d, want 1", m.ExitCode())
	}

	m.Update(key("r")) // the failing row is being tested again
	got = report(m)
	shows(t, line(got, "db.lan:5432"), "not finished")
	lacks(t, got, "No answer on the port.")
	if m.ExitCode() != 1 {
		t.Errorf("exit while rerunning %d, want 1", m.ExitCode())
	}

	if m := board(t, map[string][]why.Result{"good:1": ok}, "good:1"); m.ExitCode() != 0 {
		t.Error("a passing board exits 0")
	}
	unrun := New(Options{Check: (&results{}).check, Targets: targets(t, "a:1"), Now: time.Now})
	unrun.Init()
	if unrun.ExitCode() != 0 {
		t.Error("a row with no completed run counts as neither")
	}
	if empty := board(t, nil); report(empty) != "" || empty.ExitCode() != 0 {
		t.Errorf("empty board: %q", report(empty))
	}
}

func TestRedactedBoardHidesNames(t *testing.T) {
	env := why.Env{
		Lookup: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("192.168.1.20")}, nil
		},
		Route: func(context.Context, netip.Addr) (why.Route, error) {
			return why.Route{Dev: "eth0", Source: "192.168.1.5"}, nil
		},
		Getenv: func(string) string { return "" },
		Until:  "route",
	}
	check := func(ctx context.Context, t why.Target) why.Result { return why.Run(ctx, t, time.Second, env) }
	m := New(Options{Check: check, Targets: targets(t, "secretnas:1"), Now: time.Now, Redact: true})
	cmd := m.Init()
	lacks(t, screen(m), "secretnas")
	run(m, cmd)
	shows(t, screen(m), "host-1:1")
	drive(m, key("enter"))
	shows(t, screen(m), "private-ip-1")
	lacks(t, screen(m)+report(m), "secretnas", "192.168.1.")
}

func TestColour(t *testing.T) {
	m := board(t, three, "https://nas.lan")
	lacks(t, screen(m), "\x1b")
	coloured := New(Options{Check: (&results{by: three}).check, Targets: targets(t, "https://nas.lan"), Now: time.Now, Color: true})
	run(coloured, coloured.Init())
	shows(t, screen(coloured), "\x1b[")
	lacks(t, report(coloured), "\x1b")
}

func TestViewUsesTheAlternateScreen(t *testing.T) {
	if !board(t, nil).View().AltScreen {
		t.Error("the report would be mixed with the screen")
	}
}

func TestQuitKeys(t *testing.T) {
	for _, k := range []string{"q", "ctrl+c"} {
		_, cmd := board(t, nil).Update(key(k))
		if cmd == nil {
			t.Fatalf("%s: nothing happened", k)
		}
		if _, quit := cmd().(tea.QuitMsg); !quit {
			t.Errorf("%s does not quit", k)
		}
	}
}

func TestQuitDoesNotWaitForChecks(t *testing.T) {
	block := make(chan struct{})
	defer close(block)
	m := New(Options{Targets: targets(t, "a:1"), Now: time.Now, Check: func(context.Context, why.Target) why.Result {
		<-block
		return why.Result{}
	}})
	in, keys := io.Pipe()
	p := tea.NewProgram(m, tea.WithInput(in), tea.WithOutput(io.Discard), tea.WithWindowSize(80, 24), tea.WithoutSignals())
	done := make(chan error)
	go func() {
		_, err := p.Run()
		done <- err
	}()
	go func() {
		time.Sleep(200 * time.Millisecond)
		_, _ = keys.Write([]byte("q"))
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(2 * time.Second):
		p.Kill()
		t.Fatal("still running 2 s after q")
	}
}

// Quitting cancels the running checks, and a cancelled check says it failed.
func TestQuitRecordsNoCancelledResult(t *testing.T) {
	m := New(Options{Targets: targets(t, "a:1"), Now: time.Now, Check: func(ctx context.Context, _ why.Target) why.Result {
		<-ctx.Done()
		return result("The lookup failed.", "dns fail")
	}})
	check := m.Init()
	m.Update(key("q"))
	run(m, check)
	shows(t, line(report(m), "a:1"), "not finished")
	lacks(t, report(m), "lookup failed", "FAIL")
	if m.ExitCode() != 0 {
		t.Errorf("exit %d, want 0", m.ExitCode())
	}
}

func TestLongPasteIsNeverCut(t *testing.T) {
	m := board(t, nil)
	url := "https://nas/" + strings.Repeat("a", 600) + "/end"
	drive(m, key("a"), tea.PasteMsg{Content: url}, key("enter"))
	if len(m.rows) != 1 || m.rows[0].target.String() != url {
		t.Fatalf("the URL was not added whole: %d rows\n%s", len(m.rows), screen(m))
	}
	drive(m, key("a"), tea.PasteMsg{Content: "https://nas/" + strings.Repeat("a", 3000)})
	shows(t, screen(m), "too long")
	drive(m, key("enter"))
	if len(m.rows) != 1 {
		t.Error("part of a too long paste was added")
	}
}

func TestNarrowTerminalKeepsTheHost(t *testing.T) {
	m := board(t, nil, "https://nas.lan.example", "https://db.lan.example")
	drive(m, tea.WindowSizeMsg{Width: 40, Height: 24})
	shows(t, screen(m), "nas.", "db.l")
	lacks(t, screen(m), "https:")
}

func TestSTARTTLSShowsInTheTLSColumn(t *testing.T) {
	up := []string{"dns ok", "route ok", "tcp ok"}
	with := func(starttls, tls string) why.Result {
		return result("v", append(slices.Clone(up), "starttls "+starttls, "tls "+tls)...)
	}
	for _, c := range []struct{ starttls, tls, want string }{
		{"fail", "skip", "FAIL"},
		{"warn", "ok", "warn"},
		{"warn", "fail", "FAIL"},
		{"warn", "warn", "warn"},
		{"ok", "warn", "warn"},
		{"skip", "skip", "skip"},
	} {
		m := board(t, map[string][]why.Result{"smtp://nas": {with(c.starttls, c.tls)}}, "smtp://nas")
		wantRow(t, m, "smtp://nas", "> smtp://nas ok ok ok "+c.want+" - 14:03:12")
		lacks(t, line(screen(m), "target"), "starttls")
	}
}

func TestSTARTTLSChangeMarksTheTLSColumn(t *testing.T) {
	m := board(t, map[string][]why.Result{"smtp://nas": {
		result("v", "starttls ok", "tls ok"),
		result("v", "starttls warn", "tls ok"),
		result("v", "starttls ok", "tls ok"),
	}}, "smtp://nas")
	drive(m, key("r"))
	wantRow(t, m, "smtp://nas", "> smtp://nas - - - warn* - 14:03:12")
	drive(m, key("r"))
	wantRow(t, m, "smtp://nas", "> smtp://nas - - - ok* - 14:03:12")
	drive(m, key("enter"))
	shows(t, screen(m), "starttls evidence", "changed: starttls was warn")
}
