// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Alex Lane (modem7)

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/term"
	"github.com/modem7/Network-MultiTool/internal/tui"
	"github.com/modem7/Network-MultiTool/internal/why"
)

const tuiUsage = `usage: why tui [--file PATH] [--timeout DURATION] [--redact] [TARGET...]

A board that tests several targets and shows them side by side. It needs a terminal.
  --file PATH         read targets from a file, one a line; lines starting # are skipped
  --timeout DURATION  limit for each network step (default 5s)
  --redact            show placeholders for addresses and names, on screen and in the report

Keys: a add, d delete, r rerun, R rerun all, enter details, esc back, q quit.
On quitting, the board and what is wrong are printed.
Exit code: 0 no failure, 1 a check failed, 2 wrong usage.
`

// runTUI is "why tui".
func runTUI(args []string, in, out *os.File, stderr io.Writer, env why.Env) int {
	fs := flag.NewFlagSet("why tui", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	file := fs.String("file", "", "")
	redact := fs.Bool("redact", false, "")
	timeout := fs.Duration("timeout", 5*time.Second, "")
	wrong := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "why: "+format+"\n%s", append(a, tuiUsage)...)
		return 2
	}

	// The flag package stops at the first other argument, so carry on after each.
	var given []string
	for {
		if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(out, tuiUsage)
			return 0
		} else if err != nil {
			return wrong("unknown option or bad value")
		}
		if fs.NArg() == 0 {
			break
		}
		given = append(given, fs.Arg(0))
		args = fs.Args()[1:]
	}
	if *timeout <= 0 {
		return wrong("give a positive timeout")
	}
	var targets []why.Target
	if *file != "" {
		var err error
		if targets, err = readTargets(*file); err != nil {
			return wrong("%v", err)
		}
	}
	for _, s := range given {
		t, err := why.ParseTarget(s)
		if err != nil {
			return wrong("%v", err)
		}
		targets = append(targets, t)
	}
	if !term.IsTerminal(in.Fd()) || !term.IsTerminal(out.Fd()) {
		fmt.Fprintln(stderr, "why: tui needs a terminal: start it with docker run -it, or kubectl exec -it")
		return 2
	}

	// net/http logs some of what a server sends, which would break the screen.
	log.SetOutput(io.Discard)
	board := tui.New(tui.Options{
		Check:   boardCheck(*timeout, env),
		Targets: targets,
		Now:     time.Now,
		Redact:  *redact,
		Color:   env.Getenv("NO_COLOR") == "",
	})
	_, err := tea.NewProgram(board, tea.WithInput(in), tea.WithOutput(out)).Run()
	if err != nil && !errors.Is(err, tea.ErrInterrupted) {
		fmt.Fprintf(stderr, "why: %v\n", err)
		return 1
	}
	board.Report(out)
	return board.ExitCode()
}

// boardCheck is what the board does for one target. It does not measure the MTU, so it does not ping.
func boardCheck(timeout time.Duration, env why.Env) func(context.Context, why.Target) why.Result {
	env.Probe = nil
	return func(ctx context.Context, t why.Target) why.Result { return why.Run(ctx, t, timeout, env) }
}

// readTargets reads one target a line. Its errors never repeat a line, which may hold a password.
func readTargets(path string) ([]why.Target, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read the target file: %w", err)
	}
	var targets []why.Target
	n := 0
	for line := range strings.Lines(strings.TrimPrefix(string(data), "\ufeff")) {
		n++
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		t, err := why.ParseTarget(line)
		if err != nil {
			return nil, fmt.Errorf("%s, line %d: %w", path, n, err)
		}
		targets = append(targets, t)
	}
	return targets, nil
}
