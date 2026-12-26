// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Alex Lane (modem7)

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/modem7/Network-MultiTool/internal/why"
)

const linkUsage = `usage: why link [--for DURATION] [--json] [--redact] [--timeout DURATION] [INTERFACE]

Reports an interface, then watches it and prints each change until Ctrl-C. Needs the host's
network (--network host) on Linux. With no INTERFACE, the one the default route uses.
  --for DURATION      watch this long, then stop; 0 reports only
  --json              print one JSON object a line, as things happen
  --redact            swap interface names and MAC addresses for placeholders, to share the output
  --timeout DURATION  limit for each ip or ethtool call (default 5s)

Exit code: 0 no failure, 1 it was down or dropped, 2 wrong usage.
`

// link runs "why link". Cancelling ctx ends the watch.
func link(ctx context.Context, args []string, stdout, stderr io.Writer, env why.LinkEnv) int {
	fs := flag.NewFlagSet("why link", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	asJSON := fs.Bool("json", false, "")
	redact := fs.Bool("redact", false, "")
	timeout := fs.Duration("timeout", 5*time.Second, "")
	watch := time.Duration(-1) // until stopped
	fs.Func("for", "", func(s string) error {
		d, err := time.ParseDuration(s)
		if err != nil || d < 0 {
			return errors.New("bad duration")
		}
		watch = d
		return nil
	})

	usageError := func(message string) int {
		fmt.Fprintf(stderr, "why: %s\n%s", message, linkUsage)
		return 2
	}
	var names []string
	for {
		if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stdout, linkUsage)
			return 0
		} else if err != nil {
			return usageError("unknown option or bad value")
		}
		if fs.NArg() == 0 {
			break
		}
		names = append(names, fs.Arg(0))
		args = fs.Args()[1:]
	}
	if len(names) > 1 || *timeout <= 0 {
		return usageError("give at most one interface and a positive timeout")
	}
	name := ""
	if len(names) == 1 {
		name = names[0]
	}

	l, err := why.OpenLink(ctx, name, *timeout, *redact, env)
	if err != nil {
		return usageError(err.Error())
	}
	enc := json.NewEncoder(stdout)
	enc.SetEscapeHTML(false)
	var failure error
	emit := func(r why.LinkRecord) {
		if !*asJSON {
			why.WriteLinkRecord(stdout, r)
		} else if err := enc.Encode(r); err != nil {
			failure = err
		}
	}

	interval := time.Duration(0)
	if watch != 0 {
		interval = time.Second // as env.Ticks
	}
	first := l.Report()
	for _, r := range l.Opening(first, interval) {
		emit(r)
	}
	if !*asJSON {
		fmt.Fprintf(stdout, "Verdict: %s\n", first.Verdict)
	}
	if watch != 0 {
		ticks, stop := env.Ticks()
		defer stop()
		// Ticks are not exact, so half of one short is long enough.
		for stopped := false; !stopped; {
			select {
			case <-ctx.Done():
				stopped = true // one more reading, for a drop since the last
			case <-ticks:
			}
			if e, ok := l.Poll(ctx); ok {
				emit(l.Change(e))
			}
			stopped = stopped || watch > 0 && l.Watched() >= watch-500*time.Millisecond
		}
	}

	result := l.Report()
	// Without a watch a person has read it all already.
	if *asJSON || watch != 0 {
		emit(l.Closing(result))
	}
	if failure != nil {
		fmt.Fprintf(stderr, "why: %v\n", failure)
		return 1
	}
	return result.ExitCode()
}
