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
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/modem7/Network-MultiTool/internal/why"
)

// watch repeats the checks until stopped and prints what changes.
func watch(args []string, stdout, stderr io.Writer, env why.Env) int {
	fs := flag.NewFlagSet("why watch", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	asJSON := fs.Bool("json", false, "")
	redact := fs.Bool("redact", false, "")
	timeout := fs.Duration("timeout", 5*time.Second, "")
	interval := fs.Duration("interval", 10*time.Second, "")
	length := fs.Duration("for", 0, "")
	slow := fs.Duration("slow", 0, "")

	var targets []string
	for {
		if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stdout, usage)
			return 0
		} else if err != nil {
			fmt.Fprintf(stderr, "why: unknown option or bad value\n%s", usage)
			return 2
		}
		if fs.NArg() == 0 {
			break
		}
		targets = append(targets, fs.Arg(0))
		args = fs.Args()[1:]
	}
	if len(targets) != 1 || *timeout <= 0 || *interval < time.Second || *length < 0 {
		fmt.Fprintf(stderr, "why: watch needs one target, a positive timeout and an interval of at least 1s\n%s", usage)
		return 2
	}
	// Left out it is 0, which is off; given, it must be a limit the output can state in ms.
	badSlow := false
	fs.Visit(func(f *flag.Flag) {
		badSlow = badSlow || f.Name == "slow" && (*slow < time.Millisecond || *slow%time.Millisecond != 0)
	})
	if badSlow {
		fmt.Fprintf(stderr, "why: --slow needs a whole number of milliseconds, at least 1ms\n%s", usage)
		return 2
	}
	target, err := why.ParseTarget(targets[0])
	if err != nil {
		fmt.Fprintf(stderr, "why: %v\n%s", err, usage)
		return 2
	}
	if *redact {
		// net/http logs some of what a server sends, which could not be redacted.
		log.SetOutput(io.Discard)
	}

	// Ctrl-C and "docker stop" end the watch, which then sums up.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *length > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, *length)
		defer cancel()
	}

	enc := json.NewEncoder(stdout)
	enc.SetEscapeHTML(false)
	var failure error
	failed := why.Watch(ctx, target, why.WatchOptions{Interval: *interval, Timeout: *timeout, Redact: *redact, Slow: *slow}, env,
		func(e why.Event) {
			if !*asJSON {
				why.WriteEvent(stdout, e)
			} else if err := enc.Encode(e); err != nil {
				failure = err
			}
		})
	if failure != nil {
		fmt.Fprintf(stderr, "why: %v\n", failure)
		return 1
	}
	if failed {
		return 1
	}
	return 0
}
