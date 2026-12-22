// Command why says where a connection to a target fails.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/modem7/Network-MultiTool/internal/why"
)

const usage = `usage: why [--json] [--timeout DURATION] TARGET

TARGET is a URL (http, https or tls), host:port or a bare host.
  --json              print one JSON object
  --timeout DURATION  limit for each network step (default 5s)

Exit code: 0 no failure, 1 a check failed, 2 wrong usage.
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, why.SystemEnv()))
}

func run(args []string, stdout, stderr io.Writer, env why.Env) int {
	fs := flag.NewFlagSet("why", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	asJSON := fs.Bool("json", false, "")
	timeout := fs.Duration("timeout", 5*time.Second, "")

	// The flag package stops at the first other argument, so carry on after each.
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
	if len(targets) != 1 || *timeout <= 0 {
		fmt.Fprintf(stderr, "why: give one target and a positive timeout\n%s", usage)
		return 2
	}
	target, err := why.ParseTarget(targets[0])
	if err != nil {
		fmt.Fprintf(stderr, "why: %v\n%s", err, usage)
		return 2
	}

	result := why.Run(context.Background(), target, *timeout, env)
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		if err := enc.Encode(result); err != nil {
			fmt.Fprintf(stderr, "why: %v\n", err)
			return 1
		}
	} else {
		why.WriteText(stdout, result)
	}
	return result.ExitCode()
}
