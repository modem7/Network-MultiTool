// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Alex Lane (modem7)

// Command why says where a connection to a target fails, for a person or, as "why mcp", for an AI agent.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/modem7/Network-MultiTool/internal/mcpserver"
	"github.com/modem7/Network-MultiTool/internal/why"
)

var version = "dev" // set by the build

const usage = `usage: why [--json] [--redact] [--timeout DURATION] [--compare-dns SERVER] [--proxy URL] TARGET
       why link [INTERFACE]    watch a Linux host's interface for drops; why link --help
       why watch [--interval DURATION] [--for DURATION] [options] TARGET
                  repeat the checks, with the gateway and DNS resolver; print changes, then timings
       why mcp    serve these checks to an AI agent on stdin and stdout; WHY_ALLOW lists what it may test
                  and WHY_COMPARE_DNS the DNS servers it may compare a name at
       why tui [TARGET...]  test several targets side by side; why tui --help for more

TARGET is a URL (http, https, tls, smtp, imap or ldap), host:port or a bare host.
  --json              print one JSON object
  --redact            swap addresses and names for placeholders, to share the output
  --timeout DURATION  limit for each network step (default 5s)
  --compare-dns SERVER  also ask this DNS server (an IP address) for the name; not for watch or tui
  --proxy URL         test through this HTTP or HTTPS proxy; not for watch, tui or mcp
  --interval DURATION time between rounds of a watch (default 10s, at least 1s)
  --for DURATION      end a watch after this long (default: at Ctrl-C)
  --slow DURATION     in a watch, print when a check starts and stops taking longer than this

Exit code: 0 no failure, 1 a check failed (or a watch finished no round), 2 wrong usage.
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, why.SystemEnv()))
}

func run(args []string, stdout, stderr io.Writer, env why.Env) int {
	if len(args) > 0 && args[0] == "mcp" {
		return serve(args[1:], stderr, env)
	}
	if len(args) > 0 && args[0] == "link" {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return link(ctx, args[1:], stdout, stderr, why.SystemLinkEnv())
	}
	if len(args) > 0 && args[0] == "watch" {
		return watch(args[1:], stdout, stderr, env)
	}
	if len(args) > 0 && args[0] == "tui" {
		return runTUI(args[1:], os.Stdin, os.Stdout, stderr, env)
	}
	fs := flag.NewFlagSet("why", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	asJSON := fs.Bool("json", false, "")
	redact := fs.Bool("redact", false, "")
	timeout := fs.Duration("timeout", 5*time.Second, "")

	fs.Func("compare-dns", "", func(value string) (err error) {
		env.Compare, err = netip.ParseAddr(value)
		return err
	})

	// Read after the parsing, as the flag package would hide why it is wrong.
	var proxy *string
	fs.Func("proxy", "", func(value string) error {
		proxy = &value
		return nil
	})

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
	if proxy != nil {
		// Neither error repeats the value, which may hold a password.
		if env.Proxy, err = why.ParseProxy(*proxy); err == nil {
			err = why.ProxyTarget(target)
		}
		if err == nil && env.Compare.IsValid() {
			err = errors.New("--compare-dns cannot be used with --proxy")
		}
		if err != nil {
			fmt.Fprintf(stderr, "why: %v\n%s", err, usage)
			return 2
		}
	}

	if *redact || env.Proxy != nil {
		// net/http logs some of what a server sends, which could not be redacted, and in which a proxy
		// could repeat its password.
		log.SetOutput(io.Discard)
	}

	result := why.Run(context.Background(), target, *timeout, env)
	if *redact {
		result = why.Redact(result, target)
	}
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

// serve runs the MCP server until its input ends. Standard output belongs to the protocol.
func serve(args []string, stderr io.Writer, env why.Env) int {
	if len(args) > 0 {
		fmt.Fprintf(stderr, "why: mcp takes no arguments\n%s", usage)
		return 2
	}
	allow, err := why.ParseAllow(env.Getenv("WHY_ALLOW"))
	if err != nil {
		fmt.Fprintf(stderr, "why: WHY_ALLOW: %v\n", err)
		return 2
	}
	servers, err := why.ParseServers(env.Getenv("WHY_COMPARE_DNS"))
	if err != nil {
		fmt.Fprintf(stderr, "why: WHY_COMPARE_DNS: %v\n", err)
		return 2
	}
	fmt.Fprintf(stderr, "why mcp %s: WHY_ALLOW entries: %d, WHY_COMPARE_DNS servers: %d\n", version, allow.Size(), len(servers))
	err = mcpserver.New(allow, servers, env, version).Run(context.Background(), &mcp.StdioTransport{})
	if err != nil && !errors.Is(err, io.EOF) {
		fmt.Fprintf(stderr, "why: %v\n", err)
		return 1
	}
	return 0
}
