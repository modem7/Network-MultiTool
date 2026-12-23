# `why watch`: record when something changes

## Intent

`why` tests one moment, so it cannot help with a fault that comes and goes. `why watch TARGET` repeats
the checks on the target, the default gateway and the DNS resolvers, and records each change with its
time, to line up against another device's log (a firewall's, a switch's).

## Approaches

What counts as a change:

1. **Results and key facts** (chosen): quiet, and still shows a new gateway, address or certificate.
2. Results only: quietest, but misses those.
3. Every round: loses nothing, but the reader has to find the changes.

## Command

`why watch [--interval D] [--for D] [--timeout D] [--json] [--redact] TARGET`

- `--interval`: from the start of one round to the start of the next. Default `10s`, at least `1s`. A
  round that takes longer is followed at once by the next.
- `--for`: stop after this long. Default: run until `SIGINT` (Ctrl-C) or `SIGTERM` (`docker stop`).
  A round cut short by stopping is thrown away.
- `--timeout`, `--redact`: as for `why`.
- A host named `watch` is tested with `why watch:443`.

## A round

The same checks as `why TARGET`, plus at the same time:

- **gateway**: each default gateway (`ip -j route show default`, IPv4 and IPv6) is pinged once, and once
  more if there is no reply. No default route is a failure. If `ping` is not permitted or cannot be run,
  the result is a warning that it cannot tell, never a failure.
- **resolver**: each configured DNS server (at most 3) is asked directly for the root name servers. Any
  answer, including an error, means it is up; a timeout or a refused connection is a failure.

## What is recorded

The first round records every check. After that, a check gets a line when:

- its status changes (`ok`, `warn`, `FAIL`);
- the kind of a failure or warning changes (`refused` to `timed out`, or another address now failing);
- the route (gateway, interface, source) or a gateway or resolver outcome differs from the last time;
- the port result or HTTP status code differs from the last time;
- the DNS answer holds an address not seen before in this run, or the certificate an expiry date not
  seen before. Seen before means no line, so names that rotate addresses do not fill the log.

Timings, clock difference, days left on a certificate, redirect addresses and the wording of error text
beyond its kind are ignored. A skipped check records nothing; it is compared with its last tested state.

## Output

Times are UTC, RFC 3339, to the second, and are the start of the round.

```
2026-12-22T14:03:00Z  ok    dns       example.com -> 93.184.215.14 (resolver 192.168.1.1)
2026-12-22T14:03:00Z  ok    gateway   192.168.1.1 replies
...
2026-12-22T14:07:10Z  FAIL  tcp       port 443 timed out (was: port 443 open)
Watched 4m12s, 25 rounds, 2 changes.
```

With `--json`, one object per line: `schema`, `time`, `event` (`start`, `state`, `change` or `stop`);
`state` and `change` carry `check`, `status`, `evidence` and `details`, and `change` carries `was`
(`status`, `evidence`); `stop` carries `rounds` and `changes`.

Exit code: `0` nothing ever failed, `1` something failed in some round or no round finished, `2` wrong
usage.

## Redaction

One set of placeholders lasts the whole run, so `private-ip-1` is the same address on every line. Changes
are worked out from the values before redaction. Everything new that identifies a network is marked as it
is written (`marks.go`). Times are kept.

## Parts

- `internal/why/watch.go`: the loop, gateway and resolver checks, and comparison; standard library only.
- `cmd/why/watch.go`: flags and signals. `cmd/why/main.go` gets only the dispatch and usage lines, as
  `why link` is being built alongside.
- `Env` gains the gateway list, ping and resolver question, so tests need no network.

## Limits, to be documented

- A fault shorter than the interval can be missed.
- On Docker's default network the gateway is Docker's own bridge. Watching a router needs
  `--network host` on Linux; in Docker Desktop that shows only its Linux VM.
- A router may ignore or rate-limit ping, and a Docker resolver (`127.0.0.11`) only forwards.
- A certificate replaced by one with the same expiry date is not noticed.

## Not included

An MCP tool, writing to a file, pinging the target, and link state (`why link`).

## Done when

Tests pass on Linux, the smoke test covers `why watch` in `full`, `docs/why.md` describes it, and CI is
green on a pull request. Nothing is merged or released.
