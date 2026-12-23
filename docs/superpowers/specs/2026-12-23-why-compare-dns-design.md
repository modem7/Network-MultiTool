# why --compare-dns: design

## Intent

A local DNS server (Pi-hole, a router, split DNS) can give a stale, missing or blocked answer. `why`
asks only the configured resolver, so it cannot show this. `--compare-dns SERVER` asks a second server
for the same name and says whether the two disagree.

## Goals and non-goals

- Goals: one extra `compare` check; no exit code change; standard library only; safe with `--redact`.
- Not goals: several servers; a server given by name or with a port; DNS over TLS or HTTPS; `why mcp`,
  `why watch` or `why tui`; testing the other server's addresses.
- It must not call a difference a fault. CDNs and round-robin names differ normally.

## Approaches

| Way | Trade-off |
|---|---|
| `net.Resolver` with `PreferGo` and a `Dial` to the server (chosen) | Standard library, same search list and record types as a normal lookup. Cannot skip `/etc/hosts` |
| Build and parse DNS packets | Skips `/etc/hosts`, but is much more code to get right |
| Run `dig` | `why` then parses a tool's text output |

The owner approved the behaviour below; the first way is the only one that stays small.

## Behaviour

`why --compare-dns 1.1.1.1 TARGET`. The value is an IPv4 or IPv6 address, asked on port 53. Anything
else is wrong usage (exit 2). The name being tested is sent to that server.

```
$ why --compare-dns 1.1.1.1 https://nas.example.com
ok    dns      nas.example.com -> 192.168.1.20 (resolver 192.168.1.1)
warn  compare  1.1.1.1 says: no such name
```

The `compare` check comes straight after `dns`:

| Case | Status | Evidence |
|---|---|---|
| The two answers share an address | `ok` | `SERVER agrees: ADDRESSES` |
| Both say there is no such name, or no address | `ok` | `SERVER agrees: no such name` |
| Anything else from an answering server | `warn` | `SERVER says: ADDRESSES` or `SERVER says: no such name` |
| The server does not answer, or the lookup fails | `warn` | `SERVER did not answer in time` or `SERVER could not be asked: ERROR` |
| The name is in `/etc/hosts` | `skip` | `not compared: the name is in /etc/hosts` |
| The target is an address | `skip` | `not compared: the target is an address` |

- It runs even when `dns` fails: that is when a second answer helps most.
- Later checks use only the configured resolver's addresses. The verdict rules do not change.
- The lookup is limited by `--timeout`.
- `--redact` replaces the server, the addresses and the error text, as for `dns`.
- `--json`: a check named `compare` in `checks`. The schema version stays 1.

## Tests

Unit tests in `internal/why/` with a fake lookup cover each row of the table, redaction and the order of
checks; `cmd/why/` covers the option's usage errors. `tests/smoke-test.sh` checks that a bad value exits
2 and that `compare` appears for a name, without needing the internet.

## Docs

`docs/why.md` (usage line, check table, one bullet that says the name is sent to the server) and the
command's usage text.

## Left to the builder

Where the lookup function sits in `Env`, and helper names.
