# why --compare-dns Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `why --compare-dns SERVER TARGET` asks a second DNS server for the name and reports whether it disagrees.

**Architecture:** A new `internal/why/compare.go` makes one extra `Check` from the configured lookup's result and a
lookup through `net.Resolver` dialled at the named server. `Env` carries the server and the lookup function; only the
CLI sets the server.

**Tech Stack:** Go 1.27, standard library only.

**Spec:** `docs/superpowers/specs/2026-12-23-why-compare-dns-design.md`

## Global Constraints

- `internal/why/` uses the standard library only; no capabilities.
- The server is an IPv4 or IPv6 address, asked on port 53. Anything else exits 2.
- `compare` is `ok`, `warn` or `skip`, never `fail`; the schema version stays 1; verdict rules do not change.
- `why mcp`, `why watch` and `why tui` do not take the option.
- Tests run on Linux (the worker, image `golang:1.27`): `go test ./...`, `go vet ./...`, `gofmt -l cmd internal`.
- No AI attribution in commits.

## Review Focus

- A server that answers `REFUSED` or `SERVFAIL`: `warn ... could not be asked`, not "no such name".
- Error text: Go's `DNSError` names the resolv.conf server even when another was dialled, so print only its `Err` field.
- A hosts-file name written `NAS.` or in capitals: still `skip`.
- IPv4-mapped and duplicate addresses from either side: unmapped and counted once.
- `--redact`: neither the server nor any answer or error text shows.

---

### Task 1: The compare check

**Files:** Create `internal/why/compare.go`, `internal/why/compare_test.go`; modify `internal/why/env.go`, `internal/why/dns.go`, `internal/why/run.go`.

**Interfaces — produces:**
```go
// in Env
Compare  netip.Addr // a second DNS server; the zero value compares nothing
LookupAt func(ctx context.Context, server netip.Addr, host string) ([]netip.Addr, error)

// checkDNS gains a third result: the resolver answered that there is no name or no address.
func checkDNS(ctx context.Context, host string, timeout time.Duration, env Env) (Check, []netip.Addr, bool)
func checkCompare(ctx context.Context, host string, ours []netip.Addr, none bool, timeout time.Duration, env Env) Check
func lookupVia(ctx context.Context, server, host string) ([]netip.Addr, error) // server is host:port
```

- [ ] **Step 1: Failing tests.** `TestCompare`, table-driven over `fakeEnv("192.0.2.1")` with `Compare` = `192.0.2.99`
  and a fake `LookupAt`; assert `find(r, "compare")`:

| Configured | Other | Status | Evidence contains |
|---|---|---|---|
| `192.0.2.1` | `192.0.2.1`, `192.0.2.2` | `OK` | `192.0.2.99 agrees: 192.0.2.1, 192.0.2.2` |
| not found | not found | `OK` | `192.0.2.99 agrees: no such name` |
| `192.0.2.1` | `192.0.2.7` | `Warn` | `192.0.2.99 says: 192.0.2.7` |
| `192.0.2.1` | not found | `Warn` | `192.0.2.99 says: no such name` |
| not found | `192.0.2.7` | `Warn` | `192.0.2.99 says: 192.0.2.7` |
| `192.0.2.1` | deadline exceeded | `Warn` | `192.0.2.99 did not answer in time` |
| `192.0.2.1` | `&net.DNSError{Err: "server misbehaving", Server: "192.0.2.53:53"}` | `Warn` | `192.0.2.99 could not be asked: server misbehaving`, and not `192.0.2.53` |
| `Hosts["nas"]`, target `NAS.` | not called | `Skip` | `not compared: the name is in /etc/hosts` |
| target `192.0.2.1:443` | not called | `Skip` | `not compared: the target is an address` |

  Also: `TestCompareOrder` (`names(r)` has `compare` straight after `dns`, including when `dns` fails);
  no `compare` when `Compare` is zero; exit code 0 with a `warn`; `TestCompareRedacted` (`Redact` output holds no
  `192.0.2.99`, answer or error text); `TestLookupVia` against a UDP server on `127.0.0.1:0` that answers `A`
  queries with `192.0.2.7`.
- [ ] **Step 2:** `go test ./internal/why/ -run 'Compare|LookupVia' -v` — fails to compile (`Compare` undefined).
- [ ] **Step 3: Implement.** `lookupVia` uses `&net.Resolver{PreferGo: true, Dial: ...}`, dialling `server` with the
  network Go asks for (so TCP fallback works). `SystemEnv` sets `LookupAt` to `lookupVia` on port `53`. The check
  has a context limited to `timeout`. Mark the server and addresses `markAddr`, error text `markError`. In `run`,
  append the check after `dns`, before the returns that follow a failed or `--until`-limited lookup, and before
  `route` for an address target.
- [ ] **Step 4:** `go test ./...` — PASS.
- [ ] **Step 5: Commit** `feat: compare a name against a second DNS server`.

### Task 2: The option, smoke test and docs

**Files:** Modify `cmd/why/main.go`, `cmd/why/main_test.go`, `tests/smoke-test.sh`, `docs/why.md`.

**Interfaces — consumes:** `why.Env.Compare`.

- [ ] **Step 1: Failing tests.** `TestCompareDNSUsage`: `--compare-dns nonsense a`, `--compare-dns= a`,
  `--compare-dns 1.1.1.1:53 a`, `--compare-dns dns.example a` each exit 2 with stderr that does not repeat the value;
  `--compare-dns 192.0.2.99 192.0.2.1 --json` outputs `"name": "compare"`. In `check_why` of the smoke test:
  `why-compare-bad` (`why --compare-dns nonsense localhost` exits 2) and `why-compare-hosts`
  (`why --compare-dns 192.0.2.1 localhost` prints a `skip  compare` line).
- [ ] **Step 2:** `go test ./cmd/why/ -run CompareDNS -v` — FAIL.
- [ ] **Step 3: Implement** with `fs.Func("compare-dns", ...)`, setting `env.Compare`; add to the usage text:
  `--compare-dns SERVER  also ask this DNS server (an IP address) for the name`.
- [ ] **Step 4: Docs.** `docs/why.md`: the usage line, a `compare` row in the check table, and one bullet saying the
  name is sent to that server and a difference is a `warn`, not a fault.
- [ ] **Step 5: Verify.** `go test ./...`, `go vet ./...`, `gofmt -l cmd internal` on the worker; build `--target full`
  and run `sh tests/smoke-test.sh <image> full` where Docker is available, else leave it to CI; `shellcheck tests/smoke-test.sh`.
- [ ] **Step 6: Commit** `feat: add why --compare-dns`.
