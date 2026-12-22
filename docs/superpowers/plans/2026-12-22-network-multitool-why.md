# `why` check Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `why TARGET` in the `full` image says where a connection fails and what usually causes it (release `2.2.0`).

**Architecture:** One static Go binary. `internal/why` holds the checks and takes its outside world (name lookup, routes, roots, clock, environment) as fields of one struct, so tests use only local listeners. `cmd/why` parses arguments and prints. A build stage in the `Dockerfile` cross-compiles it into `full`.

**Tech Stack:** Go 1.27.5, standard library only; `ip -j route get` for routes; Alpine 3.25.

**Spec:** [`docs/superpowers/specs/2026-12-22-network-multitool-toolkit-design.md`](../specs/2026-12-22-network-multitool-toolkit-design.md), release step 2. `why mcp` (step 3) is not in this plan.

## Global Constraints

- `why [--json] [--timeout DURATION] TARGET`; `TARGET` is a URL (`http`, `https`, `tls`), `host:port` or a bare host.
- Checks in order `dns`, `route`, `tcp`, `tls`, `http`, each `ok`, `warn`, `fail` or `skip` with one line of evidence. A check that depends on a failed one is `skip`.
- Exit `0` no failure, `1` a check failed, `2` wrong usage.
- Read-only: one `GET`, body discarded, redirects reported and not followed. No ping, no capabilities, works as a non-root user.
- No proxy is used; say so when a proxy variable is set.
- Standard library only, and no `nmap`. No `go.sum` entries.
- Likely causes are labelled "Likely", apart from what was observed. Nothing is `ok` that was not tested.
- `minimal` and `extra` contain and do what they did before.
- Builder image `golang:1.27.5-alpine3.25@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa`; amd64, arm64, arm/v7.
- No AI attribution in commits or the pull request.

## Decisions the spec left open

- `--timeout` limits each network operation, default `5s`. Addresses are tested at the same time, at most 8 per name; extra ones are counted in the evidence.
- An address with no route is listed as `warn` in `route` (`fail` if none has one) and left out of later checks. A default Docker network has no IPv6, so a dual-stack name warns there.
- `tls` runs on every address where `tcp` is open. `http` uses the first address whose `tls` did not fail, else the first open one.
- `http`: 2xx and 3xx `ok`, 4xx `warn`, 5xx `fail`; clock difference over 5 minutes `warn`.
- A URL's user name and password are used for the request but never printed.
- Text from the target (certificate names, `Location`, status text) has control characters removed and is cut at 200 characters, so it cannot write to the reader's terminal.

## Review Focus

- A dual-stack name in a container without IPv6: verdict must not read as a failure of the site (Task 3).
- A name from `/etc/hosts`: evidence says so and does not credit a DNS server (Task 2).
- Options after the target (`why nas:443 --json`) work (Task 1).
- A server sending escape sequences in `Location` or a certificate name: printed clean (Task 5).
- A URL with `user:password@`: the password appears nowhere in either output (Task 1, Task 5).

## Running the tests

Go tests depend on Linux errors and `ip`, so run them on the worker (`linux-run` skill):

```bash
S=~/.agents/skills/linux-run/linux_run.py; IMG=golang:1.27.5-alpine3.25
ID=$(py -3 $S --image $IMG begin); py -3 $S --image $IMG put "$ID" --src .
py -3 $S --image $IMG exec "$ID" -- sh -c 'go vet ./... && go test ./...'
py -3 $S end "$ID"
```

Below, "`go test`" means this.

---

### Task 1: Targets, results and the command line

**Files:**
- Create: `go.mod` (`module github.com/modem7/Network-MultiTool`, `go 1.27`), `internal/why/target.go`, `internal/why/result.go`, `cmd/why/main.go`
- Test: `internal/why/target_test.go`, `internal/why/result_test.go`, `cmd/why/main_test.go`

**Interfaces:**
- Produces:

```go
type Target struct { Scheme, Host string; Port int; URL *url.URL } // Scheme "", "http", "https", "tls"; Port 0 = none
func ParseTarget(s string) (Target, error)
func (t Target) String() string // never holds a password

type Status string
const ( OK Status = "ok"; Warn Status = "warn"; Fail Status = "fail"; Skip Status = "skip" )
type Detail struct { Address string `json:"address"`; Status Status `json:"status"`; Evidence string `json:"evidence"` }
type Check struct { Name string `json:"name"`; Status Status `json:"status"`; Evidence string `json:"evidence"`; Details []Detail `json:"details"` }
type Result struct { Schema int `json:"schema"`; Target string `json:"target"`; Verdict string `json:"verdict"`; Notes []string `json:"notes"`; Checks []Check `json:"checks"` }
func (r Result) ExitCode() int
func WriteText(w io.Writer, r Result)
func clean(s string) string // drop control and format characters, cut at 200

// cmd/why
func run(args []string, stdout, stderr io.Writer, env why.Env) int
```

- [ ] **Step 1: Write the failing tests**
  - `TestParseTarget`: `nas` → port 0; `nas:22` → 22; `192.168.1.2` and `fd00::1` → bare; `[fd00::1]:22` → port 22; `https://nas/x?a=1` → 443; `http://nas` → 80; `tls://nas:853` → 853; `tls://nas` → 443.
  - `TestParseTargetRejects`: empty, `ftp://nas`, `nas:0`, `nas:65536`, `nas:ssh`, `https://`, `a b` each return an error.
  - `TestTargetStringHidesPassword`: `https://u:s3cret@nas/` gives a string without `s3cret`.
  - `TestExitCode`: only `ok`/`warn`/`skip` → 0; any `fail` → 1.
  - `TestWriteText`: a `fail` line starts `FAIL  tls    `, an `ok` line `ok    dns    `, the last line `Verdict: `; notes come before the checks.
  - `TestRunUsage`: no target, two targets and an unknown flag return 2; `--help` returns 0.
  - `TestRunOptionsAfterTarget`: `nas:443 --json` parses and writes JSON holding `"schema":1`.
  - `TestClean`: `"a\x1b[31mb\r\nc‮"` → `a[31mbc`; 300 characters → 200.
- [ ] **Step 2:** `go test`. Expected: fails to compile (undefined names).
- [ ] **Step 3: Implement.** `run` calls `flag.FlagSet.Parse` again after each non-flag argument. `Env` and `Run` start as an empty struct and a function returning a `Result` with no checks.
- [ ] **Step 4:** `go test`. Expected: PASS.
- [ ] **Step 5:** `git commit -m "feat(why): parse targets and print results"`

### Task 2: `dns` and `route`

**Files:**
- Create: `internal/why/run.go`, `internal/why/dns.go`, `internal/why/route.go`, `internal/why/env.go`
- Test: `internal/why/run_test.go`

**Interfaces:**
- Consumes: Task 1.
- Produces:

```go
type Route struct { Gateway, Dev, Source string }
type Env struct {
	Lookup    func(ctx context.Context, host string) ([]netip.Addr, error)
	Route     func(ctx context.Context, a netip.Addr) (Route, error)
	Resolvers []string            // from /etc/resolv.conf
	Hosts     map[string]bool     // names in /etc/hosts
	Roots     *x509.CertPool      // nil = system
	Now       func() time.Time
	Getenv    func(string) string
}
func SystemEnv() Env
func Run(ctx context.Context, t Target, timeout time.Duration, env Env) Result
func parseRoute(out []byte) (Route, error) // output of `ip -j route get`
```

- [ ] **Step 1: Write the failing tests** (a `fakeEnv(t)` helper supplies the fields)
  - `TestDNS`: two addresses → `ok`, evidence holds both and `resolver 192.0.2.53`.
  - `TestDNSNotFound`: `*net.DNSError{IsNotFound: true}` → `dns` `fail` "no such name"; `route` `skip`; exit 1.
  - `TestDNSTimeout`: `IsTimeout` → evidence names the resolver and "timed out".
  - `TestDNSHostsFile`: name in `Hosts` → evidence holds `/etc/hosts` and no `resolver`.
  - `TestIPTargetHasNoDNSCheck`.
  - `TestParseRoute`: `[{"dst":"1.1.1.1","gateway":"172.17.0.1","dev":"eth0","prefsrc":"172.17.0.2"}]` → those three fields; no gateway → empty; `[]` → error.
  - `TestRouteEvidence`: `via 172.17.0.1 dev eth0 from 172.17.0.2`; without gateway, `direct on dev eth0`.
  - `TestBareHostStopsAfterRoute`: checks are `dns`, `route`; verdict says no port was given; exit 0.
  - `TestProxyNote`: `HTTPS_PROXY` set → one note naming it, without its value.
- [ ] **Step 2:** `go test`. Expected: FAIL.
- [ ] **Step 3: Implement.** `SystemEnv.Route` runs `ip -j route get ADDR` under the context; its stderr is the error text. Unmap IPv4-mapped addresses and remove duplicates.
- [ ] **Step 4:** `go test`. Expected: PASS.
- [ ] **Step 5:** `git commit -m "feat(why): check the name and the route"`

### Task 3: `tcp`

**Files:**
- Create: `internal/why/tcp.go`; Modify: `internal/why/run.go`
- Test: `internal/why/tcp_test.go`

**Interfaces:**
- Consumes: `Run`, `Env`, `Detail`.
- Produces: `func checkTCP(ctx context.Context, addrs []netip.Addr, port int, timeout time.Duration) (Check, []netip.Addr)` (the open addresses, in input order).

- [ ] **Step 1: Write the failing tests**
  - `TestTCPOpen`: a listener on `127.0.0.1` → `ok` "open".
  - `TestTCPRefused`: the port of a closed listener → `fail` "refused"; `tls` and `http` are `skip`.
  - `TestTCPSomeAddressesFail`: `127.0.0.1` listening and `127.0.0.2` not → `warn`, two details.
  - `TestNoIPv6Route`: addresses `127.0.0.1` and `2001:db8::1`, `Route` errors for the second → `route` `warn` "no IPv6 route from here", `tcp` `ok` with one detail, exit 0.
  - `TestNoRouteAtAll`: → `route` `fail`, `tcp` `skip`.
  - `TestManyAddresses`: 12 addresses → 8 details, evidence says 4 more were not tested.
- [ ] **Step 2:** `go test`. Expected: FAIL.
- [ ] **Step 3: Implement.** Dial concurrently; classify with `errors.Is` (`ECONNREFUSED`, `EHOSTUNREACH`, `ENETUNREACH`) and `net.Error.Timeout`.
- [ ] **Step 4:** `go test`. Expected: PASS.
- [ ] **Step 5:** `git commit -m "feat(why): check the TCP connection"`

### Task 4: `tls`

**Files:**
- Create: `internal/why/tls.go`; Modify: `internal/why/run.go`
- Test: `internal/why/tls_test.go` (certificates made in the test with `crypto/x509`, roots passed in `Env.Roots`)

**Interfaces:**
- Consumes: the open addresses from `checkTCP`.
- Produces: `func checkTLS(ctx context.Context, t Target, addrs []netip.Addr, timeout time.Duration, env Env) (Check, netip.Addr, bool)` (address for `http`, and whether its certificate verified).

- [ ] **Step 1: Write the failing tests**
  - `TestTLSGood`: `ok`, evidence holds the expiry date.
  - `TestTLSExpired`: `fail` "certificate expired on YYYY-MM-DD".
  - `TestTLSNotYetValid`: `fail` "not valid until".
  - `TestTLSWrongName`: `fail` "is not for", listing the certificate's names.
  - `TestTLSUnknownIssuer`: `fail` "issuer is not trusted".
  - `TestTLSExpiringSoon`: 10 days left → `warn` "expires in 10 days".
  - `TestTLSNotTLS`: a plain TCP listener → `fail` "handshake failed", no hang past the timeout.
  - `TestTLSOnlyWhenWanted`: run for `https`, `tls` and `host:443`; absent for `host:22` and `http`.
- [ ] **Step 2:** `go test`. Expected: FAIL.
- [ ] **Step 3: Implement.** Handshake with `InsecureSkipVerify`, then verify the peer chain yourself with `x509.Certificate.Verify` and `VerifyHostname`, checking dates against `env.Now`, so every fault found is reported in one line.
- [ ] **Step 4:** `go test`. Expected: PASS.
- [ ] **Step 5:** `git commit -m "feat(why): check the certificate"`

### Task 5: `http` and the verdict

**Files:**
- Create: `internal/why/http.go`, `internal/why/verdict.go`; Modify: `internal/why/run.go`
- Test: `internal/why/http_test.go`, `internal/why/verdict_test.go`

**Interfaces:**
- Consumes: the address and verified flag from `checkTLS`; `clean`.
- Produces: `func checkHTTP(ctx context.Context, t Target, a netip.Addr, verified bool, timeout time.Duration, env Env) Check`, `func verdict(r Result, t Target) string`.

- [ ] **Step 1: Write the failing tests** (`httptest` servers)
  - `TestHTTPOK`: `200 in N ms`.
  - `TestHTTPRedirect`: 302 → `ok`, evidence holds the location, the second handler is never called.
  - `TestHTTPStatus`: 401 → `warn`; 503 → `fail`.
  - `TestHTTPAfterBadCertificate`: expired server → `tls` `fail`, `http` `ok` "(certificate not verified)".
  - `TestHTTPClockSkew`: `Date` one hour from `env.Now` → `warn` naming the difference.
  - `TestHTTPNoAnswer`: handler sleeps past the timeout → `fail` "no response".
  - `TestHTTPIgnoresProxy`: `HTTP_PROXY` pointing at a closed port still gives `200`.
  - `TestHTTPCleansLocation`: `Location` with escape bytes → none in text or JSON.
  - `TestHTTPPasswordNotPrinted`: basic auth reaches the server; neither output holds the password, including when the request fails.
  - `TestVerdict`, one case per row:

| First failure | Verdict holds |
|---|---|
| `dns` no such name | `The name does not resolve. Likely:` |
| `route` | `No route to the address. Likely:` |
| `tcp` refused | `Nothing is listening on the port, or a firewall rejects it. Likely:` |
| `tcp` timed out | `No answer on the port. Likely: a firewall drops it, or the host is down.` |
| `tls` | the `tls` evidence |
| `http` 5xx | `The server answered with an error.` |
| none, one `warn` | `No failure, but` and the warning |
| none | `Every check passed.` |

- [ ] **Step 2:** `go test`. Expected: FAIL.
- [ ] **Step 3: Implement.** A `Transport` with `Proxy: nil`, `DialContext` pinned to the address, `InsecureSkipVerify: !verified`; `CheckRedirect` returns `http.ErrUseLastResponse`; close the body unread. Strip the URL from client errors before printing them.
- [ ] **Step 4:** `go test`. Expected: PASS.
- [ ] **Step 5:** `git commit -m "feat(why): check the HTTP response and give a verdict"`

### Task 6: Put it in the `full` image

**Files:**
- Modify: `Dockerfile`, `entrypoint.sh`, `.dockerignore`, `tests/smoke-test.sh`, `.github/workflows/ci.yml`

**Interfaces:**
- Produces: `/usr/bin/why` in `full` only.

- [ ] **Step 1: Write the failing smoke checks** (run when `VARIANT` is `full`)
  - `why-quiet`: `run --rm IMAGE why --help` output holds no `WBITT Network MultiTool`.
  - `why-bad-port-env`: `run --rm -e HTTP_PORT=abc IMAGE why --help` exits 0.
  - `why-self`: in the started container, `why --json https://localhost:443/` exits 1 with `tls` `fail` and `http` `ok` (checked with `jq`).
  - `why-non-root`: `run --rm --user 1000 --cap-drop ALL IMAGE why localhost` exits 0.
  - For `minimal` and `extra`, `why-absent`: `command -v why` fails.
- [ ] **Step 2:** `sh tests/smoke-test.sh nm:full full` (in CI, or each command through `linux_run.py docker`). Expected: the four `full` checks FAIL.
- [ ] **Step 3: Implement.**
  - `Dockerfile`: stage `FROM --platform=$BUILDPLATFORM golang:…@sha256:… AS build` with `ARG TARGETOS TARGETARCH TARGETVARIANT`, building with `CGO_ENABLED=0`, `GOARM=${TARGETVARIANT#v}`, `-trimpath -ldflags="-s -w"`; `COPY --from=build` to `/usr/bin/why` in `full`.
  - `entrypoint.sh`, first thing after `set -u`: `if [ "${1:-}" = why ] && command -v why >/dev/null 2>&1; then exec "$@"; fi`.
  - `.dockerignore`: add `!go.mod`, `!cmd`, `!internal` (it excludes everything not listed).
  - `ci.yml`: job `go` (`actions/setup-go` pinned by commit, `go-version-file: go.mod`): `gofmt -l .` empty, `go vet ./...`, `go test ./...`; in `armv7`, for `full`, also run `why --help`. `release.yml` calls `ci.yml`, so these gate a release.
- [ ] **Step 4:** push the branch and read CI. Expected: all jobs pass.
- [ ] **Step 5:** `git commit -m "feat: add why to the full image"`

### Task 7: Docs and pull request

**Files:**
- Modify: `README.md`, `AGENTS.md`, `docs/images/variants.svg`, `tests/smoke-test.sh` header if needed

- [ ] **Step 1:** README: a "why" section with usage, the check table, exit codes, `--json`, that it needs no capabilities and uses no proxy, and one real example output copied from the built image; `full` row and diagram mention `why`. `AGENTS.md`: layout rows for `cmd/why/` and `internal/why/`, and `go test ./...` under Checks.
- [ ] **Step 2:** run the `docs-sync` agent; fix what it finds.
- [ ] **Step 3:** `git commit -m "docs: describe why"`, push, open the pull request, wait for CI. Expected: all pass.

After the merge, ask the owner before pushing `v2.2.0`.
