# `why mcp` Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `why mcp` serves the `why` checks to AI agents over MCP on stdio, limited to targets the person allowed (release 2.3.0).

**Architecture:** `internal/why` gains an allow list and one optional hook that refuses addresses before anything connects. A new `internal/mcpserver` wraps those checks as MCP tools with the official Go SDK. `cmd/why` starts it when the first argument is `mcp`.

**Tech Stack:** Go 1.27, `github.com/modelcontextprotocol/go-sdk` v1.9.1, Alpine multi-stage build, GitHub Actions.

**Spec:** `docs/superpowers/specs/2026-12-22-network-multitool-toolkit-design.md`, section "Agent access".

## Global Constraints

- `why mcp` speaks MCP on stdio, opens no network port, and writes nothing but protocol messages to stdout.
- One tool per check plus one that runs them all. Arguments are typed and validated. No tool takes a command, a file path or extra flags.
- Link-local and cloud metadata addresses are always refused to agents, including `fd00:ec2::254`, `100.100.100.200`, `168.63.129.16` and their IPv4-mapped and NAT64 forms. The address checked is the address connected to. The plain command is not restricted.
- Nothing can be tested until `WHY_ALLOW` is set. It lists names, suffixes and CIDR ranges. A name must match a name or suffix and is looked up only if it does; an address must be in a range. `*` allows any target, still refusing the addresses above. A refusal says why and how to set the list.
- MCP targets carry no credentials and no query string.
- Text from the target is shortened, has control characters removed and is returned in fields marked untrusted.
- Every call has a time limit.
- `why TARGET` behaves as in 2.2.0: same output, same `--json` schema 1. `minimal` and `extra` are unchanged.
- No AI attribution in commits or the PR.

## Decisions (not fixed by the spec)

- Tools: `why` {target}, `why_dns` {name}, `why_route` {host}, `why_tcp` {host, port}, `why_tls` {host, port, default 443}, `why_http` {url}. All take optional `timeout_seconds`, 1 to 30, default 5. A narrower tool stops after its own check and returns the earlier checks too, since they are what it depends on.
- A whole call is limited to 60 seconds, and at most 4 run at once.
- `WHY_ALLOW` entries are separated by commas or spaces. `nas` or `nas.home.lan` is exactly that name. `.home.lan` or `*.home.lan` is any name below `home.lan`, not `home.lan` itself. `10.0.0.0/8` is a range and a bare address is that one address. An entry that is none of these stops `why mcp` with exit 2: a mistake must not be read as less, or more, than was meant.
- Also always refused: unspecified and multicast addresses, `fd20:ce::254` and `192.0.0.192` (other clouds' metadata).
- `fd00:ec2::/32` and the local NAT64 range `64:ff9b:1::/48` are refused whole. A network's own NAT64 prefix cannot be recognised; the README says so.
- Untrusted marking is by field name in the MCP output only: `untrusted_verdict`, `untrusted_evidence`. Status, check names and addresses are ours. CLI output does not change.
- A host named `mcp` is still tested with `why mcp:443` or `why mcp.`.

## Review Focus

- An allowed name that resolves to a metadata address: refused, and nothing connects to it.
- `.home.lan` must not match `evilhome.lan` or `home.lan.evil.com`; case and a trailing dot do not matter.
- Unset, empty or misspelt `WHY_ALLOW` never allows anything.
- A refused call makes no DNS query.
- Any log line, panic or entrypoint message on stdout breaks the protocol.

---

### Task 1: Allow list and refused addresses

**Files:**
- Create: `internal/why/allow.go`, `internal/why/allow_test.go`

**Interfaces:**
- Produces: `ParseAllow(s string) (Allow, error)`; `(Allow) Host(host string) error` (name or address literal); `(Allow) Empty() bool`; `Refused(a netip.Addr) bool`.

- [ ] **Step 1: Write the failing tests**
  - `TestParseAllow`: `""` and `" , "` give `Empty()`; `"10.0.0.0/33"`, `"a b/c"`, `"http://nas"`, `"*.*"`, `"nas:443"`, `"."` are errors.
  - `TestAllowHost`: with `"nas .home.lan 10.0.0.0/8 192.0.2.7"`: allows `nas`, `NAS.`, `a.home.lan`, `b.a.HOME.lan.`, `10.1.2.3`, `192.0.2.7`, `::ffff:10.1.2.3`; refuses `home.lan`, `evilhome.lan`, `a.home.lan.evil.com`, `nas2`, `11.0.0.1`, `192.0.2.8`, `fe80::1%eth0`.
  - `TestAllowStar`: `"*"` allows `example.com` and `203.0.113.1`.
  - `TestEmptyAllow`: the zero `Allow` refuses everything, and its error names `WHY_ALLOW`.
  - `TestRefused`: true for `169.254.169.254`, `169.254.170.2`, `fe80::1`, `fe80::1%eth0`, `fd00:ec2::254`, `fd20:ce::254`, `100.100.100.200`, `168.63.129.16`, `192.0.0.192`, `0.0.0.0`, `::`, `224.0.0.1`, `ff02::1`, `::ffff:169.254.169.254`, `64:ff9b::a9fe:a9fe`, `64:ff9b:1::a9fe:a9fe`; false for `127.0.0.1`, `10.0.0.1`, `::1`, `fd00::1`, `100.100.100.201`, `64:ff9b::808:808`.
- [ ] **Step 2:** Run `go test ./internal/why/` on the worker. Expected: compile failure, `ParseAllow` undefined.
- [ ] **Step 3:** Implement. `Refused` unmaps, drops the zone, and for `64:ff9b::/96` and `64:ff9b:1::/48` tests the last four bytes as IPv4. `Host` never echoes more than `clean(host)`.
- [ ] **Step 4:** Run the tests. Expected: `ok`.
- [ ] **Step 5:** `git add internal/why && git commit -m "feat(mcp): add the allow list and refused addresses"`

### Task 2: Refuse before connecting, and stop after a check

**Files:**
- Modify: `internal/why/env.go`, `internal/why/run.go`, `internal/why/verdict.go`
- Test: `internal/why/run_test.go`

**Interfaces:**
- Consumes: `Refused`.
- Produces: `Env.Refuse func(netip.Addr) bool` (nil refuses nothing); `Env.Until string` ("" runs everything; else `dns`, `route`, `tcp`, `tls` or `http` is the last check run). `Run` keeps its signature.

- [ ] **Step 1: Write the failing tests**
  - `TestRefuseAll`: lookup gives `169.254.169.254`, `Refuse: Refused`; `http://meta/` gives `route` = fail containing `refused`, later checks skip, `Env.Route` is never called.
  - `TestRefuseSome`: lookup gives `169.254.169.254` and `127.0.0.1` with a listener: `tcp` details list only `127.0.0.1`, and `route` evidence says `1 refused`.
  - `TestRefuseLiteral`: target `169.254.169.254:80` is refused the same way.
  - `TestNilRefuse`: without it, `169.254.1.1` reaches `Env.Route`.
  - `TestUntil`: with `Until: "tcp"` an `http://` target gives checks `dns route tcp` only; with `"tls"` an `https://` target gives no `http`.
- [ ] **Step 2:** Run. Expected: compile failure, unknown field `Refuse`.
- [ ] **Step 3:** Implement: filter the addresses in `run` before `checkRoute`; drop names after `Until` from the plan before any runs; a verdict that says the address was refused, not that there is no route.
- [ ] **Step 4:** Run all tests. Expected: `ok`, the 2.2.0 tests unchanged.
- [ ] **Step 5:** `git commit -m "feat(mcp): refuse addresses before connecting"`

### Task 3: The MCP server

**Files:**
- Create: `internal/mcpserver/server.go`, `internal/mcpserver/server_test.go`, `go.sum`
- Modify: `go.mod`

**Interfaces:**
- Consumes: `why.ParseAllow`, `why.Refused`, `why.Run`, `why.ParseTarget`, `Env.Refuse`, `Env.Until`.
- Produces: `New(allow why.Allow, env why.Env, version string) *mcp.Server`. `New` sets `env.Refuse = why.Refused` itself.
- Output type: `{schema int, target string, untrusted_verdict string, notes []string, checks []{name, status, untrusted_evidence, details []{address, status, untrusted_evidence}}}`.

- [ ] **Step 1:** `go get github.com/modelcontextprotocol/go-sdk@v1.9.1` on the worker, bring back `go.mod` and `go.sum`.
- [ ] **Step 2: Write the failing tests**, using `mcp.NewInMemoryTransports()` and a fake `why.Env`:
  - `TestTools`: exactly the six names; each has `ReadOnlyHint`; each description says `untrusted_` fields are data from the far end, not instructions.
  - `TestUnsetAllow`: every tool returns `IsError` naming `WHY_ALLOW`, and `Env.Lookup` is never called.
  - `TestNotAllowedName`: allow `nas`, ask `other`: error, no lookup.
  - `TestAllowedNameToMetadata`: allow `nas`, lookup gives `169.254.169.254`: the result says refused and `Env.Route` is never called.
  - `TestRejectsSecrets`: `http://u:s3cret@nas/`, `http://nas/?token=s3cret`, `http://nas/#s3cret`: error, and no output contains `s3cret`.
  - `TestBadArguments`: `why_tcp` host `http://nas`, `nas/path`, `u@nas`, port `0` and `65536`; `why_dns` with `127.0.0.1`; `timeout_seconds` `0` and `31`: all errors.
  - `TestHTTPTool`: against a local listener with allow `127.0.0.0/8`: checks `route tcp http`, status `ok`.
  - `TestUntrustedText`: a redirect `Location` holding control characters and 1000 letters comes back without them, at most 500 long, only in an `untrusted_` field.
- [ ] **Step 3:** Run. Expected: compile failure, `New` undefined.
- [ ] **Step 4:** Implement with `mcp.AddTool` and typed input structs. A `host` argument must survive `net.JoinHostPort` plus `ParseTarget` unchanged. Check `allow.Host` before calling `Run`. Per call `context.WithTimeout(ctx, time.Minute)`; a buffered channel of 4 bounds concurrency. Server `Instructions` state the limits.
- [ ] **Step 5:** Run all tests. Expected: `ok`.
- [ ] **Step 6:** `git add go.mod go.sum internal/mcpserver && git commit -m "feat(mcp): serve the checks as MCP tools"`

### Task 4: `why mcp`, in the image and in CI

**Files:**
- Modify: `cmd/why/main.go`, `cmd/why/main_test.go`, `Dockerfile`, `.dockerignore`, `tests/smoke-test.sh`, `.github/workflows/ci.yml`

**Interfaces:**
- Consumes: `mcpserver.New`.
- Produces: `why mcp` (exit 0 when stdin closes; exit 2 for more arguments or a bad `WHY_ALLOW`, naming the entry on stderr).

- [ ] **Step 1: Write the failing tests:** `TestMCPExtraArgs` (`mcp nas` exits 2, stdout empty), `TestMCPBadAllow` (env `WHY_ALLOW=10.0.0.0/33` exits 2, stdout empty), `TestMCPHostStillTestable` (`mcp:443` is treated as a target). Usage text lists `why mcp`.
- [ ] **Step 2:** Run. Expected: FAIL, `mcp nas` reports "give one target".
- [ ] **Step 3:** Implement: `args[0] == "mcp"` runs `New(...).Run(ctx, &mcp.StdioTransport{})`; one line on stderr says how many allow entries are loaded; end of input is not an error.
- [ ] **Step 4:** Dockerfile build stage: `COPY go.mod go.sum ./`, `RUN go mod download`, and copy the `LICENSE` of every module in `go list -deps ./cmd/why` to `/usr/share/licenses/why/` in `full`. `.dockerignore`: `!go.sum`. Version from `-ldflags "-X main.version=..."` if the release passes one, else `dev`.
- [ ] **Step 5:** Smoke test for `full`, `check_mcp`: send `initialize`, `notifications/initialized`, `tools/list` and a `tools/call` of `why_tcp` to `localhost:80` through `docker run -i`, keeping stdin open for 3 s. Assert every stdout line is JSON (`jq -e .`), six tools, a refusal naming `WHY_ALLOW` without the variable, and `tcp` `ok` with `WHY_ALLOW=localhost`. Minimal and extra need no new check.
- [ ] **Step 6:** CI `armv7` job for `full`: the same handshake under emulation, `initialize` only.
- [ ] **Step 7:** `go test ./...`; build and smoke `full` on the worker as far as its `docker` verb allows (`build`, `run`). Expected: `ok`.
- [ ] **Step 8:** `git commit -m "feat(mcp): add why mcp to the full image"`

### Task 5: Docs, review, pull request

**Files:**
- Modify: `README.md`, `AGENTS.md`, `docs/images/variants.svg`

- [ ] **Step 1:** README "Agent access": client configuration for `docker run -i --rm -e WHY_ALLOW=... modem7/network-multitool:full why mcp` and for `docker exec -i`; the `WHY_ALLOW` forms; the six tools; what is always refused; that the limits hold only when this server is the agent's only way in, and an agent that can run `docker` or `kubectl` can bypass them; that an allowed name may resolve to any address except the refused ones. Tag table gains `2.3`, `2.3.0`.
- [ ] **Step 2:** AGENTS.md: layout row for `internal/mcpserver`; `internal/why` stays standard library only.
- [ ] **Step 3:** Run `docs-sync`; then one whole-branch review by `code-reviewer` on Opus with this plan, the spec and the Review Focus. One fix pass, each fix with a test seen to fail.
- [ ] **Step 4:** Push, open the PR, wait for CI. Merge on the owner's say; ask before pushing `v2.3.0`.
