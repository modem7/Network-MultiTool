# Network MultiTool `full` image and `why` check: design

Date: 22 December 2026. Follows the 2.0.0 revival design. Tracked in modem7/homelab#84.

## Intent

`2.0.0` brought the image up to date, but it is still a bundle of tools like its rivals. Add something a
network engineer or sysadmin would reach for in the middle of a fault, that people and AI agents can
both use, and that gives a reason to pick this image.

## Goals

- A `full` image with everything useful for troubleshooting.
- One command, `why`, that answers "why can't I reach this from here?" in plain words.
- AI agents can run the same checks safely.
- amd64, arm64 and arm/v7, as today.

## Non-goals

- Changing what `minimal` or `extra` contain or how they behave.
- Diagnosing switches, access points, cloud security groups or the far end's rules. A container cannot
  see them; `why` says what it observed and does not guess beyond that.
- Changing anything on a network. Every check is read-only.

## Anti-goals

- An agent being able to run arbitrary commands through the image.
- A check that reports "ok" for something it did not test.

## Approaches

1. **Tools and a shell script.** Quickest, but structured output and agent access are awkward in shell.
2. **One Go program (chosen by the owner).** One static binary for the check, structured output, agent
   access and later a TUI. More to build and maintain.
3. **Tools plus `heymaikol/network-doctor`.** Less code, but depends on another project, which has no
   agent access and is not verified on arm/v7.

## The `full` image

- A third Dockerfile target, `FROM extra`. Same entrypoint, command, ports and web page.
- Adds: `nftables iptables conntrack-tools iftop ipset wireguard-tools-wg iputils-arping
  iputils-tracepath ndisc6 chrony nethogs arp-scan mdns-scan fping websocat dhcping avahi-tools strace
  ldns-tools httpie lsof ngrep nmap-nping step-cli openldap-clients mosquitto-clients`. The builder
  checks the licences marked "custom" (`lsof`, `ngrep`, `nmap-nping`) and drops any that may not be
  redistributed.
- Also holds the `why` binary.
- Tags: `X.Y.Z-full`, `X.Y-full`, `X-full` and `full`. `latest` does not move to it.
- Some tools need `NET_RAW`, `NET_ADMIN` or host networking. The README lists which.

## `why`

```
why [--json] [--timeout DURATION] TARGET
```

`TARGET` is a URL (`https://nas.home.lan/`), `host:port` or a bare host.

Checks run in order. Each is `ok`, `warn`, `fail` or `skip`, with one line of evidence. A check that
depends on a failed one is `skip`.

| Check | Looks at | Runs for |
|---|---|---|
| `dns` | Addresses returned, resolver used, IPv4 and IPv6 | a name |
| `route` | Source address, interface and gateway for the address | all |
| `tcp` | Connect to the port on each address: open, refused or timed out | a port is known |
| `tls` | Handshake, chain, expiry (warn under 14 days), name match | `https`, port 443, or `tls://` |
| `http` | Status, redirect location, time taken; warns on clock skew against `Date` | `http`, `https` |

With a bare host, `why` stops after `route` and says that no port was given. It does not ping, so it
needs no capabilities and works as a non-root user.

The last line is a verdict: the first failure and what usually causes it. Likely causes are labelled
as such, apart from what was observed.

```
$ why https://nas.home.lan
ok    dns    nas.home.lan -> 192.168.1.20 (resolver 192.168.1.1)
ok    route  via 172.17.0.1 dev eth0
ok    tcp    192.168.1.20:443 open
FAIL  tls    certificate expired on 2026-12-19
skip  http
Verdict: the certificate has expired.
```

- Exit code: `0` no failure, `1` a check failed, `2` wrong usage.
- `--json` gives the same result as one object: `target`, `verdict` and a `checks` list of `name`,
  `status`, `evidence` and `details`. It carries a schema version.
- It honours no proxy variables, but says so if they are set.
- It uses the Go standard library and does not call `nmap` (its licence covers programs that parse its
  output).

## Agent access

- `why mcp` runs an MCP server on stdio, using the official Go SDK. Agents start it with
  `docker exec -i` or `kubectl exec -i`, or `docker run -i IMAGE why mcp`. It opens no network port.
- One tool per check, plus one that runs them all. Arguments are typed and validated. No tool takes a
  command, a file path or extra flags.
- Cloud metadata and link-local addresses are refused, for the command and the MCP server alike,
  including when a name resolves to one or an HTTP redirect points at one. The address checked is the
  address connected to.
- `WHY_ALLOW`, if set, is a list of names, suffixes and CIDR ranges; agents may only test those.
- Text that comes from the target (certificate names, headers, redirects) is shortened, has control
  characters removed and is returned in a field marked as untrusted.
- Each call has a time limit.

## Order of release

Each step is a release on its own and leaves a working image.

1. `full` image with the added tools (`2.1.0`).
2. `why` in `full` (`2.2.0`).
3. `why mcp` (`2.3.0`).
4. A TUI, designed separately once `why` has been used.

## Build, test and release

- The binary is built in a `golang` Alpine stage, pinned by digest, cross-compiled for each platform.
  Its source is in `cmd/why/` and `internal/`. Renovate keeps Go and modules current.
- Unit tests use local listeners: refused port, expired certificate, wrong name, redirect to a
  refused address. They need no internet.
- The smoke test gains a `full` variant. CI runs the Go tests, builds and scans `full`, and checks
  arm/v7 under emulation.
- `release.sh` and `release.yml` handle the third variant. A scan failure in `full` blocks the whole
  release, as for the others.
- README documents `why`, the capabilities and agent setup; AGENTS.md the layout and commands.

## Left to the builder

Package layout inside `internal/`, libraries beyond the MCP SDK, wording of causes, and timeouts.

## Done when

For each release: CI is green, the image is published and verified on all three platforms, `minimal`
and `extra` pass their existing tests unchanged, and the docs match.
