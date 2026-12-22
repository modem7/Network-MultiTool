# why

[Back to the README](../README.md)

`full` (from 2.2.0) has `why`, which says where a connection fails and, for most failures, what usually causes it.

```bash
docker run --rm modem7/network-multitool:full why https://expired.badssl.com
```

```
ok    dns    expired.badssl.com -> 104.154.89.105 (resolver 192.168.1.1)
ok    route  via 172.17.0.1 dev eth0 from 172.17.0.2
ok    tcp    port 443 open
FAIL  tls    certificate expired on 2015-04-12
ok    http   200 in 2629 ms (certificate not verified)
Verdict: The certificate or TLS set-up is at fault: certificate expired on 2015-04-12.
```

`why [--json] [--redact] [--timeout DURATION] TARGET`, where `TARGET` is a URL (`http`, `https` or `tls`),
`host:port` or a bare host.

| Check | Looks at | Runs for |
|---|---|---|
| `dns` | Addresses returned and where they came from | a name |
| `route` | Source address, interface and gateway | all |
| `tcp` | Each address: open, refused or timed out | a port is known |
| `tls` | Chain, name and expiry (warns under 14 days) | `https`, `tls`, `host:443` |
| `http` | One `GET`: status, redirect, time, clock difference | `http`, `https` |

- When the port opens but TLS or HTTP then gets no answer, the verdict suggests an MTU problem where that fits.
  It does not measure the MTU: `tracepath HOST` can show it.
- `--redact` makes a result fit to share. Addresses, the target name and the network device name become placeholders
  such as `private-ip-1` and `host-1`; certificate names, the issuer and redirect addresses become `hidden`; the URL
  path is dropped; and error text from a server or tool is cut to its kind, such as `connection refused`. Statuses,
  ports, dates and loopback addresses stay. Read the output before you post it. `why mcp` has no such option.
- It only looks. It follows no redirect, reads no body, does not ping and needs no capabilities.
- It uses no proxy, and says so if one is set.
- A user name, password or query in a URL is never printed, and is not sent over a connection whose certificate
  did not verify.
- `--timeout` limits each step (default `5s`); the name lookup gets that for each DNS server, up to 3. At most 8 addresses of a name are tested.
- Exit code: `0` no failure, `1` a check failed, `2` wrong usage. `--json` prints one object.
- A default Docker network has no IPv6: there, a name with both IPv4 and IPv6 addresses gets a warning, and an
  IPv6-only target fails.
- It sees only what the container sees: not switches, access points or the far end's rules.

## why watch

`why` tests one moment. For a fault that comes and goes, `why watch TARGET` (in releases after 2.4.0) repeats
the checks, with the default gateway and the DNS resolvers beside them, and prints each change with its time, to
line up against another device's log, such as a firewall's.

```bash
docker run --rm --init --network host modem7/network-multitool:full why watch https://example.com
```

```
Watching https://example.com every 10s. Times are UTC.
2026-12-22T14:03:00Z  ok    dns       example.com -> 93.184.215.14 (resolver 192.168.1.1)
2026-12-22T14:03:00Z  ok    route     via 192.168.1.1 dev eth0 from 192.168.1.20
2026-12-22T14:03:00Z  ok    tcp       port 443 open
2026-12-22T14:03:00Z  ok    tls       TLS 1.3, certificate expires 2027-03-01
2026-12-22T14:03:00Z  ok    http      200 in 84 ms
2026-12-22T14:03:00Z  ok    gateway   192.168.1.1 replies
2026-12-22T14:03:00Z  ok    resolver  192.168.1.1 answers
2026-12-22T14:07:10Z  FAIL  gateway   192.168.1.1 no reply (was: 192.168.1.1 replies)
Watched 4m12s, 25 rounds, 1 change.
```

`why watch [--interval DURATION] [--for DURATION] [--timeout DURATION] [--json] [--redact] TARGET`

- `--interval` is the time from the start of one round to the next (default `10s`, at least `1s`). **A fault
  shorter than that can be missed.** The time on a line is when its round started.
- It ends at Ctrl-C, `docker stop` or after `--for`, and sums up. A round cut short is thrown away.
- `gateway` pings each default gateway, twice before it counts as silent. If ping is not permitted it says it
  cannot tell. A router may ignore or limit ping.
- `resolver` asks each configured DNS server (at most 3) for the root name servers. Any answer counts. Docker's
  `127.0.0.11` only forwards to another.
- The first round prints every check. After that a line means: the status changed (`ok`, `warn`, `FAIL`); the
  kind of failure changed, or another address now fails; the route, port, TLS version or HTTP status differs; a
  gateway or resolver differs; or the name gave an address, or a certificate an expiry date, not seen before.
  Names that rotate addresses therefore do not fill the log.
- Timings, clock difference, days left on a certificate and redirect addresses are ignored. A certificate
  replaced by one with the same expiry date goes unnoticed. A skipped check prints nothing.
- `--json` prints one object per line: `schema`, `time`, `event` (`start`, `state`, `change`, `stop`), then
  `check`, `status`, `evidence`, `details` and, for a change, `was`; `stop` has `rounds` and `changes`.
- `--redact` keeps one placeholder per value for the whole run. Times are kept.
- Exit code: `0` nothing ever failed, `1` something failed in some round or no round finished, `2` wrong usage.
- **The gateway is the container's.** On Docker's default network that is Docker's own bridge, not your router:
  use `--network host` on Linux. Docker Desktop shows only its Linux VM, and nothing here sees a Windows or
  macOS network adapter.

A bare `why mcp` starts the [agent server](agents.md) and `why watch` watches; to test a host of either name,
use `why mcp:443` or `why watch:443`.
