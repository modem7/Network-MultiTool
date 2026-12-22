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

A bare `why mcp` starts the [agent server](agents.md); to test a host of that name, use `why mcp:443`.
