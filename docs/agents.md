# Agent access

[Back to the README](../README.md)

`why mcp` (from 2.3.0, in `full`) serves the connection checks of [`why`](why.md) to AI agents over
[MCP](https://modelcontextprotocol.io) on stdin and stdout. It opens no port.

```json
{
  "mcpServers": {
    "why": {
      "command": "docker",
      "args": ["run", "-i", "--rm", "-e", "WHY_ALLOW=.home.lan,192.168.1.0/24",
               "modem7/network-multitool:full", "why", "mcp"]
    }
  }
}
```

In a container that is already running, use `docker exec -i -e WHY_ALLOW=... NAME why mcp` (or
`kubectl exec -i`, with `WHY_ALLOW` set on the pod).

**An agent can test nothing until `WHY_ALLOW` is set.** Entries are separated by commas or spaces:

| Entry | Allows |
|---|---|
| `nas`, `nas.home.lan` | that name |
| `.home.lan` or `*.home.lan` | any name below `home.lan`, not `home.lan` itself |
| `192.168.1.0/24`, `192.168.1.20` | an address written as the target |
| `*` | any target |

An allowed name may resolve to any address other than those below, whatever the ranges say. A wrong
entry stops `why mcp` with a message.

Never tested for an agent, even with `*`: link-local addresses, cloud metadata addresses
(`169.254.0.0/16`, `fd00:ec2::/32`, `fd20:ce::254`, `100.100.100.200`, `168.63.129.16`,
`192.0.0.192`, `fd00:c1::a9fe:a9fe`, `fd00:42::42`, `fd00:a9fe:a9fe::1`), their IPv4-mapped and `64:ff9b::/96` forms, all of `64:ff9b:1::/48`, and multicast and
unspecified addresses. A NAT64 prefix of your own network cannot be recognised.

The tools are `why`, `why_dns`, `why_route`, `why_tcp`, `why_tls` and `why_http`. They take no commands,
file paths or flags, and no user name, password or query. A URL may carry a path, which is sent. Text in fields starting `untrusted_` came from the
far end.

After 2.8.0, when an allowed target's port opens but the TLS handshake gets no answer, or HTTP gets none and no `tls`
check passed (in practice, plain `http://`), `why`, `why_tls` and `why_http` also ping it, to
[measure the MTU](why.md#mtu).

These limits hold only when this server is the agent's one way in, started by a command you wrote into
its configuration. An agent that can run `docker` or `kubectl` itself can get round them.

## Comparing with a second DNS server

After 2.8.0, `why` and `why_dns` can set the resolver's answer beside that of a second DNS server, as
[`--compare-dns`](why.md) does. It is off until you set `WHY_COMPARE_DNS` to the IP addresses of the servers an agent
may ask, separated by commas or spaces, for example `-e WHY_COMPARE_DNS=192.168.1.1,1.1.1.1`.

The agent then passes `compare_dns` with one of those addresses; the two tools' descriptions name them. Any other
value is refused before anything is sent. The server is asked on port 53 for the name, which must be in `WHY_ALLOW`,
and also for the name with your search domains added, so a public server learns those domains. Its answer is shown
as untrusted text, and the addresses in it are not connected to.

`why mcp` does not start if the list holds anything but IP addresses, or an address that is never tested (above).
That includes `168.63.129.16`, which is also Azure's DNS server.
