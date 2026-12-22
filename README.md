# Network MultiTool

[![CI](https://github.com/modem7/Network-MultiTool/actions/workflows/ci.yml/badge.svg)](https://github.com/modem7/Network-MultiTool/actions/workflows/ci.yml)
[![Release](https://github.com/modem7/Network-MultiTool/actions/workflows/release.yml/badge.svg?event=push)](https://github.com/modem7/Network-MultiTool/actions/workflows/release.yml)
[![Version](https://img.shields.io/docker/v/modem7/network-multitool?sort=semver&label=version)](https://hub.docker.com/r/modem7/network-multitool/tags)
[![Docker pulls](https://img.shields.io/docker/pulls/modem7/network-multitool)](https://hub.docker.com/r/modem7/network-multitool)
[![Image size](https://img.shields.io/docker/image-size/modem7/network-multitool/latest?label=latest%20size)](https://hub.docker.com/r/modem7/network-multitool/tags)
[![Licence](https://img.shields.io/github/license/modem7/Network-MultiTool)](https://github.com/modem7/Network-MultiTool/blob/master/LICENSE)

One small image with the tools you reach for when a container, pod or host cannot talk to something.
It runs a tiny web server by default, so it stays up while you `exec` into it, and so you have
something to point a test at.

For `linux/amd64`, `linux/arm64` and `linux/arm/v7`.

## Quick start

A shell on the same network as another container:

```bash
docker run --rm -it --network container:NAME modem7/network-multitool bash
```

A long-running test target:

```bash
docker run -d --name multitool -p 8080:80 -p 8443:443 modem7/network-multitool
curl http://localhost:8080
docker exec -it multitool bash
```

In Kubernetes:

```bash
kubectl run multitool --rm -it --image=modem7/network-multitool -- bash
```

For a pod on every node, on the node's network, see
[kubernetes/multitool-daemonset.yaml](https://github.com/modem7/Network-MultiTool/blob/master/kubernetes/multitool-daemonset.yaml).

## Images

![full contains extra, which contains minimal](https://raw.githubusercontent.com/modem7/Network-MultiTool/master/docs/images/variants.svg)

| Image | Tags |
|---|---|
| minimal | `latest`, `minimal`, `alpine-minimal`, `2`, `2.0`, `2.0.0`, `2.1`, `2.1.0`, `2.2`, `2.2.0`, `2.3`, `2.3.0` |
| extra | `extra`, `alpine-extra`, `2-extra`, `2.0-extra`, `2.0.0-extra`, `2.1-extra`, `2.1.0-extra`, `2.2-extra`, `2.2.0-extra`, `2.3-extra`, `2.3.0-extra` |
| full | `full`, `2-full`, `2.1-full`, `2.1.0-full`, `2.2-full`, `2.2.0-full`, `2.3-full`, `2.3.0-full` |

All are published to Docker Hub (`modem7/network-multitool`) and the GitHub Container Registry
(`ghcr.io/modem7/network-multitool`). Pin a version tag if you need the same tools every time.
`latest` is `minimal`; `full` is only pulled if you ask for it, and is about 140 MB larger than `extra` unpacked.

## What is inside

| Job | minimal | added by extra | added by full |
|---|---|---|---|
| DNS | `dig`, `nslookup` | | `ldns-dane` and other ldns tools |
| Reachability and path | `ping`, `mtr`, `tracepath`, `traceroute`, `tcptraceroute`, `arping` | `nmap` | `fping`, `nping`, `arp-scan`, `ndisc6`, `rdisc6`, `why` |
| Interfaces and sockets | `ip`, `ss`, `netstat`, `ifconfig`, `route` | `ethtool` | `wg`, `iftop`, `nethogs`, `lsof` |
| HTTP and TLS | `curl`, `wget`, `openssl`, `nginx` | `ab` | `http` (HTTPie), `step` |
| Raw connections | `telnet`, `nc` | `socat`, `iperf3`, OpenBSD `nc` | `websocat` |
| Packet capture | `tcpdump` | `tshark` | `ngrep` |
| Files and remote access | `ssh`, `scp`, `rsync` | `lftp`, `smbclient`, `git` | |
| Data services and monitoring | | `mysql`, `psql`, `snmpget` | `ldapsearch`, `mosquitto_pub`, `mosquitto_sub` |
| Everyday | `bash`, `jq`, `ps` | | `strace` |
| Firewall and NAT | | | `nft`, `iptables`, `conntrack`, `ipset` |
| Local network services | | | `dhcping`, `mdns-scan`, `avahi-browse`, `chronyc` |

`apk add` works inside the container for anything else.

## why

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

`why [--json] [--timeout DURATION] TARGET`, where `TARGET` is a URL (`http`, `https` or `tls`),
`host:port` or a bare host.

| Check | Looks at | Runs for |
|---|---|---|
| `dns` | Addresses returned and where they came from | a name |
| `route` | Source address, interface and gateway | all |
| `tcp` | Each address: open, refused or timed out | a port is known |
| `tls` | Chain, name and expiry (warns under 14 days) | `https`, `tls`, `host:443` |
| `http` | One `GET`: status, redirect, time, clock difference | `http`, `https` |

- It only looks. It follows no redirect, reads no body, does not ping and needs no capabilities.
- It uses no proxy, and says so if one is set.
- A user name, password or query in a URL is never printed, and is not sent over a connection whose certificate
  did not verify.
- `--timeout` limits each step (default `5s`); the name lookup gets that for each DNS server, up to 3. At most 8 addresses of a name are tested.
- Exit code: `0` no failure, `1` a check failed, `2` wrong usage. `--json` prints one object.
- A default Docker network has no IPv6: there, a name with both IPv4 and IPv6 addresses gets a warning, and an
  IPv6-only target fails.
- It sees only what the container sees: not switches, access points or the far end's rules.

## Agent access

To test a host called `mcp`, use `why mcp:443`.

`why mcp` (from 2.3.0, in `full`) serves the same checks to AI agents over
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

These limits hold only when this server is the agent's one way in, started by a command you wrote into
its configuration. An agent that can run `docker` or `kubectl` itself can get round them.

## Settings

| Setting | Default | What it does |
|---|---|---|
| `HTTP_PORT` | `80` | Port the web server listens on for HTTP |
| `HTTPS_PORT` | `443` | Port for HTTPS, with a self-signed certificate |

Both must be numbers from 1 to 65535 and must differ, or the container stops with a message
(`why` ignores them).
Mount your own directory, or your own `index.html`, at `/usr/share/nginx/html` and it is left as it is.
Any command you give replaces the web server.

With `--network host`, pick free ports:

```bash
docker run -d --network host -e HTTP_PORT=1180 -e HTTPS_PORT=11443 modem7/network-multitool
```

## Permissions

| To use | Needs |
|---|---|
| DNS, HTTP and TLS tools, `nc`, `telnet`, `nmap -sT` | nothing extra |
| `ping`, `mtr`, `traceroute`, `tcptraceroute`, `tcpdump`, `ngrep`, `arping`, `fping`, `nping`, `arp-scan`, `ndisc6`, `rdisc6`, `iftop`, other `nmap` scans | `NET_RAW` (Docker grants it by default; hardened Kubernetes pods do not) |
| Changing interfaces or routes, `nft`, `iptables`, `conntrack`, `ipset`, `wg` | `--cap-add NET_ADMIN` |
| `nethogs`, capturing with `tshark` | `NET_ADMIN` and `NET_RAW` |
| `strace` on another process | `SYS_PTRACE` |
| The host's interfaces, firewall, DHCP or mDNS | `--network host`, with the capabilities above |

Without `NET_RAW`, `mtr` and `fping` do not start at all.

`chronyc` talks to a running `chronyd`, which the image does not start; `chronyd -Q 'server pool.ntp.org iburst'`
reports the clock offset without one. `avahi-browse` needs the host's Avahi daemon, through its D-Bus
socket; `mdns-scan` does not.

## Checking a release

Each release is signed keyless with [cosign](https://docs.sigstore.dev/) (verify with cosign 3 or
later) and carries an SBOM. This checks that the image was built by this repository's release workflow:

```bash
cosign verify \
  --certificate-identity https://github.com/modem7/Network-MultiTool/.github/workflows/release.yml@refs/tags/v2.0.0 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  modem7/network-multitool:2.0.0
```

## Upgrading from the 2022 image

The 2022 images stay available on Docker Hub as `1.0.0` and `1.0.0-extra`. In 2.0.0:

- Invalid or equal `HTTP_PORT` and `HTTPS_PORT` now stop the container. They were accepted before.
- The page says `unknown` for the IP address when there is no network.
- `HTTP_PORT` or `HTTPS_PORT` set to a `tcp://` address (Kubernetes service links) is ignored.
- Both images have the same entrypoint and page line. `/docker-entrypoint.sh` still works.

## History

This project began as a fork of [praqma/network-multitool](https://github.com/Praqma/Network-MultiTool),
later maintained as [wbitt/Network-MultiTool](https://github.com/wbitt/Network-MultiTool). Thank you to
its authors. Version 2 is a rewrite.

The 2026 rework was AI-assisted (Claude Code). Nothing is released without the maintainer's approval.

## Contributing

See [CONTRIBUTING.md](https://github.com/modem7/Network-MultiTool/blob/master/CONTRIBUTING.md). Licensed under the [MIT licence](https://github.com/modem7/Network-MultiTool/blob/master/LICENSE).
