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
| minimal | `latest`, `minimal`, `alpine-minimal`, `2`, `2.0`, `2.0.0`, `2.1`, `2.1.0`, `2.2`, `2.2.0`, `2.3`, `2.3.0`, `2.4`, `2.4.0`, `2.5`, `2.5.0`, `2.6`, `2.6.0`, `2.7`, `2.7.0`, `2.8`, `2.8.0`, `2.9`, `2.9.0` |
| extra | `extra`, `alpine-extra`, `2-extra`, `2.0-extra`, `2.0.0-extra`, `2.1-extra`, `2.1.0-extra`, `2.2-extra`, `2.2.0-extra`, `2.3-extra`, `2.3.0-extra`, `2.4-extra`, `2.4.0-extra`, `2.5-extra`, `2.5.0-extra`, `2.6-extra`, `2.6.0-extra`, `2.7-extra`, `2.7.0-extra`, `2.8-extra`, `2.8.0-extra`, `2.9-extra`, `2.9.0-extra` |
| full | `full`, `2-full`, `2.1-full`, `2.1.0-full`, `2.2-full`, `2.2.0-full`, `2.3-full`, `2.3.0-full`, `2.4-full`, `2.4.0-full`, `2.5-full`, `2.5.0-full`, `2.6-full`, `2.6.0-full`, `2.7-full`, `2.7.0-full`, `2.8-full`, `2.8.0-full`, `2.9-full`, `2.9.0-full` |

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

`apk add` works inside the container for anything else. Some tools need extra capabilities: see
[permissions](https://github.com/modem7/Network-MultiTool/blob/master/docs/server.md#permissions).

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

From 2.5.0, on a Linux host, `why link` reports an interface and then watches it for drops, speed changes and errors. It
cannot see a Windows or macOS adapter: in Docker Desktop, host networking is the Linux virtual machine's.

```bash
docker run --rm -it --network host modem7/network-multitool:full why link
```

From 2.5.0, `why tui` puts several targets on one screen, so you can see how far a fault reaches:

```bash
docker run --rm -it modem7/network-multitool:full why tui https://github.com https://expired.badssl.com localhost:1
```

![why tui testing five targets: an expired certificate, a closed port and an unknown name](https://raw.githubusercontent.com/modem7/Network-MultiTool/master/docs/images/why-tui.svg)

[How to use `why`](https://github.com/modem7/Network-MultiTool/blob/master/docs/why.md), and `why watch` (from 2.5.0)
to log changes over time. From 2.3.0, `why mcp` offers the connection checks to AI agents, which can
test nothing until you list it: see [agent access](https://github.com/modem7/Network-MultiTool/blob/master/docs/agents.md).

## Documentation

| Page | What is in it |
|---|---|
| [why](https://github.com/modem7/Network-MultiTool/blob/master/docs/why.md) | The `why` command and `why tui`: targets, checks and limits |
| [agents](https://github.com/modem7/Network-MultiTool/blob/master/docs/agents.md) | `why mcp` for AI agents, and what it refuses |
| [server](https://github.com/modem7/Network-MultiTool/blob/master/docs/server.md) | `HTTP_PORT`, `HTTPS_PORT`, your own page, permissions, upgrading from 2022 |
| [releases](https://github.com/modem7/Network-MultiTool/blob/master/docs/releases.md) | Checking a release's signature |
| [recipes](https://github.com/modem7/Network-MultiTool/blob/master/docs/recipes.md) | Finding your switch port, spotting a second DHCP server |

## History

This project began as a fork of [praqma/network-multitool](https://github.com/Praqma/Network-MultiTool),
later maintained as [wbitt/Network-MultiTool](https://github.com/wbitt/Network-MultiTool). Thank you to
its authors. Version 2 is a rewrite.

The 2026 rework was AI-assisted (Claude Code). Nothing is released without the maintainer's approval.

## Contributing

See [CONTRIBUTING.md](https://github.com/modem7/Network-MultiTool/blob/master/CONTRIBUTING.md). Licensed under the [MIT licence](https://github.com/modem7/Network-MultiTool/blob/master/LICENSE).
