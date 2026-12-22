# Network MultiTool

[![CI](https://github.com/modem7/Network-MultiTool/actions/workflows/ci.yml/badge.svg)](https://github.com/modem7/Network-MultiTool/actions/workflows/ci.yml)
[![Docker pulls](https://img.shields.io/docker/pulls/modem7/network-multitool)](https://hub.docker.com/r/modem7/network-multitool)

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

| Image | Tags |
|---|---|
| minimal | `latest`, `minimal`, `alpine-minimal`, `2`, `2.0`, `2.0.0` |
| extra | `extra`, `alpine-extra`, `2-extra`, `2.0-extra`, `2.0.0-extra` |

Both are published to Docker Hub (`modem7/network-multitool`) and the GitHub Container Registry
(`ghcr.io/modem7/network-multitool`). Pin a version tag if you need the same tools every time.

## What is inside

| Job | minimal | added by extra |
|---|---|---|
| DNS | `dig`, `nslookup` | |
| Reachability and path | `ping`, `mtr`, `tracepath`, `traceroute`, `tcptraceroute`, `arping` | `nmap` |
| Interfaces and sockets | `ip`, `ss`, `netstat`, `ifconfig`, `route` | `ethtool` |
| HTTP and TLS | `curl`, `wget`, `openssl`, `nginx` | `ab` |
| Raw connections | `telnet`, `nc` | `socat`, `iperf3`, OpenBSD `nc` |
| Packet capture | `tcpdump` | `tshark` |
| Files and remote access | `ssh`, `scp`, `rsync` | `lftp`, `smbclient`, `git` |
| Data services and monitoring | | `mysql`, `psql`, `snmpget` |
| Everyday | `bash`, `jq`, `ps` | |

`apk add` works inside the container for anything else.

## Settings

| Setting | Default | What it does |
|---|---|---|
| `HTTP_PORT` | `80` | Port the web server listens on for HTTP |
| `HTTPS_PORT` | `443` | Port for HTTPS, with a self-signed certificate |

Both must be numbers from 1 to 65535 and must differ, or the container stops with a message.
Mount your own directory, or your own `index.html`, at `/usr/share/nginx/html` and it is left as it is.
Any command you give replaces the web server.

With `--network host`, pick free ports:

```bash
docker run -d --network host -e HTTP_PORT=1180 -e HTTPS_PORT=11443 modem7/network-multitool
```

Some tools need more than the default permissions, for example `--cap-add NET_ADMIN` to change
interfaces or routes.

The certificate and key in `/certs` are a public test fixture. Never trust them for anything real.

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

## Contributing

See [CONTRIBUTING.md](https://github.com/modem7/Network-MultiTool/blob/master/CONTRIBUTING.md). Licensed under the [MIT licence](https://github.com/modem7/Network-MultiTool/blob/master/LICENSE).
