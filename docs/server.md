# The web server

[Back to the README](../README.md)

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
| `why link` on the host's interfaces (Linux only) | `--network host`; no capability |
| The host's interfaces, firewall, DHCP or mDNS | `--network host`, with the capabilities above |

Without `NET_RAW`, `mtr` and `fping` do not start at all. `ping` still works if the container's
`net.ipv4.ping_group_range` covers the user's group. Docker sets it to cover every group, unless it runs rootless or
with user namespaces, or the container uses `--network host`.

`chronyc` talks to a running `chronyd`, which the image does not start; `chronyd -Q 'server pool.ntp.org iburst'`
reports the clock offset without one. `avahi-browse` needs the host's Avahi daemon, through its D-Bus
socket; `mdns-scan` does not.

## Upgrading from the 2022 image

The 2022 images stay available on Docker Hub as `1.0.0` and `1.0.0-extra`. In 2.0.0:

- Invalid or equal `HTTP_PORT` and `HTTPS_PORT` now stop the container. They were accepted before.
- The page says `unknown` for the IP address when there is no network.
- `HTTP_PORT` or `HTTPS_PORT` set to a `tcp://` address (Kubernetes service links) is ignored.
- Both images have the same entrypoint and page line. `/docker-entrypoint.sh` still works.
