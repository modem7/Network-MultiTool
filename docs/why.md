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

`why [--json] [--redact] [--timeout DURATION] [--compare-dns SERVER] [--proxy URL] TARGET`, where `TARGET` is a URL
(`http`, `https`, `tls` or, from 2.7.0, [`smtp`, `imap` or `ldap`](#starttls)), `host:port` or a bare host.
`--proxy` is new after 2.8.0: see [Through a proxy](#through-a-proxy).

| Check | Looks at | Runs for |
|---|---|---|
| `dns` | Addresses returned and where they came from | a name |
| `compare` | What a second DNS server says for the name | `--compare-dns` |
| `route` | Source address, interface and gateway | all |
| `tcp` | Each address: open, refused or timed out | a port is known |
| `proxy` | After 2.8.0: an `https` proxy's certificate, and whether the proxy opens a tunnel to the target ([more](#through-a-proxy)) | `--proxy`, except an `http://` target through an `http://` proxy |
| `starttls` | From 2.7.0: whether the server switches the plain connection to TLS | `smtp`, `imap`, `ldap` |
| `tls` | Chain, name and expiry (warns under 14 days) | `https`, `tls`, `host:443`, `smtp`, `imap`, `ldap` |
| `http` | One `GET`: status, redirect, time, clock difference | `http`, `https` |
| `mtu` | After 2.8.0: the largest ping that gets a reply ([more](#mtu)) | no answer to TLS, or to HTTP when no `tls` check passed |

- From 2.8.0, `dns` and `compare` say "no such name" (`dns` may say "no addresses") only when both the IPv4 and
  the IPv6 question were answered so. If one failed, they report the failure. A name with only one of the two is `ok`.
- From 2.8.0, a name that is not sent to a DNS server, and is not found some other way such as `/etc/hosts`,
  is not called "no such name": `dns` says `not a valid name` (such as `a..b`) or
  `not looked up: .onion names are not sent to DNS servers`, and `compare` is skipped.
- After 2.8.0, when only one of the IPv4 and IPv6 questions is answered with addresses and the other is still
  unanswered at `why`'s own time limit, `dns` is `warn`, says which question it was, and the addresses are tested.
  Before, it said "timed out" and tested nothing. `compare` uses the addresses that came. If the resolver gives up on
  the other question before that limit, `dns` is `ok`.
- After 2.8.0, when a name is not found but the lookup failed for it with a search domain added, `dns` names the one
  that failed. For a short name such as `nas` it reports that failure: `the lookup failed for nas.example.lan: ...`,
  or `timed out`. For a full name, such as a mistyped `www.exmaple.com`, it still says `no such name`, then
  `the lookup failed for www.exmaple.com.example.lan`. Short means fewer dots than `ndots` in `/etc/resolv.conf`
  (default 1). If there is no answer after half of `why`'s time limit, each of these names is also asked for on its
  own, so one that gets no answer up to the limit is named too: `the lookup timed out for nas.example.lan`. When a
  full name itself gets no answer either, or none of the names of a short one does, `dns` says only
  `the lookup timed out`.
- From 2.8.0, `dns` credits `/etc/hosts` as `compare` does (without case; a final dot matters only for a
  one-label name).
- When the port opens but TLS or HTTP then gets no answer, the verdict suggests an MTU problem where that fits.
  After 2.8.0, `why` then [measures the path](#mtu). Before, it only suggested `tracepath HOST`, which can also
  show where the path gets smaller.
- From 2.7.0, when `tcp` times out on port 25, the verdict adds that many networks block it outbound. That goes for
  any target on port 25, `host:25` included.
- `--redact` makes a result fit to share. Addresses, the target name and the network device name become placeholders
  such as `private-ip-1` and `host-1`; certificate names, the issuer and redirect addresses become `hidden`; the URL
  path is dropped; and error text from a server or tool is cut to its kind, such as `connection refused`. Statuses,
  ports, dates and loopback addresses stay. Read the output before you post it. `why mcp` has no such option.
- It only looks. It follows no redirect, reads no body and needs no capabilities. It does not ping, except, after
  2.8.0, for [`mtu`](#mtu).
- After 2.8.0, it uses a proxy only when you give [`--proxy`](#through-a-proxy). `HTTP_PROXY`, `HTTPS_PROXY` and
  `ALL_PROXY` are never used, and it says so if one is set.
- From 2.6.0, `--compare-dns 1.1.1.1` (an IP address, asked on port 53) also asks that server, **which is sent the name, and may be sent it with your search domains added**. It is `ok` if
  the two answers share an address or both have none, else `warn`: names behind a CDN often differ, so it is not
  a fault. Later checks still use the configured resolver. A name in `/etc/hosts` is not compared.
- After 2.8.0, [`why mcp`](agents.md#comparing-with-a-second-dns-server) offers this as `compare_dns`, only for the
  servers listed in `WHY_COMPARE_DNS`.
- A user name, password or query in a URL is never printed, and is not sent over a connection whose certificate
  did not verify.
- `--timeout` limits each step (default `5s`); the name lookup gets that for each DNS server, up to 3. At most 8 addresses of a name are tested.
- Exit code: `0` no failure, `1` a check failed, `2` wrong usage. `--json` prints one object.
- A default Docker network has no IPv6: there, a name with both IPv4 and IPv6 addresses gets a warning, and an
  IPv6-only target fails.
- It sees only what the container sees: not switches, access points or the far end's rules.

## Through a proxy

After 2.8.0, `--proxy` tests a target through an HTTP or HTTPS proxy:

```bash
docker run --rm modem7/network-multitool:full why --proxy http://proxy.example.com:3128 https://example.com
```

`--proxy http[s]://[user:password@]host[:port]`

- The port defaults to 80 for `http://` and 443 for `https://`. Write special characters of a user name or password
  as `%XX`. A path other than `/`, a query or a fragment is a usage error.
- **A password on the command line can be seen by other users of the machine in the process list, and stays in your
  shell history.** `why` itself does not print it. With an `http://` proxy it also crosses the network unencrypted.
- The target is an `http`, `https` or `tls` URL, or `host:port`. An `smtp`, `imap` or `ldap` URL, a bare host and
  `--compare-dns` are usage errors. `why watch`, `why tui` and `why mcp` do not take `--proxy`.
- `dns`, `route` and `tcp` test the way to the **proxy**, and their evidence starts `proxy:`. The target's name is
  not looked up here: the proxy does that.
- `proxy` asks the proxy, with `CONNECT`, for a tunnel to the target, and `tls` and `http` then test the target
  through it. A failure says which of these it is: 407 (the proxy needs or refused credentials), 403 (the proxy does
  not allow the target), 502, 503 or 504 (the proxy cannot reach the target), another answer, or none.
- For an `https://` proxy, `proxy` first checks the proxy's certificate. If it does not verify, `proxy` fails, the
  later checks are `skip`, and nothing is sent to the proxy.
- A plain `http://` target is sent to the proxy as an ordinary request, without `CONNECT`, so an `http://` proxy has
  no `proxy` check there. A 407 is a failure of `http`. A 502, 503 or 504 can come from the proxy or the server,
  and the verdict says so. A 403 can come from either too, and is a warning, as it is without a proxy.
- There is no `mtu` check.
- Opening the tunnel and the target's own handshake or request **each** get the full `--timeout`, so `tls` and
  `http` can each take up to twice as long.
- With a user name in the proxy URL, error texts are cut to their kind, such as `connection refused`, as an error
  could repeat the password. For the same reason the password (or a user name given without one) shows as
  `[removed]` where a proxy or server repeats it.
- `--redact` also covers the proxy's name and addresses.

## MTU

A smaller MTU on the way, as in a VPN or tunnel, can lose large packets without a word: the port opens, and then
TLS or HTTP gets no answer. After 2.8.0, when the TLS handshake gets no answer, or HTTP gets none and no `tls` check
passed (in practice, plain `http://`), `why` pings the address that failed with packets that may not be fragmented, and
adds an `mtu` check:

| Status | Means |
|---|---|
| `warn` | Only smaller pings get a reply. It gives the largest that did, and the MTU of the interface or route |
| `ok` | Full-size packets reach the target |
| `skip` | It cannot tell, and says why: no reply to a small ping, ping is not permitted, pings are being lost, or no time left |

- Full size is the interface MTU, or the MTU set on the route if that is smaller.
- A `warn` can come from either direction: a large ping lost on the way there and a large reply lost on the way back
  look the same. A firewall that drops large pings looks like that too.
- `ok` does not show that large packets get back, because a target may send its reply in fragments. The certificates of
  a TLS handshake travel that way, so the verdict then still suggests an MTU problem on the way back.
- It never fails, so it does not change the exit code. On `skip` the verdict is the same as without it.
- Sizes are of the whole IP packet, headers included. A size counts as too big after two pings without a reply, and before a
  `warn` the two sizes that decide it are tried again.
- It takes at most 12 seconds more, whatever `--timeout` is; about 2 when the target does not answer pings.
- Ping needs no capabilities where the container's `net.ipv4.ping_group_range` covers the user's group, as Docker usually sets it.
  Where it does not and `NET_RAW` is dropped, `mtu` is `skip`.
- A target on the loopback interface is not measured.
- `why mcp` measures too. `why watch` and `why tui` do not.

## STARTTLS

From 2.7.0, `why` checks the certificate of a mail or directory server that starts in plain text and then switches
to TLS:

| Target | Default port |
|---|---|
| `smtp://host` | 25 |
| `imap://host` | 143 |
| `ldap://host` | 389 |

```bash
docker run --rm modem7/network-multitool:full why smtp://mail.example.com:587
```

- Add `:port` for another port. A user name, password, path, query or fragment is a usage error (a lone trailing
  `/` is accepted). `host:25` without a scheme stays a plain TCP test.
- The checks are `dns`, `route`, `tcp`, `starttls` and `tls`; there is no `http`. `tls` is the same certificate
  check as for `tls://`, on the connection that was upgraded.
- `starttls` fails if the server does not offer it, refuses it, speaks another protocol, closes the connection or
  does not answer in time, and `tls` is then `skip`. If only some addresses of a name upgrade, `starttls` warns and
  `tls` checks those.
- Nothing is sent before TLS but what asks for the upgrade: `EHLO why.invalid` and `STARTTLS` for SMTP, `CAPABILITY`
  and `STARTTLS` for IMAP, the StartTLS request for LDAP. No name of your machine, no login and no mail.
- A mail server may delay its greeting on purpose. If `starttls` gets no answer in time, try a longer `--timeout`.
- For a port that starts in TLS, such as 465, 993 or 636, use `tls://host:port`.
- In `why watch`, the `starttls` time includes the TCP connection, and the `tls` time of these targets is the
  handshake only.
- `why tui` has no column of its own for it: a `starttls` failure or warning shows under `tls` (a `tls` failure
  comes before a `starttls` warning), and `enter` names the check.
- `why mcp` does not take these targets.

## why watch

`why` tests one moment. For a fault that comes and goes, `why watch TARGET` (from 2.5.0) repeats
the checks, with the default gateway and the DNS resolvers beside them, and prints each change with its time, to
line up against another device's log, such as a firewall's. From 2.7.0 it also ends with each check's times, and
`--slow` marks the slow patches.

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
check     lost  average  worst
dns       0     12 ms    40 ms
route     0     -        -
tcp       0     8 ms     21 ms
tls       0     19 ms    44 ms
http      0     84 ms    130 ms
gateway   1     1 ms     3 ms
resolver  0     11 ms    38 ms
```

`why watch [--interval DURATION] [--for DURATION] [--slow DURATION] [--timeout DURATION] [--json] [--redact] TARGET`

- `--interval` is the time from the start of one round to the next (default `10s`, at least `1s`). **A fault
  shorter than that can be missed.** The time on a line is when its round started.
- It ends at Ctrl-C, `docker stop` or after `--for`, and sums up. A round cut short is thrown away.
- The summary table (from 2.7.0) has, for each check, the rounds it failed (`lost`) and the average and worst
  time. Failed and skipped rounds are left out of the times, and skipped rounds are not counted lost: the check
  before them that failed shows the outage. `-` means there is no time. With several addresses or servers, the
  time is that of the slowest one that succeeded. A `dns` round in which a question got no answer by the time limit
  is left out of the times too, and of `--slow`, also when `dns` is `ok`. `route` sends nothing, so it is not timed.
  A gateway that cannot be pinged has no time. The `tls` time includes its own TCP connection, except after [STARTTLS](#starttls).
- `gateway` pings each default gateway, twice before it counts as silent. If ping is not permitted it says it
  cannot tell. A router may ignore or limit ping.
- `resolver` asks each configured DNS server (at most 3) for the root name servers. Any answer counts. Docker's
  `127.0.0.11` only forwards to another.
- The first round prints every check. After that a line means: the status changed (`ok`, `warn`, `FAIL`); the
  kind of failure changed, or another address now fails; the route, port, TLS version or HTTP status differs; a
  gateway or resolver differs; or the name gave an address, or a certificate an expiry date, not seen before.
  Names that rotate addresses therefore do not fill the log.
- Timings are not changes, and nor are the clock difference, days left on a certificate or redirect addresses.
  A certificate replaced by one with the same expiry date goes unnoticed. A skipped check prints nothing.
- From 2.7.0, `--slow 500ms` (off by default; whole milliseconds, at least `1ms`) sets one limit for every timed
  check. A `slow` line says a check went over it, and an `ok` line that it is back at or under it:

  ```
  2026-12-22T14:07:10Z  slow  tcp       812 ms (limit 500 ms)
  2026-12-22T14:09:40Z  ok    tcp       34 ms, no longer slow
  ```

  A slow connect can mark `tcp` and `tls` (`starttls` for STARTTLS targets). If the slowest address then fails while another stays fast, that
  round shows the `warn` change and then `no longer slow`.

  A failure ends the slow patch with the usual `FAIL` line, a skipped round leaves it as it was, and a patch
  still open when the watch stops gets no end line. Slow affects neither the change count nor the exit code. A
  time hovering at the limit prints a pair of lines each time, and a gateway that needs its second ping looks slow.
- `--json` prints one object per line: `schema`, `time`, `event` (`start`, `state`, `change`, `slow`, `recovered`,
  `stop`), then `check`, `status`, `evidence`, `details` and, for a change, `was`. `slow` and `recovered` have
  `check`, `ms` and `limit_ms`. `stop` has `rounds`, `changes` and `timings`, a list of `check`, `lost`,
  `average_ms` and `worst_ms`. The last two are absent for a check never timed (it never succeeded, `route`, or a
  gateway that cannot be pinged), and `timings` is absent when no round finished.
- `--redact` keeps one placeholder per value for the whole run. Times are kept.
- Exit code: `0` nothing ever failed, `1` something failed in some round or no round finished, `2` wrong usage.
- **The gateway is the container's.** On Docker's default network that is Docker's own bridge, not your router:
  use `--network host` on Linux. Docker Desktop shows only its Linux VM, and nothing here sees a Windows or
  macOS network adapter.

A bare `why mcp` starts the [agent server](agents.md) and `why watch` watches; to test a host of either name,
use `why mcp:443` or `why watch:443`.

## why link

From 2.5.0, `why link [INTERFACE]` helps explain a flapping interface: a switch or firewall logs a port going down and up, and
you want to know what this end saw. It needs a Linux host and the host's network, and no capabilities.

```bash
docker run --rm -it --network host modem7/network-multitool:full why link
```

**It cannot see a Windows or macOS adapter.** In Docker Desktop, host networking is the network of its Linux virtual
machine, not your computer's. The same is true of WSL.

```
Watching eth0 every 1s, Ctrl-C to stop. Times are UTC.
2026-12-22T22:41:00Z  ok    link      eth0, r8169, MAC 02:00:00:00:00:01, MTU 1500
2026-12-22T22:41:00Z  ok    state     up, 1000 Mb/s full duplex, autonegotiation on, pause off
2026-12-22T22:41:00Z  ok    changes   1 drop since the adapter was set up
2026-12-22T22:41:00Z  ok    errors    none
2026-12-22T22:41:00Z  warn  power     EEE on and active; runtime power management off; PCIe L1 off
Verdict: No drop seen, but power: EEE on and active; runtime power management off; PCIe L1 off.
2026-12-22T22:41:07Z  FAIL  state     down
2026-12-22T22:41:09Z  warn  state     up, 100 Mb/s full duplex (was 1000); rx_crc_errors +12
```

It reports the interface, then watches it until Ctrl-C and ends with a summary and a second verdict.

`why link [--for DURATION] [--json] [--redact] [--timeout DURATION] [INTERFACE]`

- With no `INTERFACE` it takes the one the default route uses. Under a bridge, bond or VLAN it watches the
  adapter beneath, or asks you to name one if there are several.
- `--for 10m` stops after ten minutes; `--for 0` reports once and does not watch.
- It reads the interface once a second. The kernel's own count catches a drop shorter than that; times are
  within a second, in UTC.
- A drop is the link going down or the adapter disappearing. The count "since the adapter was set up" also includes
  ordinary ones such as sleep or an unplugged cable, so only drops seen while watching count as a failure.
- A `warn` on `power` is a setting to try turning off, not a proven cause. It does not change any setting, read the
  kernel log, or report Wi-Fi signal or power saving.
- `--json` prints one object a line as things happen: `schema` (1), `time` and `event`. `start` has the `interface`,
  `notes` and `interval`; each `state` one check (`check`, `status`, `evidence`); a `change` also has `was`, `state`,
  `speed_mbps`, `duplex` and `drops`; `stop` has `watched_seconds`, `drops`, `changes`, `verdict` and `summary`. `--redact` swaps interface names and MAC addresses for `dev-1` and `mac-1`.
- Exit code: `0` no failure, `1` it was down at the start or dropped while watched, `2` wrong usage.

A bare `why link` is this command; to test a host of that name, use `why link:443`.

## Several targets at once

From 2.5.0, `why tui` is a board that runs the same checks on several targets and shows them side by side, so you can see
whether one service, the name lookup or the network is at fault.

```bash
docker run --rm -it modem7/network-multitool:full why tui https://nas.lan db.lan:5432 192.168.1.1
```

![why tui testing five targets](images/why-tui.svg)

`why tui [--file PATH] [--timeout DURATION] [--redact] [TARGET...]`

To keep the list in a file, one target a line, and mount it. Blank lines and lines starting `#` are skipped.

```bash
docker run --rm -it -v "$PWD/targets.txt:/targets.txt:ro" modem7/network-multitool:full why tui --file /targets.txt
```

| Key | What it does |
|---|---|
| up, down or `k`, `j` | Select a target; in the details, scroll |
| `enter`, `esc` | Show what `why TARGET` would print for the row, without the `mtu` check; go back |
| `a`, `d` | Add a target (typed or pasted); delete the selected one |
| `r`, `R` | Test the selected row again; test all of them |
| `q`, Ctrl-C | Quit |

- A cell is `ok`, `warn`, `FAIL`, `skip` (something before it failed) or `-` (not checked for that kind of
  target). `*` marks a check that changed since the row's last run, and `...` a row being tested.
- The top line counts the failing targets, and names the check when two or more all fail first at the same one.
- Nothing repeats on its own, and at most 8 targets are tested at a time.
- On quitting, the board and the verdict of each row with a failure or warning are printed, so they stay in your
  terminal's scrollback. Exit code: `0` no failure, `1` a row's last completed run failed, `2` wrong usage.
- `--redact` uses one set of placeholders for the whole session, on the screen and in that printout. A target you
  type shows as typed until you press `enter`. The file and command line you started with are not changed.
- `NO_COLOR=1` turns colour off.
- It needs a terminal for both input and output (`docker run -it`, `kubectl exec -it`), so the printout cannot be
  redirected to a file.
- It does not ping: a bare address, such as your gateway, only shows that there is a route to it (a bare name
  is looked up too). To test a server
  behind a name or address, give a port, such as `192.168.1.1:53`.
- A host named `tui` is tested with `why tui:443`.
