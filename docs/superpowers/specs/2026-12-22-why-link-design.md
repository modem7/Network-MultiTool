# why link: design

## Intent

A firewall log shows a port going down and up, started by the PC at the other end. `why` tests one
moment and cannot explain that. `why link` runs on that PC, reports the state of one interface, then
keeps watching it and prints each change with its time, to line up against the other device's log.

## Goals and non-goals

- Goals: link state changes, speed and duplex, error counters and energy-saving settings; no
  capabilities beyond `--network host`; output safe to share with `--redact`.
- Not goals: a Windows or macOS adapter (in Docker Desktop, host networking is the Linux VM's, and
  the README says so); changing any setting; reading the kernel log (needs `SYSLOG`); Wi-Fi power
  saving and signal; `why mcp` access; more than one interface per run.
- It must not claim a cause it cannot see. A setting that often causes drops is a `warn`, worded as
  something to try, not as the fault.

## Approaches

| Way | Trade-off |
|---|---|
| Read the interface files once a second (chosen) | Small and testable. The kernel's change count means no drop is lost. Times are within a second |
| Netlink link events | Millisecond times, each change listed. Much more code, and the counters still need polling |
| `ip -o monitor link` | Less code than netlink, but parses text and merges two sources |

The owner chose polling.

## Command

    why link [--for DURATION] [--json] [--redact] [--timeout DURATION] [INTERFACE]

- No `INTERFACE`: the one with the default route (`ip -j route show default`, then `-6`; lowest
  metric). None found is an error asking for a name.
- `--for`: how long to watch. Absent: until Ctrl-C or `SIGTERM`. `--for 0`: report only.
- `--timeout`: limit for each `ip` or `ethtool` call (default 5s).
- A bare host called `link` can no longer be tested by that name (`why link:443` or a URL still can).
- Exit code: 0 no failure; 1 the interface was down at the start or went down while watched; 2 wrong
  usage, including an unknown or invalid interface name.

## Bridges, bonds and VLANs

A bridge or VLAN can stay up while the cable beneath it drops. With no `INTERFACE`, if the default
route's interface is one of these (or a bond), `why link` follows `SYS/lower_*` down to the physical
adapter and watches that, with a note saying so. Virtual ports of a bridge are ignored. If there is
more than one physical adapter underneath, it is an error that lists them, to pick one. A name given
by hand is watched as given, with a note naming the adapters beneath it.

## Where values come from

All are readable with no capabilities. `SYS` is `/sys/class/net/INTERFACE`.

| Value | Source |
|---|---|
| State | `SYS/operstate`, `SYS/carrier` |
| Changes and drops since the adapter was set up | `SYS/carrier_changes`, `SYS/carrier_down_count` |
| Speed, duplex, MTU, MAC address | `SYS/speed`, `SYS/duplex`, `SYS/mtu`, `SYS/address` |
| Error counters | `SYS/statistics/`: `rx_errors`, `tx_errors`, `rx_crc_errors`, `rx_frame_errors`, `tx_carrier_errors`, `collisions`, `rx_dropped`, `tx_dropped` |
| Driver | the target of `SYS/device/driver` |
| Autonegotiation and both ends' link modes | `ethtool INTERFACE` |
| Energy Efficient Ethernet | `ethtool --show-eee INTERFACE` |
| Pause frames | `ethtool -a INTERFACE` |
| Runtime power management | `SYS/device/power/control`, or `SYS/device/../power/control` for a USB adapter |
| PCIe power saving | `SYS/device/link/l1_aspm`, `/sys/module/pcie_aspm/parameters/policy` |

A value that cannot be read is left out, or its check is `skip` with the reason (a virtual interface,
a driver without EEE, no `ethtool`). `internal/why/` stays standard library only: it runs `ip` and
`ethtool` as it already runs `ip`, through `Env`.

## Report

Times and JSON are as `why watch` has them: UTC, RFC 3339, to the second. One line per check, each
with the time, then a verdict. Below, the times are left out.

    ok    link     eth0, r8169, MAC aa:bb:cc:dd:ee:ff, MTU 1500
    ok    state    up, 1000 Mb/s full duplex, autonegotiation on
    ok    changes  9 drops since the adapter was set up
    warn  errors   rx_crc_errors 1204
    warn  power    EEE on and active; runtime power management on
    Verdict: up, but it counts CRC errors: try another cable and port first.

- `link` fails only for an interface that cannot be read.
- `state`: `fail` when down; `warn` for half duplex, or a speed below the fastest both ends offer.
- `changes`: information only at the start. The count includes ordinary losses (suspend, a pulled
  cable, `ip link set down`) and restarts on a driver reload or USB reset. It becomes `fail` once a
  drop is seen while watching.
- `errors`: `warn` when any counter is above zero except the two `dropped`, which are shown only.
- `power`: `warn` when EEE is active, runtime power management is on (`auto` in sysfs), or PCIe L1 is on.

Notes (`note` lines) say when the interface looks like a container's own virtual one (run with
`--network host`), and when the kernel is Docker Desktop's or WSL's (not your computer's adapter).

## Watching

A drop is a rise in the drop count, the state leaving up, or the interface disappearing; one event
seen more than one of these ways counts once. So a USB reset, which zeroes the counts, still counts.

The first report and its verdict are printed before watching. At the end the checks are worked out
again from everything seen, and the summary ends with a second verdict.

Each second it reads the state, counts, speed, duplex and counters. It prints a line when the change
count rises, or the state, speed or duplex differ:

    2026-12-22T22:41:07Z  FAIL  state     down
    2026-12-22T22:41:09Z  warn  state     up, 100 Mb/s full duplex (was 1000); rx_crc_errors +12
    2026-12-22T22:43:30Z  FAIL  state     up again; dropped and came back 2 times since the last check

An interface that disappears (a USB adapter resetting) is a line, and watching continues until it
returns. Counters that go backwards were reset, and are counted from zero. At the end it prints the
time watched, the number of drops and changes, the time seen down and the counters that rose. Each
change line starts with the time and its status: `FAIL` when down, gone or dropped, `warn` for half
duplex or a slower speed than both ends offer.

## JSON

One object per line, as things happen. Every line has `schema` (1), `time` and `event`:

- `start`: `interface`, `notes`, `interval` (absent with `--for 0`).
- `state`: one for each check: `check`, `status`, `evidence`.
- `change`: `check` (`state`), `status`, `evidence`, `was` (`status`, `evidence`), `state`,
  `speed_mbps`, `duplex`, `drops`.
- `stop`: `watched_seconds`, `drops`, `changes`, `verdict`, `summary`.

While watching with `--json`, nothing else goes to standard output.

## Redaction

Values are marked as they are written (`marks.go`), in checks, events, notes and `interface`:

- the interface name, and any other device name: `dev-1`
- MAC addresses (a new mark kind): `mac-1`
- error text from `ip` or `ethtool`: only its kind, as now

Usage errors printed to standard error do not repeat the name given when `--redact` is set.

## Code and tests

- `cmd/why/main.go` gains one dispatch line and the usage lines; the command is in
  `cmd/why/link.go`, the checks in `internal/why/link*.go`.
- The sysfs tree, the commands, the clock and the tick are injected, so tests use a fake tree and no
  real interface. `ethtool` fixtures are captured from real output.
- `tests/smoke-test.sh` checks `why link --for 0` in the `full` image.
- Docs: `docs/why.md`, a short line in `README.md` including the Docker Desktop limit, and
  `docs/server.md`.
