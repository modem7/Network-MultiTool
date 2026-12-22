# Recipes

[Back to the README](../README.md)

Both need to be on the real network: run them with `--network host` on a Linux host. Docker Desktop's
host network is its own virtual machine, not your LAN. Replace `eth0` with your interface (`ip -br link`).

## Which switch port am I plugged into?

Many managed switches announce themselves with LLDP, usually every 30 seconds. This waits for one
announcement and prints it, with the switch name, port and, if the switch sends it, the VLAN. Press
Ctrl+C to give up.

```bash
docker run --rm -it --network host modem7/network-multitool \
  tcpdump -i eth0 -nn -v -s 1500 -c 1 'ether proto 0x88cc'
```

Cisco switches may send CDP instead, every 60 seconds:

```bash
docker run --rm -it --network host modem7/network-multitool \
  tcpdump -i eth0 -nn -v -s 1500 -c 1 'ether dst 01:00:0c:cc:cc:cc and ether[20:2] == 0x2000'
```

Nothing after a few minutes means nothing was heard: the switch may not send either, or something
between you and it drops them.

## Is there a second DHCP server?

```bash
docker run --rm --network host modem7/network-multitool:extra \
  nmap --script broadcast-dhcp-discover -e eth0
```

It asks for an address without taking one, and lists the offers that come back. Two different
"Server Identifier" values mean two servers are answering. Run it more than once: an offer can be missed.
