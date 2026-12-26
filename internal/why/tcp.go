// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Alex Lane (modem7)

package why

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"syscall"
	"time"
)

// dialError says in plain words why a connection did not open.
func dialError(err error) string {
	var netErr net.Error
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return "refused"
	case errors.Is(err, syscall.EHOSTUNREACH):
		return "host unreachable"
	case errors.Is(err, syscall.ENETUNREACH):
		return "network unreachable"
	case errors.As(err, &netErr) && netErr.Timeout():
		return "timed out"
	}
	return "failed: " + mark(markError, clean(err.Error()))
}

// checkTCP returns the addresses where the port is open, in the order given.
func checkTCP(ctx context.Context, addrs []netip.Addr, port int, timeout time.Duration) (Check, []netip.Addr) {
	details := each(addrs, func(a netip.Addr) Detail {
		d := Detail{Address: a.String(), Status: OK, Evidence: "port " + strconv.Itoa(port) + " open"}
		dialer := net.Dialer{Timeout: timeout}
		start := time.Now()
		conn, err := dialer.DialContext(ctx, "tcp", netip.AddrPortFrom(a, uint16(port)).String())
		if err != nil {
			d.Status, d.Evidence = Fail, "port "+strconv.Itoa(port)+" "+dialError(err)
			return d
		}
		d.took, d.timed = time.Since(start), true
		conn.Close()
		return d
	})
	var open []netip.Addr
	for i, d := range details {
		if d.Status == OK {
			open = append(open, addrs[i])
		}
	}
	return summarise("tcp", addrs, details), open
}
