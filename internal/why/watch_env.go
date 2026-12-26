// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Alex Lane (modem7)

package why

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"
)

// errNoPing marks a ping that could not be made, as opposed to one that got no reply.
var errNoPing = errors.New("ping could not be made")

type hop struct {
	Gateway string `json:"gateway"`
	Dev     string `json:"dev"`
	Via     struct {
		Host string `json:"host"`
	} `json:"via"` // a gateway of the other address family
}

// parseDefaultRoutes reads "ip -j route show default", each way out once.
func parseDefaultRoutes(out []byte) ([]Route, error) {
	var routes []struct {
		hop
		Type     string `json:"type"`
		Nexthops []hop  `json:"nexthops"`
	}
	if err := json.Unmarshal(out, &routes); err != nil {
		return nil, fmt.Errorf("unexpected output from ip: %w", err)
	}
	var found []Route
	for _, r := range routes {
		// "unreachable default" and the like are not a way out.
		if r.Type != "" && r.Type != "unicast" {
			continue
		}
		hops := r.Nexthops
		if len(hops) == 0 {
			hops = []hop{r.hop}
		}
		for _, h := range hops {
			if h.Gateway == "" {
				h.Gateway = h.Via.Host
			}
			// A link-local gateway can only be reached through its own device.
			if a, err := netip.ParseAddr(h.Gateway); err == nil && a.IsLinkLocalUnicast() {
				h.Gateway = a.WithZone(h.Dev).String()
			}
			route := Route{Gateway: h.Gateway, Dev: h.Dev}
			if !slices.Contains(found, route) {
				found = append(found, route)
			}
		}
	}
	return found, nil
}

func systemGateways(ctx context.Context) ([]Route, error) {
	var found []Route
	var failed error
	for _, family := range []string{"-4", "-6"} {
		out, err := exec.CommandContext(ctx, "ip", "-j", family, "route", "show", "default").Output()
		if err == nil {
			var routes []Route
			routes, err = parseDefaultRoutes(out)
			found = append(found, routes...)
		}
		if err != nil {
			failed = err
		}
	}
	// A machine without IPv6 still has its IPv4 gateway.
	if len(found) > 0 {
		return found, nil
	}
	return nil, failed
}

// pingResult reads what iputils ping reported: a reply, no reply, or that it could not try.
func pingResult(code int, stderr string) (bool, error) {
	switch {
	case code == 0:
		return true, nil
	case code == 1 || strings.Contains(stderr, "unreachable"):
		return false, nil
	}
	return false, fmt.Errorf("%w: %s", errNoPing, strings.TrimSpace(stderr))
}

func systemPing(ctx context.Context, a netip.Addr) (bool, error) {
	return runPing(ctx, []string{"-n", "-c", "1", "-W", pingSeconds(ctx), a.String()})
}

// pingSeconds is how long a ping may wait for its reply, which is a little less than ctx allows.
func pingSeconds(ctx context.Context) string {
	wait := 5 * time.Second
	if deadline, ok := ctx.Deadline(); ok {
		wait = time.Until(deadline)
	}
	return strconv.FormatFloat(max(wait.Seconds()-0.1, 0.1), 'f', 1, 64)
}

func runPing(ctx context.Context, args []string) (bool, error) {
	var stderr strings.Builder
	cmd := exec.CommandContext(ctx, "ping", args...)
	cmd.Stderr = &stderr
	err := cmd.Run()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return true, nil
	case ctx.Err() != nil:
		return false, nil
	case errors.As(err, &exit):
		return pingResult(exit.ExitCode(), stderr.String())
	}
	return false, fmt.Errorf("%w: %w", errNoPing, err)
}

// askDNS asks one server, given as host:port, for the root's name servers. Any response will do:
// every resolver knows the answer, so this tests the resolver and not the names behind it.
func askDNS(ctx context.Context, server string) error {
	conn, err := (&net.Dialer{}).DialContext(ctx, "udp", server)
	if err != nil {
		return err
	}
	defer conn.Close()
	// Stopping must not wait for a silent server.
	defer context.AfterFunc(ctx, func() { conn.SetDeadline(time.Unix(1, 0)) })()
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(5 * time.Second)
	}
	// Header: id, recursion desired, one question. Question: the root, type NS, class IN.
	query := []byte{0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 1}
	rand.Read(query[:2])
	reply := make([]byte, 512)
	// A datagram can be lost, so ask twice, each for half the time.
	half := time.Until(deadline) / 2
	for try := 1; ; try++ {
		conn.SetDeadline(deadline.Add(time.Duration(try-2) * half))
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		if _, err = conn.Write(query); err == nil {
			for {
				var n int
				if n, err = conn.Read(reply); err != nil {
					break
				}
				if n >= 12 && reply[0] == query[0] && reply[1] == query[1] && reply[2]&0x80 != 0 {
					return nil
				}
			}
		}
		var netErr net.Error
		if try == 2 || ctx.Err() == context.Canceled || !errors.As(err, &netErr) || !netErr.Timeout() {
			return err
		}
	}
}

func systemAsk(ctx context.Context, server string) error {
	return askDNS(ctx, net.JoinHostPort(server, "53"))
}
