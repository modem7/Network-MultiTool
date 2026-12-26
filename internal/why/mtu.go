// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Alex Lane (modem7)

package why

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	maxPacket = 65535 // the largest IP packet
	mtuAtOnce = 8     // how many sizes are tried at the same time
)

// Variables so that tests can shorten them.
var (
	mtuLimit = 12 * time.Second // for the whole measurement
	mtuWait  = time.Second      // for each ping
)

var errNoTime = errors.New("no time left to measure")

// mtuSuspect says whether the first failure could be large packets that are lost, and which address it
// was seen at. A redacted result has no such address.
func mtuSuspect(r Result) (netip.Addr, bool) {
	i := slices.IndexFunc(r.Checks, func(c Check) bool { return c.Status == Fail })
	if i < 0 {
		return netip.Addr{}, false
	}
	switch c := r.Checks[i]; c.Name {
	case "tls":
		// The port opened, so small packets get through; the certificates are the first large ones.
		if !unanswered(c.Evidence) {
			return netip.Addr{}, false
		}
		for _, d := range c.Details {
			if d.Status == Fail && unanswered(d.Evidence) {
				a, _ := netip.ParseAddr(d.Address)
				return a, true
			}
		}
		return netip.Addr{}, true
	case "http":
		// A finished TLS handshake already carried large packets.
		if strings.HasPrefix(c.Evidence, "no response within") && !passed(r, "tls") {
			return c.to, true
		}
	}
	return netip.Addr{}, false
}

// unanswered is true for a handshake that got no answer at all, as far as is known.
func unanswered(evidence string) bool {
	return strings.Contains(evidence, "no answer in time") && !strings.Contains(evidence, "client certificate") &&
		!strings.Contains(evidence, "protocol version") && !strings.Contains(evidence, "remote error")
}

// checkMTU looks for the largest packet that gets a reply from the address without being fragmented.
// It never fails. All sizes are of the IP packet. A path on the loopback interface has
// nothing to measure and gives the zero Check.
func checkMTU(ctx context.Context, a netip.Addr, env Env) Check {
	c := Check{Name: "mtu", Status: Skip, Details: []Detail{}}
	addr := mark(markAddr, a.String())
	end := time.Now().Add(mtuLimit)
	// The caller needs a moment to use the result.
	if limit, ok := ctx.Deadline(); ok && limit.Add(-time.Second).Before(end) {
		end = limit.Add(-time.Second)
	}
	ctx, cancel := context.WithDeadline(ctx, end)
	defer cancel()

	limit, err := localMTU(ctx, a, env)
	if err != nil {
		c.Evidence = err.Error()
		return c
	}
	if limit.loopback {
		return Check{}
	}
	full := min(limit.size, maxPacket)
	small := min(576, full)
	if a.Is6() {
		small = min(1280, full)
	}

	largest := small
	replied, err := sizePasses(ctx, a, small, env)
	if err == nil && !replied {
		c.Evidence = fmt.Sprintf("no reply to a ping of %d bytes to %s", small, addr)
		return c
	}
	if err == nil && full > small {
		largest, err = searchMTU(ctx, a, small, full, env)
	}
	switch {
	case err != nil:
		c.Evidence = err.Error()
	case largest == full && limit.route:
		c.Status, c.Evidence = OK, fmt.Sprintf("full-size packets (%d bytes, the route's MTU) reach %s", full, addr)
	case largest == full:
		c.Status, c.Evidence = OK, fmt.Sprintf("full-size packets (%d bytes) reach %s", full, addr)
	default:
		whose := "interface"
		if limit.route {
			whose = "route's"
		}
		c.Status, c.passed, c.link = Warn, largest, limit.size
		c.Evidence = fmt.Sprintf("the largest ping that got through to %s was %d bytes, below the %s MTU of %d", addr, largest, whose, limit.size)
	}
	return c
}

// sendLimit is the largest packet this machine sends to an address, and what sets it.
type sendLimit struct {
	size     int
	route    bool // the route, and not the interface
	loopback bool // the packets go to the loopback interface
}

func localMTU(ctx context.Context, a netip.Addr, env Env) (sendLimit, error) {
	route, err := env.Route(ctx, a)
	if ctx.Err() != nil {
		return sendLimit{}, errNoTime
	}
	if err != nil {
		return sendLimit{}, errors.New("cannot tell: could not read the route")
	}
	if route.Dev == "lo" {
		return sendLimit{loopback: true}, nil
	}
	mtu, err := env.LinkMTU(route.Dev)
	if err != nil {
		return sendLimit{}, errors.New("cannot tell: could not read the interface MTU")
	}
	if env.RouteMTU == nil {
		return sendLimit{size: mtu}, nil
	}
	set, err := env.RouteMTU(ctx, a, route.Dev)
	switch {
	case ctx.Err() != nil:
		return sendLimit{}, errNoTime
	case err != nil:
		return sendLimit{}, errors.New("cannot tell: could not read the route's MTU")
	case set > 0 && set < mtu:
		return sendLimit{size: set, route: true}, nil
	}
	return sendLimit{size: mtu}, nil
}

// searchMTU gives the largest size that passes, up to full, given a smaller one that does.
func searchMTU(ctx context.Context, a netip.Addr, passes, full int, env Env) (int, error) {
	// Full size is tried with the first round, to save the time of a round of its own.
	sizes := spread(passes, full, min(mtuAtOnce, full-passes))
	up, err := tryAll(ctx, a, sizes, env)
	if up[len(up)-1] {
		return full, nil
	}
	fails := full
	for {
		if err != nil {
			return 0, err
		}
		// The largest reply counts: a smaller size without one was lost for another reason.
		for i, size := range slices.Backward(sizes) {
			if up[i] {
				passes = size
				break
			}
			fails = size
		}
		if fails-passes == 1 {
			break
		}
		n := min(mtuAtOnce, fails-passes-1)
		sizes = spread(passes, fails, n+1)[:n]
		up, err = tryAll(ctx, a, sizes, env)
	}

	// The answer rests on these two sizes being too big, so make sure that they were not just lost.
	up, err = tryAll(ctx, a, slices.Compact([]int{fails, full}), env)
	if slices.Contains(up, true) {
		return 0, errors.New("cannot tell: pings are being lost")
	}
	return passes, err
}

// spread gives n sizes above low, evenly spaced and ending at high.
func spread(low, high, n int) []int {
	sizes := make([]int, n)
	for i := range sizes {
		sizes[i] = low + (high-low)*(i+1)/n
	}
	return sizes
}

// tryAll tries every size at the same time. The error is the first of any size.
func tryAll(ctx context.Context, a netip.Addr, sizes []int, env Env) ([]bool, error) {
	up, errs := make([]bool, len(sizes)), make([]error, len(sizes))
	var wg sync.WaitGroup
	for i, size := range sizes {
		wg.Go(func() { up[i], errs[i] = sizePasses(ctx, a, size, env) })
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			return up, err
		}
	}
	return up, nil
}

// sizePasses tries one size, and once more, as a ping can be lost. No ping starts without its full
// time, because one cut short would look like a size that is too big.
func sizePasses(ctx context.Context, a netip.Addr, size int, env Env) (bool, error) {
	for range 2 {
		if end, ok := ctx.Deadline(); ok && time.Until(end) < mtuWait {
			return false, errNoTime
		}
		wait, cancel := context.WithTimeout(ctx, mtuWait)
		up, err := env.Probe(wait, a, size)
		cancel()
		switch {
		case ctx.Err() != nil:
			return false, errNoTime
		case err != nil:
			return false, errors.New("cannot tell: ping " + pingTrouble(err))
		case up:
			return true, nil
		}
	}
	return false, nil
}

// probeArgs are the arguments for one ping that may not be fragmented, of size bytes with its headers.
func probeArgs(a netip.Addr, size int, seconds string) []string {
	headers := 28
	if a.Is6() {
		headers = 48
	}
	return []string{"-n", "-c", "1", "-M", "do", "-s", strconv.Itoa(size - headers), "-W", seconds, a.String()}
}

func systemProbe(ctx context.Context, a netip.Addr, size int) (bool, error) {
	return runPing(ctx, probeArgs(a, size, pingSeconds(ctx)))
}

func systemLinkMTU(dev string) (int, error) {
	i, err := net.InterfaceByName(dev)
	if err != nil {
		return 0, err
	}
	return i.MTU, nil
}

// systemRouteMTU gives the MTU that is set on the route, by hand or by an IPv6 router.
func systemRouteMTU(ctx context.Context, a netip.Addr, dev string) (int, error) {
	out, err := exec.CommandContext(ctx, "ip", routeMTUArgs(a)...).Output()
	if err != nil {
		return 0, err
	}
	mtu, err := parseRouteMTU(out)
	if err != nil || mtu > 0 || !a.Is6() {
		return mtu, err
	}
	// IPv6 has an MTU of its own for each interface, which a router can lower.
	text, err := os.ReadFile("/proc/sys/net/ipv6/conf/" + dev + "/mtu")
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(strings.TrimSpace(string(text)))
}

// routeMTUArgs ask for the route as it is set. Without fibmatch the answer can hold a path MTU that
// was learned from the network, which is what is to be measured.
func routeMTUArgs(a netip.Addr) []string {
	args := routeArgs(a)
	return slices.Insert(args, slices.Index(args, "get")+1, "fibmatch")
}

func parseRouteMTU(out []byte) (int, error) {
	var routes []struct {
		Cache   *[]string `json:"cache"`
		Metrics []struct {
			MTU int `json:"mtu"`
		} `json:"metrics"`
	}
	if err := json.Unmarshal(out, &routes); err != nil {
		return 0, fmt.Errorf("unexpected output from ip: %w", err)
	}
	if len(routes) != 1 || routes[0].Cache != nil {
		return 0, errors.New("ip did not give the route as it is set")
	}
	for _, m := range routes[0].Metrics {
		if m.MTU > 0 {
			return m.MTU, nil
		}
	}
	return 0, nil
}
