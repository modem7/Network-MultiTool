package why

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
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

// checkMTU looks for the largest packet that reaches the address without being fragmented. It says
// nothing about the way back, and never fails. All sizes are of the IP packet.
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

	link, err := linkMTU(ctx, a, env)
	if err != nil {
		c.Evidence = err.Error()
		return c
	}
	full := min(link, maxPacket)
	small := min(576, full)
	if a.Is6() {
		small = min(1280, full)
	}

	passes, err := sizePasses(ctx, a, small, env)
	if err == nil && !passes {
		c.Evidence = fmt.Sprintf("no reply to a ping of %d bytes to %s", small, addr)
		return c
	}
	if err == nil && full > small {
		passes, err = sizePasses(ctx, a, full, env)
	}
	if err == nil && passes {
		c.Status, c.Evidence = OK, fmt.Sprintf("full-size packets (%d bytes) reach %s", full, addr)
		return c
	}
	largest := small
	if err == nil {
		largest, err = searchMTU(ctx, a, small, full, env)
	}
	if err != nil {
		c.Evidence = err.Error()
		return c
	}
	c.Status, c.passed, c.link = Warn, largest, link
	c.Evidence = fmt.Sprintf("the largest ping that got through to %s was %d bytes, below the interface MTU of %d", addr, largest, link)
	return c
}

// linkMTU is the MTU of the interface that leads to the address.
func linkMTU(ctx context.Context, a netip.Addr, env Env) (int, error) {
	route, err := env.Route(ctx, a)
	if ctx.Err() != nil {
		return 0, errNoTime
	}
	if err != nil {
		return 0, errors.New("cannot tell: could not read the route")
	}
	mtu, err := env.LinkMTU(route.Dev)
	if err != nil {
		return 0, errors.New("cannot tell: could not read the interface MTU")
	}
	return mtu, nil
}

// searchMTU narrows down the largest size that passes, given one that does and a larger one that does not.
func searchMTU(ctx context.Context, a netip.Addr, passes, fails int, env Env) (int, error) {
	for fails-passes > 1 {
		n := min(mtuAtOnce, fails-passes-1)
		sizes, up, errs := make([]int, n), make([]bool, n), make([]error, n)
		var wg sync.WaitGroup
		for i := range n {
			sizes[i] = passes + (fails-passes)*(i+1)/(n+1)
			wg.Go(func() { up[i], errs[i] = sizePasses(ctx, a, sizes[i], env) })
		}
		wg.Wait()
		for _, err := range errs {
			if err != nil {
				return 0, err
			}
		}
		// The largest reply counts: a smaller size without one was lost for another reason.
		for i := n - 1; i >= 0; i-- {
			if up[i] {
				passes = sizes[i]
				break
			}
			fails = sizes[i]
		}
	}
	return passes, nil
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
