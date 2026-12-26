// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Alex Lane (modem7)

package why

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

// maxAddresses limits how many addresses of one name are tested.
const maxAddresses = 8

// Run checks the target. A check that depends on a failed one is skipped.
func Run(ctx context.Context, t Target, timeout time.Duration, env Env) Result {
	r := Result{Schema: 1, Target: t.String(), Notes: proxyNotes(env), Checks: []Check{}}
	run(ctx, &r, t, timeout, env)
	if env.Proxy != nil {
		r.proxied = true
		aboutProxy(r.Checks)
	}
	// Only here: a watch, which has its own rounds, does not measure. Through a proxy only the way to the
	// proxy could be measured.
	if a, suspect := mtuSuspect(r); suspect && env.Proxy == nil && a.IsValid() && env.Probe != nil && env.LinkMTU != nil {
		if c := checkMTU(ctx, a, env); c.Name != "" {
			r.Checks = append(r.Checks, c)
		}
	}
	r.marked, r.Checks = r.Checks, unmark(r.Checks)
	r.Verdict = verdict(r, t)
	return r
}

func run(ctx context.Context, r *Result, t Target, timeout time.Duration, env Env) {
	var later []string
	if t.Port != 0 {
		later = append(later, "tcp")
		if env.Proxy != nil && env.Proxy.checked(t) {
			later = append(later, "proxy")
		}
		if t.starttls() {
			later = append(later, "starttls")
		}
		if t.starttls() || t.Scheme == "https" || t.Scheme == "tls" || t.Scheme == "" && t.Port == 443 {
			later = append(later, "tls")
		}
		if t.Scheme == "http" || t.Scheme == "https" {
			later = append(later, "http")
		}
	}

	if env.Until == "dns" || env.Until == "route" {
		later = nil
	} else if i := slices.Index(later, env.Until); i >= 0 {
		later = later[:i+1]
	}

	// What this machine connects to: the target, or the proxy, which then looks up the target's name.
	host, port := t.Host, t.Port
	if env.Proxy != nil {
		host, port = env.Proxy.host, env.Proxy.port
		env.Compare = netip.Addr{}
	}

	var addrs []netip.Addr
	if a, err := netip.ParseAddr(host); err == nil {
		addrs = []netip.Addr{a.Unmap()}
		if env.Compare.IsValid() {
			skip(r, []string{"compare"}, "not compared: the target is an address")
		}
	} else {
		dns, found, none := checkDNS(ctx, host, timeout, env)
		addrs = found
		r.Checks = append(r.Checks, dns)
		if env.Compare.IsValid() {
			r.Checks = append(r.Checks, checkCompare(ctx, host, addrs, none, timeout, env))
		}
		if env.Until == "dns" {
			return
		}
		if dns.Status == Fail {
			skip(r, append([]string{"route"}, later...), "no address to test")
			return
		}
	}

	// Every later step connects only to what is left here.
	refused := len(addrs)
	if env.Refuse != nil {
		addrs = slices.DeleteFunc(slices.Clone(addrs), env.Refuse)
	}
	refused -= len(addrs)
	if refused > 0 && len(addrs) == 0 {
		r.Checks = append(r.Checks, Check{Name: "route", Status: Fail, Details: []Detail{},
			Evidence: "refused: a link-local, metadata or other address that is never tested here"})
		skip(r, later, "refused")
		return
	}

	dropped := max(len(addrs)-maxAddresses, 0)
	addrs = addrs[:len(addrs)-dropped]
	route, routed := checkRoute(ctx, addrs, timeout, env)
	if dropped > 0 {
		route.Evidence += fmt.Sprintf("; %d more addresses not tested", dropped)
	}
	if refused > 0 {
		route.Evidence += fmt.Sprintf("; %d refused", refused)
	}
	r.Checks = append(r.Checks, route)
	if len(routed) == 0 {
		skip(r, later, "no route")
		return
	}
	if len(later) == 0 {
		return
	}

	tcp, open := checkTCP(ctx, routed, port, timeout)
	r.Checks = append(r.Checks, tcp)
	if len(open) == 0 {
		skip(r, later[1:], "no open port")
		return
	}
	if slices.Contains(later, "proxy") {
		check, through, ok := checkProxy(ctx, t, open, timeout, env)
		r.Checks = append(r.Checks, check)
		if !ok {
			skip(r, later[2:], "no way through the proxy")
			return
		}
		open = []netip.Addr{through}
	}
	if slices.Contains(later, "starttls") {
		upgraded, cert := checkSTARTTLS(ctx, t, open, timeout, env)
		r.Checks = append(r.Checks, upgraded)
		if slices.Contains(later, "tls") {
			r.Checks = append(r.Checks, cert)
		}
		return
	}
	use, verified := open[0], true
	if slices.Contains(later, "tls") {
		var check Check
		check, use, verified = checkTLS(ctx, t, open, timeout, env)
		r.Checks = append(r.Checks, check)
	}
	if slices.Contains(later, "http") {
		r.Checks = append(r.Checks, checkHTTP(ctx, t, use, verified, timeout, env))
	}
}

func skip(r *Result, names []string, why string) {
	for _, n := range names {
		r.Checks = append(r.Checks, Check{Name: n, Status: Skip, Evidence: why, Details: []Detail{}})
	}
}

// each tests every address at the same time and keeps their order.
func each(addrs []netip.Addr, test func(netip.Addr) Detail) []Detail {
	out := make([]Detail, len(addrs))
	var wg sync.WaitGroup
	for i, a := range addrs {
		wg.Go(func() { out[i] = test(a) })
	}
	wg.Wait()
	return out
}

// slowest is the longest time among the details that were timed, so that a dead address or server
// does not make its timeout the time of the check.
func slowest(details []Detail) (took time.Duration, timed bool) {
	for _, d := range details {
		if d.timed {
			took, timed = max(took, d.took), true
		}
	}
	return took, timed
}

// summarise turns the outcome per address into one check: fail if all failed, warn if some did.
// The evidence is that of the first address with the best outcome.
func summarise(name string, addrs []netip.Addr, details []Detail) Check {
	c := Check{Name: name, Details: details}
	count := map[Status]int{}
	for _, d := range details {
		count[d.Status]++
	}
	switch {
	case count[Fail] == len(details):
		c.Status = Fail
	case count[Fail] > 0 || count[Warn] > 0:
		c.Status = Warn
	default:
		c.Status = OK
	}
	if c.Status != Fail {
		c.took, c.timed = slowest(details)
	}
	for _, best := range []Status{OK, Warn, Fail} {
		for _, d := range details {
			if d.Status != best {
				continue
			}
			c.Evidence = d.Evidence
			if len(details) > 1 && name != "route" {
				c.Evidence = mark(markAddr, d.Address) + " " + d.Evidence
				if failed := count[Fail]; failed > 0 && failed < len(details) {
					c.Evidence = fmt.Sprintf("%d of %d addresses failed; %s", failed, len(details), c.Evidence)
				}
			}
			return c
		}
	}
	return c
}

func proxyNotes(env Env) []string {
	var set []string
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
		if env.Getenv != nil && env.Getenv(k) != "" {
			set = append(set, k)
		}
	}
	if len(set) == 0 {
		return []string{}
	}
	if env.Proxy != nil {
		return []string{"these are set and not used; only --proxy is: " + strings.Join(set, ", ")}
	}
	return []string{"these are set and not used, so the checks go direct: " + strings.Join(set, ", ")}
}
