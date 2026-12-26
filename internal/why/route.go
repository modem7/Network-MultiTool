// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Alex Lane (modem7)

package why

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// Route is how this machine would reach an address.
type Route struct {
	Gateway, Dev, Source string
}

func parseRoute(out []byte) (Route, error) {
	var routes []struct {
		Gateway string `json:"gateway"`
		Dev     string `json:"dev"`
		Source  string `json:"prefsrc"`
	}
	if err := json.Unmarshal(out, &routes); err != nil {
		return Route{}, fmt.Errorf("unexpected output from ip: %w", err)
	}
	if len(routes) == 0 {
		return Route{}, errors.New("ip gave no route")
	}
	return Route(routes[0]), nil
}

func (r Route) String() string {
	s := "direct on dev " + r.Dev
	if r.Gateway != "" {
		s = "via " + r.Gateway + " dev " + r.Dev
	}
	if r.Source != "" {
		s += " from " + r.Source
	}
	return s
}

// checkRoute returns the addresses there is a route to, in the order given.
func checkRoute(ctx context.Context, addrs []netip.Addr, timeout time.Duration, env Env) (Check, []netip.Addr) {
	details := each(addrs, func(a netip.Addr) Detail {
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		r, err := env.Route(ctx, a)
		if errors.Is(err, errRouteUnread) || err != nil && ctx.Err() != nil {
			why := strings.ReplaceAll(err.Error(), "\n", ": ")
			return Detail{Address: a.String(), Status: Warn, Evidence: "could not read the route: " + mark(markError, clean(why))}
		}
		if err != nil {
			return Detail{Address: a.String(), Status: Fail, Evidence: "no route: " + mark(markError, clean(err.Error()))}
		}
		r.Dev = mark(markDevice, r.Dev)
		if r.Gateway != "" {
			r.Gateway = mark(markAddr, r.Gateway)
		}
		if r.Source != "" {
			r.Source = mark(markAddr, r.Source)
		}
		return Detail{Address: a.String(), Status: OK, Evidence: r.String()}
	})

	var routed, unrouted []netip.Addr
	for i, d := range details {
		if d.Status != Fail {
			routed = append(routed, addrs[i])
		} else {
			unrouted = append(unrouted, addrs[i])
		}
	}
	c := summarise("route", addrs, details)
	if c.Status == Warn && len(unrouted) > 0 {
		missing := "no route to some addresses"
		if !slices.ContainsFunc(unrouted, netip.Addr.Is4) && !slices.ContainsFunc(routed, netip.Addr.Is6) {
			missing = "no IPv6 route from here"
		}
		c.Evidence = missing + "; " + c.Evidence
	}
	return c, routed
}
