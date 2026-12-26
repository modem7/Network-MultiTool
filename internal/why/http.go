// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Alex Lane (modem7)

package why

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"time"
)

// maxSkew is how far the two clocks may differ before it is worth mentioning.
const maxSkew = 5 * time.Minute

// checkHTTP makes one GET to the given address. It follows nothing, uses no proxy
// but the one it was given, and reads no body. With a proxy the address is the proxy's.
func checkHTTP(ctx context.Context, t Target, a netip.Addr, verified bool, timeout time.Duration, env Env) Check {
	c := Check{Name: "http", Status: Fail, Details: []Detail{}, to: a}
	var through net.Conn
	asked := false // the proxy asked for a client certificate
	if env.Proxy != nil {
		conn, opened := env.Proxy.open(ctx, t, a, timeout, env)
		if conn == nil {
			c.Evidence = again(opened)
			return c
		}
		defer conn.Close()
		through, asked = conn, opened.Evidence == proxyAsks+sentNone
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	if through != nil {
		// net/http closes politely, and can wait for that as abrupt says.
		stop := context.AfterFunc(ctx, func() { through.Close() })
		defer stop()
	}

	pinned := netip.AddrPortFrom(a, uint16(t.Port)).String()
	// RoundTrip and not a Client, which parses Location even when it is not followed.
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			if through != nil {
				return through, nil // there is one request, so one connection
			}
			return (&net.Dialer{}).DialContext(ctx, network, pinned)
		},
		// False unless the tls check has already reported what is wrong.
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: t.Scheme == "https" && !verified, RootCAs: env.Roots},
		DisableKeepAlives: true,
	}
	if env.Proxy != nil && direct(t) {
		transport.Proxy = http.ProxyURL(env.Proxy.address())
	}
	// Whoever answers an unverified connection gets nothing secret from the URL.
	target, withheld := *t.URL, false
	if t.Scheme == "https" && !verified && (target.User != nil || target.RawQuery != "") {
		target.User, target.RawQuery, withheld = nil, "", true
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		c.Evidence = "the request could not be made"
		return c
	}
	req.Header.Set("User-Agent", "why")
	if u := target.User; u != nil {
		password, _ := u.Password()
		req.SetBasicAuth(u.Username(), password)
	}

	start := time.Now()
	res, err := transport.RoundTrip(req)
	took := time.Since(start)
	if err != nil {
		// Closing the connection to a proxy at the timeout can be what ends the request.
		if errors.Is(err, context.DeadlineExceeded) || through != nil && errors.Is(ctx.Err(), context.DeadlineExceeded) {
			c.Evidence = fmt.Sprintf("no response within %s", timeout)
		} else if asked && direct(t) && ended(err) {
			c.Evidence = requestEnded + mark(markError, env.errorText(err)) + "; " + proxyAsks + sentNone
		} else {
			c.Evidence = "no response: " + mark(markError, env.errorText(err))
		}
		return c
	}
	res.Body.Close()
	if env.Proxy != nil && direct(t) && res.StatusCode == http.StatusProxyAuthRequired {
		c.Evidence = env.Proxy.refusal(res.StatusCode)
		return c
	}

	c.Evidence = fmt.Sprintf("%d in %d ms", res.StatusCode, took.Milliseconds())
	switch {
	case res.StatusCode >= 500:
		c.Status = Fail
	case res.StatusCode >= 400:
		c.Status = Warn
	default:
		c.Status = OK
	}
	if c.Status != Fail {
		c.took, c.timed = took, true
	}
	if to := res.Header.Get("Location"); to != "" && res.StatusCode >= 300 && res.StatusCode < 400 {
		c.Evidence += ", redirects to " + mark(markName, env.clean(redact(env.scrub(to))))
	}
	if t.Scheme == "https" && !verified {
		c.Evidence += " (certificate not verified)"
	}
	if withheld {
		c.Evidence += "; user name, password and query not sent"
	}
	if there, err := http.ParseTime(res.Header.Get("Date")); err == nil {
		if skew := env.Now().Sub(there).Abs().Round(time.Second); skew > maxSkew {
			c.Evidence += fmt.Sprintf("; the clocks differ by %s", skew)
			if c.Status == OK {
				c.Status = Warn
			}
		}
	}
	return c
}
