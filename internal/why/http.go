package why

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"time"
)

// maxSkew is how far the two clocks may differ before it is worth mentioning.
const maxSkew = 5 * time.Minute

// checkHTTP makes one GET to the given address. It follows nothing, uses no proxy and reads no body.
func checkHTTP(ctx context.Context, t Target, a netip.Addr, verified bool, timeout time.Duration, env Env) Check {
	c := Check{Name: "http", Status: Fail, Details: []Detail{}}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	pinned := netip.AddrPortFrom(a, uint16(t.Port)).String()
	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, pinned)
			},
			// False unless the tls check has already reported what is wrong.
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: t.Scheme == "https" && !verified},
			DisableKeepAlives: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	if env.Roots != nil {
		client.Transport.(*http.Transport).TLSClientConfig.RootCAs = env.Roots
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

	start := time.Now()
	res, err := client.Do(req)
	took := time.Since(start).Milliseconds()
	if err != nil {
		// A *url.Error repeats the URL, so keep only its cause.
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			err = urlErr.Err
		}
		if errors.Is(err, context.DeadlineExceeded) {
			c.Evidence = fmt.Sprintf("no response within %s", timeout)
		} else {
			c.Evidence = "no response: " + clean(err.Error())
		}
		return c
	}
	res.Body.Close()

	c.Evidence = fmt.Sprintf("%d in %d ms", res.StatusCode, took)
	switch {
	case res.StatusCode >= 500:
		c.Status = Fail
	case res.StatusCode >= 400:
		c.Status = Warn
	default:
		c.Status = OK
	}
	if to := res.Header.Get("Location"); to != "" && res.StatusCode >= 300 && res.StatusCode < 400 {
		c.Evidence += ", redirects to " + clean(to)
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
