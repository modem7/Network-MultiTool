// Package why finds where a connection to a target fails.
package why

import (
	"errors"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode"
)

// Target is what was asked about. Scheme is "", "http", "https" or "tls"; Port 0 means none was given.
type Target struct {
	Scheme, Host string
	Port         int
	URL          *url.URL
}

var defaultPorts = map[string]int{"http": 80, "https": 443, "tls": 443}

// ParseTarget reads a URL, host:port or bare host. Its errors never repeat the input, which may hold a password.
func ParseTarget(s string) (Target, error) {
	if s == "" || strings.ContainsFunc(s, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) {
		return Target{}, errors.New("the target is empty or holds spaces")
	}
	if strings.Contains(s, "://") {
		return parseURL(s)
	}
	if strings.ContainsAny(s, "/@?#") {
		return Target{}, errors.New("a path or user name needs a URL, such as https://host/path")
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return Target{Host: s}, nil
	}
	if inner, ok := strings.CutPrefix(s, "["); ok && strings.HasSuffix(inner, "]") {
		inner = strings.TrimSuffix(inner, "]")
		if _, err := netip.ParseAddr(inner); err != nil {
			return Target{}, errors.New("not an address inside [ ]")
		}
		return Target{Host: inner}, nil
	}
	if !strings.Contains(s, ":") {
		return Target{Host: s}, nil
	}
	host, port, err := net.SplitHostPort(s)
	if err != nil || host == "" {
		return Target{}, errors.New("not a host:port; write an IPv6 address as [address]:port")
	}
	n, err := parsePort(port)
	return Target{Host: host, Port: n}, err
}

func parseURL(s string) (Target, error) {
	u, err := url.Parse(s)
	if err != nil {
		return Target{}, errors.New("not a valid URL")
	}
	port, known := defaultPorts[u.Scheme]
	if !known {
		return Target{}, errors.New("the URL must start with http://, https:// or tls://")
	}
	if u.Hostname() == "" {
		return Target{}, errors.New("the URL has no host")
	}
	if p := u.Port(); p != "" {
		if port, err = parsePort(p); err != nil {
			return Target{}, err
		}
	}
	return Target{Scheme: u.Scheme, Host: u.Hostname(), Port: port, URL: u}, nil
}

func parsePort(s string) (int, error) {
	n, err := strconv.ParseUint(s, 10, 16)
	if err != nil || n == 0 {
		return 0, errors.New("the port must be a number from 1 to 65535")
	}
	return int(n), nil
}

// String gives the target without any user name or password.
func (t Target) String() string {
	switch {
	case t.URL != nil:
		u := *t.URL
		u.User = nil
		return u.String()
	case t.Port != 0:
		return net.JoinHostPort(t.Host, strconv.Itoa(t.Port))
	}
	return t.Host
}
