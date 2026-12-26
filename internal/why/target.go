// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Alex Lane (modem7)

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

// Target is what was asked about. Scheme is "", "http", "https", "tls", "smtp", "imap" or "ldap";
// Port 0 means none was given.
type Target struct {
	Scheme, Host string
	Port         int
	URL          *url.URL
}

var defaultPorts = map[string]int{"http": 80, "https": 443, "tls": 443, "smtp": 25, "imap": 143, "ldap": 389}

// starttls is true for a protocol that begins in plain text and switches to TLS.
func (t Target) starttls() bool { return startsPlain(t.Scheme) }

func startsPlain(scheme string) bool { return scheme == "smtp" || scheme == "imap" || scheme == "ldap" }

// ParseTarget reads a URL, host:port or bare host. Its errors never repeat the input, which may hold a password.
func ParseTarget(s string) (Target, error) {
	if s == "" || strings.ContainsFunc(s, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) {
		return Target{}, errors.New("the target is empty or holds spaces")
	}
	if strings.ContainsFunc(s, func(r rune) bool { return r > unicode.MaxASCII }) {
		return Target{}, errors.New("write an international name in its xn-- form, and use no other non-ASCII characters")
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
		return Target{}, errors.New("the URL must start with http://, https://, tls://, smtp://, imap:// or ldap://")
	}
	if u.Hostname() == "" {
		return Target{}, errors.New("the URL has no host")
	}
	if startsPlain(u.Scheme) && (u.User != nil || u.Path != "" && u.Path != "/" || strings.ContainsAny(s, "?#")) {
		return Target{}, errors.New("an smtp://, imap:// or ldap:// URL takes only a host and a port")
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

// redact removes what may be secret from a URL that came from the other end, without needing it to parse.
func redact(location string) string {
	location, _, _ = strings.Cut(location, "#")
	location, _, query := strings.Cut(location, "?")
	if query {
		location += "?redacted"
	}
	if start := strings.Index(location, "//"); start >= 0 {
		authority, _, _ := strings.Cut(location[start+2:], "/")
		if at := strings.LastIndex(authority, "@"); at >= 0 {
			location = location[:start+2] + location[start+2+at+1:]
		}
	}
	return location
}

// String gives the target without any user name, password or query.
func (t Target) String() string {
	switch {
	case t.URL != nil:
		u := *t.URL
		u.User, u.Fragment, u.RawFragment = nil, "", ""
		if u.RawQuery != "" {
			u.RawQuery = "redacted"
		}
		return u.String()
	case t.Port != 0:
		return net.JoinHostPort(t.Host, strconv.Itoa(t.Port))
	}
	return t.Host
}
