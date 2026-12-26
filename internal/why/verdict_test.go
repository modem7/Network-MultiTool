// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Alex Lane (modem7)

package why

import (
	"strings"
	"testing"
)

func TestVerdict(t *testing.T) {
	ok := Check{Name: "route", Status: OK}
	for _, c := range []struct {
		checks []Check
		want   string
	}{
		{[]Check{{Name: "dns", Status: Fail, Evidence: "no such name"}}, "The name does not resolve. Likely:"},
		{[]Check{{Name: "dns", Status: Fail, Evidence: "the lookup timed out"}}, "The lookup failed. Likely:"},
		{[]Check{{Name: "dns", Status: Fail, Evidence: "not a valid name"}}, "The name is not a valid host name. Likely: a typo."},
		{[]Check{{Name: "dns", Status: Fail, Evidence: "not looked up: .onion names are not sent to DNS servers"}}, "The name was not looked up, so nothing else could be tested."},
		{[]Check{{Name: "route", Status: Fail}}, "No route to the address. Likely:"},
		{[]Check{{Name: "tcp", Status: Fail, Evidence: "port 22 refused"}}, "Nothing is listening on the port, or a firewall rejects it. Likely:"},
		{[]Check{{Name: "tcp", Status: Fail, Evidence: "port 22 timed out"}}, "No answer on the port. Likely: a firewall drops it, or the host is down."},
		{[]Check{{Name: "tcp", Status: Fail, Evidence: "port 22 host unreachable"}}, "The port could not be reached: port 22 host unreachable."},
		{[]Check{ok, {Name: "tls", Status: Fail, Evidence: "certificate expired on 2026-12-19"}, {Name: "http", Status: Fail}}, "certificate expired on 2026-12-19"},
		{[]Check{{Name: "tls", Status: Fail, Evidence: "handshake failed: connection reset by peer"}}, "The TLS handshake failed: handshake failed: connection reset by peer. Likely:"},
		{[]Check{{Name: "http", Status: Fail, Evidence: "503 in 4 ms"}}, "The server answered with an error."},
		{[]Check{{Name: "http", Status: Fail, Evidence: "no response"}}, "The web request failed: no response."},
		{[]Check{ok, {Name: "http", Status: Warn, Evidence: "401 in 4 ms"}}, "No failure, but http: 401 in 4 ms."},
		{[]Check{ok, {Name: "tcp", Status: OK}}, "Every check passed."},
	} {
		if got := verdict(Result{Checks: c.checks}, Target{Port: 22}); !strings.Contains(got, c.want) {
			t.Errorf("%+v: got %q, want %q", c.checks, got, c.want)
		}
	}
}

func TestVerdictBareHostWarning(t *testing.T) {
	got := verdict(Result{Checks: []Check{{Name: "route", Status: Warn, Evidence: "no IPv6 route from here"}}}, Target{})
	if !strings.Contains(got, "No port was given") || !strings.Contains(got, "no IPv6 route") {
		t.Errorf("got %q", got)
	}
}

func TestVerdictSTARTTLS(t *testing.T) {
	got := verdict(Result{Checks: []Check{{Name: "tcp", Status: OK}, {Name: "starttls", Status: Fail, Evidence: "STARTTLS not offered"}, {Name: "tls", Status: Skip}}}, Target{Scheme: "smtp", Port: 25})
	want := "The port opens but STARTTLS did not work: STARTTLS not offered. Likely: the server does not have it switched on, or something on the way is removing or blocking it."
	if got != want {
		t.Errorf("got %q", got)
	}
}

func TestVerdictPort25(t *testing.T) {
	const blocked = " Many networks block outbound port 25."
	for _, c := range []struct {
		target, evidence string
		want             bool
	}{
		{"smtp://h", "port 25 timed out", true},
		{"h:25", "port 25 timed out", true},
		{"smtp://h:587", "port 587 timed out", false},
		{"h:587", "port 587 timed out", false},
		{"smtp://h", "port 25 refused", false},
		{"h:25", "port 25 host unreachable", false},
	} {
		parsed, err := ParseTarget(c.target)
		if err != nil {
			t.Fatal(err)
		}
		got := verdict(Result{Checks: []Check{{Name: "tcp", Status: Fail, Evidence: c.evidence}}}, parsed)
		if strings.HasSuffix(got, blocked) != c.want {
			t.Errorf("%s, %s: got %q", c.target, c.evidence, got)
		}
	}
}
