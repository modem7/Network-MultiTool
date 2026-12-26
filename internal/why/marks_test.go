// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Alex Lane (modem7)

package why

import (
	"strings"
	"testing"
)

// Wording that imitates why's own, in text from the other end, must change nothing.
func TestRedactTextThatImitatesWhy(t *testing.T) {
	for _, location := range []string{
		"/x; the clocks acme", "/x no route: acme", "/x (it names acme)", "/x; user name acme",
	} {
		port := reply(t, "HTTP/1.1 302 Found\r\nLocation: "+location+"\r\nContent-Length: 0\r\n\r\n")
		got := ran(t, "http://127.0.0.1:"+port, fakeEnv())
		hides(t, got, "acme")
		shows(t, got, `redirects to hidden"`)
	}
}

func TestPlainOutputHasNoMarksAndKeepsTheText(t *testing.T) {
	port := reply(t, "HTTP/1.1 302 Found\r\nLocation: /login;jsessionid=1\r\nContent-Length: 0\r\n\r\n")
	r := check(t, "http://intranet.acme.lan:"+port, fakeEnv("127.0.0.1"))
	for _, c := range r.Checks {
		line := c.Evidence
		for _, d := range c.Details {
			line += d.Evidence + d.Address
		}
		if strings.ContainsAny(line, "\x01\x02") {
			t.Errorf("mark left in %q", line)
		}
	}
	if got := r.Checks[len(r.Checks)-1].Evidence; !strings.Contains(got, "redirects to /login;jsessionid=1") {
		t.Errorf("evidence %q", got)
	}
}

// A real certificate, checked for real, gives away neither its names nor its issuer.
func TestRedactRealCertificate(t *testing.T) {
	a := newAuthority(t)
	cert := a.issue(t, testNow.AddDate(0, -1, 0), testNow.AddDate(1, 0, 0), "wiki.acme.lan")
	got := ran(t, "tls://127.0.0.1:"+tlsListen(t, cert), fakeEnv())
	hides(t, got, "acme", "test CA")
	shows(t, got, "is not for 127.0.0.1 (it names hidden); the issuer is not trusted: hidden (self-signed")
}
