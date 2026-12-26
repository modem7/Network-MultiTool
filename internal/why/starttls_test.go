// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Alex Lane (modem7)

package why

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// script is the plain part of a fake server. TLS starts on the same connection when it returns true.
type script func(net.Conn) bool

// serveSTARTTLS listens on address and returns the port and the number of connections accepted.
func serveSTARTTLS(t *testing.T, address string, cert tls.Certificate, plain script) (int, *atomic.Int32, error) {
	t.Helper()
	l, err := net.Listen("tcp", address)
	if err != nil {
		return 0, nil, err
	}
	t.Cleanup(func() { l.Close() })
	accepted := &atomic.Int32{}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(10 * time.Second))
				if plain(c) {
					tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}}).Handshake()
				}
			}()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port, accepted, nil
}

// readLine reads no further than the line, so that nothing of the handshake is taken.
func readLine(c net.Conn) (string, bool) {
	var line []byte
	b := make([]byte, 1)
	for {
		if _, err := c.Read(b); err != nil {
			return "", false
		}
		if line = append(line, b[0]); b[0] == '\n' {
			return string(line), true
		}
	}
}

// dialog greets, then answers each expected command in turn: exchange is command, reply, command, reply.
func dialog(t *testing.T, greeting string, exchange ...string) script {
	return func(c net.Conn) bool {
		if _, err := io.WriteString(c, greeting); err != nil {
			return false
		}
		for i := 0; i < len(exchange); i += 2 {
			got, ok := readLine(c)
			if !ok {
				return false
			}
			if got != exchange[i]+"\r\n" {
				t.Errorf("got command %q, want %q", got, exchange[i])
			}
			if _, err := io.WriteString(c, exchange[i+1]); err != nil {
				return false
			}
		}
		return true
	}
}

// hold writes what it is given and then waits for the other end to give up.
func hold(reply string) script {
	return func(c net.Conn) bool {
		io.WriteString(c, reply)
		io.Copy(io.Discard, c)
		return false
	}
}

const (
	smtpHello = "220 mail.lan ESMTP\r\n"
	smtpEHLO  = "EHLO why.invalid"
	smtpOffer = "250-mail.lan\r\n250-PIPELINING\r\n250-STARTTLS\r\n250 8BITMIME\r\n"
	smtpGo    = "220 2.0.0 ready\r\n"
	imapHello = "* OK IMAP4rev1 ready\r\n"
	imapAsk   = "a1 CAPABILITY"
	imapOffer = "* CAPABILITY IMAP4rev1 STARTTLS\r\na1 OK done\r\n"
	imapStart = "a2 STARTTLS"
	imapGo    = "a2 OK begin\r\n"

	ldapRequest = "\x30\x1d\x02\x01\x01\x77\x18\x80\x161.3.6.1.4.1.1466.20037"
)

// ldapAnswer is an extended response with the given result code and nothing else.
func ldapAnswer(code byte) string {
	return "\x30\x0c\x02\x01\x01\x78\x07\x0a\x01" + string([]byte{code}) + "\x04\x00\x04\x00"
}

func ldapReplies(t *testing.T, reply string) script {
	return func(c net.Conn) bool {
		got := make([]byte, len(ldapRequest))
		if _, err := io.ReadFull(c, got); err != nil {
			return false
		}
		if string(got) != ldapRequest {
			t.Errorf("got request % x", got)
		}
		_, err := io.WriteString(c, reply)
		return err == nil
	}
}

func goodScripts(t *testing.T) map[string]script {
	return map[string]script{
		"smtp": dialog(t, smtpHello, smtpEHLO, smtpOffer, "STARTTLS", smtpGo),
		"imap": dialog(t, imapHello, imapAsk, imapOffer, imapStart, imapGo),
		"ldap": ldapReplies(t, ldapAnswer(0)),
	}
}

func starttlsRun(t *testing.T, a authority, cert tls.Certificate, scheme string, plain script) (Result, *atomic.Int32) {
	t.Helper()
	port, accepted, err := serveSTARTTLS(t, "127.0.0.1:0", cert, plain)
	if err != nil {
		t.Fatal(err)
	}
	env := fakeEnv()
	env.Roots = a.pool
	return check(t, scheme+"://127.0.0.1:"+strconv.Itoa(port), env), accepted
}

func goodCert(t *testing.T, a authority) tls.Certificate {
	return a.issue(t, testNow.AddDate(0, -1, 0), testNow.AddDate(1, 0, 0))
}

func TestSTARTTLSGood(t *testing.T) {
	a := newAuthority(t)
	for scheme, plain := range goodScripts(t) {
		r, accepted := starttlsRun(t, a, goodCert(t, a), scheme, plain)
		if names(r) != "route tcp starttls tls" {
			t.Errorf("%s: checks %s", scheme, names(r))
		}
		up := find(r, "starttls")
		want(t, up, OK, "STARTTLS accepted")
		want(t, find(r, "tls"), OK, "expires 2027-12-22")
		if !up.timed || !find(r, "tls").timed {
			t.Errorf("%s: not timed", scheme)
		}
		if n := accepted.Load(); n != 2 {
			t.Errorf("%s: %d connections, want the tcp probe and one more", scheme, n)
		}
	}
}

func TestSTARTTLSExpired(t *testing.T) {
	a := newAuthority(t)
	cert := a.issue(t, testNow.AddDate(-1, 0, 0), testNow.AddDate(0, 0, -3))
	for scheme, plain := range goodScripts(t) {
		r, _ := starttlsRun(t, a, cert, scheme, plain)
		want(t, find(r, "starttls"), OK)
		want(t, find(r, "tls"), Fail, "certificate expired on 2026-12-19")
	}
}

// fails wants the starttls check to fail quickly with evidence that starts as given, and tls skipped.
func fails(t *testing.T, scheme string, plain script, start string) Check {
	t.Helper()
	a := newAuthority(t)
	began := time.Now()
	r, _ := starttlsRun(t, a, goodCert(t, a), scheme, plain)
	if time.Since(began) > 5*time.Second {
		t.Errorf("%s: hung past the timeout", scheme)
	}
	c := find(r, "starttls")
	want(t, c, Fail)
	if !strings.HasPrefix(c.Evidence, start) {
		t.Errorf("%s: evidence %q does not start %q", scheme, c.Evidence, start)
	}
	want(t, find(r, "tls"), Skip, "no STARTTLS")
	return c
}

func TestSTARTTLSNotOffered(t *testing.T) {
	const not = "STARTTLS not offered"
	fails(t, "smtp", dialog(t, smtpHello, smtpEHLO, "250-mail.lan\r\n250 8BITMIME\r\n"), not)
	fails(t, "smtp", dialog(t, smtpHello, smtpEHLO, "250 starttls.lan\r\n"), not)
	fails(t, "imap", dialog(t, imapHello, imapAsk, "* CAPABILITY IMAP4rev1\r\na1 OK done\r\n"), not)
	fails(t, "imap", hold("* PREAUTH welcome back\r\n"), not)
	fails(t, "ldap", ldapReplies(t, ldapAnswer(2)), not)
}

func TestSTARTTLSRefused(t *testing.T) {
	const refused = "STARTTLS refused: "
	fails(t, "smtp", dialog(t, smtpHello, smtpEHLO, smtpOffer, "STARTTLS", "454 TLS not available\r\n"),
		refused+"454 TLS not available")
	fails(t, "smtp", hold("554 go away\r\n"), refused+"554 go away")
	fails(t, "imap", dialog(t, imapHello, imapAsk, imapOffer, imapStart, "a2 NO not now\r\n"), refused+"NO not now")
	fails(t, "imap", hold("* BYE too busy\r\n"), refused+"BYE too busy")
	fails(t, "ldap", ldapReplies(t, ldapAnswer(52)), refused+"52")
	// With a diagnostic message, whose control characters must not reach the terminal.
	fails(t, "ldap", ldapReplies(t, "\x30\x11\x02\x01\x01\x78\x0c\x0a\x01\x01\x04\x00\x04\x05no\x1b[m"), refused+"1 no[m")
}

func TestSTARTTLSSilent(t *testing.T) {
	for _, scheme := range []string{"smtp", "imap", "ldap"} {
		fails(t, scheme, hold(""), "no answer in time")
	}
}

func TestSTARTTLSWrongProtocol(t *testing.T) {
	for scheme, start := range map[string]string{
		"smtp": "not an SMTP server: HTTP/1.1 400", "imap": "not an IMAP server: HTTP/1.1 400",
		"ldap": "not an LDAP server: HTTP/1.1 400",
	} {
		fails(t, scheme, hold("HTTP/1.1 400 Bad Request\r\n\r\n"), start)
	}
}

func TestSTARTTLSEndless(t *testing.T) {
	const much = "too much data before STARTTLS"
	huge := strings.Repeat("a", 1<<20)
	fails(t, "smtp", hold("220 "+huge), much)
	fails(t, "smtp", hold(strings.Repeat("220-again\r\n", 1<<17)), much)
	fails(t, "imap", hold("* OK "+huge), much)
	fails(t, "imap", dialog(t, imapHello, imapAsk, strings.Repeat("* 1 EXISTS\r\n", 1<<17)), much)
	// A length no real reply has.
	fails(t, "ldap", hold("\x30\x84\x7f\xff\xff\xff"+huge), much)
}

func TestSTARTTLSLoose(t *testing.T) {
	a := newAuthority(t)
	for scheme, plain := range map[string]script{
		"smtp": dialog(t, "220-mail.lan ESMTP\r\n220-no spam\r\n220 ready\r\n",
			smtpEHLO, "250-mail.lan\r\n250 starttls\r\n", "STARTTLS", "220\r\n"),
		"imap": dialog(t, "* ok ready\r\n", imapAsk, "* capability imap4rev1 starttls\r\na1 ok\r\n", imapStart, "a2 ok\r\n"),
		"ldap": ldapReplies(t, "\x30\x84\x00\x00\x00\x10\x02\x01\x01\x78\x84\x00\x00\x00\x07\x0a\x01\x00\x04\x00\x04\x00"),
	} {
		r, _ := starttlsRun(t, a, goodCert(t, a), scheme, plain)
		want(t, find(r, "starttls"), OK)
		want(t, find(r, "tls"), OK)
	}
}

func TestSTARTTLSInjectedBytesDropped(t *testing.T) {
	a := newAuthority(t)
	for scheme, plain := range map[string]script{
		"smtp": dialog(t, smtpHello, smtpEHLO, smtpOffer, "STARTTLS", smtpGo+"250 INJECTED\r\n"),
		"imap": dialog(t, imapHello, imapAsk, imapOffer, imapStart, imapGo+"* INJECTED\r\n"),
		"ldap": ldapReplies(t, ldapAnswer(0)+"INJECTED"),
	} {
		r, _ := starttlsRun(t, a, goodCert(t, a), scheme, plain)
		want(t, find(r, "tls"), OK)
		for _, c := range r.Checks {
			if strings.Contains(c.Evidence, "INJECTED") {
				t.Errorf("%s: %s repeats what came early: %s", scheme, c.Name, c.Evidence)
			}
		}
		if strings.Contains(r.Verdict, "INJECTED") {
			t.Errorf("%s: verdict %s", scheme, r.Verdict)
		}
	}
}

func TestSTARTTLSBrokenLDAP(t *testing.T) {
	whole := ldapAnswer(0)
	// Closed part of the way through, at every point.
	for n := range len(whole) {
		reply := whole[:n]
		script := ldapReplies(t, reply)
		fails(t, "ldap", func(c net.Conn) bool { script(c); return false }, "")
	}
	for _, reply := range []string{
		"\x30\x80\x02\x01\x01",                         // indefinite length
		"\x30\x89\x01\x01\x01\x01\x01\x01\x01\x01\x01", // a length of nine octets
		"\x30\x00",
		"\x30\x03\x02\x01\x01",
		"\x30\x07\x02\x01\x01\x78\x7f\x0a\x01",                     // inner length past the end
		"\x30\x05\x02\x01\x01\x78\x00",                             // no result code
		"\x30\x07\x02\x01\x01\x78\x02\x0a\x00",                     // an empty result code
		"\x30\x0c\x02\x01\x01\x61\x07\x0a\x01\x00\x04\x00\x04\x00", // some other response
		"\x30\x84\x00\x00",
	} {
		script := ldapReplies(t, reply)
		fails(t, "ldap", func(c net.Conn) bool { script(c); return false }, "")
	}
}

func TestSTARTTLSSomeAddresses(t *testing.T) {
	a := newAuthority(t)
	port, _, err := serveSTARTTLS(t, "127.0.0.1:0", goodCert(t, a), goodScripts(t)["smtp"])
	if err != nil {
		t.Fatal(err)
	}
	other := dialog(t, smtpHello, smtpEHLO, "250 mail.lan\r\n")
	if _, _, err := serveSTARTTLS(t, "[::1]:"+strconv.Itoa(port), tls.Certificate{}, other); err != nil {
		t.Skip("no ::1 here:", err)
	}
	env := fakeEnv()
	env.Roots = a.pool
	addrs := []netip.Addr{netip.MustParseAddr("::1"), netip.MustParseAddr("127.0.0.1")}
	up, cert := checkSTARTTLS(context.Background(), Target{Scheme: "smtp", Host: "127.0.0.1", Port: port}, addrs, time.Second, env)
	want(t, up, Warn, "1 of 2 addresses failed", "STARTTLS accepted")
	want(t, cert, OK, "expires 2027-12-22")
	if len(up.Details) != 2 || len(cert.Details) != 1 || cert.Details[0].Address != "127.0.0.1" {
		t.Errorf("details: %+v %+v", up.Details, cert.Details)
	}
}

func TestSTARTTLSUntil(t *testing.T) {
	a := newAuthority(t)
	for until, wanted := range map[string]string{
		"tcp": "route tcp", "starttls": "route tcp starttls", "tls": "route tcp starttls tls",
	} {
		port, _, err := serveSTARTTLS(t, "127.0.0.1:0", goodCert(t, a), goodScripts(t)["smtp"])
		if err != nil {
			t.Fatal(err)
		}
		env := fakeEnv()
		env.Roots, env.Until = a.pool, until
		if got := names(check(t, "smtp://127.0.0.1:"+strconv.Itoa(port), env)); got != wanted {
			t.Errorf("until %s: checks %s", until, got)
		}
	}
}

func TestSTARTTLSClosedPort(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := l.Addr().String()
	l.Close()
	r := check(t, "smtp://"+address, fakeEnv())
	if names(r) != "route tcp starttls tls" {
		t.Errorf("checks: %s", names(r))
	}
	want(t, find(r, "starttls"), Skip)
	want(t, find(r, "tls"), Skip)
}

// A server chooses every word of its reply, so none may reach a redacted result as the code.
func TestSTARTTLSRedactsServerWords(t *testing.T) {
	const name = "secret.corp.lan"
	// Text that reads like a TLS alert, which redaction keeps when the TLS library says it.
	const alert = "remote error: tls: secretcorp mailhost"
	a := newAuthority(t)
	for what, c := range map[string]struct {
		scheme string
		plain  script
		start  string
	}{
		"smtp refusal as an alert":  {"smtp", hold("554 " + alert + "\r\n"), "STARTTLS refused: 554 "},
		"smtp greeting as an alert": {"smtp", hold(alert + "\r\n"), "not an SMTP server: "},
		"imap bye as an alert":      {"imap", hold("* BYE " + alert + "\r\n"), "STARTTLS refused: BYE "},
		"ldap diagnostic as an alert": {"ldap", ldapReplies(t, "\x30\x32\x02\x01\x01\x78\x2d\x0a\x01\x34\x04\x00\x04\x26"+alert),
			"STARTTLS refused: 52 "},
		"imap capability": {"imap", dialog(t, imapHello, imapAsk, "a1 "+name+" no\r\n"), "not an IMAP server: "},
		"imap starttls":   {"imap", dialog(t, imapHello, imapAsk, imapOffer, imapStart, "a2 "+name+"\r\n"), "not an IMAP server: "},
		"smtp greeting":   {"smtp", hold(name + " go away\r\n"), "not an SMTP server: "},
		"smtp long code":  {"smtp", hold("220" + name + "\r\n"), "not an SMTP server: "},
	} {
		r, _ := starttlsRun(t, a, goodCert(t, a), c.scheme, c.plain)
		if got := find(r, "starttls").Evidence; !strings.HasPrefix(got, c.start) {
			t.Errorf("%s: evidence %q does not start %q", what, got, c.start)
		}
		redacted := Redact(r, Target{Scheme: c.scheme, Host: "127.0.0.1", Port: 25})
		var b strings.Builder
		WriteText(&b, redacted)
		if strings.Contains(b.String(), name) || strings.Contains(b.String(), "secretcorp") {
			t.Errorf("%s: the redacted result holds the server's word:\n%s", what, b.String())
		}
	}
}

func TestSTARTTLSIMAPRefusalCodes(t *testing.T) {
	fails(t, "imap", dialog(t, imapHello, imapAsk, imapOffer, imapStart, "a2 no not now\r\n"), "STARTTLS refused: NO not now")
	fails(t, "imap", dialog(t, imapHello, imapAsk, "a1 Bad what\r\n"), "STARTTLS refused: BAD what")
}
