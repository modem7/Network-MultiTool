// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Alex Lane (modem7)

package why

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// maxPlain is how much is read from a server before TLS starts.
const maxPlain = 64 << 10

var errNotOffered = errors.New("STARTTLS not offered")

// refusal is a server that speaks the protocol and says no: its code, and its own words. The code is
// shown unmarked, so it is only ever a number or a word of ours, never one the server chose.
type refusal struct{ code, text string }

func (e refusal) Error() string {
	s := "STARTTLS refused: " + e.code
	if e.text != "" {
		s += " " + mark(markError, clean(e.text))
	}
	return s
}

// otherProtocol is a reply that the protocol of the scheme never gives.
type otherProtocol struct{ scheme, text string }

func (e otherProtocol) Error() string {
	return "not an " + strings.ToUpper(e.scheme) + " server: " + mark(markError, clean(e.text))
}

// checkSTARTTLS upgrades a connection to each address and checks the certificates on that connection.
// The second check covers only the addresses that upgraded.
func checkSTARTTLS(ctx context.Context, t Target, addrs []netip.Addr, timeout time.Duration, env Env) (upgraded, cert Check) {
	ups, certs := make([]Detail, len(addrs)), make([]Detail, len(addrs))
	var wg sync.WaitGroup
	for i, a := range addrs {
		wg.Go(func() { ups[i], certs[i] = upgradeAndCheck(ctx, t, a, timeout, env) })
	}
	wg.Wait()

	var done []netip.Addr
	var details []Detail
	for i, d := range ups {
		if d.Status == OK {
			done = append(done, addrs[i])
			details = append(details, certs[i])
		}
	}
	upgraded = summarise("starttls", addrs, ups)
	if len(done) == 0 || env.Until == "starttls" {
		why := "no STARTTLS"
		if len(done) > 0 {
			why = "not asked for"
		}
		return upgraded, Check{Name: "tls", Status: Skip, Evidence: why, Details: []Detail{}}
	}
	return upgraded, summarise("tls", done, details)
}

// upgradeAndCheck gives the upgrade and, when it succeeded, the certificates of one address.
func upgradeAndCheck(ctx context.Context, t Target, a netip.Addr, timeout time.Duration, env Env) (up, cert Detail) {
	up = Detail{Address: a.String(), Status: Fail}
	plain, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	start := time.Now()
	conn, err := (&net.Dialer{}).DialContext(plain, "tcp", netip.AddrPortFrom(a, uint16(t.Port)).String())
	if err != nil {
		up.Evidence = "port " + strconv.Itoa(t.Port) + " " + dialError(err)
		if timedOut(err) {
			up.Evidence = "no answer in time"
		}
		return up, cert
	}
	deadline, _ := plain.Deadline()
	conn.SetDeadline(deadline)
	// Stopping must not wait for a silent server.
	stop := context.AfterFunc(plain, func() { conn.SetDeadline(time.Unix(1, 0)) })
	err = upgrade(conn, t.Scheme)
	// A false result means the deadline was or is being moved, so the connection cannot be used.
	if !stop() && err == nil {
		err = context.DeadlineExceeded
	}
	if err != nil {
		conn.Close()
		up.Evidence = upgradeError(err)
		return up, cert
	}
	up.Status, up.Evidence = OK, "STARTTLS accepted"
	up.took, up.timed = time.Since(start), true
	if env.Until == "starttls" {
		conn.Close()
		return up, cert
	}

	conn.SetDeadline(time.Time{})
	secured, done := context.WithTimeout(ctx, timeout)
	defer done()
	return up, secure(secured, t, Detail{Address: a.String(), Status: Fail}, conn, time.Now(), env)
}

func timedOut(err error) bool {
	var netErr net.Error
	return errors.Is(err, context.DeadlineExceeded) || errors.As(err, &netErr) && netErr.Timeout()
}

// upgradeError says why the plain exchange did not end in a go-ahead.
func upgradeError(err error) string {
	var no refusal
	var other otherProtocol
	switch {
	case timedOut(err):
		return "no answer in time"
	case errors.Is(err, errNotOffered), errors.As(err, &no), errors.As(err, &other):
		return err.Error()
	case errors.Is(err, errTooMuch):
		return errTooMuch.Error()
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "the server closed the connection before STARTTLS"
	}
	return "STARTTLS failed: " + mark(markError, clean(err.Error()))
}

var errTooMuch = errors.New("too much data before STARTTLS")

// bounded reads at most maxPlain, and then says so.
type bounded struct {
	r    io.Reader
	left int
}

func (b *bounded) Read(p []byte) (int, error) {
	if b.left <= 0 {
		return 0, errTooMuch
	}
	n, err := b.r.Read(p[:min(len(p), b.left)])
	b.left -= n
	return n, err
}

// upgrade does the plain exchange that leaves conn ready for a TLS handshake. Whatever the server sent
// after its go-ahead stays in the buffer here and is dropped with it.
func upgrade(conn net.Conn, scheme string) error {
	r := bufio.NewReader(&bounded{conn, maxPlain})
	switch scheme {
	case "smtp":
		return upgradeSMTP(conn, r)
	case "imap":
		return upgradeIMAP(conn, r)
	}
	return upgradeLDAP(conn, r)
}

// readPlain reads one line, without its ending.
func readPlain(r *bufio.Reader) (string, error) {
	line, err := r.ReadString('\n')
	return strings.TrimRight(line, "\r\n"), err
}

// smtpReply reads one reply, of one line or several, and gives its code and the text of each line.
func smtpReply(r *bufio.Reader) (code string, lines []string, err error) {
	for {
		line, err := readPlain(r)
		if err != nil {
			return "", nil, err
		}
		if len(line) < 3 || strings.Trim(line[:3], "0123456789") != "" || len(line) > 3 && line[3] != ' ' && line[3] != '-' {
			return "", nil, otherProtocol{"smtp", line}
		}
		lines = append(lines, line[min(4, len(line)):])
		if len(line) == 3 || line[3] == ' ' {
			return line[:3], lines, nil
		}
	}
}

func upgradeSMTP(w io.Writer, r *bufio.Reader) error {
	// step sends a command, when there is one, and wants the reply to have the code.
	step := func(command, want string) ([]string, error) {
		if command != "" {
			if _, err := io.WriteString(w, command+"\r\n"); err != nil {
				return nil, err
			}
		}
		code, lines, err := smtpReply(r)
		if err == nil && code != want {
			err = refusal{code, lines[0]}
		}
		return lines, err
	}
	if _, err := step("", "220"); err != nil {
		return err
	}
	offered, err := step("EHLO why.invalid", "250")
	if err != nil {
		return err
	}
	// The first line names the server.
	if !slices.ContainsFunc(offered[1:], func(line string) bool {
		f := strings.Fields(line)
		return len(f) > 0 && strings.EqualFold(f[0], "STARTTLS")
	}) {
		return errNotOffered
	}
	_, err = step("STARTTLS", "220")
	return err
}

func upgradeIMAP(w io.Writer, r *bufio.Reader) error {
	greeting, err := readPlain(r)
	if err != nil {
		return err
	}
	switch f := strings.Fields(greeting); {
	case len(f) < 2 || f[0] != "*":
		return otherProtocol{"imap", greeting}
	case strings.EqualFold(f[1], "PREAUTH"):
		return errNotOffered
	case strings.EqualFold(f[1], "BYE"):
		return refusal{"BYE", strings.Join(f[2:], " ")}
	case !strings.EqualFold(f[1], "OK"):
		return otherProtocol{"imap", greeting}
	}

	// command sends one, hands each untagged line to seen, and wants it to end in OK.
	command := func(tag, name string, seen func([]string)) error {
		if _, err := io.WriteString(w, tag+" "+name+"\r\n"); err != nil {
			return err
		}
		for {
			line, err := readPlain(r)
			if err != nil {
				return err
			}
			f := strings.Fields(line)
			switch {
			case len(f) > 1 && f[0] == "*":
				seen(f[1:])
			case len(f) > 1 && f[0] == tag:
				switch status := strings.ToUpper(f[1]); status {
				case "OK":
					return nil
				case "NO", "BAD":
					return refusal{status, strings.Join(f[2:], " ")}
				}
				return otherProtocol{"imap", line}
			default:
				return otherProtocol{"imap", line}
			}
		}
	}
	offered := false
	err = command("a1", "CAPABILITY", func(f []string) {
		if strings.EqualFold(f[0], "CAPABILITY") {
			offered = offered || slices.ContainsFunc(f[1:], func(c string) bool { return strings.EqualFold(c, "STARTTLS") })
		}
	})
	if err != nil {
		return err
	}
	if !offered {
		return errNotOffered
	}
	return command("a2", "STARTTLS", func([]string) {})
}

// ldapStartTLS is message 1, an extended request for 1.3.6.1.4.1.1466.20037.
const ldapStartTLS = "\x30\x1d\x02\x01\x01\x77\x18\x80\x16" + "1.3.6.1.4.1.1466.20037"

// BER tags.
const (
	berInteger    = 0x02
	berString     = 0x04
	berEnumerated = 0x0a
	berSequence   = 0x30
	berExtended   = 0x78 // an extended response
)

var errBadLDAP = otherProtocol{"ldap", "the reply cannot be read"}

// berLength reads a BER length of at most four octets. Indefinite lengths are not allowed in LDAP.
func berLength(r io.ByteReader) (int, error) {
	first, err := r.ReadByte()
	if err != nil || first < 0x80 {
		return int(first), err
	}
	octets := int(first & 0x7f)
	if octets == 0 || octets > 4 {
		return 0, errBadLDAP
	}
	var n uint64
	for range octets {
		b, err := r.ReadByte()
		if err != nil {
			return 0, err
		}
		n = n<<8 | uint64(b)
	}
	if n > maxPlain {
		return 0, errTooMuch
	}
	return int(n), nil
}

// berNext takes the element with the tag from the front of b.
func berNext(b []byte, tag byte) (content, rest []byte, ok bool) {
	if len(b) == 0 || b[0] != tag {
		return nil, nil, false
	}
	r := bytes.NewReader(b[1:])
	n, err := berLength(r)
	if err != nil || n > r.Len() {
		return nil, nil, false
	}
	b = b[len(b)-r.Len():]
	return b[:n], b[n:], true
}

func upgradeLDAP(w io.Writer, r *bufio.Reader) error {
	if _, err := io.WriteString(w, ldapStartTLS); err != nil {
		return err
	}
	tag, err := r.ReadByte()
	if err != nil {
		return err
	}
	if tag != berSequence {
		sent, _ := r.Peek(min(r.Buffered(), 200))
		line, _, _ := strings.Cut(string(tag)+string(sent), "\r")
		return otherProtocol{"ldap", line}
	}
	n, err := berLength(r)
	if err != nil {
		return err
	}
	message := make([]byte, n)
	if _, err := io.ReadFull(r, message); err != nil {
		return err
	}
	_, rest, ok := berNext(message, berInteger)
	if !ok {
		return errBadLDAP
	}
	response, _, ok := berNext(rest, berExtended)
	if !ok {
		return errBadLDAP
	}
	result, rest, ok := berNext(response, berEnumerated)
	if !ok || len(result) != 1 {
		return errBadLDAP
	}
	switch result[0] {
	case 0:
		return nil
	case 2: // protocolError, the answer of a server that does not know the request
		return errNotOffered
	}
	// The matched name and then the diagnostic message, which may be missing from a broken reply.
	var diagnostic []byte
	if _, rest, ok = berNext(rest, berString); ok {
		diagnostic, _, _ = berNext(rest, berString)
	}
	return refusal{strconv.Itoa(int(result[0])), string(diagnostic)}
}
