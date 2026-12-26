// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Alex Lane (modem7)

package why

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// maxAnswer is how much is read of a proxy's answer to CONNECT.
const maxAnswer = 64 << 10

// maxScrub is the longest text from a proxy that is searched for secrets, which takes time. A longer one
// is not shown at all, as cutting it could leave a part of one.
const maxScrub = 8 << 10

// Proxy is an HTTP or HTTPS proxy to reach the target through.
type Proxy struct {
	scheme, host string
	port         int
	user         *url.Userinfo  // nil when no credentials were given
	secrets      *regexp.Regexp // what must not be printed; nil without credentials
}

// ParseProxy reads http[s]://[user:password@]host[:port]. Its errors never repeat the input, which may
// hold a password.
func ParseProxy(s string) (*Proxy, error) {
	if strings.ContainsFunc(s, func(r rune) bool { return r > unicode.MaxASCII || unicode.IsSpace(r) || unicode.IsControl(r) }) {
		return nil, errors.New("the proxy holds spaces or non-ASCII characters; write those of a user name or password as %XX")
	}
	u, err := url.Parse(s)
	if err != nil {
		return nil, errors.New("the proxy is not a valid URL; write special characters of a user name or password as %XX")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, errors.New("the proxy must start with http:// or https://")
	}
	if u.Path != "" && u.Path != "/" || strings.ContainsAny(s, "?#") {
		return nil, errors.New("the proxy takes only a user, a host and a port; write special characters of a user name or password as %XX")
	}
	p := &Proxy{scheme: u.Scheme, host: u.Hostname(), port: defaultPorts[u.Scheme]}
	if _, err := netip.ParseAddr(p.host); err != nil && !validName(p.host) {
		return nil, errors.New("the proxy has no valid host")
	}
	if port := u.Port(); port != "" {
		if p.port, err = parsePort(port); err != nil {
			return nil, err
		}
	}
	if u.User != nil && u.User.String() != "" {
		p.user = u.User
		p.secrets = secretsOf(p)
	}
	return p, nil
}

// ProxyTarget says whether a target can be tested through a proxy. Run expects one that can.
func ProxyTarget(t Target) error {
	if t.starttls() {
		return errors.New("an smtp://, imap:// or ldap:// target cannot be tested through a proxy")
	}
	if t.Port == 0 {
		return errors.New("a target tested through a proxy needs a port, such as host:443, or a URL")
	}
	return nil
}

// authorization is the value of the Proxy-Authorization header.
func (p *Proxy) authorization() string {
	password, _ := p.user.Password()
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(p.user.Username()+":"+password))
}

// address is the proxy for net/http, which writes the request for it. The connection is made here, with
// TLS when the proxy takes it, so for net/http it is always a plain one.
func (p *Proxy) address() *url.URL {
	return &url.URL{Scheme: "http", Host: net.JoinHostPort(p.host, strconv.Itoa(p.port)), User: p.user}
}

// secretsOf matches the password and the encoded credentials, in the forms that text from a proxy can
// give them. nil when there is nothing to match.
func secretsOf(p *Proxy) *regexp.Regexp {
	secret, _ := p.user.Password()
	if secret == "" {
		secret = p.user.Username() // some proxies take a token as the user name
	}
	quoted := strconv.Quote(secret)
	encoded := strings.TrimRight(strings.TrimPrefix(p.authorization(), "Basic "), "=")
	var forms []string
	// The encoded one first: it could begin with the password.
	for _, s := range []string{encoded, quoted[1 : len(quoted)-1], secret} {
		if form := anyForm(s); form != "" {
			forms = append(forms, form)
		}
	}
	if len(forms) == 0 {
		return nil
	}
	return regexp.MustCompile("(?i)" + strings.Join(forms, "|"))
}

// anyForm is a pattern for s with any of its characters behind a backslash, as in the names of a
// certificate, or percent-encoded, as in a URL. Spaces can be fewer or gone, as in a header, and so are
// the characters that are never printed.
func anyForm(s string) string {
	var b strings.Builder
	gap := false
	for len(s) > 0 {
		r, size := utf8.DecodeRuneInString(s)
		raw := s[:size]
		s = s[size:]
		if unicode.IsSpace(r) || Shorten(string(r), 1) == "" {
			gap = b.Len() > 0
			continue
		}
		if gap {
			b.WriteString(`(?:\\*\s|\+|%[0-9a-f]{2})*`)
			gap = false
		}
		b.WriteString(`\\*(?:` + regexp.QuoteMeta(string(r)) + "|")
		for i := range len(raw) {
			fmt.Fprintf(&b, "%%%02x", raw[i])
		}
		b.WriteString(")")
	}
	return b.String()
}

// scrub takes the secrets out of text that can come from a proxy, which may repeat what it was sent. It
// comes before anything that cuts the text, which could leave a part of one.
func (e Env) scrub(s string) string {
	if e.Proxy == nil || e.Proxy.secrets == nil {
		return s
	}
	if len(s) > maxScrub {
		return "[removed]"
	}
	// Something is put in its place, so that the two sides do not make the secret again.
	return e.Proxy.secrets.ReplaceAllLiteralString(Shorten(s, math.MaxInt), "[removed]")
}

// clean is the function clean for such text.
func (e Env) clean(s string) string { return clean(e.scrub(s)) }

// errorText is the text of an error that can hold words of a proxy. With credentials it is only the
// kind of error: the packages that make the text can cut the words anywhere, also in a secret.
func (e Env) errorText(err error) string {
	if e.Proxy == nil {
		return clean(err.Error())
	}
	var op *net.OpError
	if errors.As(err, &op) && op.Op == "remote error" {
		return clean(op.Error()) // a TLS alert, whose text is that of crypto/tls
	}
	if e.Proxy.secrets == nil {
		return clean(err.Error())
	}
	if kind := kinds.FindString(clean(err.Error())); kind != "" {
		return kind
	}
	return "details left out, as they could repeat the password"
}

// direct is true when a request to the target goes to the proxy as it is, without CONNECT.
func direct(t Target) bool { return t.Scheme == "http" }

// checked is true when there is something to check before the target's own checks.
func (p *Proxy) checked(t Target) bool { return p.scheme == "https" || !direct(t) }

const (
	badTargetName = "the target's name cannot be sent to a proxy"
	noSecondTime  = "the next connection through the proxy failed: "
)

// targetAddress is the target as a proxy is asked for it. The name is written into the request, so
// only what is surely a name or an address passes. A zone means nothing to another machine.
func targetAddress(t Target) (string, bool) {
	a, err := netip.ParseAddr(t.Host)
	if err == nil && a.Zone() != "" || err != nil && !validName(t.Host) {
		return "", false
	}
	return net.JoinHostPort(t.Host, strconv.Itoa(t.Port)), true
}

// checkProxy returns the check and the first address that let the target through.
func checkProxy(ctx context.Context, t Target, addrs []netip.Addr, timeout time.Duration, env Env) (Check, netip.Addr, bool) {
	details := each(addrs, func(a netip.Addr) Detail {
		conn, d := env.Proxy.open(ctx, t, a, timeout, env)
		if conn != nil {
			conn.Close()
		}
		return d
	})
	c := summarise("proxy", addrs, details)
	for i, d := range details {
		if d.Status != Fail {
			return c, addrs[i], true
		}
	}
	return c, netip.Addr{}, false
}

// open connects to the proxy at one address and, unless the target is plain HTTP, has it connect to the
// target. The connection is nil when the detail is a failure, and then nothing secret went to a proxy
// that did not prove its name.
func (p *Proxy) open(ctx context.Context, t Target, a netip.Addr, timeout time.Duration, env Env) (net.Conn, Detail) {
	d := Detail{Address: a.String(), Status: Fail}
	to, ok := targetAddress(t)
	if !ok {
		d.Evidence = badTargetName
		return nil, d
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	start := time.Now()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", netip.AddrPortFrom(a, uint16(p.port)).String())
	if err != nil {
		d.Evidence = "port " + strconv.Itoa(p.port) + " " + dialError(err)
		return nil, d
	}
	if p.scheme == "https" {
		secured, shaken := shake(ctx, "the proxy", p.host, d, conn, start, env)
		d = shaken
		d.Evidence = notTarget(d.Evidence)
		if d.Status == Fail {
			conn.Close()
			return nil, d
		}
		conn = &abrupt{secured, conn}
	} else {
		d.Status = OK
	}
	if direct(t) {
		return conn, d
	}

	// Stopping must not wait for a silent proxy.
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Unix(1, 0)) })
	tunnel, code, err := p.connect(conn, to)
	late := !stop()
	refused := ""
	switch {
	case late:
		refused = fmt.Sprintf("no answer to CONNECT within %s", timeout)
	case errors.Is(err, errLongAnswer):
		refused = err.Error()
	case err != nil && ended(err):
		refused = connectEnded + mark(markError, env.errorText(err))
	case err != nil:
		refused = "no usable answer to CONNECT: " + mark(markError, env.errorText(err))
	case code < 200 || code > 299:
		refused = p.refusal(code)
	}
	certificate := ""
	if p.scheme == "https" {
		certificate = "; " + d.Evidence
	}
	if refused != "" {
		conn.Close()
		if d.Status == Warn {
			refused += certificate // it can be the reason
		}
		d.Status, d.timed, d.Evidence = Fail, false, refused
		return nil, d
	}
	d.took, d.timed = time.Since(start), true
	d.Evidence = strconv.Itoa(code) + ": the proxy opened a tunnel to the target" + certificate
	return tunnel, d
}

// What evidence starts with when the other end broke off the connection instead of answering.
const (
	connectEnded = "no usable answer to CONNECT, the connection ended: "
	requestEnded = "no response, the connection ended: "
)

// ended is true for an error of the connection and not of what was read from it. A proxy that wants a
// client certificate may send a TLS alert, and that can be lost, so an end of any kind counts.
func ended(err error) bool {
	var op *net.OpError
	return errors.As(err, &op) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		err.Error() == "http: server closed idle connection" // net/http has no type for it
}

// refusal says what a code means. Nothing else of the answer is shown.
func (p *Proxy) refusal(code int) string {
	switch code {
	case http.StatusProxyAuthRequired:
		if p.user == nil {
			return "407: the proxy needs credentials"
		}
		return "407: the proxy refused the credentials"
	case http.StatusForbidden:
		return "403: the proxy does not allow this target"
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return strconv.Itoa(code) + ": the proxy cannot reach the target"
	}
	return "the proxy answered " + strconv.Itoa(code)
}

var errLongAnswer = errors.New("the answer to CONNECT is larger than 64 KiB")

// connect asks for a tunnel. to must come from targetAddress.
func (p *Proxy) connect(conn net.Conn, to string) (net.Conn, int, error) {
	request := "CONNECT " + to + " HTTP/1.1\r\nHost: " + to + "\r\nUser-Agent: why\r\n"
	if p.user != nil {
		request += "Proxy-Authorization: " + p.authorization() + "\r\n"
	}
	if _, err := io.WriteString(conn, request+"\r\n"); err != nil {
		return nil, 0, err
	}
	limited := &io.LimitedReader{R: conn, N: maxAnswer}
	br := bufio.NewReader(limited)
	res, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	for err == nil && res.StatusCode >= 100 && res.StatusCode < 200 {
		// An interim answer, such as 100: the real one follows, within the same limit.
		res, err = http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	}
	if err != nil {
		if limited.N <= 0 {
			err = errLongAnswer
		}
		return nil, 0, err
	}
	// The body is not read. What came with the headers is the start of what the target says.
	early, _ := br.Peek(br.Buffered())
	return &tunnel{conn, io.MultiReader(bytes.NewReader(early), conn)}, res.StatusCode, nil
}

// abrupt closes the connection below TLS. A tls.Conn says goodbye when it closes, and waits to do so for a
// write that a proxy which reads nothing can hold up for ever.
type abrupt struct {
	net.Conn
	raw net.Conn
}

func (c *abrupt) Close() error { return c.raw.Close() }

type tunnel struct {
	net.Conn
	r io.Reader
}

func (t *tunnel) Read(b []byte) (int, error) { return t.r.Read(b) }

// again words a failure to open that comes after the proxy already let the target through.
func again(d Detail) string {
	if d.Evidence == badTargetName {
		return d.Evidence
	}
	return noSecondTime + d.Evidence
}

// notTarget makes the names in evidence those of something other than the target.
func notTarget(evidence string) string {
	return strings.ReplaceAll(evidence, "\x01"+string(markHost), "\x01"+string(markName))
}

// aboutProxy says of the checks that test the proxy that they do.
func aboutProxy(checks []Check) {
	for i := range checks {
		c := &checks[i]
		if c.Name != "dns" && c.Name != "route" && c.Name != "tcp" {
			continue
		}
		c.Evidence = "proxy: " + notTarget(c.Evidence)
		for j := range c.Details {
			c.Details[j].Evidence = notTarget(c.Details[j].Evidence)
		}
	}
}

// proxyVerdict is the verdict on a failure when a proxy is used, or "" where it is the same as without.
func proxyVerdict(c Check, t Target) string {
	evidence := strings.TrimPrefix(c.Evidence, "proxy: ")
	switch c.Name {
	case "dns":
		switch {
		case strings.Contains(evidence, "no such name"):
			return "The proxy's name does not resolve. Likely: a typo in it, a missing record, or the wrong DNS server."
		case strings.HasPrefix(evidence, "not looked up"):
			return "The proxy's name was not looked up, so nothing else could be tested."
		}
		return "The lookup of the proxy's name failed. Likely: the DNS server is down or cannot be reached from here."
	case "route":
		return "No route to the proxy. Likely: no default gateway, or no IPv6 on this network."
	case "tcp":
		switch {
		case strings.Contains(evidence, "refused"):
			return "Nothing is listening on the proxy's port, or a firewall rejects it. Likely: the proxy is stopped or on another port."
		case strings.Contains(evidence, "timed out"):
			return "No answer on the proxy's port. Likely: a firewall drops it, or the proxy is down."
		}
		return "The proxy's port could not be reached: " + evidence + "."
	case "proxy":
		// All addresses failed, and the evidence of the check starts with the address when there are several.
		if len(c.Details) > 0 {
			evidence = c.Details[0].Evidence
		}
		if v := refusalVerdict(evidence); v != "" {
			return v
		}
		switch {
		case strings.HasPrefix(evidence, "the proxy answered"):
			return "The proxy did not open a connection to the target: " + evidence + "."
		case strings.HasPrefix(evidence, "no answer to CONNECT"):
			return "The proxy did not answer the request to connect to the target. Likely: the proxy is waiting for a target that does not answer, or the port is not an HTTP proxy."
		case wantsCertificate(evidence):
			return needsCertificate(evidence)
		case strings.HasPrefix(evidence, "no usable answer"), strings.HasPrefix(evidence, errLongAnswer.Error()):
			return "The proxy did not answer as an HTTP proxy does: " + evidence + ". Likely: the port is not an HTTP proxy, or it takes https:// and not http://."
		case strings.HasPrefix(evidence, "handshake failed"):
			return "The TLS handshake with the proxy failed: " + evidence + ". Likely: the proxy takes http:// and not https://."
		case strings.HasPrefix(evidence, "port "):
			return "The proxy could not be reached a second time: " + evidence + "."
		}
		return "The proxy's certificate is at fault: " + evidence + ". Nothing was sent to the proxy."
	}

	// tls and http
	if strings.HasPrefix(evidence, noSecondTime) {
		return "The proxy worked at first, but " + evidence + "."
	}
	if v := refusalVerdict(evidence); v != "" {
		return v
	}
	if c.Name == "tls" && unanswered(evidence) || c.Name == "http" && strings.HasPrefix(evidence, "no response within") {
		return "The target gave no answer through the proxy. Likely: the target is slow, stuck or down, or the proxy cannot reach it."
	}
	if c.Name == "http" && direct(t) {
		if wantsCertificate(evidence) {
			return needsCertificate(evidence)
		}
		for _, code := range []string{"502 ", "503 ", "504 "} {
			if strings.HasPrefix(evidence, code) {
				return "The proxy or the server sent this error: " + evidence + ". Likely: the proxy cannot reach the server, or the application behind the server is failing."
			}
		}
	}
	return ""
}

const proxyAsks = "the proxy" + asksCertificate

// needsCertificate is a guess: a proxy that only asks can end the connection for another reason.
func needsCertificate(evidence string) string {
	return "The connection to the proxy failed: " + evidence + ". Likely: the proxy requires a client certificate, and why has none to send."
}

// wantsCertificate is true when a proxy that asked for a client certificate ended the connection. One
// that only asks can fail for another reason.
func wantsCertificate(evidence string) bool {
	over := strings.HasPrefix(evidence, "handshake failed") || strings.HasPrefix(evidence, connectEnded) ||
		strings.HasPrefix(evidence, requestEnded)
	return over && (strings.HasSuffix(evidence, "; "+proxyAsks) || strings.HasSuffix(evidence, "; "+proxyAsks+sentNone))
}

// refusalVerdict is the sentence for what refusal gives, and for a name that was not sent.
func refusalVerdict(evidence string) string {
	switch {
	case strings.HasPrefix(evidence, badTargetName):
		return "The target's name is not one that can be sent to a proxy. Likely: a typo."
	case strings.HasPrefix(evidence, "407: the proxy needs"):
		return "The proxy needs a user name and password, and none were given."
	case strings.HasPrefix(evidence, "407: the proxy refused"):
		return "The proxy refused the user name or password. Likely: a typo, or an account that is locked or has expired."
	case strings.HasPrefix(evidence, "403: the proxy"):
		return "The proxy does not allow this target. Likely: a rule on the proxy for the name or the port."
	case strings.Contains(evidence, ": the proxy cannot reach the target"):
		return "The proxy cannot reach the target. Likely: the target is down, or the proxy cannot resolve its name or has no way to it."
	}
	return ""
}
