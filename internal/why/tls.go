// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Alex Lane (modem7)

package why

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
)

// expiryWarning is how close to its end a certificate is worth mentioning.
const expiryWarning = 14 * 24 * time.Hour

const (
	asksCertificate = " asks for a client certificate" // after who does
	sentNone        = " and none was sent, so it may refuse the connection"
)

// checkTLS returns the check, the address the http check should use and whether its certificate verified.
func checkTLS(ctx context.Context, t Target, addrs []netip.Addr, timeout time.Duration, env Env) (Check, netip.Addr, bool) {
	details := each(addrs, func(a netip.Addr) Detail {
		return handshake(ctx, t, a, timeout, env)
	})
	use, verified := addrs[0], false
	for i, d := range details {
		if d.Status != Fail {
			use, verified = addrs[i], true
			break
		}
	}
	c := summarise("tls", addrs, details)
	if env.Proxy != nil {
		c.Details = []Detail{} // the address is the proxy's
	}
	return c, use, verified
}

func handshake(ctx context.Context, t Target, a netip.Addr, timeout time.Duration, env Env) Detail {
	d := Detail{Address: a.String(), Status: Fail}
	if env.Proxy != nil {
		conn, opened := env.Proxy.open(ctx, t, a, timeout, env)
		if conn == nil {
			d.Evidence = again(opened)
			return d
		}
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		return secure(ctx, t, d, conn, time.Now(), env)
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	start := time.Now() // the time of a tls:// check takes in the connection
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", netip.AddrPortFrom(a, uint16(t.Port)).String())
	if err != nil {
		d.Evidence = handshakeError(err, env)
		return d
	}
	return secure(ctx, t, d, conn, start, env)
}

func handshakeError(err error, env Env) string {
	if timedOut(err) {
		return "handshake failed: no answer in time"
	}
	return "handshake failed: " + mark(markError, env.errorText(err))
}

// secure does the TLS handshake on an open connection, checks the certificates and closes it.
func secure(ctx context.Context, t Target, d Detail, raw net.Conn, start time.Time, env Env) Detail {
	defer raw.Close()
	conn, d := shake(ctx, "the server", t.Host, d, raw, start, env)
	// Through a proxy only the connection below is closed: see abrupt.
	if conn != nil && env.Proxy == nil {
		conn.Close()
	}
	return d
}

// shake does the TLS handshake on an open connection and checks the certificates for host. Evidence
// calls the other end who. The caller closes the connection, which is nil when the handshake failed.
func shake(ctx context.Context, who, host string, d Detail, raw net.Conn, start time.Time, env Env) (*tls.Conn, Detail) {
	// Verification is done below, so that every fault is reported and not only the first.
	config := &tls.Config{InsecureSkipVerify: true}
	asked := false
	config.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		asked = true
		return &tls.Certificate{}, nil
	}
	if _, err := netip.ParseAddr(host); err != nil {
		config.ServerName = host
	}
	conn := tls.Client(raw, config)
	if err := conn.HandshakeContext(ctx); err != nil {
		d.Evidence = handshakeError(err, env)
		if asked {
			d.Evidence += "; " + who + asksCertificate
		}
		return nil, d
	}
	d.took = time.Since(start)
	state := conn.ConnectionState()
	chain := state.PeerCertificates
	leaf, now := chain[0], env.Now()

	var faults []string
	// Check the chain at a moment the certificate is valid, so its own dates are reported once.
	at := now
	switch {
	case now.After(leaf.NotAfter):
		faults = append(faults, "certificate expired on "+date(leaf.NotAfter))
		at = leaf.NotAfter
	case now.Before(leaf.NotBefore):
		faults = append(faults, "certificate is not valid until "+date(leaf.NotBefore))
		at = leaf.NotBefore
	}
	if leaf.VerifyHostname(host) != nil {
		faults = append(faults, "certificate is not for "+mark(markHost, clean(host))+" (it names "+certNames(leaf, env)+")")
	}
	intermediates := x509.NewCertPool()
	for _, c := range chain[1:] {
		intermediates.AddCert(c)
	}
	_, err := leaf.Verify(x509.VerifyOptions{Roots: env.Roots, Intermediates: intermediates, CurrentTime: at})
	var unknown x509.UnknownAuthorityError
	switch {
	case errors.As(err, &unknown):
		faults = append(faults, "the issuer is not trusted: "+mark(markName, env.clean(leaf.Issuer.String()))+" (self-signed, private CA or missing intermediate)")
	case err != nil:
		faults = append(faults, "the chain does not verify: "+mark(markError, env.errorText(err)))
	}

	if asked && len(faults) == 0 {
		d.Status, d.timed = Warn, true
		d.Evidence = who + asksCertificate + sentNone
		return conn, d
	}
	left := leaf.NotAfter.Sub(now)
	switch {
	case len(faults) > 0:
		if asked {
			faults = append(faults, who+asksCertificate)
		}
		d.Evidence = strings.Join(faults, "; ")
	case left < expiryWarning:
		d.Status = Warn
		d.Evidence = fmt.Sprintf("certificate expires in %d days (%s)", int(left.Hours()/24), date(leaf.NotAfter))
	default:
		d.Status = OK
		d.Evidence = tls.VersionName(state.Version) + ", certificate expires " + date(leaf.NotAfter)
	}
	d.timed = d.Status != Fail
	return conn, d
}

func date(t time.Time) string {
	return t.UTC().Format(time.DateOnly)
}

func certNames(c *x509.Certificate, env Env) string {
	names := append([]string{}, c.DNSNames...)
	for _, ip := range c.IPAddresses {
		names = append(names, ip.String())
	}
	if len(names) == 0 {
		return "no host, only CN " + mark(markName, env.clean(c.Subject.CommonName))
	}
	return mark(markName, env.clean(strings.Join(names, ", ")))
}
