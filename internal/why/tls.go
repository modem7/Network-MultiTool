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
	return summarise("tls", addrs, details), use, verified
}

func handshake(ctx context.Context, t Target, a netip.Addr, timeout time.Duration, env Env) Detail {
	d := Detail{Address: a.String(), Status: Fail}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	start := time.Now() // the time of a tls:// check takes in the connection
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", netip.AddrPortFrom(a, uint16(t.Port)).String())
	if err != nil {
		d.Evidence = handshakeError(err)
		return d
	}
	return secure(ctx, t, d, conn, start, env)
}

func handshakeError(err error) string {
	if timedOut(err) {
		return "handshake failed: no answer in time"
	}
	return "handshake failed: " + mark(markError, clean(err.Error()))
}

// secure does the TLS handshake on an open connection, checks the certificates and closes it.
func secure(ctx context.Context, t Target, d Detail, raw net.Conn, start time.Time, env Env) Detail {
	defer raw.Close()
	// Verification is done below, so that every fault is reported and not only the first.
	config := &tls.Config{InsecureSkipVerify: true}
	asked := false
	config.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		asked = true
		return &tls.Certificate{}, nil
	}
	if _, err := netip.ParseAddr(t.Host); err != nil {
		config.ServerName = t.Host
	}
	conn := tls.Client(raw, config)
	if err := conn.HandshakeContext(ctx); err != nil {
		d.Evidence = handshakeError(err)
		if asked {
			d.Evidence += "; the server asks for a client certificate"
		}
		return d
	}
	d.took = time.Since(start)
	defer conn.Close()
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
	if leaf.VerifyHostname(t.Host) != nil {
		faults = append(faults, "certificate is not for "+mark(markHost, clean(t.Host))+" (it names "+certNames(leaf)+")")
	}
	intermediates := x509.NewCertPool()
	for _, c := range chain[1:] {
		intermediates.AddCert(c)
	}
	_, err := leaf.Verify(x509.VerifyOptions{Roots: env.Roots, Intermediates: intermediates, CurrentTime: at})
	var unknown x509.UnknownAuthorityError
	switch {
	case errors.As(err, &unknown):
		faults = append(faults, "the issuer is not trusted: "+mark(markName, clean(leaf.Issuer.String()))+" (self-signed, private CA or missing intermediate)")
	case err != nil:
		faults = append(faults, "the chain does not verify: "+mark(markError, clean(err.Error())))
	}

	if asked && len(faults) == 0 {
		d.Status, d.timed = Warn, true
		d.Evidence = "the server asks for a client certificate and none was sent, so it may refuse the connection"
		return d
	}
	left := leaf.NotAfter.Sub(now)
	switch {
	case len(faults) > 0:
		if asked {
			faults = append(faults, "the server asks for a client certificate")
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
	return d
}

func date(t time.Time) string {
	return t.UTC().Format(time.DateOnly)
}

func certNames(c *x509.Certificate) string {
	names := append([]string{}, c.DNSNames...)
	for _, ip := range c.IPAddresses {
		names = append(names, ip.String())
	}
	if len(names) == 0 {
		return "no host, only CN " + mark(markName, clean(c.Subject.CommonName))
	}
	return mark(markName, clean(strings.Join(names, ", ")))
}
