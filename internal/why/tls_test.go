// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Alex Lane (modem7)

package why

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

type authority struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
}

func certificate(t *testing.T, tmpl, parent *x509.Certificate, signer *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if signer == nil {
		parent, signer = tmpl, key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func newAuthority(t *testing.T) authority {
	cert, key := certificate(t, &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"},
		NotBefore: testNow.AddDate(-5, 0, 0), NotAfter: testNow.AddDate(5, 0, 0),
		IsCA: true, KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true,
	}, nil, nil)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return authority{cert, key, pool}
}

// issue makes a server certificate for 127.0.0.1 and nas, unless names are given.
func (a authority) issue(t *testing.T, from, to time.Time, names ...string) tls.Certificate {
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), NotBefore: from, NotAfter: to,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:    names,
	}
	if len(names) == 0 {
		tmpl.DNSNames, tmpl.IPAddresses = []string{"nas"}, []net.IP{net.ParseIP("127.0.0.1")}
	}
	cert, key := certificate(t, tmpl, a.cert, a.key)
	return tls.Certificate{Certificate: [][]byte{cert.Raw}, PrivateKey: key}
}

func tlsListen(t *testing.T, cert tls.Certificate) string {
	t.Helper()
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				c.(*tls.Conn).Handshake()
				c.Close()
			}()
		}
	}()
	return strconv.Itoa(l.Addr().(*net.TCPAddr).Port)
}

func tlsCheck(t *testing.T, a authority, cert tls.Certificate) Check {
	t.Helper()
	env := fakeEnv()
	env.Roots = a.pool
	return find(check(t, "tls://127.0.0.1:"+tlsListen(t, cert), env), "tls")
}

func TestTLSGood(t *testing.T) {
	a := newAuthority(t)
	want(t, tlsCheck(t, a, a.issue(t, testNow.AddDate(0, -1, 0), testNow.AddDate(1, 0, 0))), OK, "expires 2027-12-22")
}

func TestTLSExpired(t *testing.T) {
	a := newAuthority(t)
	c := tlsCheck(t, a, a.issue(t, testNow.AddDate(-1, 0, 0), testNow.AddDate(0, 0, -3)))
	want(t, c, Fail, "certificate expired on 2026-12-19")
	if strings.Contains(c.Evidence, "not trusted") {
		t.Errorf("expiry reported as trust too: %s", c.Evidence)
	}
}

func TestTLSNotYetValid(t *testing.T) {
	a := newAuthority(t)
	want(t, tlsCheck(t, a, a.issue(t, testNow.AddDate(0, 0, 3), testNow.AddDate(1, 0, 0))), Fail, "not valid until 2026-12-25")
}

func TestTLSWrongName(t *testing.T) {
	a := newAuthority(t)
	cert := a.issue(t, testNow.AddDate(0, -1, 0), testNow.AddDate(1, 0, 0), "other.lan")
	want(t, tlsCheck(t, a, cert), Fail, "is not for 127.0.0.1", "other.lan")
}

func TestTLSUnknownIssuer(t *testing.T) {
	a, other := newAuthority(t), newAuthority(t)
	cert := other.issue(t, testNow.AddDate(0, -1, 0), testNow.AddDate(1, 0, 0))
	want(t, tlsCheck(t, a, cert), Fail, "issuer is not trusted")
}

func TestTLSExpiringSoon(t *testing.T) {
	a := newAuthority(t)
	c := tlsCheck(t, a, a.issue(t, testNow.AddDate(0, -1, 0), testNow.AddDate(0, 0, 10)))
	want(t, c, Warn, "expires in 10 days")
}

func TestTLSNotTLS(t *testing.T) {
	want(t, find(check(t, "tls://127.0.0.1:"+listen(t), fakeEnv()), "tls"), Fail, "handshake failed")

	silent, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	start := time.Now()
	want(t, find(check(t, "tls://"+silent.Addr().String(), fakeEnv()), "tls"), Fail, "handshake failed")
	if time.Since(start) > 5*time.Second {
		t.Error("hung past the timeout")
	}
}

func TestTLSOnlyWhenWanted(t *testing.T) {
	for target, wanted := range map[string]bool{
		"https://127.0.0.1:1": true, "tls://127.0.0.1:1": true, "127.0.0.1:443": true,
		"127.0.0.1:22": false, "http://127.0.0.1:1": false,
	} {
		got := strings.Contains(names(check(t, target, fakeEnv())), "tls")
		if got != wanted {
			t.Errorf("%s: tls listed %v", target, got)
		}
	}
}
