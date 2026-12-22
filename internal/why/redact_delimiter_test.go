package why

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"testing"
)

// Text from the other end must not be able to pass for the words why puts after it.
func TestRedactRedirectThatImitatesTheSuffixes(t *testing.T) {
	for _, location := range []string{"/x; the clocks acme", "/x; user name acme", "/x (certificate not verified) acme"} {
		port := reply(t, "HTTP/1.1 302 Found\r\nLocation: "+location+"\r\nContent-Length: 0\r\n\r\n")
		got := ran(t, "http://127.0.0.1:"+port, fakeEnv())
		hides(t, got, "acme")
		shows(t, got, `redirects to hidden"`)
	}
}

func TestRedactCertificateNameThatImitatesTheSuffixes(t *testing.T) {
	names := certNames(&x509.Certificate{Subject: pkix.Name{CommonName: "a); the issuer acme"}})
	evidence := "certificate is not for db.lan (it names " + names + "); certificate expired on 2020-01-01"
	got := encoded(t, "db.lan:443", Result{Checks: []Check{{Name: "tls", Status: Fail, Evidence: evidence}}})
	hides(t, got, "acme")
	shows(t, got, "(it names hidden); certificate expired on 2020-01-01")
}
