package why

import (
	"net"
	"strings"
	"testing"
)

// A port that opens and then stays silent is how lost large packets look from here.
func TestSilentTLSPortHintsAtMTU(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	r := check(t, "tls://"+l.Addr().String(), fakeEnv("127.0.0.1"))
	if !strings.Contains(r.Verdict, "MTU") || !strings.Contains(r.Verdict, "tracepath") {
		t.Errorf("got %q", r.Verdict)
	}
}

func TestSilentHTTPVerdict(t *testing.T) {
	silent := Check{Name: "http", Status: Fail, Evidence: "no response within 5s"}
	plain := verdict(Result{Checks: []Check{{Name: "tcp", Status: OK}, silent}}, Target{Port: 80})
	if !strings.Contains(plain, "slow or stuck") || !strings.Contains(plain, "MTU") {
		t.Errorf("http: got %q", plain)
	}
	// A finished TLS handshake already carried large packets.
	secure := verdict(Result{Checks: []Check{{Name: "tls", Status: OK}, silent}}, Target{Port: 443})
	if !strings.Contains(secure, "slow or stuck") || strings.Contains(secure, "MTU") {
		t.Errorf("https: got %q", secure)
	}
}
