package why

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"
)

// What the fake server does with one question type.
const (
	record   = "record"
	empty    = "empty"
	nxdomain = "NXDOMAIN"
	servfail = "SERVFAIL"
	refused  = "REFUSED"
	silence  = "silence"
	// Empty the first time, then nothing: the combined lookup is answered and asking again is not.
	emptyThenSilence = "empty, then silence"
)

// typedDNS answers A questions as a says and AAAA questions as aaaa says.
func typedDNS(t *testing.T, a, aaaa string) string {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		buf := make([]byte, 512)
		asked := map[uint16]int{}
		for {
			n, from, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			end := 12
			for end < n && buf[end] != 0 {
				end += int(buf[end]) + 1
			}
			end += 5
			qtype := binary.BigEndian.Uint16(buf[end-4:])
			how := aaaa
			data := netip.MustParseAddr("2001:db8::7").AsSlice()
			if qtype == 1 {
				how, data = a, []byte{192, 0, 2, 7}
			}
			if how == emptyThenSilence {
				how = empty
				if asked[qtype]++; asked[qtype] > 1 {
					how = silence
				}
			}
			reply := append([]byte{buf[0], buf[1], 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0}, buf[12:end]...)
			switch how {
			case silence:
				continue
			case servfail:
				reply[3] |= 2
			case nxdomain:
				reply[3] |= 3
			case refused:
				reply[3] |= 5
			case record:
				reply[7] = 1
				reply = append(reply, 0xc0, 12, 0, byte(qtype), 0, 1, 0, 0, 0, 60, 0, byte(len(data)))
				reply = append(reply, data...)
			}
			conn.WriteTo(reply, from)
		}
	}()
	return conn.LocalAddr().String()
}

func lookupTyped(t *testing.T, a, aaaa string, limit time.Duration) ([]netip.Addr, error) {
	t.Helper()
	server := typedDNS(t, a, aaaa)
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	start := time.Now()
	got, err := lookupVia(ctx, server, "nas.test.")
	if took := time.Since(start); took > limit*3/2 {
		t.Errorf("took %v with a limit of %v", took, limit)
	}
	return got, err
}

func isNotFound(err error) bool {
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr) && dnsErr.IsNotFound
}

func TestLookupOneTypeFails(t *testing.T) {
	for _, failure := range []string{servfail, refused, silence} {
		for _, other := range []string{empty, nxdomain} {
			for _, pair := range [][2]string{{failure, other}, {other, failure}} {
				t.Run("A "+pair[0]+", AAAA "+pair[1], func(t *testing.T) {
					got, err := lookupTyped(t, pair[0], pair[1], time.Second)
					if err == nil || isNotFound(err) {
						t.Fatalf("want the failure reported, got %v, %v", got, err)
					}
					var dnsErr *net.DNSError
					if failure == silence && !(errors.As(err, &dnsErr) && dnsErr.IsTimeout) &&
						!errors.Is(err, context.DeadlineExceeded) {
						t.Errorf("want a timeout, got %v", err)
					}
				})
			}
		}
	}
}

func TestLookupNothing(t *testing.T) {
	for _, how := range []string{nxdomain, empty} {
		got, err := lookupTyped(t, how, how, 5*time.Second)
		if len(got) != 0 || err != nil && !isNotFound(err) {
			t.Errorf("both %s: got %v, %v", how, got, err)
		}
		if how == nxdomain && !isNotFound(err) {
			t.Errorf("both %s: got %v, want not found", how, err)
		}
	}
}

func TestLookupBothSilent(t *testing.T) {
	for _, how := range []string{silence, emptyThenSilence} {
		got, err := lookupTyped(t, how, how, time.Second)
		var dnsErr *net.DNSError
		if !(errors.As(err, &dnsErr) && dnsErr.IsTimeout) && !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("both %s: want a timeout, got %v, %v", how, got, err)
		}
	}
}

// The real Env asks each type too, not only lookupVia.
func TestSystemLookupAsksEachType(t *testing.T) {
	// Its fields are set, not the variable: every dial reads that, so writing it would be a race.
	preferGo, dial := net.DefaultResolver.PreferGo, net.DefaultResolver.Dial
	t.Cleanup(func() { net.DefaultResolver.PreferGo, net.DefaultResolver.Dial = preferGo, dial })
	for _, pair := range [][2]string{{servfail, empty}, {empty, servfail}} {
		server := typedDNS(t, pair[0], pair[1])
		net.DefaultResolver.PreferGo = true
		net.DefaultResolver.Dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, server)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		got, err := SystemEnv().Lookup(ctx, "nas.test.")
		cancel()
		if err == nil || isNotFound(err) {
			t.Errorf("A %s, AAAA %s: want the failure reported, got %v, %v", pair[0], pair[1], got, err)
		}
	}
}

func TestLookupOneTypeAnswers(t *testing.T) {
	for _, c := range []struct{ a, aaaa, want string }{
		{record, servfail, "192.0.2.7"},
		{record, empty, "192.0.2.7"},
		{empty, record, "2001:db8::7"},
		{servfail, record, "2001:db8::7"},
	} {
		got, err := lookupTyped(t, c.a, c.aaaa, 5*time.Second)
		if err != nil || len(got) != 1 || got[0].Unmap().String() != c.want {
			t.Errorf("A %s, AAAA %s: got %v, %v", c.a, c.aaaa, got, err)
		}
	}
}

// askedNames records what the resolver is asked for, and finds nothing.
type askedNames struct {
	mu    sync.Mutex
	names []string
}

func (r *askedNames) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.names = append(r.names, host)
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

// Go sends nothing for a .onion name with a final dot; without one it adds the search domains.
func TestLookupOnionIsRooted(t *testing.T) {
	for host, ask := range map[string]string{
		"x.onion": "x.onion.", "X.ONION": "X.ONION.", "a.b.Onion": "a.b.Onion.", "x.onion.": "x.onion.",
		"nas.test": "nas.test", "onion": "onion", "x.onions": "x.onions", "x.onion.lan": "x.onion.lan",
	} {
		r := &askedNames{}
		lookupIP(context.Background(), r, host)
		if want := []string{ask, ask, ask}; !slices.Equal(r.names, want) {
			t.Errorf("%s: asked %q, want %q", host, r.names, want)
		}
	}
}

// With no name to send, Go's resolver fails with an error of its own rather than "not found".
func TestOnionWithRealResolver(t *testing.T) {
	r := &net.Resolver{
		PreferGo: true,
		Dial: func(context.Context, string, string) (net.Conn, error) {
			t.Error("a server was dialled")
			return nil, errors.New("no")
		},
	}
	env := fakeEnv()
	env.Lookup = func(ctx context.Context, host string) ([]netip.Addr, error) { return lookupIP(ctx, r, host) }
	for _, host := range []string{"x.onion", "x.onion."} {
		want(t, find(check(t, host, env), "dns"), Fail, "not looked up: .onion names are not sent")
	}
}
