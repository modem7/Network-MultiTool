// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Alex Lane (modem7)

package why

import (
	"bytes"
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
	// Not found, but SERVFAIL for a name in a.test.
	servfailInATest = "SERVFAIL in a.test"
	// Empty the first time, then nothing: of the combined lookup and the one for the type, one is answered.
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
			if how == servfailInATest {
				how = nxdomain
				if bytes.Contains(buf[12:end], []byte("\x01a\x04test\x00")) {
					how = servfail
				}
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
	got, err := lookupVia(ctx, server, "nas.test.", searchList{})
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

func TestLookupOneTypeSilent(t *testing.T) {
	for _, c := range []struct{ a, aaaa, want, question string }{
		{record, silence, "192.0.2.7", "IPv6 (AAAA)"},
		{silence, record, "2001:db8::7", "IPv4 (A)"},
	} {
		got, err := lookupTyped(t, c.a, c.aaaa, time.Second)
		var silent *silentType
		if !errors.As(err, &silent) || silent.question != c.question || len(got) != 1 || got[0].Unmap().String() != c.want {
			t.Errorf("A %s, AAAA %s: got %v, %v", c.a, c.aaaa, got, err)
		}
	}
}

// lookupFunc is a resolver that gives set answers for "ip", "ip4" and "ip6".
type lookupFunc func(ctx context.Context, network string) ([]netip.Addr, error)

func (f lookupFunc) LookupNetIP(ctx context.Context, network, _ string) ([]netip.Addr, error) {
	return f(ctx, network)
}

// Addresses that came are kept when the combined lookup times out. Only a type that timed out is silent.
func TestLookupNotSilentType(t *testing.T) {
	type answer struct {
		addrs []netip.Addr
		err   error
	}
	v4 := answer{addrs: []netip.Addr{netip.MustParseAddr("192.0.2.7")}}
	v6 := answer{addrs: []netip.Addr{netip.MustParseAddr("2001:db8::7")}}
	late := answer{err: &net.DNSError{Err: "i/o timeout", IsTimeout: true}}
	broken := answer{err: &net.DNSError{Err: "server misbehaving"}}
	gone := answer{err: &net.DNSError{Err: "no such host", IsNotFound: true}}
	for _, c := range []struct {
		name         string
		ip, ip4, ip6 answer
		want         answer
	}{
		{"both answered", late, v4, v6, answer{append(slices.Clone(v4.addrs), v6.addrs...), errLate}},
		{"the other failed", late, v4, broken, answer{v4.addrs, errLate}},
		{"the other has none", late, v4, gone, answer{v4.addrs, errLate}},
		{"the other is empty", late, v4, answer{}, answer{v4.addrs, errLate}},
		{"IPv4 is empty", late, answer{}, v6, answer{v6.addrs, errLate}},
		{"no addresses", late, gone, late, late},
		{"not a timeout", broken, v4, late, broken},
		{"none, then silence", gone, gone, late, late},
		{"none, then one answers", gone, v4, late, v4},
	} {
		got, err := lookupIP(context.Background(), lookupFunc(func(_ context.Context, network string) ([]netip.Addr, error) {
			a := map[string]answer{"ip": c.ip, "ip4": c.ip4, "ip6": c.ip6}[network]
			return a.addrs, a.err
		}), "nas", searchList{})
		if !slices.Equal(got, c.want.addrs) || err != c.want.err {
			t.Errorf("%s: got %v, %v, want %v, %v", c.name, got, err, c.want.addrs, c.want.err)
		}
	}
}

// The combined answer is used as it is, without waiting for the other two, which are cancelled.
func TestLookupCombinedAnswer(t *testing.T) {
	addrs := []netip.Addr{netip.MustParseAddr("2001:db8::7"), netip.MustParseAddr("192.0.2.7")}
	cancelled := make(chan struct{}, 2)
	got, err := lookupIP(context.Background(), lookupFunc(func(ctx context.Context, network string) ([]netip.Addr, error) {
		if network == "ip" {
			return addrs, nil
		}
		<-ctx.Done()
		cancelled <- struct{}{}
		return nil, ctx.Err()
	}), "nas", searchList{})
	if err != nil || !slices.Equal(got, addrs) {
		t.Errorf("got %v, %v", got, err)
	}
	for range 2 {
		select {
		case <-cancelled:
		case <-time.After(5 * time.Second):
			t.Fatal("a lookup was left running")
		}
	}
}

// silentV6 is env with the IPv4 addresses of the name, and no answer to the IPv6 question.
func silentV6(env Env) Env {
	lookup := env.Lookup
	env.Lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
		found, _ := lookup(ctx, host)
		return found, &silentType{"IPv6 (AAAA)", context.DeadlineExceeded}
	}
	return env
}

func TestSilentTypeWarns(t *testing.T) {
	r := check(t, "nas:"+listen(t), silentV6(fakeEnv("127.0.0.1")))
	c := find(r, "dns")
	want(t, c, Warn, "nas -> 127.0.0.1 (resolver 192.0.2.53); the IPv6 (AAAA) question got no answer in time")
	if c.timed {
		t.Error("timed")
	}
	want(t, find(r, "route"), OK)
	want(t, find(r, "tcp"), OK)
	if r.ExitCode() != 0 {
		t.Errorf("exit code %d", r.ExitCode())
	}
}

func TestCompareWithSilentType(t *testing.T) {
	env := compareEnv(fakeEnv("192.0.2.1"), []string{"192.0.2.1"}, &silentType{"IPv6 (AAAA)", context.DeadlineExceeded})
	want(t, find(check(t, "nas", env), "compare"), OK, other+" agrees: 192.0.2.1")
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
		lookupIP(context.Background(), r, host, searchList{})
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
	env.Lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
		return lookupIP(ctx, r, host, searchList{})
	}
	for _, host := range []string{"x.onion", "x.onion."} {
		want(t, find(check(t, host, env), "dns"), Fail, "not looked up: .onion names are not sent")
	}
}
