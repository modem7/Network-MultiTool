package why

import (
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var (
	// Error text from a server, a tool or a library can name anything, so only its kind is kept.
	freeText = regexp.MustCompile(`(no response: |handshake failed: |the lookup failed: |no route: |could not read the route: |` +
		`the chain does not verify: |port \d+ failed: )(.*?)` +
		`( \((?:resolver |from /etc/hosts|no resolver)[^()]*\)$|; the server asks for a client certificate$|` +
		`(?:; \d+ more addresses not tested)?(?:; \d+ refused)?$)`)
	kinds = regexp.MustCompile(`(?i)no answer in time|connection refused|connection reset by peer|broken pipe|i/o timeout|` +
		`network (is )?unreachable|no route to host|host is unreachable|server misbehaving|unexpected EOF|EOF$|` +
		`first record does not look like a TLS handshake|protocol version not supported|remote error: tls: [a-z ]+|unsupported protocol version|` +
		`server gave HTTP response to HTTPS client|malformed HTTP|permission denied`)

	// The places where why itself writes a name, up to the next words that are always its own.
	identifying = []struct {
		find *regexp.Regexp
		with string
	}{
		{regexp.MustCompile(`certificate is not for .*? \(it names `), "certificate is not for host-1 (it names "},
		{regexp.MustCompile(`\(it names .*?\)($|; )`), "(it names hidden)$1"},
		{regexp.MustCompile(`(the issuer is not trusted: ).*( \(self-signed)`), "${1}hidden$2"},
		{regexp.MustCompile(`(redirects to ).*?((?: \(certificate not verified\))?(?:; user name, password and query not sent)?` +
			`(?:; the clocks differ by [0-9hms]+)?$)`), "${1}hidden$2"},
	}
	resolved  = regexp.MustCompile(`^.*? -> `)
	device    = regexp.MustCompile(`\bdev [^\s;]+`)
	addresses = regexp.MustCompile(`[0-9A-Fa-f]*:[0-9A-Fa-f]*:[0-9A-Fa-f:.]*(%[^\s\]\[:;,()"]+)?|\d{1,3}(\.\d{1,3}){3}`)
	resolvers = regexp.MustCompile(`\(resolver (.*)\)$`)
	sharedNet = netip.MustParsePrefix("100.64.0.0/10")
)

type redactor struct {
	names map[string]string
	count map[string]int
}

// name gives one value the same placeholder every time.
func (x *redactor) name(kind, value string) string {
	if p, ok := x.names[kind+" "+value]; ok {
		return p
	}
	x.count[kind]++
	p := fmt.Sprintf("%s-%d", kind, x.count[kind])
	x.names[kind+" "+value] = p
	return p
}

func (x *redactor) address(found string) string {
	// A match may run into the punctuation after the address.
	for end := len(found); end > 1; end-- {
		a, err := netip.ParseAddr(found[:end])
		if err != nil {
			if last := found[end-1]; last != ':' && last != '.' {
				break
			}
			continue
		}
		// The zone is a device name, and the same address is written with and without it.
		a = a.Unmap().WithZone("")
		kind := "public-ip"
		switch {
		case a.IsLoopback() || a.IsUnspecified():
			return found
		case a.IsLinkLocalUnicast():
			kind = "link-local-ip"
		case a.IsPrivate() || sharedNet.Contains(a):
			kind = "private-ip"
		}
		return x.name(kind, a.String()) + found[end:]
	}
	return found
}

// resolvers keeps the addresses in the list: a bad resolv.conf line can put anything there.
func (x *redactor) resolvers(m string) string {
	list := strings.Split(resolvers.FindStringSubmatch(m)[1], ", ")
	for i, s := range list {
		if a, err := netip.ParseAddr(s); err == nil {
			list[i] = x.address(a.WithZone("").String())
		} else {
			list[i] = "hidden"
		}
	}
	return "(resolver " + strings.Join(list, ", ") + ")"
}

func (x *redactor) evidence(check, s string) string {
	s = freeText.ReplaceAllStringFunc(s, func(m string) string {
		part := freeText.FindStringSubmatch(m)
		kind := kinds.FindString(part[2])
		if kind == "" {
			kind = "details hidden"
		}
		return part[1] + kind + part[3]
	})
	for _, i := range identifying {
		s = i.find.ReplaceAllString(s, i.with)
	}
	switch check {
	case "dns":
		s = resolved.ReplaceAllString(s, "host-1 -> ")
		s = resolvers.ReplaceAllStringFunc(s, x.resolvers)
	case "route":
		s = device.ReplaceAllStringFunc(s, func(m string) string {
			return "dev " + x.name("dev", m[len("dev "):])
		})
	}
	return addresses.ReplaceAllStringFunc(s, x.address)
}

// target is rebuilt from placeholders, so nothing of the one given can slip through.
func (x *redactor) target(t Target) string {
	host := "host-1"
	if a, err := netip.ParseAddr(t.Host); err == nil {
		host = x.address(a.WithZone("").String())
	}
	if t.URL != nil {
		if port := t.URL.Port(); port != "" {
			return t.URL.Scheme + "://" + net.JoinHostPort(host, port)
		}
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		return t.URL.Scheme + "://" + host
	}
	if t.Port != 0 {
		return net.JoinHostPort(host, strconv.Itoa(t.Port))
	}
	return host
}

// Redact swaps what identifies the network or the target for placeholders, to make a result fit to share.
// The verdict is worked out again from the redacted checks, so it holds nothing they do not.
func Redact(r Result, t Target) Result {
	x := &redactor{names: map[string]string{}, count: map[string]int{}}
	r.Target = x.target(t)
	r.Checks = slices.Clone(r.Checks)
	for i := range r.Checks {
		c := &r.Checks[i]
		c.Details = slices.Clone(c.Details)
		for j := range c.Details {
			d := &c.Details[j]
			d.Address = x.address(d.Address)
			d.Evidence = x.evidence(c.Name, d.Evidence)
		}
		c.Evidence = x.evidence(c.Name, c.Evidence)
	}
	r.Verdict = strings.TrimSpace(verdict(r, t))
	return r
}
