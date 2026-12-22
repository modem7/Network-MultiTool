package why

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"time"
)

// Env is the outside world the checks look at.
type Env struct {
	Lookup    func(ctx context.Context, host string) ([]netip.Addr, error)
	Route     func(ctx context.Context, a netip.Addr) (Route, error)
	Resolvers []string        // from /etc/resolv.conf
	Hosts     map[string]bool // names in /etc/hosts
	Roots     *x509.CertPool  // nil means the system's
	Now       func() time.Time
	Getenv    func(string) string
}

// SystemEnv is the real thing.
func SystemEnv() Env {
	resolvConf, _ := os.ReadFile("/etc/resolv.conf")
	hosts, _ := os.ReadFile("/etc/hosts")
	return Env{
		Lookup: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		},
		Route:     systemRoute,
		Resolvers: parseResolvers(string(resolvConf)),
		Hosts:     parseHosts(string(hosts)),
		Now:       time.Now,
		Getenv:    os.Getenv,
	}
}

func systemRoute(ctx context.Context, a netip.Addr) (Route, error) {
	out, err := exec.CommandContext(ctx, "ip", "-j", "route", "get", a.String()).Output()
	var exit *exec.ExitError
	if errors.As(err, &exit) && len(exit.Stderr) > 0 {
		return Route{}, errors.New(strings.TrimSpace(string(exit.Stderr)))
	}
	if err != nil {
		return Route{}, err
	}
	return parseRoute(out)
}

func parseResolvers(conf string) []string {
	var out []string
	for line := range strings.Lines(conf) {
		if f := strings.Fields(line); len(f) > 1 && f[0] == "nameserver" {
			out = append(out, f[1])
		}
	}
	return out
}

func parseHosts(file string) map[string]bool {
	out := map[string]bool{}
	for line := range strings.Lines(file) {
		line, _, _ = strings.Cut(line, "#")
		if f := strings.Fields(line); len(f) > 1 {
			for _, name := range f[1:] {
				out[strings.ToLower(name)] = true
			}
		}
	}
	return out
}
