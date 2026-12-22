package why

import (
	"strings"
	"testing"
)

func TestParseTarget(t *testing.T) {
	for in, want := range map[string]struct {
		scheme, host string
		port         int
	}{
		"nas":                {"", "nas", 0},
		"nas:22":             {"", "nas", 22},
		"192.168.1.2":        {"", "192.168.1.2", 0},
		"fd00::1":            {"", "fd00::1", 0},
		"[fd00::1]:22":       {"", "fd00::1", 22},
		"[fd00::1]":          {"", "fd00::1", 0},
		"https://nas/x?a=1":  {"https", "nas", 443},
		"HTTP://nas":         {"http", "nas", 80},
		"tls://nas:853":      {"tls", "nas", 853},
		"tls://nas":          {"tls", "nas", 443},
		"http://[::1]:8080/": {"http", "::1", 8080},
	} {
		got, err := ParseTarget(in)
		if err != nil {
			t.Errorf("%s: %v", in, err)
			continue
		}
		if got.Scheme != want.scheme || got.Host != want.host || got.Port != want.port {
			t.Errorf("%s: got %q %q %d", in, got.Scheme, got.Host, got.Port)
		}
	}
}

func TestParseTargetRejects(t *testing.T) {
	for _, in := range []string{"", "ftp://nas", "nas:0", "nas:65536", "nas:ssh", "https://", "a b", "nas/path", "u:p@nas", "nas:", "bücher.example", "https://bücher.example/"} {
		if got, err := ParseTarget(in); err == nil {
			t.Errorf("%q accepted: %+v", in, got)
		}
	}
}

func TestParseErrorHidesPassword(t *testing.T) {
	for _, in := range []string{"https://u:s3cret@nas:bad/", "u:s3cret@nas", "ftp://u:s3cret@nas", "https://u:s3cret@na s/"} {
		_, err := ParseTarget(in)
		if err == nil || strings.Contains(err.Error(), "s3cret") {
			t.Errorf("%q: %v", in, err)
		}
	}
}

func TestTargetStringHidesPassword(t *testing.T) {
	got, err := ParseTarget("https://u:s3cret@nas/")
	if err != nil {
		t.Fatal(err)
	}
	if s := got.String(); strings.Contains(s, "s3cret") || !strings.Contains(s, "nas") {
		t.Errorf("got %q", s)
	}
}
