// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Alex Lane (modem7)

package why

import (
	"bytes"
	"strings"
	"testing"
)

func TestExitCode(t *testing.T) {
	r := Result{Checks: []Check{{Status: OK}, {Status: Warn}, {Status: Skip}}}
	if r.ExitCode() != 0 {
		t.Error("no failure must exit 0")
	}
	r.Checks = append(r.Checks, Check{Status: Fail})
	if r.ExitCode() != 1 {
		t.Error("a failure must exit 1")
	}
}

func TestWriteText(t *testing.T) {
	var b bytes.Buffer
	WriteText(&b, Result{
		Verdict: "the certificate has expired.",
		Notes:   []string{"HTTP_PROXY is set and not used"},
		Checks: []Check{
			{Name: "dns", Status: OK, Evidence: "nas -> 192.0.2.1"},
			{Name: "tls", Status: Fail, Evidence: "expired", Details: []Detail{
				{Address: "192.0.2.1", Status: Fail, Evidence: "expired"},
				{Address: "192.0.2.2", Status: OK, Evidence: "valid"},
			}},
		},
	})
	want := "note  HTTP_PROXY is set and not used\n" +
		"ok    dns    nas -> 192.0.2.1\n" +
		"FAIL  tls    expired\n" +
		"             FAIL  192.0.2.1  expired\n" +
		"             ok    192.0.2.2  valid\n" +
		"Verdict: the certificate has expired.\n"
	if got := b.String(); got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestClean(t *testing.T) {
	if got := clean("a\x1b[31mb\r\nc‮"); got != "a[31mbc" {
		t.Errorf("got %q", got)
	}
	if got := clean(strings.Repeat("é", 300)); len([]rune(got)) != 200 {
		t.Errorf("length %d", len([]rune(got)))
	}
}
