// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Alex Lane (modem7)

package why

import (
	"encoding/json"
	"testing"
)

func TestRedactorSharesPlaceholders(t *testing.T) {
	set := NewRedactor()
	first, err := ParseTarget("nas.lan:1")
	if err != nil {
		t.Fatal(err)
	}
	label := set.Target(first)

	var all string
	for i, c := range []struct{ target, want string }{
		{"nas.lan:1", "host-1:1"}, {"db.lan:1", "host-2:1"}, {"nas.lan:2", "host-1:2"},
	} {
		parsed, err := ParseTarget(c.target)
		if err != nil {
			t.Fatal(err)
		}
		env := fakeEnv("192.168.1.20")
		env.Until = "route" // no connections
		r := set.Redact(check(t, c.target, env), parsed)
		if r.Target != c.want {
			t.Errorf("target %q, want %q", r.Target, c.want)
		}
		if i == 0 && label != r.Target {
			t.Errorf("Target() gave %q before the result, %q with it", label, r.Target)
		}
		out, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		shows(t, string(out), "private-ip-1")
		all += string(out)
	}
	// The gateway and source are two more private addresses, the same in every result.
	hides(t, all, "private-ip-4", "nas.lan", "db.lan", "192.168.1.20")
}
